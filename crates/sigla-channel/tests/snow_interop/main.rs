//! Compares this crate with `snow`, an independent Noise implementation, byte for byte.
//!
//! The vectors are replayed through `snow` alone, and random handshakes run with this crate on one
//! side and `snow` on the other.

mod resolver;

use std::sync::{Arc, Mutex};

use resolver::{AwsLcResolver, EphemeralSlot, P256Key, POINT};
use serde_json::Value;
use sigla_channel::crypto::{AwsLcCryptoProvider, CryptoProvider};
use sigla_channel::noise::{CipherState, HandshakeState as OwnState};
use snow::{Builder, HandshakeState};

const NAME: &str = "Noise_NK_P256_AESGCM_SHA256";

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/handshake.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn prologue(environment: &str) -> Vec<u8> {
    let mut out = b"Sigo secure channel\0".to_vec();
    out.extend_from_slice(&2_u16.to_be_bytes());
    out.push(environment.len().try_into().unwrap());
    out.extend_from_slice(environment.as_bytes());
    out
}

fn slot(scalar: &[u8]) -> EphemeralSlot {
    Arc::new(Mutex::new(Some(P256Key::from_scalar(scalar))))
}

fn initiator(resolver: AwsLcResolver, prologue: &[u8], remote: &[u8]) -> HandshakeState {
    Builder::with_resolver(NAME.parse().unwrap(), Box::new(resolver))
        .prologue(prologue)
        .unwrap()
        .remote_public_key(remote)
        .unwrap()
        .build_initiator()
        .unwrap()
}

fn responder(resolver: AwsLcResolver, prologue: &[u8], scalar: &[u8]) -> HandshakeState {
    Builder::with_resolver(NAME.parse().unwrap(), Box::new(resolver))
        .prologue(prologue)
        .unwrap()
        .local_private_key(scalar)
        .unwrap()
        .build_responder()
        .unwrap()
}

fn write(state: &mut HandshakeState, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 65_535];
    let len = state.write_message(payload, &mut out).unwrap();
    out.truncate(len);
    out
}

fn read(state: &mut HandshakeState, message: &[u8]) -> Result<Vec<u8>, snow::Error> {
    let mut out = vec![0; 65_535];
    let len = state.read_message(message, &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// Flight 1 without the certified key preface, which sits outside Noise.
fn noise_flight1(case: &Value) -> Vec<u8> {
    let frame = bytes(&case["flight1"]);
    let skip = if case["certifiedKeyPreface"].as_bool().unwrap() {
        1 + POINT
    } else {
        0
    };
    frame[skip..].to_vec()
}

#[test]
fn snow_replays_every_handshake_vector() {
    let vectors = vectors();
    let key = |name: &str, field: &str| bytes(&vectors["keys"][name][field]);
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let prologue = prologue(case["environmentId"].as_str().unwrap());
        let flight1 = noise_flight1(case);

        let mut rx = responder(
            AwsLcResolver::new(slot(&key("responderEphemeral", "scalar"))),
            &prologue,
            &key("responderStatic", "scalar"),
        );
        let mut tx = initiator(
            AwsLcResolver::new(slot(&key("initiatorEphemeral", "scalar"))),
            &prologue,
            &key("responderStatic", "point"),
        );

        // The device signs the hash after `e, es`, which snow does not expose mid-message.
        let mid = AwsLcCryptoProvider
            .sha256(&[tx.get_handshake_hash(), &key("initiatorEphemeral", "point")]);
        let signed = bytes(&case["signatureInput"]);
        let prefix = b"Sigo secure channel device proof\0".len();
        assert_eq!(signed[prefix..prefix + 32], mid, "{name}: signed hash");

        let payload = read(&mut rx, &flight1).unwrap();
        assert_eq!(
            payload[..POINT],
            key("device", "point"),
            "{name}: device key"
        );
        assert_eq!(write(&mut tx, &payload), flight1, "{name}: flight 1");

        let reply = bytes(&case["reply"]);
        let flight2 = write(&mut rx, &reply);
        assert_eq!(flight2, bytes(&case["flight2"]), "{name}: flight 2");
        assert_eq!(read(&mut tx, &flight2).unwrap(), reply, "{name}: reply");

        let mut tx = tx.into_transport_mode().unwrap();
        let mut rx = rx.into_transport_mode().unwrap();
        for (index, record) in case["records"].as_array().unwrap().iter().enumerate() {
            let (from, to) = if record["direction"] == "i2r" {
                (&mut tx, &mut rx)
            } else {
                (&mut rx, &mut tx)
            };
            let plaintext = bytes(&record["plaintext"]);
            let mut sealed = vec![0; 65_535];
            let len = from.write_message(&plaintext, &mut sealed).unwrap();
            assert_eq!(
                sealed[..len],
                bytes(&record["ciphertext"]),
                "{name}: record {index}"
            );
            let mut opened = vec![0; 65_535];
            let read = to.read_message(&sealed[..len], &mut opened).unwrap();
            assert_eq!(opened[..read], plaintext, "{name}: record {index} opened");
            if record["kind"] == "rekey" {
                from.rekey_outgoing();
                to.rekey_incoming();
            }
        }
    }
}

/// Proves that the comparison above can fail: with the trait's default `dh_len`, flight 1 no longer
/// decrypts.
#[test]
fn default_dh_len_breaks_the_wire_format() {
    let vectors = vectors();
    let case = &vectors["cases"][0];
    let open = |resolver| {
        let mut rx = responder(
            resolver,
            &prologue(case["environmentId"].as_str().unwrap()),
            &bytes(&vectors["keys"]["responderStatic"]["scalar"]),
        );
        read(&mut rx, &noise_flight1(case)).map(|_| ())
    };
    assert_eq!(open(AwsLcResolver::new(Arc::default())), Ok(()));
    assert_eq!(
        open(AwsLcResolver::with_default_dh_len(Arc::default())),
        Err(snow::Error::Decrypt)
    );
}

/// This crate as initiator against `snow` as responder, with fresh keys and every record length
/// that sits on a boundary.
#[test]
fn random_sessions_agree_with_snow() {
    let own = Arc::new(AwsLcCryptoProvider);
    for round in 0_u8..16 {
        let static_scalar = own.sha256(&[b"static", &[round]]);
        let responder_scalar = own.sha256(&[b"ephemeral", &[round]]);
        let remote = own.public_point_from_scalar(&static_scalar).unwrap();
        let environment = "e".repeat(usize::from(round) * 15 + 1);

        let mut peer = responder(
            AwsLcResolver::new(slot(&responder_scalar)),
            &prologue(&environment),
            &static_scalar,
        );
        let mut state = OwnState::create(Arc::clone(&own), &environment, &remote).unwrap();
        let (secret, point) = own.generate_ephemeral_p256().unwrap();
        state.mix_hash(&point);
        let shared = own.ecdh_p256_ephemeral(&secret, &remote).unwrap();
        state.mix_key(shared.expose_secret()).unwrap();
        let payload = vec![round; usize::from(round) * 100];
        let flight1 = [&point[..], &state.encrypt_and_hash(&payload).unwrap()].concat();
        assert_eq!(read(&mut peer, &flight1).unwrap(), payload);

        let flight2 = write(&mut peer, &payload);
        let (point, sealed) = flight2.split_first_chunk::<POINT>().unwrap();
        state.mix_hash(point);
        let shared = own.ecdh_p256_ephemeral(&secret, point).unwrap();
        state.mix_key(shared.expose_secret()).unwrap();
        assert_eq!(state.decrypt_and_hash(sealed).unwrap(), payload);

        let (mut outbound, mut inbound): (CipherState<_>, CipherState<_>) = state.split().unwrap();
        let mut peer = peer.into_transport_mode().unwrap();
        // 65,519 is the longest plaintext snow takes: it caps a sealed message at 65,535 bytes.
        for (index, len) in [0, 1, 15, 16, 17, 16_384, 65_519].into_iter().enumerate() {
            let plaintext = vec![round; len];
            let mut buffer = vec![0; 65_535];

            let sealed = outbound.seal(&plaintext, &[]).unwrap();
            let read = peer.read_message(&sealed, &mut buffer).unwrap();
            assert_eq!(buffer[..read], plaintext);

            let written = peer.write_message(&plaintext, &mut buffer).unwrap();
            assert_eq!(inbound.open(&buffer[..written], &[]).unwrap(), plaintext);

            if index % 2 == 0 {
                outbound.rekey().unwrap();
                peer.rekey_incoming();
                peer.rekey_outgoing();
                inbound.rekey().unwrap();
            }
        }
    }
}
