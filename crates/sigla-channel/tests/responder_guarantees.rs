//! The guarantees a responder builds device pairing on. `PROTOCOL.md` lists them under
//! "Responder guarantees"; each test names the one it covers.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sigla_channel::carrier::{CarrierParts, memory_carrier_pair};
use sigla_channel::crypto::{AwsLcCryptoProvider, AwsLcDeviceSigner, CryptoProvider, DeviceSigner};
use sigla_channel::error::{HandshakeError, MuxError};
use sigla_channel::handshake::{
    DeviceAdmission, EarlyIntent, EnvironmentKey, InitiatorConfig, KeySelection, PeerAdmission,
    ResponderConfig, ResponderKeySelector, StaticEnvironmentKey, VerifyDeviceFn,
    negotiate_responder,
};
use sigla_channel::limits::MAX_SECURE_CHANNEL_FRAME;
use sigla_channel::session::{MuxSession, SessionOptions, SessionRole};
use sigla_channel::{StreamOptions, StreamPriority};

const ENVIRONMENT: &str = "environment-a";

fn static_key(environment_id: &str) -> StaticEnvironmentKey {
    let scalar = [0x11; 32];
    StaticEnvironmentKey {
        environment_id: environment_id.into(),
        public_key: AwsLcCryptoProvider
            .public_point_from_scalar(&scalar)
            .unwrap(),
        private_scalar: scalar.into(),
    }
}

fn initiator(environment_id: &str) -> InitiatorConfig<AwsLcDeviceSigner> {
    InitiatorConfig::new(
        EnvironmentKey {
            environment_id: environment_id.into(),
            public_key: static_key(environment_id).public_key,
        },
        AwsLcDeviceSigner::from_scalar(&[0x22; 32]).unwrap(),
    )
}

fn responder(environment_id: &str, verify: VerifyDeviceFn) -> ResponderConfig {
    ResponderConfig::new(
        ResponderKeySelector::Static(static_key(environment_id)),
        verify,
    )
}

async fn connect(
    client: InitiatorConfig<AwsLcDeviceSigner>,
    host: ResponderConfig,
    options: SessionOptions,
) -> (Result<MuxSession, MuxError>, Result<MuxSession, MuxError>) {
    let (a, b) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    tokio::join!(
        MuxSession::open_initiator(a, client, SessionOptions::default()),
        MuxSession::accept_responder(b, host, options),
    )
}

/// Guarantee 1: the callback runs on every handshake, and its three answers differ.
#[tokio::test]
async fn admission_is_asked_again_for_every_handshake() {
    let answer = Arc::new(Mutex::new(DeviceAdmission::Reject));
    let calls = Arc::new(AtomicUsize::new(0));
    for (round, (admission, expected)) in [
        (DeviceAdmission::Reject, None),
        (DeviceAdmission::Untrusted, Some(PeerAdmission::Untrusted)),
        (DeviceAdmission::Trusted, Some(PeerAdmission::Trusted)),
        (DeviceAdmission::Reject, None),
    ]
    .into_iter()
    .enumerate()
    {
        *answer.lock().unwrap() = admission;
        let (shared, counter) = (Arc::clone(&answer), Arc::clone(&calls));
        let host = responder(
            ENVIRONMENT,
            Box::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                *shared.lock().unwrap()
            }),
        );
        let (client, host) = connect(initiator(ENVIRONMENT), host, SessionOptions::default()).await;
        assert_eq!(calls.load(Ordering::SeqCst), round + 1);
        match expected {
            None => {
                assert_eq!(
                    host.err(),
                    Some(MuxError::Transport(HandshakeError::DeviceRejected))
                );
                assert!(client.is_err());
            }
            Some(expected) => {
                let host = host.unwrap();
                host.authenticated().await.unwrap();
                assert_eq!(host.peer_device().unwrap().admission, expected);
            }
        }
    }
}

/// Guarantees 2 and 3: an untrusted device completes the handshake without reaching an early-data
/// handler, and the session names the key whose signature was checked.
#[tokio::test]
async fn untrusted_devices_never_reach_early_data_handlers() {
    for (admission, expected_calls) in [
        (DeviceAdmission::Untrusted, 0),
        (DeviceAdmission::Trusted, 1),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let mut host = responder(ENVIRONMENT, Box::new(move |_| admission));
        host.early_operations.insert(
            "read".into(),
            Box::new(move |request| {
                assert!(request.replayable);
                counter.fetch_add(1, Ordering::SeqCst);
                Some(vec![1])
            }),
        );
        let mut client = initiator(ENVIRONMENT);
        client.early_data = Some(EarlyIntent {
            operation: "read".into(),
            payload: vec![7],
        });
        let device = client.device.public_key();
        let (client, host) = connect(client, host, SessionOptions::default()).await;
        let host = host.unwrap();
        host.authenticated().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
        assert_eq!(client.unwrap().reply().len(), expected_calls);
        assert_eq!(host.peer_device().unwrap().public_key, device);
    }
}

async fn captured_flight1() -> Vec<u8> {
    let (client, mut host) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    let connecting = tokio::spawn(MuxSession::open_initiator(
        client,
        initiator(ENVIRONMENT),
        SessionOptions::default(),
    ));
    let flight = host.receiver.recv().await.unwrap();
    connecting.abort();
    flight
}

async fn replay_into_responder() -> (CarrierParts, MuxSession) {
    let (mut attacker, carrier) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    attacker
        .sender
        .send(captured_flight1().await)
        .await
        .unwrap();
    let host = responder(ENVIRONMENT, Box::new(|_| DeviceAdmission::Trusted));
    let session = MuxSession::accept_responder(carrier, host, SessionOptions::default())
        .await
        .unwrap();
    (attacker, session)
}

/// Guarantee 4: a replayed first flight is answered, but it never authenticates and never delivers
/// a stream.
#[tokio::test]
async fn a_replayed_flight_never_authenticates_or_opens_a_stream() {
    let (mut attacker, session) = replay_into_responder().await;
    let pending = tokio::time::timeout(Duration::from_millis(50), session.authenticated()).await;
    assert!(pending.is_err(), "authenticated without an acknowledgement");
    // Without the ephemeral key the attacker can only send bytes that do not decrypt.
    attacker.sender.send(vec![0; 64]).await.unwrap();
    assert_eq!(
        session.authenticated().await,
        Err(MuxError::Transport(HandshakeError::DecryptFailed))
    );
    assert!(session.accept_stream().await.is_none());
}

/// Guarantee 4: even the real device cannot open a stream before its acknowledgement.
#[tokio::test]
async fn a_stream_before_the_acknowledgement_ends_the_session() {
    let (a, b) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    let provider = Arc::new(AwsLcCryptoProvider);
    let (client, host) = tokio::join!(
        sigla_channel::negotiate_initiator(Arc::clone(&provider), a, initiator(ENVIRONMENT)),
        MuxSession::accept_responder(
            b,
            responder(ENVIRONMENT, Box::new(|_| DeviceAdmission::Trusted)),
            SessionOptions::default(),
        ),
    );
    let (mut client, host) = (client.unwrap(), host.unwrap());
    let open = [0x10, 0, 0, 0, 1, 0, 0];
    client
        .sender
        .send(&mut *client.carrier_tx, &open)
        .await
        .unwrap();
    assert_eq!(host.authenticated().await, Err(MuxError::ExpectedAuthAck));
    assert!(host.accept_stream().await.is_none());
}

/// Guarantee 5: the message limit can depend on who connected, and a longer message resets its
/// stream without ending the session.
#[tokio::test]
async fn the_message_limit_can_follow_the_admission() {
    let (a, b) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    let accepting = async {
        let negotiated = negotiate_responder(
            Arc::new(AwsLcCryptoProvider),
            b,
            responder(ENVIRONMENT, Box::new(|_| DeviceAdmission::Untrusted)),
        )
        .await
        .unwrap();
        let limit = match negotiated.peer_device.as_ref().unwrap().admission {
            PeerAdmission::Trusted => 64 * 1024 * 1024,
            PeerAdmission::Untrusted => 1024,
        };
        let options = SessionOptions {
            max_incoming_message_bytes: Some(Arc::new(move |_| limit)),
            ..SessionOptions::default()
        };
        MuxSession::from_negotiated(negotiated, SessionRole::Responder, options)
    };
    let (client, host) = tokio::join!(
        MuxSession::open_initiator(a, initiator(ENVIRONMENT), SessionOptions::default()),
        accepting
    );
    let client = client.unwrap();
    let options = StreamOptions::new(StreamPriority::Control);

    let oversized = client.open_stream(&options).unwrap();
    let _ = oversized.send(vec![0; 1025]).await;
    let received = host.accept_stream().await.unwrap();
    assert_eq!(received.recv().await, Err(MuxError::StreamReset));

    let fits = client.open_stream(&options).unwrap();
    fits.send(vec![9; 1024]).await.unwrap();
    let received = host.accept_stream().await.unwrap();
    assert_eq!(received.recv().await, Ok(Some(vec![9; 1024])));
}

async fn refresh(certificate: Vec<u8>) -> (HandshakeError, HandshakeError) {
    let (a, b) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    let mut client = initiator(ENVIRONMENT);
    client.request_certificate_refresh = true;
    let host = ResponderConfig::new(
        ResponderKeySelector::Select(Box::new(move |_| {
            KeySelection::RefreshCertificate(certificate.clone())
        })),
        Box::new(|_| DeviceAdmission::Reject),
    );
    let provider = Arc::new(AwsLcCryptoProvider);
    let (client, host) = tokio::join!(
        sigla_channel::negotiate_initiator(Arc::clone(&provider), a, client),
        negotiate_responder(provider, b, host),
    );
    (client.err().unwrap(), host.err().unwrap())
}

/// Guarantee 6: a replacement certificate is 1 to 1,024 bytes that the channel never interprets.
#[tokio::test]
async fn replacement_certificates_are_opaque_bytes() {
    // Neither UTF-8 nor JSON.
    for certificate in [vec![0xff], vec![0x80; 1024], (0..=255).collect()] {
        let expected = HandshakeError::ChannelKeyRefresh(certificate.clone());
        assert_eq!(refresh(certificate).await, (expected.clone(), expected));
    }
    for certificate in [vec![], vec![1; 1025]] {
        let (_, host) = refresh(certificate).await;
        assert_eq!(host, HandshakeError::InvalidCertificateLength);
    }
}

/// Guarantee 7: any printable ASCII identifier of up to 255 bytes works, and both sides must use
/// the same one.
#[tokio::test]
async fn environment_ids_are_printable_ascii_up_to_255_bytes() {
    let scoped = format!("sigla-keeper/{}", "0a".repeat(32));
    let printable: String = ('!'..='~').collect();
    for id in [scoped.clone(), printable, "x".repeat(255)] {
        let host = responder(&id, Box::new(|_| DeviceAdmission::Untrusted));
        let (client, host) = connect(initiator(&id), host, SessionOptions::default()).await;
        client.unwrap();
        host.unwrap().authenticated().await.unwrap();
    }
    for id in ["", "a b", "caf\u{e9}", "x".repeat(256).as_str()] {
        let host = responder(ENVIRONMENT, Box::new(|_| DeviceAdmission::Trusted));
        let (client, _) = connect(initiator(id), host, SessionOptions::default()).await;
        assert_eq!(
            client.err(),
            Some(MuxError::Transport(HandshakeError::InvalidIdentifier)),
            "{id:?}"
        );
    }
    let host = responder(&scoped, Box::new(|_| DeviceAdmission::Trusted));
    let other = scoped.replace("sigla-keeper", "another-product");
    let (_, host) = connect(initiator(&other), host, SessionOptions::default()).await;
    assert_eq!(
        host.err(),
        Some(MuxError::Transport(HandshakeError::DecryptFailed))
    );
}

/// A point with the right shape that is not on the curve is named as such, on both sides.
#[tokio::test]
async fn points_off_the_curve_are_invalid_points() {
    let mut off_curve = static_key(ENVIRONMENT).public_key;
    off_curve[64] ^= 1;

    let mut flight = captured_flight1().await;
    flight[..65].copy_from_slice(&off_curve);
    let (mut attacker, carrier) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    attacker.sender.send(flight).await.unwrap();
    let host = responder(ENVIRONMENT, Box::new(|_| DeviceAdmission::Trusted));
    let result = negotiate_responder(Arc::new(AwsLcCryptoProvider), carrier, host).await;
    assert_eq!(result.err(), Some(HandshakeError::InvalidPoint));

    let (client, mut host) = memory_carrier_pair(MAX_SECURE_CHANNEL_FRAME);
    let connecting = tokio::spawn(MuxSession::open_initiator(
        client,
        initiator(ENVIRONMENT),
        SessionOptions::default(),
    ));
    host.receiver.recv().await.unwrap();
    let flight2 = [&off_curve[..], &[0; 16]].concat();
    host.sender.send(flight2).await.unwrap();
    assert_eq!(
        connecting.await.unwrap().err(),
        Some(MuxError::Transport(HandshakeError::InvalidPoint))
    );
}
