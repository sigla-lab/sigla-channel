//! A hostile peer in the handshake. The first byte picks what the rest of the input is.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use sigla_channel::noise::HandshakeState;
use sigla_channel::{
    AwsLcCryptoProvider, AwsLcDeviceSigner, CryptoProvider, DeviceAdmission, DeviceSigner,
    EnvironmentKey, HandshakeError, InitiatorConfig, KeySelection, ResponderConfig,
    ResponderKeySelector, StaticEnvironmentKey, memory_carrier_pair, negotiate_initiator,
    negotiate_responder,
};

const ID: &str = "fuzz";

fn environment() -> StaticEnvironmentKey {
    let scalar = [0x11; 32];
    StaticEnvironmentKey {
        environment_id: ID.into(),
        public_key: AwsLcCryptoProvider
            .public_point_from_scalar(&scalar)
            .unwrap(),
        private_scalar: scalar.into(),
    }
}

fn signer() -> AwsLcDeviceSigner {
    AwsLcDeviceSigner::from_scalar(&[0x22; 32]).unwrap()
}

async fn respond(selector: ResponderKeySelector, frame: Vec<u8>) -> Result<(), HandshakeError> {
    let (mut peer, carrier) = memory_carrier_pair(65_536);
    if peer.sender.send(frame).await.is_err() {
        return Err(HandshakeError::InvalidFlightLength);
    }
    let config = ResponderConfig::new(selector, Box::new(|_| DeviceAdmission::Trusted));
    negotiate_responder(Arc::new(AwsLcCryptoProvider), carrier, config)
        .await
        .map(drop)
}

/// Flight 1 with a valid key exchange around a payload of the fuzzer's choice. When `signed`, the
/// payload is an early intent with a valid signature over it.
fn authentic(data: &[u8], signed: bool) -> Vec<u8> {
    let crypto = Arc::new(AwsLcCryptoProvider);
    let remote = environment().public_key;
    let mut state = HandshakeState::create(Arc::clone(&crypto), ID, &remote).unwrap();
    let (secret, point) = crypto.generate_ephemeral_p256().unwrap();
    state.mix_hash(&point);
    let shared = crypto.ecdh_p256_ephemeral(&secret, &remote).unwrap();
    state.mix_key(shared.expose_secret()).unwrap();
    let payload = if signed {
        let device = signer();
        let key = device.public_key();
        let signature = device.sign(&state.signature_input(&key, data)).unwrap();
        [&key[..], &signature, data].concat()
    } else {
        data.to_vec()
    };
    [&point[..], &state.encrypt_and_hash(&payload).unwrap()].concat()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let fixed = ResponderKeySelector::Static(environment());
        match mode % 5 {
            0 => assert!(respond(fixed, data.to_vec()).await.is_err()),
            1 => {
                let select = ResponderKeySelector::Select(Box::new(|_| {
                    KeySelection::EnvironmentKey(environment())
                }));
                assert!(respond(select, data.to_vec()).await.is_err());
            }
            2 => {
                let key = EnvironmentKey {
                    environment_id: ID.into(),
                    public_key: environment().public_key,
                };
                let mut config = InitiatorConfig::new(key, signer());
                config.request_certificate_refresh = true;
                let (carrier, mut peer) = memory_carrier_pair(65_536);
                if peer.sender.send(data.to_vec()).await.is_ok() {
                    let result =
                        negotiate_initiator(Arc::new(AwsLcCryptoProvider), carrier, config).await;
                    assert!(result.is_err());
                }
            }
            // No signature the fuzzer writes can be valid for a fresh ephemeral key.
            3 => assert!(respond(fixed, authentic(data, false)).await.is_err()),
            _ => {
                let _ = respond(fixed, authentic(data, true)).await;
            }
        }
    });
});
