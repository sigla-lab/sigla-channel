# sigla-channel

An end-to-end encrypted, multiplexed channel between a device and a machine it
trusts, over a relay that only forwards ciphertext:
`Noise_NK_P256_AESGCM_SHA256`, with an ECDSA signature that proves which device is
connecting. The [`sigla-channel`](https://www.npmjs.com/package/sigla-channel) npm
package speaks the same wire format.

**This crate has not had an independent security audit.**

```rust
use sigla_channel::{
    AwsLcCryptoProvider, AwsLcDeviceSigner, CryptoProvider, DeviceAdmission, EnvironmentKey,
    InitiatorConfig, MuxSession, ResponderConfig, ResponderKeySelector, SessionOptions,
    StaticEnvironmentKey, StreamOptions, StreamPriority, memory_carrier_pair,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load the machine's key from secure storage; this one is only an example.
    let scalar = [7; 32];
    let public_key = AwsLcCryptoProvider.public_point_from_scalar(&scalar)?;
    let id = "my-app/machine-1";

    // Use your WebSocket here: implement `CarrierSender` and `CarrierReceiver`.
    let (device_side, machine_side) = memory_carrier_pair(64 * 1024);

    let machine = ResponderConfig::new(
        ResponderKeySelector::Static(StaticEnvironmentKey {
            environment_id: id.into(),
            public_key,
            private_scalar: scalar.into(),
        }),
        // Look the device up in your list of trusted keys.
        Box::new(|_device_key| DeviceAdmission::Trusted),
    );
    let device = InitiatorConfig::new(
        EnvironmentKey { environment_id: id.into(), public_key },
        AwsLcDeviceSigner::generate()?,
    );
    let (device, machine) = tokio::try_join!(
        MuxSession::open_initiator(device_side, device, SessionOptions::default()),
        MuxSession::accept_responder(machine_side, machine, SessionOptions::default()),
    )?;

    // Until this resolves, the first flight may be a replay.
    machine.authenticated().await?;

    let stream = device.open_stream(&StreamOptions::new(StreamPriority::Control))?;
    stream.send(b"hello".to_vec()).await?;
    let received = machine.accept_stream().await.ok_or("closed")?;
    assert_eq!(received.recv().await?.as_deref(), Some(b"hello".as_slice()));
    Ok(())
}
```

The wire format and what a responder can rely on are in
[PROTOCOL.md](https://github.com/sigla-lab/sigla-channel/blob/main/PROTOCOL.md).

Requires Rust 1.99. Building `aws-lc-rs` needs a C compiler.

License: Apache-2.0.
