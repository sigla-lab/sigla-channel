//! An end-to-end encrypted channel between a device and a machine it trusts, over a relay that
//! only forwards ciphertext.
//!
//! - Handshake: `Noise_NK_P256_AESGCM_SHA256`, one round trip, with an ECDSA signature that proves
//!   which device is connecting.
//! - Transport: many prioritized streams over one channel, with flow control and key rotation.
//! - Carrier: anything that moves whole frames in order, such as a WebSocket. See
//!   [`CarrierSender`] and [`CarrierReceiver`].
//!
//! The machine accepts with [`MuxSession::accept_responder`]; the device connects with
//! [`MuxSession::open_initiator`]. The wire format is specified in
//! [`PROTOCOL.md`](https://github.com/sigla-lab/sigla-channel/blob/main/PROTOCOL.md) and shared
//! with the `sigla-channel` npm package.
//!
//! This crate has not had an independent security audit.
//!
//! # What a responder must know
//!
//! The first flight can be replayed by anyone who saw it. A responder session is therefore not
//! proof that the device is there until [`MuxSession::authenticated`] resolves, and early-data
//! handlers must be safe to repeat.
#![forbid(unsafe_code)]
// Lengths and offsets come from the peer, so overflow must be handled, not wrapped. Unit tests run
// with overflow checks, so an overflow there already fails the test.
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects))]

pub mod carrier;
pub mod compression;
pub mod crypto;
pub mod device_signature;
pub mod error;
pub mod handshake;
pub mod limits;
pub mod mux_frames;
pub mod noise;
mod numeric;
pub mod secret;
pub mod session;
mod sync;
#[cfg(test)]
mod test_support;
pub mod transport;

#[cfg(unix)]
pub use carrier::unix_stream_carrier;
pub use carrier::{
    CarrierCloser, CarrierParts, CarrierReceiver, CarrierSender, framed_stream_carrier,
    memory_carrier_pair,
};
pub use crypto::{AwsLcCryptoProvider, AwsLcDeviceSigner, CryptoProvider, DeviceSigner};
pub use device_signature::{
    der_to_device_signature, device_signature_to_der, is_low_s_device_signature,
    normalize_device_signature,
};
pub use error::{DeviceSignatureError, HandshakeError, MuxError};
pub use handshake::{
    DeviceAdmission, EarlyIntent, EarlyRequest, EnvironmentKey, InitiatorConfig, KeySelection,
    NegotiatedChannel, PeerAdmission, PeerDevice, ResponderConfig, ResponderKeySelector,
    StaticEnvironmentKey, negotiate_initiator, negotiate_responder,
};
pub use mux_frames::{StreamOptions, StreamPriority};
pub use secret::SecretKey32;
pub use session::{KeepaliveConfig, MuxSession, MuxStream, SessionOptions, SessionRole};
pub use transport::RekeyConfig;

/// Compiles and runs the example in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
