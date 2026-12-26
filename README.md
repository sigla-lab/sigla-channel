# sigla-channel

An end-to-end encrypted channel between a device and a machine it trusts, over a
relay that only forwards ciphertext. A Rust crate and a TypeScript package share
one wire format and one set of test vectors.

- **Handshake:** `Noise_NK_P256_AESGCM_SHA256`, one round trip, with an ECDSA
  signature that proves which device is connecting. P-256 because phones' secure
  hardware and WebCrypto both support it.
- **Transport:** many prioritized streams over one channel, with flow control,
  optional compression and key rotation.
- **Carrier:** anything that moves whole frames in order, such as a WebSocket. It
  is separate from the encryption.

| | |
|---|---|
| [PROTOCOL.md](PROTOCOL.md) | The wire format, and what a responder can rely on |
| [`vectors/`](vectors/) | Test vectors for both languages |
| [`crates/sigla-channel`](crates/sigla-channel) | Rust, on `aws-lc-rs` and Tokio |
| [`packages/sigla-channel`](packages/sigla-channel) | TypeScript, on primitives you supply; WebCrypto included |

## Status

Early development, not released yet. **The code has not had an independent
security audit.**

The code started as the channel of [sigo](https://github.com/sigoai/sigo)
(Apache-2.0), taken from its commit `fe79f57548cf`. Two protocol constants still
carry that name.

## License

[Apache License 2.0](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).
