# sigla-channel

An end-to-end encrypted channel between a device and a machine it trusts,
over a relay that only forwards ciphertext. It will ship as a Rust crate and
a TypeScript package that share one wire format and one set of test vectors.

- Handshake: `Noise_NK_P256_AESGCM_SHA256`, with an ECDSA signature that
  proves which device is connecting.
- Transport: many streams multiplexed over one channel.
- The carrier (for example a WebSocket) is separate from the encryption.

## Status

Early development. This repository does not contain the implementation yet,
and nothing has been released. The code has not had an independent security
audit.

## License

[Apache License 2.0](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).
