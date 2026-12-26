# sigla-channel

An end-to-end encrypted, multiplexed channel between a device and a machine it
trusts, over a relay that only forwards ciphertext:
`Noise_NK_P256_AESGCM_SHA256`, with an ECDSA signature that proves which device is
connecting. The [`sigla-channel`](https://crates.io/crates/sigla-channel) Rust crate
speaks the same wire format.

**This package has not had an independent security audit.**

```ts
import { openInitiator } from "sigla-channel";
import { webCrypto } from "sigla-channel/web-crypto";

const session = await openInitiator(carrier, {
  crypto: webCrypto(crypto.subtle),
  // From a source you trust: the machine's name and its 65-byte P-256 public key.
  environmentKey: { environmentId: "my-app/machine-1", publicKey },
  // The device's key: its 65-byte public key, and an ECDSA P-256 SHA-256 signer.
  device: { publicKey: devicePublicKey, sign },
});

const stream = session.openStream({ priority: "control" });
await stream.send(new TextEncoder().encode("hello"));
for await (const message of stream.messages) console.log(message);
```

`carrier` wraps your WebSocket: see the `Carrier` interface.
`createMemoryCarrierPair()` gives a connected pair for tests.

## Entry points

| Import                           | Contents                                                              |
| -------------------------------- | --------------------------------------------------------------------- |
| `sigla-channel`                  | `openInitiator`, `acceptResponder`, errors and types                  |
| `sigla-channel/web-crypto`       | The primitives on WebCrypto, given a `SubtleCrypto`                   |
| `sigla-channel/device-signature` | `derToDeviceSignature` and low-S helpers, for signers that return DER |
| `sigla-channel/limits`           | Protocol limits                                                       |
| `sigla-channel/conformance`      | Tests for your own provider                                           |

## Bring your own primitives

The core never reads the global `crypto`. It takes a `ChannelCrypto`, whose secrets
are handles and not bytes, so a native module can keep every key on the native side.
The channel owns the handles it receives and calls `release()` when a handshake
finishes or fails, when a key rotates and when the session closes. A responder's
static key pair stays yours.

Check a provider with the shared vectors, in any test framework or on a device:

```ts
import { channelCryptoConformance } from "sigla-channel/conformance";

for (const { name, run } of channelCryptoConformance({ crypto, importDhKeyPair })) test(name, run);
```

`importDhKeyPair` turns a fixed private scalar into a key pair. Only the vectors need
it, so keep it out of the provider you ship.

## Errors

Failures that the channel detects are `ChannelError`s with a stable `code`. The Rust
crate uses the same code for the same invalid input. A `ChannelKeyRefresh` carries the machine's new certificate as
opaque bytes: verify it before you use the key in it. Misuse of the API throws a
plain `Error`, and errors from your own callbacks pass through.

The wire format and what a responder can rely on are in
[PROTOCOL.md](https://github.com/sigla-lab/sigla-channel/blob/main/PROTOCOL.md).

License: Apache-2.0.
