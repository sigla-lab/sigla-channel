import type { Bytes } from "./bytes.ts";

// The primitives a channel needs, supplied by the caller. Secrets stay behind the objects below:
// the channel never sees an ephemeral private key, a DH output, a chain key or a transport key as
// bytes. The channel keeps the Noise state machine, the nonce counters and the rekey rules.

export type Awaitable<T> = T | Promise<T>;

/** An object that holds a secret and can drop it before garbage collection. */
export interface Secret {
  /**
   * Drop the secret. Must not throw. Must be safe to call twice, and while an operation is pending: that operation
   * may still finish or fail. Using the object afterwards must fail.
   */
  release(): void;
}

/** A P-256 key pair for ECDH. */
export interface DhKeyPair extends Secret {
  /** Uncompressed SEC1 point, 65 bytes. */
  readonly publicKey: Bytes;
}

/** An AES-256-GCM key. */
export interface CipherKey extends Secret {
  /** Returns the ciphertext followed by the 16-byte tag. */
  seal(nonce: Bytes, additionalData: Bytes, plaintext: Bytes): Awaitable<Bytes>;
  /** Must throw or reject, with any error, when authentication fails. */
  open(nonce: Bytes, additionalData: Bytes, ciphertext: Bytes): Awaitable<Bytes>;
  /**
   * Noise `REKEY(k)`: encrypt 32 zero bytes under nonce 2^64-1 with no additional data, and use the
   * first 32 bytes as the new key. The channel releases the old key.
   */
  rekey(): Awaitable<CipherKey>;
}

/** The Noise chain key `ck`. */
export interface ChainKey extends Secret {
  /**
   * Noise `MixKey(DH(own, peer))`. The DH output is the 32-byte X coordinate. Must throw or reject
   * when `peer` is not on the curve. The channel releases the old chain key.
   */
  mixDh(own: DhKeyPair, peer: Bytes): Awaitable<{ chainKey: ChainKey; cipherKey: CipherKey }>;
  /** Noise `Split()`: the initiator-to-responder key, then the responder-to-initiator key. */
  split(): Awaitable<[CipherKey, CipherKey]>;
}

/**
 * A provider of the primitives. `sigla-channel/web-crypto` implements it on WebCrypto, and
 * `sigla-channel/conformance` checks any implementation against the shared vectors.
 */
export interface ChannelCrypto {
  /** A fresh key pair for one handshake. The channel releases it. */
  generateDhKeyPair(): Awaitable<DhKeyPair>;
  sha256(bytes: Bytes): Awaitable<Bytes>;
  /** Start from `initial`, which is the public protocol name and so may cross as bytes. */
  chainKey(initial: Bytes): Awaitable<ChainKey>;
  /** ECDSA P-256 with SHA-256 over a 64-byte r || s signature. Only a responder calls this. */
  verifyDeviceSignature(publicKey: Bytes, signature: Bytes, message: Bytes): Awaitable<boolean>;
}
