import type { Bytes } from "./bytes.ts";
import type { ChainKey, ChannelCrypto, CipherKey, DhKeyPair, Secret } from "./crypto.ts";

export interface WebChannelCrypto extends ChannelCrypto {
  /** Wrap a P-256 ECDH pair, such as a responder's static key. The private key may be non-extractable. */
  dhKeyPair(pair: CryptoKeyPair): Promise<DhKeyPair>;
}

const EMPTY: Bytes = new Uint8Array();
const REKEY_NONCE: Bytes = Uint8Array.of(0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255);
const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;
const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;

/** Keeps a secret until `release()`, then fails every use. */
class Held<T> implements Secret {
  #value: T | undefined;
  readonly #wipe: ((value: T) => void) | undefined;

  constructor(value: T, wipe?: (value: T) => void) {
    this.#value = value;
    this.#wipe = wipe;
  }

  get(): T {
    if (this.#value === undefined) throw new Error("This key was released.");
    return this.#value;
  }

  release(): void {
    if (this.#value !== undefined) this.#wipe?.(this.#value);
    this.#value = undefined;
  }
}

// Shared by every provider in this module, so a pair from one `webCrypto()` call works in another.
const privateKeys = new WeakMap<DhKeyPair, Held<CryptoKey>>();

/**
 * The channel's primitives on WebCrypto. Pass `crypto.subtle`, or any other `SubtleCrypto`.
 *
 * Private keys are non-extractable. WebCrypto has no way to derive one key from another without
 * exposing bytes, so DH outputs, chain keys and new transport keys pass through JavaScript buffers
 * that are zeroed after use. A platform with native primitives can implement `ChannelCrypto`
 * directly and avoid that.
 */
export function webCrypto(subtle: SubtleCrypto): WebChannelCrypto {
  async function dhKeyPair({ privateKey, publicKey }: CryptoKeyPair): Promise<DhKeyPair> {
    const held = new Held(privateKey);
    const pair: DhKeyPair = {
      publicKey: new Uint8Array(await subtle.exportKey("raw", publicKey)),
      release: () => held.release(),
    };
    privateKeys.set(pair, held);
    return pair;
  }

  /** Imports and zeroes `raw`. */
  async function cipherKey(raw: Bytes): Promise<CipherKey> {
    let imported: CryptoKey;
    try {
      imported = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
    } finally {
      raw.fill(0);
    }
    const key = new Held(imported);
    const params = (iv: Bytes, additionalData: Bytes) => ({
      name: "AES-GCM",
      iv,
      additionalData,
      tagLength: 128,
    });
    return {
      seal: async (iv, additionalData, plaintext) =>
        new Uint8Array(await subtle.encrypt(params(iv, additionalData), key.get(), plaintext)),
      open: async (iv, additionalData, ciphertext) =>
        new Uint8Array(await subtle.decrypt(params(iv, additionalData), key.get(), ciphertext)),
      async rekey() {
        const zeros = new Uint8Array(32);
        const material = new Uint8Array(
          await subtle.encrypt(params(REKEY_NONCE, EMPTY), key.get(), zeros),
        );
        const next = material.slice(0, 32);
        material.fill(0);
        return cipherKey(next);
      },
      release: () => key.release(),
    };
  }

  /** Noise `HKDF(chainKey, input, 2)`. */
  async function derive(salt: Bytes, input: Bytes): Promise<[Bytes, Bytes]> {
    const key = await subtle.importKey("raw", input, "HKDF", false, ["deriveBits"]);
    const bits = new Uint8Array(
      await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: EMPTY }, key, 512),
    );
    const halves: [Bytes, Bytes] = [bits.slice(0, 32), bits.slice(32)];
    bits.fill(0);
    return halves;
  }

  function chainKey(value: Bytes): ChainKey {
    const held = new Held(value, (bytes) => bytes.fill(0));
    return {
      async mixDh(own, peer) {
        const privateKey = privateKeys.get(own);
        if (!privateKey) throw new Error("This key pair belongs to another provider.");
        const publicKey = await subtle.importKey("raw", peer, ECDH, false, []);
        const secret = new Uint8Array(
          await subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey.get(), 256),
        );
        try {
          const [next, key] = await derive(held.get(), secret);
          return { chainKey: chainKey(next), cipherKey: await cipherKey(key) };
        } finally {
          secret.fill(0);
        }
      },
      async split() {
        const [forward, reverse] = await derive(held.get(), EMPTY);
        return Promise.all([cipherKey(forward), cipherKey(reverse)]);
      },
      release: () => held.release(),
    };
  }

  return {
    dhKeyPair,
    generateDhKeyPair: async () => dhKeyPair(await subtle.generateKey(ECDH, false, ["deriveBits"])),
    sha256: async (bytes) => new Uint8Array(await subtle.digest("SHA-256", bytes)),
    chainKey: (initial) => chainKey(initial.slice()),
    async verifyDeviceSignature(publicKey, signature, message) {
      const key = await subtle.importKey("raw", publicKey, ECDSA, false, ["verify"]);
      return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, message);
    },
  };
}
