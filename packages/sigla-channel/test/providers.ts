import { gcm } from "@noble/ciphers/aes.js";
import { p256 } from "@noble/curves/nist.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import type { Bytes } from "../src/bytes.ts";
import type { ConformanceSubject } from "../src/conformance/index.ts";
import type { ChainKey, ChannelCrypto, CipherKey, DhKeyPair, Secret } from "../src/crypto.ts";
import { webCrypto } from "../src/web-crypto.ts";

const own = (bytes: Uint8Array): Bytes => new Uint8Array(bytes);

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

export function pointOf(scalar: Uint8Array): Bytes {
  return own(p256.getPublicKey(scalar, false));
}

/** A fixed ECDH pair for WebCrypto, which imports a private scalar only with its public point. */
export async function ecdhPair(scalar: Uint8Array): Promise<CryptoKeyPair> {
  const point = pointOf(scalar);
  const algorithm = { name: "ECDH", namedCurve: "P-256" };
  const jwk = {
    kty: "EC",
    crv: "P-256",
    x: base64url(point.subarray(1, 33)),
    y: base64url(point.subarray(33)),
    d: base64url(scalar),
  };
  const [publicKey, privateKey] = await Promise.all([
    crypto.subtle.importKey("raw", point, algorithm, true, []),
    crypto.subtle.importKey("jwk", jwk, algorithm, false, ["deriveBits"]),
  ]);
  return { publicKey, privateKey };
}

export function webCryptoSubject(): ConformanceSubject {
  const provider = webCrypto(crypto.subtle);
  return {
    crypto: provider,
    importDhKeyPair: async (scalar) => provider.dhKeyPair(await ecdhPair(scalar)),
  };
}

const REKEY_NONCE = Uint8Array.of(0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255);

function held(value: Bytes): { get(): Bytes } & Secret {
  let released = false;
  return {
    get() {
      if (released) throw new Error("released");
      return value;
    },
    release() {
      released = true;
      value.fill(0);
    },
  };
}

function derive(salt: Bytes, input: Bytes): [Bytes, Bytes] {
  const bits = own(hkdf(sha256, input, salt, new Uint8Array(), 64));
  return [bits.slice(0, 32), bits.slice(32)];
}

/**
 * A second, independent provider. It answers synchronously, as a native module may, and shares no
 * code with WebCrypto. JavaScript cannot promise constant-time arithmetic, so it is for tests only.
 */
export function nobleSubject(): ConformanceSubject {
  const scalars = new WeakMap<DhKeyPair, () => Bytes>();

  function pair(scalar: Bytes): DhKeyPair {
    const secret = held(scalar);
    const result = { publicKey: pointOf(scalar), release: () => secret.release() };
    scalars.set(result, () => secret.get());
    return result;
  }
  function cipher(value: Bytes): CipherKey {
    const key = held(value);
    return {
      seal: (nonce, aad, plaintext) => own(gcm(key.get(), nonce, aad).encrypt(plaintext)),
      open: (nonce, aad, ciphertext) => own(gcm(key.get(), nonce, aad).decrypt(ciphertext)),
      rekey: () =>
        cipher(own(gcm(key.get(), REKEY_NONCE).encrypt(new Uint8Array(32))).slice(0, 32)),
      release: () => key.release(),
    };
  }
  function chain(value: Bytes): ChainKey {
    const key = held(value);
    return {
      mixDh(ownKey, peer) {
        const scalar = scalars.get(ownKey);
        if (!scalar) throw new Error("foreign key pair");
        const shared = p256.getSharedSecret(scalar(), peer, true).subarray(1);
        const [next, cipherKey] = derive(key.get(), own(shared));
        return { chainKey: chain(next), cipherKey: cipher(cipherKey) };
      },
      split() {
        const [forward, reverse] = derive(key.get(), new Uint8Array());
        return [cipher(forward), cipher(reverse)];
      },
      release: () => key.release(),
    };
  }
  const provider: ChannelCrypto = {
    generateDhKeyPair: () => pair(own(p256.utils.randomSecretKey())),
    sha256: (bytes) => own(sha256(bytes)),
    chainKey: (initial) => chain(initial.slice()),
    verifyDeviceSignature: (publicKey, signature, message) =>
      p256.verify(signature, message, publicKey),
  };
  return { crypto: provider, importDhKeyPair: (scalar) => pair(scalar.slice()) };
}

/** Counts the secrets a provider handed out that nobody has released yet. */
export function trackSecrets(crypto: ChannelCrypto): {
  crypto: ChannelCrypto;
  live(): string[];
  created(): number;
} {
  const live = new Map<Secret, string>();
  let created = 0;
  function track<T extends Secret>(kind: string, secret: T, wrapped: Omit<T, "release">): T {
    const release = () => {
      live.delete(secret);
      secret.release();
    };
    live.set(secret, kind);
    created += 1;
    return { ...wrapped, release } as T;
  }
  const originals = new WeakMap<DhKeyPair, DhKeyPair>();
  const cipher = (key: CipherKey): CipherKey =>
    track("cipher key", key, {
      seal: (...args) => key.seal(...args),
      open: (...args) => key.open(...args),
      rekey: async () => cipher(await key.rekey()),
    });
  const chain = (key: ChainKey): ChainKey =>
    track("chain key", key, {
      async mixDh(ownKey, peer) {
        const mixed = await key.mixDh(originals.get(ownKey) ?? ownKey, peer);
        return { chainKey: chain(mixed.chainKey), cipherKey: cipher(mixed.cipherKey) };
      },
      async split() {
        const [forward, reverse] = await key.split();
        return [cipher(forward), cipher(reverse)];
      },
    });
  return {
    crypto: {
      async generateDhKeyPair() {
        const pair = await crypto.generateDhKeyPair();
        const tracked = track("ephemeral key", pair, { publicKey: pair.publicKey });
        originals.set(tracked, pair);
        return tracked;
      },
      sha256: (bytes) => crypto.sha256(bytes),
      chainKey: async (initial) => chain(await crypto.chainKey(initial)),
      verifyDeviceSignature: (...args) => crypto.verifyDeviceSignature(...args),
    },
    live: () => [...live.values()],
    created: () => created,
  };
}
