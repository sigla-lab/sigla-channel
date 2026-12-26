import { p256 } from "@noble/curves/nist.js";

import type { Bytes } from "../../src/bytes.ts";
import { fromHex, toHex } from "../../src/conformance/hex.ts";
import type { ChannelCrypto } from "../../src/crypto.ts";
import type { DeviceSigner } from "../../src/handshake.ts";
import { pointOf as pointOfScalar, webCryptoSubject } from "../providers.ts";

// Deterministic inputs for golden vectors: fixed P-256 scalars and RFC 6979 device signatures.

export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** Public fixtures: small fixed scalars, used solely for reproduction. */
export const SCALARS = {
  responderStatic: "0000000000000000000000000000000000000000000000000000000000000001",
  initiatorEphemeral: "0000000000000000000000000000000000000000000000000000000000000002",
  responderEphemeral: "0000000000000000000000000000000000000000000000000000000000000003",
  device: "0000000000000000000000000000000000000000000000000000000000000004",
} as const;

export function pointOf(scalar: string): Bytes {
  return pointOfScalar(fromHex(scalar));
}

/** WebCrypto, except that each key pair generated is the next of the given scalars. */
export function withEphemerals(...scalars: string[]): ChannelCrypto {
  const { crypto, importDhKeyPair } = webCryptoSubject();
  return {
    ...crypto,
    generateDhKeyPair() {
      const scalar = scalars.shift();
      if (!scalar) throw new Error("No fixed ephemeral scalar left.");
      return importDhKeyPair(fromHex(scalar));
    },
  };
}

export function lowSSignature(message: Uint8Array, scalar: string): Bytes {
  return new Uint8Array(p256.sign(message, fromHex(scalar)));
}

export function highS(signature: Uint8Array): Bytes {
  const s = BigInt(`0x${toHex(signature.subarray(32))}`);
  const flipped = fromHex((P256_ORDER - s).toString(16).padStart(64, "0"));
  const result = new Uint8Array(64);
  result.set(signature.subarray(0, 32));
  result.set(flipped, 32);
  return result;
}

export interface RecordingSigner extends DeviceSigner {
  /** Every byte string passed to `sign`. */
  readonly inputs: Bytes[];
}

/** Deterministic device signer; `variant` controls the S form or corrupts the signed bytes. */
export function deviceSigner(
  scalar: string,
  variant: "low-s" | "high-s" | "wrong-message" = "low-s",
): RecordingSigner {
  const inputs: Bytes[] = [];
  return {
    publicKey: pointOf(scalar),
    inputs,
    sign: async (bytes) => {
      inputs.push(bytes.slice());
      const message = variant === "wrong-message" ? Uint8Array.of(...bytes, 0) : bytes;
      const signature = lowSSignature(message, scalar);
      return variant === "high-s" ? highS(signature) : signature;
    },
  };
}
