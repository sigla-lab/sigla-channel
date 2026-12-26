import { ascii, ascii8, type Bytes, concat, view } from "./bytes.ts";
import type { ChainKey, ChannelCrypto, CipherKey, DhKeyPair } from "./crypto.ts";
import { ChannelError } from "./errors.ts";
import { CHANNEL_VERSION } from "./limits.ts";
import type { SecretScope } from "./secret-scope.ts";

export const POINT_SIZE = 65;
export const TAG_SIZE = 16;
const EMPTY: Bytes = new Uint8Array();
const NOISE_NAME = "Noise_NK_P256_AESGCM_SHA256";
// Both prefixes are part of wire version 2 and name the project the protocol came from. Changing
// either one breaks every existing peer.
const PROLOGUE_PREFIX = "Sigo secure channel";
const DEVICE_PROOF_PREFIX = "Sigo secure channel device proof";

const FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const CURVE_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

function toBigInt(bytes: Bytes): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

/** Check the length and the tag of an uncompressed point, but not that it is on the curve. */
export function validatePointShape(bytes: Bytes): Bytes {
  if (bytes.length !== POINT_SIZE || bytes[0] !== 4) throw new ChannelError("invalid_point");
  return bytes;
}

/** Whether a point of the right shape is on P-256. Points are public, so this need not be constant-time. */
export function isOnCurve(point: Bytes): boolean {
  const x = toBigInt(point.subarray(1, 33));
  const y = toBigInt(point.subarray(33));
  return x < FIELD && y < FIELD && (y * y - (x * x * x - 3n * x + CURVE_B)) % FIELD === 0n;
}

/**
 * Check a peer's or the responder's ECDH key. Providers report a point off the curve in different
 * ways or not at all, so the channel checks before it hands one over.
 */
export function validatePoint(bytes: Bytes): Bytes {
  if (!isOnCurve(validatePointShape(bytes))) throw new ChannelError("invalid_point");
  return bytes;
}

function nonce(sequence: number): Bytes {
  const iv = new Uint8Array(12);
  const data = view(iv);
  data.setUint32(4, Math.floor(sequence / 0x100000000));
  data.setUint32(8, sequence % 0x100000000);
  return iv;
}

export class CipherState {
  readonly #scope: SecretScope;
  #key: CipherKey;
  #sequence = 0;

  constructor(scope: SecretScope, key: CipherKey) {
    this.#scope = scope;
    this.#key = scope.own(key);
  }

  async seal(bytes: Bytes, additionalData: Bytes = EMPTY): Promise<Bytes> {
    const output = await this.#key.seal(this.#nonce(), additionalData, bytes);
    this.#sequence += 1;
    return output;
  }

  async open(bytes: Bytes, additionalData: Bytes = EMPTY): Promise<Bytes> {
    const iv = this.#nonce();
    let output: Bytes;
    try {
      output = await this.#key.open(iv, additionalData, bytes);
    } catch (cause) {
      throw new ChannelError("decrypt_failed", { cause });
    }
    this.#sequence += 1;
    return output;
  }

  async rekey(): Promise<void> {
    const previous = this.#key;
    this.#key = this.#scope.own(await previous.rekey());
    this.#scope.release(previous);
  }

  release(): void {
    this.#scope.release(this.#key);
  }

  #nonce(): Bytes {
    if (!Number.isSafeInteger(this.#sequence)) throw new ChannelError("counter_exhausted");
    return nonce(this.#sequence);
  }
}

export class HandshakeState {
  readonly #crypto: ChannelCrypto;
  readonly #scope: SecretScope;
  #key?: CipherState;
  #chainKey: ChainKey;
  #hash: Bytes;

  private constructor(
    crypto: ChannelCrypto,
    scope: SecretScope,
    chainKey: ChainKey,
    initial: Bytes,
  ) {
    this.#crypto = crypto;
    this.#scope = scope;
    this.#chainKey = scope.own(chainKey);
    this.#hash = initial;
  }

  static async create(
    crypto: ChannelCrypto,
    scope: SecretScope,
    environmentId: string,
    responderStatic: Bytes,
  ): Promise<HandshakeState> {
    const prologue = concat(
      ascii(PROLOGUE_PREFIX),
      Uint8Array.of(0, 0, CHANNEL_VERSION),
      ascii8(environmentId, 255),
    );
    const initial = new Uint8Array(32);
    initial.set(ascii(NOISE_NAME));
    const chainKey = await crypto.chainKey(initial.slice());
    const state = new HandshakeState(crypto, scope, chainKey, initial);
    await state.mixHash(prologue);
    await state.mixHash(responderStatic);
    return state;
  }

  async mixHash(bytes: Bytes): Promise<void> {
    this.#hash = await this.#crypto.sha256(concat(this.#hash, bytes));
  }

  async mixDh(own: DhKeyPair, peer: Bytes): Promise<void> {
    const { chainKey, cipherKey } = await this.#chainKey.mixDh(own, peer);
    this.release();
    this.#chainKey = this.#scope.own(chainKey);
    this.#key = new CipherState(this.#scope, cipherKey);
  }

  signatureInput(deviceKey: Bytes, intent: Bytes): Bytes {
    return concat(ascii(DEVICE_PROOF_PREFIX), Uint8Array.of(0), this.#hash, deviceKey, intent);
  }

  async encryptAndHash(bytes: Bytes): Promise<Bytes> {
    if (!this.#key) throw new Error("Handshake cipher is not initialized.");
    const encrypted = await this.#key.seal(bytes, this.#hash);
    await this.mixHash(encrypted);
    return encrypted;
  }

  async decryptAndHash(encrypted: Bytes): Promise<Bytes> {
    if (!this.#key) throw new Error("Handshake cipher is not initialized.");
    const bytes = await this.#key.open(encrypted, this.#hash);
    await this.mixHash(encrypted);
    return bytes;
  }

  /** Derive the transport keys and release the handshake's own. */
  async split(): Promise<[CipherState, CipherState]> {
    const [forward, reverse] = await this.#chainKey.split();
    const ciphers: [CipherState, CipherState] = [
      new CipherState(this.#scope, forward),
      new CipherState(this.#scope, reverse),
    ];
    this.release();
    return ciphers;
  }

  release(): void {
    this.#key?.release();
    this.#scope.release(this.#chainKey);
  }
}
