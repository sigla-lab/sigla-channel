import { ascii8, type Bytes, concat, readAscii } from "./bytes.ts";
import { type Carrier, CarrierInbox } from "./carrier.ts";
import type { ChannelCrypto, DhKeyPair } from "./crypto.ts";
import { DEVICE_SIGNATURE_SIZE, normalizeDeviceSignature } from "./device-signature.ts";
import { ChannelError, ChannelKeyRefresh } from "./errors.ts";
import { AUTHENTICATION_TIMEOUT_MS, MAX_EARLY_PAYLOAD, MAX_HANDSHAKE_PAYLOAD } from "./limits.ts";
import type { StreamOptions } from "./mux-frames.ts";
import {
  HandshakeState,
  POINT_SIZE,
  TAG_SIZE,
  isOnCurve,
  validatePoint,
  validatePointShape,
} from "./noise.ts";
import { SecretScope } from "./secret-scope.ts";
import { noiseTransport, type RekeyOptions, type Transport, validateRekey } from "./transport.ts";

const CERTIFIED_KEY_PREFACE = 0x02;
const MAX_CERTIFICATE_BYTES = 1024;
const INTENT_OFFSET = POINT_SIZE + DEVICE_SIGNATURE_SIZE;

export interface EnvironmentKey {
  /** Names the responder. 1 to 255 printable ASCII bytes, matched exactly by both sides. */
  environmentId: string;
  /** The responder's certified P-256 ECDH key, as a 65-byte uncompressed SEC1 point. */
  publicKey: Bytes;
}

export interface DeviceSigner {
  /** Uncompressed P-256 ECDSA public key, 65 bytes. */
  publicKey: Bytes;
  /** Sign with ECDSA-SHA256 and return the 64-byte P1363 signature; the channel sends its low-S form. */
  sign(bytes: Bytes): Promise<Bytes>;
}

export interface EarlyIntent {
  operation: string;
  payload: Bytes;
}

export interface EarlyRequest extends EarlyIntent {
  devicePublicKey: Bytes;
  replayable: true;
}

export type DeviceAdmission = "trusted" | "untrusted" | "reject";

export interface InitiatorOptions extends RekeyOptions {
  /** The primitives. Use `webCrypto(crypto.subtle)` where WebCrypto exists. */
  crypto: ChannelCrypto;
  environmentKey: EnvironmentKey;
  device: DeviceSigner;
  earlyData?: EarlyIntent;
  /** Select the certified key in the first flight and recognize a replacement certificate. */
  requestCertificateRefresh?: true;
}

export interface StaticEnvironmentKey {
  environmentId: string;
  /** Belongs to the caller: the channel uses it and never releases it. */
  keyPair: DhKeyPair;
}

type KeySelection =
  | { environmentKey: StaticEnvironmentKey; selectEnvironmentKey?: never }
  | {
      environmentKey?: never;
      selectEnvironmentKey(
        selector: Bytes,
      ):
        | { environmentKey: StaticEnvironmentKey }
        | { certificate: Bytes }
        | Promise<{ environmentKey: StaticEnvironmentKey } | { certificate: Bytes }>;
    };

interface ResponderAdmission extends RekeyOptions {
  /** The primitives. Use `webCrypto(crypto.subtle)` where WebCrypto exists. */
  crypto: ChannelCrypto;
  /**
   * The longest message to accept on a stream, checked before a buffer is allocated. A longer one
   * resets that stream only.
   */
  maxIncomingMessageBytes?: (stream: Readonly<StreamOptions>) => number;
  /**
   * Decide about the device whose signature was just verified. Called on every handshake.
   * `"untrusted"` completes the handshake but never reaches `earlyOperations`; `"reject"` fails it.
   */
  verifyDevice(publicKey: Bytes): DeviceAdmission | Promise<DeviceAdmission>;
  /** Channel-local reply after proof verification. The intent is signed but replayable. */
  replyToDevice?(
    publicKey: Bytes,
    admission: Exclude<DeviceAdmission, "reject">,
    intent?: EarlyIntent,
  ): Bytes | void;
  /** Only register bounded reads and subscription intents that are safe to repeat. */
  earlyOperations?: ReadonlyMap<
    string,
    (request: EarlyRequest) => Bytes | void | Promise<Bytes | void>
  >;
}

export type ResponderOptions = KeySelection & ResponderAdmission;

export interface NegotiatedChannel {
  inbox: CarrierInbox;
  transport: Transport;
  reply: Bytes;
  peerDevice?: { publicKey: Bytes; admission: Exclude<DeviceAdmission, "reject"> };
}

function encodeEarly(intent?: EarlyIntent): Bytes {
  if (!intent) return Uint8Array.of(0);
  if (intent.payload.length > MAX_EARLY_PAYLOAD) throw new ChannelError("early_intent_too_large");
  return concat(ascii8(intent.operation, 63), intent.payload);
}

function decodeEarly(encoded: Bytes): EarlyIntent | undefined {
  const length = encoded[0] ?? 0;
  if (length === 0 && encoded.length === 1) return undefined;
  const offset = 1 + length;
  if (
    length === 0 ||
    length > 63 ||
    offset > encoded.length ||
    encoded.length - offset > MAX_EARLY_PAYLOAD
  ) {
    throw new ChannelError("invalid_early_intent");
  }
  return { operation: readAscii(encoded.subarray(1, offset)), payload: encoded.slice(offset) };
}

async function initialize(
  crypto: ChannelCrypto,
  scope: SecretScope,
  environmentId: string,
  responderPoint: Bytes,
) {
  const [state, ephemeral] = await Promise.all([
    HandshakeState.create(crypto, scope, environmentId, responderPoint),
    (async () => scope.own(await crypto.generateDhKeyPair()))(),
  ]);
  return { state, ephemeral, point: validatePointShape(ephemeral.publicKey) };
}

function lowSSignature(signature: Bytes): Bytes {
  try {
    return normalizeDeviceSignature(signature);
  } catch (cause) {
    throw new ChannelError("invalid_device_proof", { cause });
  }
}

function validateFlight(frame: Bytes, minPayload: number) {
  if (
    frame.length < POINT_SIZE + TAG_SIZE + minPayload ||
    frame.length > POINT_SIZE + TAG_SIZE + MAX_HANDSHAKE_PAYLOAD
  ) {
    throw new ChannelError("invalid_flight_length");
  }
}

async function runHandshake(
  carrier: Carrier,
  negotiate: (inbox: CarrierInbox, scope: SecretScope) => Promise<NegotiatedChannel>,
): Promise<NegotiatedChannel> {
  const inbox = new CarrierInbox(carrier);
  const scope = new SecretScope();
  // The inbox closes when the handshake fails and when the session ends, whoever ends it.
  void inbox.closed.then(() => scope.end());
  const timer = setTimeout(
    () => inbox.close(new ChannelError("timeout")),
    AUTHENTICATION_TIMEOUT_MS,
  );
  try {
    return await Promise.race([
      negotiate(inbox, scope),
      inbox.closed.then((error) => {
        throw error;
      }),
    ]);
  } catch (error) {
    inbox.close(error);
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

export function negotiateInitiator(
  carrier: Carrier,
  options: InitiatorOptions,
): Promise<NegotiatedChannel> {
  return runHandshake(carrier, async (inbox, scope) => {
    const threshold = validateRekey(options);
    const { crypto, environmentKey, device } = options;
    const responderPoint = validatePoint(environmentKey.publicKey.slice());
    const intent = encodeEarly(options.earlyData);
    const deviceKey = validatePointShape(device.publicKey.slice());
    await inbox.open();
    const { state, ephemeral, point } = await initialize(
      crypto,
      scope,
      environmentKey.environmentId,
      responderPoint,
    );
    await state.mixHash(point);
    await state.mixDh(ephemeral, responderPoint);
    const signed = await device.sign(state.signatureInput(deviceKey, intent));
    if (signed.length !== DEVICE_SIGNATURE_SIZE)
      throw new ChannelError("invalid_device_signature_length");
    // Responders accept only low-S signatures, and most signers return either form.
    const signature = lowSSignature(signed);
    const encrypted = await state.encryptAndHash(concat(deviceKey, signature, intent));
    await inbox.writable();
    const preface = options.requestCertificateRefresh
      ? concat(Uint8Array.of(CERTIFIED_KEY_PREFACE), responderPoint)
      : new Uint8Array();
    await inbox.send(concat(preface, point, encrypted));

    const frame = await inbox.next();
    if (options.requestCertificateRefresh && frame[0] === CERTIFIED_KEY_PREFACE) {
      if (frame.length < 2 || frame.length > MAX_CERTIFICATE_BYTES + 1)
        throw new ChannelError("invalid_certificate_length");
      throw new ChannelKeyRefresh(frame.slice(1));
    }
    validateFlight(frame, 0);
    const remotePoint = validatePoint(frame.slice(0, POINT_SIZE));
    await state.mixHash(remotePoint);
    await state.mixDh(ephemeral, remotePoint);
    scope.release(ephemeral);
    const reply = await state.decryptAndHash(frame.slice(POINT_SIZE));
    const [outbound, inbound] = await state.split();
    return { inbox, transport: noiseTransport(inbox, outbound, inbound, threshold), reply };
  });
}

async function verifyInitial(state: HandshakeState, encrypted: Bytes, options: ResponderOptions) {
  // Capture h before DecryptAndHash mutates it.
  const signaturePrefix = state.signatureInput(new Uint8Array(), new Uint8Array());
  const payload = await state.decryptAndHash(encrypted);
  const devicePublicKey = payload.slice(0, POINT_SIZE);
  validatePointShape(devicePublicKey);
  const signature = payload.slice(POINT_SIZE, INTENT_OFFSET);
  const intent = payload.slice(INTENT_OFFSET);
  const signed = concat(signaturePrefix, devicePublicKey, intent);
  if (
    !isOnCurve(devicePublicKey) ||
    !(await options.crypto.verifyDeviceSignature(devicePublicKey, signature, signed))
  ) {
    throw new ChannelError("invalid_device_proof");
  }
  const parsed = decodeEarly(intent);
  const admission = await options.verifyDevice(devicePublicKey.slice());
  if (admission !== "trusted" && admission !== "untrusted")
    throw new ChannelError("device_rejected");
  const peerDevice = { publicKey: devicePublicKey, admission };
  let earlyReply: Bytes | void = undefined;
  if (parsed && admission === "trusted") {
    const handle = options.earlyOperations?.get(parsed.operation);
    earlyReply = await handle?.({
      ...parsed,
      devicePublicKey: devicePublicKey.slice(),
      replayable: true,
    });
  }
  const reply = options.replyToDevice?.(devicePublicKey.slice(), admission, parsed) ?? earlyReply;
  if (!reply) return { reply: new Uint8Array(), peerDevice };
  if (reply.length > MAX_HANDSHAKE_PAYLOAD) throw new ChannelError("reply_too_large");
  return { reply: reply.slice(), peerDevice };
}

export function negotiateResponder(
  carrier: Carrier,
  options: ResponderOptions,
): Promise<NegotiatedChannel> {
  return runHandshake(carrier, async (inbox, scope) => {
    const threshold = validateRekey(options);
    let frame: Bytes;
    let environmentKey: StaticEnvironmentKey;
    if (options.selectEnvironmentKey) {
      await inbox.open();
      const first = await inbox.next();
      if (first[0] !== CERTIFIED_KEY_PREFACE || first[1] !== 4 || first.length <= 1 + POINT_SIZE)
        throw new ChannelError("invalid_certified_key_preface");
      frame = first.slice(1 + POINT_SIZE);
      validateFlight(frame, INTENT_OFFSET + 1);
      const selected = await options.selectEnvironmentKey(first.slice(1, 1 + POINT_SIZE));
      if ("certificate" in selected) {
        if (
          selected.certificate.length === 0 ||
          selected.certificate.length > MAX_CERTIFICATE_BYTES
        )
          throw new ChannelError("invalid_certificate_length");
        await inbox.writable();
        await inbox.send(concat(Uint8Array.of(CERTIFIED_KEY_PREFACE), selected.certificate));
        throw await inbox.closed;
      }
      environmentKey = selected.environmentKey;
    } else {
      environmentKey = options.environmentKey;
      await inbox.open();
      frame = await inbox.next();
    }
    validateFlight(frame, INTENT_OFFSET + 1);
    const remotePoint = validatePoint(frame.slice(0, POINT_SIZE));
    const { environmentId, keyPair } = environmentKey;
    const { state, ephemeral, point } = await initialize(
      options.crypto,
      scope,
      environmentId,
      validatePoint(keyPair.publicKey.slice()),
    );
    await state.mixHash(remotePoint);
    await state.mixDh(keyPair, remotePoint);
    const { reply, peerDevice } = await verifyInitial(state, frame.slice(POINT_SIZE), options);

    await state.mixHash(point);
    await state.mixDh(ephemeral, remotePoint);
    scope.release(ephemeral);
    const encrypted = await state.encryptAndHash(reply);
    const [inbound, outbound] = await state.split();
    await inbox.writable();
    await inbox.send(concat(point, encrypted));
    return {
      inbox,
      transport: noiseTransport(inbox, outbound, inbound, threshold),
      reply: new Uint8Array(),
      peerDevice,
    };
  });
}
