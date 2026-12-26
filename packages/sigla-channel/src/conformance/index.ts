import handshakeVectors from "../../../../vectors/handshake.json" with { type: "json" };
import type { Bytes } from "../bytes.ts";
import type { Awaitable, ChannelCrypto, DhKeyPair } from "../crypto.ts";
import { ChannelError, ChannelKeyRefresh } from "../errors.ts";
import {
  type DeviceSigner,
  type EarlyIntent,
  type EarlyRequest,
  type InitiatorOptions,
  negotiateInitiator,
  negotiateResponder,
  type ResponderOptions,
} from "../handshake.ts";
import { HandshakeState, isOnCurve, POINT_SIZE } from "../noise.ts";
import { SecretScope } from "../secret-scope.ts";
import type { Transport } from "../transport.ts";
import { fromHex, toHex } from "./hex.ts";
import { ScriptedCarrier } from "./scripted-carrier.ts";

/** A `ChannelCrypto` provider to check, and a way to give it the vectors' fixed keys. */
export interface ConformanceSubject {
  readonly crypto: ChannelCrypto;
  /**
   * Import a 32-byte P-256 private scalar. Only the vectors need this: keep it out of the provider
   * your product ships, because it lets a caller choose the "ephemeral" key.
   */
  readonly importDhKeyPair: (scalar: Bytes) => Awaitable<DhKeyPair>;
}

export interface ConformanceCase {
  readonly name: string;
  /** Rejects when the provider does not conform. */
  readonly run: () => Promise<void>;
}

interface RecordVector {
  direction: string;
  kind: string;
  plaintext: string;
  ciphertext: string;
}

interface CaseVector {
  name: string;
  environmentId: string;
  certifiedKeyPreface: boolean;
  earlyData: { operation: string; payload: string } | null;
  reply: string;
  rekeyAfterFrames: number;
  signatureInput: string;
  flight1: string;
  flight2: string;
  records: RecordVector[];
}

interface ErrorVector {
  name: string;
  stage: string;
  base: string;
  error: string;
  flight1?: string;
  flight2?: string;
  response?: string;
  certificate?: string;
  responderEnvironmentId?: string;
  admission?: string;
  earlyData?: { operation: string; payload: string };
  i2r?: string[];
  delivered?: string[];
}

const { keys } = handshakeVectors;
const cases: CaseVector[] = handshakeVectors.cases;
const errors: ErrorVector[] = handshakeVectors.errors;
const EMPTY: Bytes = new Uint8Array();

function equal(what: string, actual: unknown, expected: unknown): void {
  const [left, right] = [JSON.stringify(actual), JSON.stringify(expected)];
  if (left !== right) throw new Error(`${what}: expected ${right}, got ${left}.`);
}

async function fails(what: string, run: () => unknown): Promise<void> {
  try {
    await run();
  } catch {
    return;
  }
  throw new Error(`${what} must fail.`);
}

async function codeOf(pending: Promise<unknown>): Promise<string> {
  try {
    await pending;
  } catch (error) {
    return error instanceof ChannelError ? error.code : String(error);
  }
  return "no error";
}

/** The provider under test, except that the ephemeral key is the vector's. */
function withEphemeral({ crypto, importDhKeyPair }: ConformanceSubject, scalar: string) {
  const fixed: ChannelCrypto = {
    generateDhKeyPair: () => importDhKeyPair(fromHex(scalar)),
    sha256: (bytes) => crypto.sha256(bytes),
    chainKey: (initial) => crypto.chainKey(initial),
    verifyDeviceSignature: (publicKey, signature, message) =>
      crypto.verifyDeviceSignature(publicKey, signature, message),
  };
  return fixed;
}

function intentOf(vector: Pick<CaseVector, "earlyData">): EarlyIntent | undefined {
  return vector.earlyData
    ? { operation: vector.earlyData.operation, payload: fromHex(vector.earlyData.payload) }
    : undefined;
}

/** Signs only the vector's bytes, with the signature that the vector's first flight carries. */
async function vectorSigner(
  { crypto, importDhKeyPair }: ConformanceSubject,
  vector: CaseVector,
): Promise<DeviceSigner> {
  const scope = new SecretScope();
  try {
    const flight = fromHex(vector.flight1).slice(vector.certifiedKeyPreface ? 1 + POINT_SIZE : 0);
    const ephemeral = flight.slice(0, POINT_SIZE);
    const responder = scope.own(await importDhKeyPair(fromHex(keys.responderStatic.scalar)));
    const state = await HandshakeState.create(
      crypto,
      scope,
      vector.environmentId,
      fromHex(keys.responderStatic.point),
    );
    await state.mixHash(ephemeral);
    await state.mixDh(responder, ephemeral);
    const payload = await state.decryptAndHash(flight.slice(POINT_SIZE));
    const signature = payload.slice(POINT_SIZE, POINT_SIZE + 64);
    return {
      publicKey: fromHex(keys.device.point),
      sign: async (bytes) => {
        equal("signed bytes", toHex(bytes), vector.signatureInput);
        return signature;
      },
    };
  } finally {
    scope.end();
  }
}

async function initiatorOptions(
  subject: ConformanceSubject,
  vector: CaseVector,
): Promise<InitiatorOptions> {
  const earlyData = intentOf(vector);
  return {
    crypto: withEphemeral(subject, keys.initiatorEphemeral.scalar),
    environmentKey: {
      environmentId: vector.environmentId,
      publicKey: fromHex(keys.responderStatic.point),
    },
    device: await vectorSigner(subject, vector),
    rekeyAfterFrames: vector.rekeyAfterFrames,
    ...(earlyData && { earlyData }),
    ...(vector.certifiedKeyPreface && { requestCertificateRefresh: true }),
  };
}

async function respond(
  subject: ConformanceSubject,
  vector: CaseVector,
  flight1: string,
  overrides: Partial<ErrorVector> = {},
) {
  const carrier = new ScriptedCarrier();
  const requests: EarlyRequest[] = [];
  const environmentKey = {
    environmentId: overrides.responderEnvironmentId ?? vector.environmentId,
    keyPair: await subject.importDhKeyPair(fromHex(keys.responderStatic.scalar)),
  };
  const reply = fromHex(vector.reply);
  const admission: Omit<ResponderOptions, "environmentKey" | "selectEnvironmentKey"> = {
    crypto: withEphemeral(subject, keys.responderEphemeral.scalar),
    rekeyAfterFrames: vector.rekeyAfterFrames,
    verifyDevice: () => (overrides.admission === "reject" ? "reject" : "trusted"),
    earlyOperations: new Map(
      vector.earlyData
        ? [
            [
              vector.earlyData.operation,
              (request: EarlyRequest) => {
                requests.push(request);
                return reply.length ? reply : undefined;
              },
            ],
          ]
        : [],
    ),
  };
  const pending = negotiateResponder(
    carrier,
    vector.certifiedKeyPreface
      ? {
          ...admission,
          selectEnvironmentKey: (selector) =>
            toHex(selector) === keys.responderStatic.point
              ? { environmentKey }
              : { certificate: fromHex(overrides.certificate ?? "") },
        }
      : { ...admission, environmentKey },
  );
  // Handled by whoever awaits it; a failure may come before that.
  pending.catch(() => {});
  carrier.deliver(fromHex(flight1));
  return { carrier, requests, pending };
}

/** Send this side's records and open the peer's. */
async function exchange(
  records: readonly RecordVector[],
  sending: "i2r" | "r2i",
  transport: Transport,
  carrier: ScriptedCarrier,
): Promise<void> {
  for (const [index, record] of records.entries()) {
    const what = `record ${index}`;
    if (record.direction === sending) {
      if (record.kind === "rekey") equal(what, await transport.rotateIfDue?.(), true);
      else await transport.send(fromHex(record.plaintext));
      equal(what, toHex(await carrier.nextSent()), record.ciphertext);
    } else {
      carrier.deliver(fromHex(record.ciphertext));
      // A rekey marker is applied while reading the record after it.
      if (record.kind === "data") equal(what, toHex(await transport.next()), record.plaintext);
    }
  }
}

async function replayInitiator(subject: ConformanceSubject, vector: CaseVector) {
  const carrier = new ScriptedCarrier();
  const pending = negotiateInitiator(carrier, await initiatorOptions(subject, vector));
  pending.catch(() => {});
  equal(
    "flight 1",
    toHex(await Promise.race([carrier.nextSent(), failure(pending)])),
    vector.flight1,
  );
  carrier.deliver(fromHex(vector.flight2));
  const { transport, reply } = await pending;
  equal("reply", toHex(reply), vector.reply);
  await exchange(vector.records, "i2r", transport, carrier);
  carrier.close();
}

/** Never resolves: surfaces a handshake failure while waiting for a frame that will not come. */
async function failure(pending: Promise<unknown>): Promise<never> {
  await pending;
  throw new Error("The handshake finished without sending its flight.");
}

async function replayResponder(subject: ConformanceSubject, vector: CaseVector) {
  const { carrier, requests, pending } = await respond(subject, vector, vector.flight1);
  equal(
    "flight 2",
    toHex(await Promise.race([carrier.nextSent(), failure(pending)])),
    vector.flight2,
  );
  const { transport, peerDevice } = await pending;
  equal("device key", peerDevice && toHex(peerDevice.publicKey), keys.device.point);
  equal(
    "early requests",
    requests.map(({ operation, payload }) => ({ operation, payload: toHex(payload) })),
    vector.earlyData ? [vector.earlyData] : [],
  );
  await exchange(vector.records, "r2i", transport, carrier);
  carrier.close();
}

async function replayError(subject: ConformanceSubject, vector: ErrorVector) {
  const base = cases.find(({ name }) => name === vector.base);
  if (!base) throw new Error(`Missing base case ${vector.base}.`);
  if (vector.stage === "initiator-input") {
    const options = await initiatorOptions(subject, base);
    const earlyData = intentOf({ earlyData: vector.earlyData ?? null });
    const pending = negotiateInitiator(new ScriptedCarrier(), {
      ...options,
      ...(earlyData && { earlyData }),
    });
    equal("error", await codeOf(pending), vector.error);
    return;
  }
  if (vector.stage === "initiator-flight2") {
    equal("error", await initiatorFailure(subject, base, vector.flight2), vector.error);
    return;
  }
  if (vector.stage === "responder-flight1") {
    const { carrier, pending } = await respond(subject, base, vector.flight1 ?? "", vector);
    if (vector.response === undefined) {
      equal("error", await codeOf(pending), vector.error);
      return;
    }
    equal(
      "response",
      toHex(await Promise.race([carrier.nextSent(), failure(pending)])),
      vector.response,
    );
    carrier.close();
    equal(
      "error",
      await initiatorFailure(subject, base, vector.response, vector.certificate),
      vector.error,
    );
    return;
  }
  equal("stage", vector.stage, "responder-transport");
  const { carrier, pending } = await respond(subject, base, base.flight1);
  const { transport } = await pending;
  for (const record of vector.i2r ?? []) carrier.deliver(fromHex(record));
  for (const plaintext of vector.delivered ?? [])
    equal("delivered record", toHex(await transport.next()), plaintext);
  equal("error", await codeOf(transport.next()), vector.error);
  carrier.close();
}

/** Answer the initiator's first flight with `frame` and return the code it fails with. */
async function initiatorFailure(
  subject: ConformanceSubject,
  base: CaseVector,
  frame: string | undefined,
  certificate?: string,
): Promise<string> {
  const carrier = new ScriptedCarrier();
  const pending = negotiateInitiator(carrier, await initiatorOptions(subject, base));
  pending.catch(() => {});
  await Promise.race([carrier.nextSent(), failure(pending)]);
  carrier.deliver(fromHex(frame ?? ""));
  if (certificate !== undefined) {
    const error = await pending.then(
      () => undefined,
      (reason: unknown) => reason,
    );
    equal(
      "certificate",
      error instanceof ChannelKeyRefresh ? toHex(error.certificate) : String(error),
      certificate,
    );
  }
  return codeOf(pending);
}

/** What the interface promises and the vectors cannot show. */
function contractCases({ crypto, importDhKeyPair }: ConformanceSubject): ConformanceCase[] {
  const point = fromHex(keys.responderEphemeral.point);
  const scalar = () => fromHex(keys.initiatorEphemeral.scalar);
  const nonce = new Uint8Array(12);
  const chain = async () => crypto.chainKey(new Uint8Array(32));

  return [
    {
      name: "generated keys are fresh points on the curve",
      async run() {
        const pairs = [await crypto.generateDhKeyPair(), await crypto.generateDhKeyPair()];
        const points = pairs.map(({ publicKey }) => publicKey.slice());
        for (const item of points) {
          equal("point length and tag", [item.length, item[0]], [POINT_SIZE, 4]);
          equal("on the curve", isOnCurve(item), true);
        }
        equal("distinct keys", new Set(points.map(toHex)).size, 2);
        for (const pair of pairs) pair.release();
      },
    },
    {
      name: "a peer point off the curve is rejected",
      async run() {
        const offCurve = point.slice();
        offCurve[POINT_SIZE - 1]! ^= 1;
        const own = await importDhKeyPair(scalar());
        const chainKey = await chain();
        await fails("mixDh with a point off the curve", () => chainKey.mixDh(own, offCurve));
      },
    },
    {
      name: "altered records and additional data are rejected",
      async run() {
        const [key] = await (await chain()).split();
        const sealed = await key.seal(nonce, point, Uint8Array.of(1, 2, 3));
        equal("sealed length", sealed.length, 3 + 16);
        const altered = sealed.slice();
        altered[altered.length - 1]! ^= 1;
        await fails("open with an altered tag", () => key.open(nonce, point, altered));
        await fails("open with other additional data", () => key.open(nonce, EMPTY, sealed));
        await fails("open with a truncated record", () =>
          key.open(nonce, point, sealed.slice(0, 8)),
        );
        equal("opened", toHex(await key.open(nonce, point, sealed)), "010203");
      },
    },
    {
      name: "device signatures are checked",
      async run() {
        const [vector] = cases;
        if (!vector) throw new Error("Missing handshake case.");
        const signer = await vectorSigner({ crypto, importDhKeyPair }, vector);
        const message = fromHex(vector.signatureInput);
        const signature = await signer.sign(message);
        const verify = (key: Bytes, bytes: Bytes) =>
          crypto.verifyDeviceSignature(key, signature, bytes);
        equal("valid signature", await verify(signer.publicKey, message), true);
        equal("other message", await verify(signer.publicKey, message.slice(1)), false);
        equal("other key", await verify(point, message), false);
      },
    },
    {
      name: "a released secret cannot be used, and releasing twice is harmless",
      async run() {
        const own = await importDhKeyPair(scalar());
        const chainKey = await chain();
        const [key] = await chainKey.split();
        for (const secret of [key, own]) {
          secret.release();
          secret.release();
        }
        await fails("seal after release", () => key.seal(nonce, EMPTY, EMPTY));
        await fails("open after release", () => key.open(nonce, EMPTY, new Uint8Array(16)));
        await fails("rekey after release", () => key.rekey());
        await fails("mixDh with a released key pair", () => chainKey.mixDh(own, point));
        chainKey.release();
        chainKey.release();
        await fails("split after release", () => chainKey.split());
      },
    },
  ];
}

/**
 * Checks for a `ChannelCrypto` provider: every shared handshake vector in both roles, every error
 * vector, and the promises the interface makes. Not tied to a test framework, so it also runs on a
 * device:
 *
 * ```ts
 * for (const { name, run } of channelCryptoConformance(subject)) test(name, run);
 * ```
 */
export function channelCryptoConformance(subject: ConformanceSubject): ConformanceCase[] {
  return [
    ...cases.map((vector) => ({
      name: `initiator replays ${vector.name}`,
      run: () => replayInitiator(subject, vector),
    })),
    ...cases.map((vector) => ({
      name: `responder replays ${vector.name}`,
      run: () => replayResponder(subject, vector),
    })),
    ...errors.map((vector) => ({
      name: `${vector.name} fails with ${vector.error}`,
      run: () => replayError(subject, vector),
    })),
    ...contractCases(subject),
  ];
}
