// The guarantees a responder builds device pairing on. PROTOCOL.md lists them under "Responder
// guarantees"; the Rust crate has the same tests.
import { expect, test } from "vitest";

import { negotiateInitiator } from "../src/handshake.ts";
import {
  acceptResponder,
  createMemoryCarrierPair,
  type DeviceAdmission,
  type InitiatorOptions,
  openInitiator,
  type ResponderOptions,
  type Stream,
} from "../src/index.ts";
import { provider, testIdentity } from "./identity.ts";

async function connect(
  client: Partial<InitiatorOptions> = {},
  host: Partial<ResponderOptions> = {},
) {
  const { environmentKey, staticKey, device } = await testIdentity();
  const [a, b] = createMemoryCarrierPair();
  const [opened, accepted] = await Promise.allSettled([
    openInitiator(a, { crypto: provider, environmentKey, device, ...client }),
    acceptResponder(b, {
      crypto: provider,
      environmentKey: staticKey,
      verifyDevice: () => "trusted",
      ...host,
    } as ResponderOptions),
  ]);
  return { opened, accepted, device };
}

function value<T>(result: PromiseSettledResult<T>): T {
  if (result.status === "rejected") throw result.reason;
  return result.value;
}

test("1: admission is asked again for every handshake", async () => {
  let answer: DeviceAdmission = "reject";
  let calls = 0;
  const verifyDevice = () => {
    calls += 1;
    return answer;
  };
  for (const next of ["reject", "untrusted", "trusted", "reject"] as const) {
    answer = next;
    const before = calls;
    const { opened, accepted } = await connect({}, { verifyDevice });
    expect(calls).toBe(before + 1);
    if (next === "reject") {
      expect(accepted).toMatchObject({ status: "rejected", reason: { code: "device_rejected" } });
      expect(opened.status).toBe("rejected");
    } else {
      await value(accepted).authenticated;
      expect(value(accepted).peerDevice?.admission).toBe(next);
    }
  }
});

test.each([
  ["untrusted", 0],
  ["trusted", 1],
] as const)("2 and 3: early data from a %s device", async (admission, expected) => {
  let calls = 0;
  const { accepted, device } = await connect(
    { earlyData: { operation: "read", payload: Uint8Array.of(7) } },
    {
      verifyDevice: () => admission,
      earlyOperations: new Map([["read", () => void (calls += 1)]]),
    },
  );
  await value(accepted).authenticated;
  expect(calls).toBe(expected);
  expect(value(accepted).peerDevice?.publicKey).toEqual(device.publicKey);
});

test("4: a stream before the acknowledgement never reaches the responder", async () => {
  // The real device, with working keys, that opens a stream instead of acknowledging.
  const { environmentKey, staticKey, device } = await testIdentity();
  const [a, b] = createMemoryCarrierPair();
  const [client, session] = await Promise.all([
    negotiateInitiator(a, { crypto: provider, environmentKey, device }),
    acceptResponder(b, {
      crypto: provider,
      environmentKey: staticKey,
      verifyDevice: () => "trusted",
    }),
  ]);
  const streams: Stream[] = [];
  session.onStream((stream) => streams.push(stream));
  await client.transport.send(Uint8Array.of(0x10, 0, 0, 0, 1, 0, 0));
  await expect(session.authenticated).rejects.toMatchObject({ code: "expected_auth_ack" });
  expect(streams).toEqual([]);
});

test("5: a longer message resets its stream and nothing else", async () => {
  let limit = 64 * 1024 * 1024;
  const { opened, accepted } = await connect(
    {},
    {
      verifyDevice: () => {
        limit = 1024;
        return "untrusted";
      },
      maxIncomingMessageBytes: () => limit,
    },
  );
  const received: Stream[] = [];
  value(accepted).onStream((stream) => received.push(stream));
  const oversized = value(opened).openStream({ priority: "control" });
  await oversized.send(new Uint8Array(1025)).catch(() => {});
  await oversized.finished;
  expect(oversized.signal.aborted).toBe(true);

  const fits = value(opened).openStream({ priority: "control" });
  await fits.send(new Uint8Array(1024).fill(9));
  const message = await received[1]!.messages[Symbol.asyncIterator]().next();
  expect(message.value).toEqual(new Uint8Array(1024).fill(9));
  value(opened).close();
});

test("6: a replacement certificate is opaque bytes", async () => {
  // Neither UTF-8 nor JSON.
  for (const certificate of [Uint8Array.of(0xff), new Uint8Array(1024).fill(0x80)]) {
    const { opened } = await connect({ requestCertificateRefresh: true }, {
      environmentKey: undefined,
      selectEnvironmentKey: () => ({ certificate }),
    } as never);
    expect(opened).toMatchObject({
      status: "rejected",
      reason: { name: "ChannelKeyRefresh", code: "channel_key_refresh", certificate },
    });
  }
  for (const certificate of [new Uint8Array(), new Uint8Array(1025)]) {
    const { accepted } = await connect({ requestCertificateRefresh: true }, {
      environmentKey: undefined,
      selectEnvironmentKey: () => ({ certificate }),
    } as never);
    expect(accepted).toMatchObject({ reason: { code: "invalid_certificate_length" } });
  }
});

test("7: environment IDs are 1 to 255 printable ASCII bytes", async () => {
  const { environmentKey, staticKey, device } = await testIdentity();
  const attempt = async (client: string, host: string) => {
    const { opened, accepted } = await connect(
      { environmentKey: { ...environmentKey, environmentId: client }, device },
      { environmentKey: { ...staticKey, environmentId: host } },
    );
    return { opened, accepted };
  };
  const scoped = `sigla-keeper/${"0a".repeat(32)}`;
  const printable = String.fromCharCode(...Array.from({ length: 94 }, (_, index) => 0x21 + index));
  for (const id of [scoped, printable, "x".repeat(255)])
    await value((await attempt(id, id)).accepted).authenticated;
  for (const id of ["", "a b", "caf\u00e9", "x".repeat(256)])
    expect((await attempt(id, "environment-a")).opened).toMatchObject({
      reason: { code: "invalid_identifier" },
    });
  const other = scoped.replace("sigla-keeper", "another-product");
  expect((await attempt(other, scoped)).accepted).toMatchObject({
    reason: { code: "decrypt_failed" },
  });
});

test("a responder key off the curve is an invalid point", async () => {
  const { environmentKey } = await testIdentity();
  const publicKey = environmentKey.publicKey.slice();
  publicKey[64]! ^= 1;
  const { opened } = await connect({ environmentKey: { ...environmentKey, publicKey } });
  expect(opened).toMatchObject({ reason: { code: "invalid_point" } });
});

test("a signer that returns no valid signature is an invalid proof", async () => {
  const { device } = await testIdentity();
  const broken = { ...device, sign: async () => new Uint8Array(64) };
  const { opened } = await connect({ device: broken });
  expect(opened).toMatchObject({ reason: { code: "invalid_device_proof" } });
});
