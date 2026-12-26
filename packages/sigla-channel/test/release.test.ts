import { expect, test, vi } from "vitest";

import {
  acceptResponder,
  type Carrier,
  createMemoryCarrierPair,
  openInitiator,
  type ResponderOptions,
} from "../src/index.ts";
import { SecretScope } from "../src/secret-scope.ts";
import { provider, testIdentity } from "./identity.ts";
import { trackSecrets } from "./providers.ts";

async function setUp(
  overrides: Partial<ResponderOptions> = {},
  carriers = createMemoryCarrierPair(),
) {
  const { environmentKey, staticKey, device, verifyDevice } = await testIdentity();
  const [initiator, responder] = [trackSecrets(provider), trackSecrets(provider)];
  const [client, host] = carriers;
  const [opened, accepted] = await Promise.allSettled([
    openInitiator(client, {
      crypto: initiator.crypto,
      environmentKey,
      device,
      rekeyAfterFrames: 2,
    }),
    acceptResponder(host, {
      crypto: responder.crypto,
      environmentKey: staticKey,
      verifyDevice,
      ...overrides,
    } as ResponderOptions),
  ]);
  return { initiator, responder, opened, accepted, staticKey };
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 5));

test("a finished handshake keeps only the two transport keys, and closing releases them", async () => {
  const { initiator, responder, opened, accepted, staticKey } = await setUp();
  if (opened.status !== "fulfilled" || accepted.status !== "fulfilled") throw new Error("failed");
  await accepted.value.authenticated;
  for (const side of [initiator, responder]) {
    expect(side.live()).toEqual(["cipher key", "cipher key"]);
    expect(side.created()).toBeGreaterThan(5);
  }

  // Rotating replaces a key instead of adding one.
  const before = initiator.created();
  const stream = opened.value.openStream({ priority: "bulk" });
  accepted.value.onStream((incoming) => {
    void (async () => {
      for await (const message of incoming.messages) void message;
    })().catch(() => {});
  });
  for (let index = 0; index < 6; index++) await stream.send(Uint8Array.of(index));
  await settle();
  expect(initiator.created()).toBeGreaterThan(before + 1);
  for (const side of [initiator, responder]) expect(side.live()).toHaveLength(2);

  opened.value.close();
  await settle();
  for (const side of [initiator, responder]) expect(side.live()).toEqual([]);
  // The responder's static key belongs to the caller, so it still works.
  const chainKey = await provider.chainKey(new Uint8Array(32));
  await chainKey.mixDh(staticKey.keyPair, staticKey.keyPair.publicKey);
});

test("a failed handshake releases everything on both sides", async () => {
  const { initiator, responder, opened, accepted } = await setUp({ verifyDevice: () => "reject" });
  expect([opened.status, accepted.status]).toEqual(["rejected", "rejected"]);
  await settle();
  for (const side of [initiator, responder]) {
    expect(side.created()).toBeGreaterThan(2);
    expect(side.live()).toEqual([]);
  }
});

test("a carrier that closes while a key is being made leaves nothing behind", async () => {
  const { environmentKey, device } = await testIdentity();
  const tracked = trackSecrets(provider);
  const [client] = createMemoryCarrierPair();
  const carrier: Carrier = { ...client, open: async () => {} };
  let resume!: () => void;
  const gate = new Promise<void>((resolve) => {
    resume = resolve;
  });
  const opening = openInitiator(carrier, {
    crypto: {
      ...tracked.crypto,
      generateDhKeyPair: async () => {
        await gate;
        return tracked.crypto.generateDhKeyPair();
      },
    },
    environmentKey,
    device,
  });
  await settle();
  expect(tracked.live()).toEqual(["chain key"]);
  client.close(new Error("Connection lost."));
  await expect(opening).rejects.toThrow("Connection lost.");
  expect(tracked.live()).toEqual([]);
  resume();
  await settle();
  expect(tracked.created()).toBe(2);
  expect(tracked.live()).toEqual([]);
});

test("a signer that never answers does not keep keys past the timeout", async () => {
  const { environmentKey, device } = await testIdentity();
  const tracked = trackSecrets(provider);
  const [client] = createMemoryCarrierPair();
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    let asked!: () => void;
    const signing = new Promise<void>((resolve) => {
      asked = resolve;
    });
    const opening = openInitiator(
      { ...client, open: async () => {} },
      {
        crypto: tracked.crypto,
        environmentKey,
        device: {
          ...device,
          sign: () => {
            asked();
            return new Promise(() => {});
          },
        },
      },
    );
    opening.catch(() => {});
    await signing;
    expect(tracked.live().length).toBeGreaterThan(0);
    vi.advanceTimersByTime(10_000);
    await expect(opening).rejects.toMatchObject({ code: "timeout" });
    expect(tracked.live()).toEqual([]);
  } finally {
    vi.useRealTimers();
  }
});

test("a release that throws does not keep the other keys alive", () => {
  const scope = new SecretScope();
  const released: string[] = [];
  scope.own({
    release() {
      throw new Error("broken provider");
    },
  });
  scope.own({ release: () => void released.push("second") });
  scope.end();
  scope.own({ release: () => void released.push("late") });
  expect(released).toEqual(["second", "late"]);
});
