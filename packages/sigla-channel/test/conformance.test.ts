import { describe, expect, test } from "vitest";

import { channelCryptoConformance, type ConformanceSubject } from "../src/conformance/index.ts";
import type { ChannelCrypto } from "../src/crypto.ts";
import { nobleSubject, webCryptoSubject } from "./providers.ts";

describe.each([
  ["WebCrypto", webCryptoSubject],
  ["noble", nobleSubject],
])("%s", (_, subject) => {
  test.each(channelCryptoConformance(subject()))("$name", ({ run }) => run());
});

async function failures(subject: ConformanceSubject): Promise<string[]> {
  const names = [];
  for (const { name, run } of channelCryptoConformance(subject)) {
    try {
      await run();
    } catch {
      names.push(name);
    }
  }
  return names;
}

/** The suite is only worth shipping if a wrong provider fails it. */
describe("the suite catches", () => {
  const { crypto, importDhKeyPair } = nobleSubject();
  const variant = (changes: Partial<ChannelCrypto>): ConformanceSubject => ({
    crypto: { ...crypto, ...changes },
    importDhKeyPair,
  });

  test("a wrong hash", async () => {
    const wrong = variant({
      sha256: async (bytes) => (await crypto.sha256(bytes)).toReversed(),
    });
    expect((await failures(wrong)).length).toBeGreaterThan(15);
  });

  test("swapped transport keys", async () => {
    const wrong = variant({
      async chainKey(initial) {
        const swap = (key: Awaited<ReturnType<ChannelCrypto["chainKey"]>>): typeof key => ({
          ...key,
          async mixDh(own, peer) {
            const mixed = await key.mixDh(own, peer);
            return { ...mixed, chainKey: swap(mixed.chainKey) };
          },
          async split() {
            const [forward, reverse] = await key.split();
            return [reverse, forward];
          },
        });
        return swap(await crypto.chainKey(initial));
      },
    });
    const names = await failures(wrong);
    expect(names).toContain("initiator replays early-data-with-rekey");
    expect(names).toContain("responder replays early-data-with-rekey");
  });

  test("a verifier that accepts everything", async () => {
    const wrong = variant({ verifyDeviceSignature: () => true });
    expect(await failures(wrong)).toEqual([
      "flight1-wrong-device-proof fails with invalid_device_proof",
      "device signatures are checked",
    ]);
  });
});
