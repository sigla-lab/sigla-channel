import { deflateSync } from "fflate";
import { expect, test } from "vitest";

import { inflateMessage } from "../src/compression.ts";

const invalid = expect.objectContaining({ code: "invalid_decompressed_size" });

test("inflates a message of any size to its exact length", () => {
  for (const length of [1024, 100_000, 3_000_000]) {
    const message = Uint8Array.from({ length }, (_, index) => (index * index) % 251);
    const wire = new Uint8Array(deflateSync(message));
    expect(inflateMessage(wire, length)).toEqual(message);
    for (const wrong of [length - 1, length + 1])
      expect(() => inflateMessage(wire, wrong)).toThrow(invalid);
    expect(() => inflateMessage(wire.slice(0, -1), length)).toThrow(invalid);
  }
});

test("a decompression bomb stops at once", () => {
  const bomb = new Uint8Array(deflateSync(new Uint8Array(128 * 1024 * 1024)));
  const started = performance.now();
  expect(() => inflateMessage(bomb, 2000)).toThrow(invalid);
  // Inflating all of it takes about a second.
  expect(performance.now() - started).toBeLessThan(250);
});
