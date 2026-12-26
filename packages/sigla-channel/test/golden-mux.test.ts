import { describe, expect, test } from "vitest";

import { committedVectors, readVectors } from "./golden/files.ts";
import { closeReason, codeOf, muxErrorVectors } from "./golden/mux-errors.ts";
import {
  MUX_SCENARIOS,
  MUX_VECTORS,
  type MuxScenario,
  muxScenarioVector,
  runScenario,
} from "./golden/mux-vectors.ts";

interface VectorFile {
  scenarios: (MuxScenario & { wire: Awaited<ReturnType<typeof runScenario>> })[];
  errors: { name: string; frames: string[]; error: string }[];
}

function vectors(): VectorFile {
  return readVectors(MUX_VECTORS) as VectorFile;
}

describe("secure channel mux golden vectors", () => {
  test("the committed file matches the generator", async () => {
    const scenarios = [];
    for (const scenario of MUX_SCENARIOS) scenarios.push(await muxScenarioVector(scenario));
    const generated = {
      description:
        "Mux frames (PROTOCOL.md, Transport): scripted operations on an initiator and a responder session and the frames each side sends, in order. Frames over 1,024 bytes are stored as length, first 32 bytes, and SHA-256. Compressed DATA payloads are informative: compare lengths and the inflated message, not DEFLATE bytes. Error vectors deliver initiator frames to a fresh responder.",
      scenarios,
      errors: await muxErrorVectors(),
    };
    expect(committedVectors(MUX_VECTORS, generated)).toEqual(generated);
  });

  test.each(MUX_SCENARIOS.map(({ name }) => name))("replays %s", async (name) => {
    const scenario = vectors().scenarios.find((item) => item.name === name);
    expect(scenario).toBeDefined();
    if (!scenario) return;
    expect(await runScenario(scenario.steps)).toEqual(scenario.wire);
  });

  test("every malformed frame sequence closes the session with its code", async () => {
    const { errors } = vectors();
    expect(errors.length).toBeGreaterThan(20);
    for (const vector of errors)
      expect({ name: vector.name, error: codeOf(await closeReason(vector.frames)) }).toEqual({
        name: vector.name,
        error: vector.error,
      });
  });
});
