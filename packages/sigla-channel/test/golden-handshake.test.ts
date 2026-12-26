import { expect, test } from "vitest";

import { toHex } from "../src/conformance/hex.ts";
import { ScriptedCarrier } from "../src/conformance/scripted-carrier.ts";
import { negotiateInitiator } from "../src/handshake.ts";
import { committedVectors } from "./golden/files.ts";
import { deviceSigner, pointOf, SCALARS } from "./golden/fixtures.ts";
import { baseCase, handshakeErrorVectors } from "./golden/handshake-errors.ts";
import {
  HANDSHAKE_CASES,
  HANDSHAKE_VECTORS,
  handshakeCaseVector,
  initiatorKeys,
} from "./golden/handshake-vectors.ts";

// Replaying the committed file is the conformance suite's job: see conformance.test.ts.

test("the committed handshake vectors match the generator", async () => {
  const cases = [];
  for (const input of HANDSHAKE_CASES) cases.push(await handshakeCaseVector(input));
  const key = (scalar: string) => ({ scalar, point: toHex(pointOf(scalar)) });
  const generated = {
    description:
      "Secure channel v2 (PROTOCOL.md): Noise_NK_P256_AESGCM_SHA256 handshakes with fixed scalars and deterministic RFC 6979 low-S device signatures, then transport records. Nonces count records per direction, including rekey markers.",
    keys: {
      responderStatic: key(SCALARS.responderStatic),
      initiatorEphemeral: key(SCALARS.initiatorEphemeral),
      responderEphemeral: key(SCALARS.responderEphemeral),
      device: key(SCALARS.device),
    },
    cases,
    errors: await handshakeErrorVectors(),
  };
  expect(committedVectors(HANDSHAKE_VECTORS, generated)).toEqual(generated);
});

test("a high-S device signer still sends the low-S first flight", async () => {
  const input = baseCase("early-data-with-rekey");
  const flights = [];
  for (const variant of ["low-s", "high-s"] as const) {
    const carrier = new ScriptedCarrier();
    const pending = negotiateInitiator(carrier, {
      ...initiatorKeys(input.environmentId),
      device: deviceSigner(SCALARS.device, variant),
      ...(input.earlyData && { earlyData: input.earlyData }),
    });
    flights.push(toHex(await carrier.nextSent()));
    carrier.close();
    await pending.catch(() => {});
  }
  expect(flights[1]).toBe(flights[0]);
});
