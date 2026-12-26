import { readFileSync, writeFileSync } from "node:fs";

/** Read a file of `vectors/`, for example `handshake.json`. */
export function readVectors(name: string): unknown {
  return JSON.parse(readFileSync(urlOf(name), "utf8"));
}

/**
 * The committed vectors, to compare with what the generator produces. `npm run vectors:write`
 * replaces the file first. Doing that changes the wire format or its tests: see PROTOCOL.md.
 */
export function committedVectors(name: string, generated: unknown): unknown {
  if (process.env["SIGLA_VECTORS"] === "write")
    writeFileSync(urlOf(name), `${JSON.stringify(generated, null, 2)}\n`);
  return readVectors(name);
}

function urlOf(name: string): URL {
  return new URL(`../../../../vectors/${name}`, import.meta.url);
}
