import { Deflate, Inflate } from "fflate";

import type { Bytes } from "./bytes.ts";
import { ChannelError } from "./errors.ts";

const COMPRESSION_QUANTUM = 64 * 1024;

/** Prepare a single DEFLATE message without monopolizing the carrier's scheduler. */
export async function compressMessage(source: Bytes, active: () => boolean): Promise<Bytes> {
  const output = new Uint8Array(source.length);
  let size = 0;
  const deflate = new Deflate((chunk) => {
    if (size + chunk.length < output.length) output.set(chunk, size);
    size += chunk.length;
  });
  for (let offset = 0; offset < source.length; offset += COMPRESSION_QUANTUM) {
    if (!active()) return source;
    const end = Math.min(offset + COMPRESSION_QUANTUM, source.length);
    deflate.push(source.subarray(offset, end), end === source.length);
    if (size >= source.length) return source;
    if (end < source.length) await new Promise((resolve) => setTimeout(resolve, 0));
  }
  return output.subarray(0, size);
}

/** Each slice inflates to at most about 1,032 times its size. */
const INFLATE_SLICE = 4 * 1024;

/**
 * Inflate a message that must be exactly `length` bytes. Works in slices and stops as soon as there
 * is too much output, so a small malicious message cannot occupy the thread.
 */
export function inflateMessage(wire: Bytes, length: number): Bytes {
  const message = new Uint8Array(length);
  let size = 0;
  const inflate = new Inflate((chunk) => {
    if (size + chunk.length > length) throw new Error("The message is too long.");
    message.set(chunk, size);
    size += chunk.length;
  });
  try {
    for (let offset = 0; offset < wire.length; offset += INFLATE_SLICE) {
      const end = Math.min(offset + INFLATE_SLICE, wire.length);
      inflate.push(wire.subarray(offset, end), end === wire.length);
    }
  } catch (cause) {
    throw new ChannelError("invalid_decompressed_size", { cause });
  }
  if (size !== length) throw new ChannelError("invalid_decompressed_size");
  return message;
}
