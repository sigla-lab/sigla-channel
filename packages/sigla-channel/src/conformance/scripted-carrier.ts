import type { Bytes } from "../bytes.ts";
import type { Carrier } from "../carrier.ts";

/** Records sent frames and delivers peer frames on demand, so each side can run alone. */
export class ScriptedCarrier implements Carrier {
  readonly maxFrameSize: number = 64 * 1024;
  readonly sent: Bytes[] = [];
  #read = 0;
  #waiter: (() => void) | undefined;
  #message: ((bytes: Bytes) => void) | undefined;
  #close: ((reason?: unknown) => void) | undefined;

  async open(): Promise<void> {}
  async writable(): Promise<void> {}

  async send(bytes: Bytes): Promise<void> {
    this.sent.push(bytes.slice());
    this.#waiter?.();
  }

  /** Resolve with the next frame this side sends. */
  async nextSent(): Promise<Bytes> {
    while (this.#read >= this.sent.length)
      await new Promise<void>((resolve) => {
        this.#waiter = resolve;
      });
    const frame = this.sent[this.#read++];
    if (!frame) throw new Error("Missing sent frame.");
    return frame;
  }

  deliver(bytes: Uint8Array): void {
    if (!this.#message) throw new Error("No carrier listener.");
    this.#message(Uint8Array.from(bytes));
  }

  onMessage(listener: (bytes: Bytes) => void): () => void {
    this.#message = listener;
    return () => {
      this.#message = undefined;
    };
  }

  onClose(listener: (reason?: unknown) => void): () => void {
    this.#close = listener;
    return () => {
      this.#close = undefined;
    };
  }

  close(reason?: unknown): void {
    this.#close?.(reason);
  }
}
