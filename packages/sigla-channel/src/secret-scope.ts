import type { Secret } from "./crypto.ts";

/** A provider that breaks its promise not to throw must not keep the other secrets alive. */
function releaseQuietly(secret: Secret): void {
  try {
    secret.release();
  } catch {
    // Nothing is left to do with this one.
  }
}

/** Holds every secret one channel creates, so that ending the channel releases all of them. */
export class SecretScope {
  readonly #secrets = new Set<Secret>();
  #ended = false;

  /** Take ownership. A secret that arrives after the channel ended is released at once. */
  own<T extends Secret>(secret: T): T {
    if (this.#ended) releaseQuietly(secret);
    else this.#secrets.add(secret);
    return secret;
  }

  release(secret: Secret): void {
    if (this.#secrets.delete(secret)) releaseQuietly(secret);
  }

  end(): void {
    this.#ended = true;
    for (const secret of this.#secrets) releaseQuietly(secret);
    this.#secrets.clear();
  }
}
