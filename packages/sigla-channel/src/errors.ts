const MESSAGES = {
  // Handshake and transport.
  decrypt_failed: "Channel record authentication failed.",
  invalid_flight_length: "Invalid Noise flight length.",
  invalid_point: "Invalid P-256 point.",
  invalid_device_proof: "Invalid device proof.",
  invalid_device_signature_length: "Invalid device signature length.",
  device_rejected: "Device admission rejected.",
  invalid_certified_key_preface: "Invalid certified key preface.",
  invalid_certificate_length: "Invalid replacement certificate length.",
  channel_key_refresh: "The channel requires a refreshed Environment key certificate.",
  early_intent_too_large: "Early intent is too large.",
  invalid_early_intent: "Invalid early intent length.",
  invalid_identifier: "Invalid protocol identifier.",
  reply_too_large: "Noise reply payload is too large.",
  invalid_rekey: "Invalid Noise rekey record.",
  invalid_rekey_threshold: "Invalid rekey threshold.",
  rekey_limit_exceeded: "Noise peer exceeded its rekey limit.",
  counter_exhausted: "Noise message counter exhausted.",
  timeout: "Secure channel handshake timed out.",
  // Multiplexing and carrier.
  invalid_frame: "Invalid mux frame.",
  invalid_stream_id: "Invalid stream ID.",
  invalid_peer_stream_id: "Invalid or excessive peer stream IDs.",
  invalid_open: "Invalid stream OPEN frame.",
  unopened_stream: "Frame references an unopened stream.",
  invalid_credit: "Invalid stream credit.",
  credit_out_of_order: "Stream credit exceeds the window or is out of order.",
  invalid_data: "Invalid stream DATA.",
  invalid_message_lengths: "Invalid stream message lengths.",
  message_length_mismatch: "Stream message length mismatch.",
  invalid_close: "Invalid stream CLOSE.",
  invalid_reset: "Invalid stream RESET.",
  invalid_decompressed_size: "Invalid decompressed message size.",
  stream_limit_exceeded: "Session stream limit exceeded.",
  buffer_limit_exceeded: "Session message buffer limit exceeded.",
  control_queue_overflow: "Excessive stream control frames.",
  stream_cannot_send: "Stream cannot accept this message.",
  stream_reset: "Stream reset.",
  authentication_timeout: "Secure channel authentication timed out.",
  expected_auth_ack: "Expected secure channel authentication acknowledgement.",
  invalid_carrier_frame: "Invalid or excessive carrier frames.",
  carrier_closed: "Carrier closed.",
} as const;

export type ChannelErrorCode = keyof typeof MESSAGES;

/**
 * Every failure the channel detects itself. `code` is stable; the message is for people. The Rust
 * crate uses the same code for the same invalid input. Errors thrown by the caller's own carrier, signer, callbacks or
 * crypto provider pass through unchanged, except that a failed `open()` becomes `decrypt_failed`.
 */
export class ChannelError extends Error {
  readonly code: ChannelErrorCode;

  constructor(code: ChannelErrorCode, options?: { cause?: unknown; message?: string }) {
    super(
      options?.message ?? MESSAGES[code],
      options && "cause" in options ? { cause: options.cause } : undefined,
    );
    this.name = "ChannelError";
    this.code = code;
  }
}

/** The responder no longer holds the key the initiator chose, and sent its current certificate. */
export class ChannelKeyRefresh extends ChannelError {
  /** 1 to 1,024 bytes that the channel does not interpret. Verify them before trusting the key. */
  readonly certificate: Uint8Array<ArrayBuffer>;

  constructor(certificate: Uint8Array<ArrayBuffer>) {
    super("channel_key_refresh");
    this.name = "ChannelKeyRefresh";
    this.certificate = certificate;
  }
}
