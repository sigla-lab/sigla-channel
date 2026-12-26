# Secure channel, wire version 2

This document and the files in [`vectors/`](vectors/) define the wire format.
The Rust crate and the TypeScript package implement it; where they disagree with
this document or the vectors, the implementation is wrong.

The key words MUST, MUST NOT, SHOULD and MAY are used as in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## 1. Overview

Two parties take part:

- The **responder** is the machine being reached. It holds a static P-256 ECDH
  key and a name, its **environment ID**.
- The **initiator** is a device. It already knows the responder's environment ID
  and static public key from a source it trusts, and it holds a P-256 ECDSA key
  that identifies the device.

They talk over a **carrier**: anything reliable, ordered and full-duplex that
keeps frame boundaries, such as a WebSocket through a relay. The carrier is not
trusted. A frame is 1 to 65,536 bytes.

The handshake is the NK pattern of
[Noise revision 34](https://noiseprotocol.org/noise.html), with the protocol name
`Noise_NK_P256_AESGCM_SHA256`. P-256 is not one of the DH functions the Noise
specification defines, so it is fixed here:

- A public key is a 65-byte uncompressed SEC1 point: `04`, X, Y.
- A DH output is the 32-byte big-endian X coordinate of the shared point.
- A receiver MUST reject a point that has another length, another first byte, or
  that is not on the curve.

AES-256-GCM nonces (4 zero bytes, then the counter as 8 big-endian bytes), the
16-byte tag and HKDF-SHA-256 with empty info are as Noise defines them.

All integers are unsigned and big-endian. `ascii8(s)` is the length of `s` as one
byte, followed by `s`, where `s` is a nonempty string of printable ASCII, 0x21 to
0x7e. Strings are compared byte for byte.

Two constants start with `Sigo secure channel`. They name the project this
protocol came from and are part of version 2.

## 2. Handshake

### Prologue

```text
"Sigo secure channel" || 00 || version (u16 = 0002) || ascii8(environment ID)
```

An environment ID has 1 to 255 bytes. Any printable ASCII is allowed and the
channel gives it no meaning, so an application can put its own name and the
responder's identity in it to bind both to the handshake.

The responder's static public key is the NK pre-message.

### Flight 1: `e, es`

The initiator's ephemeral point, then Noise `EncryptAndHash` of this payload:

```text
device public point (65) || device signature (64) || early intent
```

- The **early intent** is one zero byte when absent. Otherwise it is
  `ascii8(operation)`, with an operation name of 1 to 63 bytes, followed by 0 to
  1,024 bytes of payload.
- The **device signature** is ECDSA P-256 with SHA-256, encoded as `r || s`, 32
  bytes each. It covers:

  ```text
  "Sigo secure channel device proof" || 00 || h (32) || device public point || early intent
  ```

  `h` is the Noise handshake hash after `es` and before the payload is encrypted.
  It covers the prologue, the responder's static key and the initiator's
  ephemeral key.
- An initiator MUST send the signature in low-S form: `1 <= r < n` and
  `1 <= s <= (n - 1) / 2`. A responder SHOULD reject any other form. The Rust
  responder does; the TypeScript responder accepts both.

The payload is at most 2,048 bytes.

### Flight 2: `e, ee`

The responder's ephemeral point, then Noise `EncryptAndHash` of a reply of 0 to
2,048 bytes.

`Split()` then gives the initiator-to-responder key and the
responder-to-initiator key, in that order. Each direction counts from nonce 0.

### Acknowledgement

The initiator's first transport record MUST be the single byte 0x00. A responder
MUST treat any other first record as an error.

A responder MAY send as soon as it has sent flight 2.

### Replay

Flight 1 proves that the device made it, not that the device is there now: anyone
who saw it can send it again. The acknowledgement is what proves presence, since
it needs a key derived from the responder's fresh ephemeral key.

So before the acknowledgement a responder MUST only do work that is safe to
repeat. Early intents are for bounded reads and subscriptions.

### Timeouts

Each side gives up on the handshake, and on the acknowledgement, after 10 seconds.

## 3. Choosing the responder key

This part is optional. Both sides must agree to use it, because it changes the
first frame. It lets a responder rotate its static key while initiators still
hold the old one.

- The initiator puts byte 0x02 and the 65-byte static public key it chose in front
  of flight 1. This prefix is a hint outside Noise; the key itself is bound to the
  handshake as the pre-message.
- If the responder still holds that key, the handshake continues as above, and
  flight 2 has no prefix.
- If not, it answers with byte 0x02 and a **replacement certificate** instead of
  flight 2, and the attempt ends.

The certificate is **1 to 1,024 opaque bytes**. The channel does not parse it or
check it, and it is not encrypted or authenticated. An application MUST verify it
against an identity it already trusts, including its validity period and the
environment ID, before it connects again with the new key. It SHOULD try again
only once, on a new carrier.

## 4. Transport records

Every record is one carrier frame: a Noise transport message with empty associated
data and an implicit counter. The first plaintext byte is the type.

| Type | Meaning |
|---|---|
| 0x00 | Acknowledgement, once, from the initiator |
| 0x01 | Rekey |
| 0x10 to 0x14 | Stream frames, section 5 |

**Rekey.** The record is the single byte 0x01, encrypted under the old key. Right
after it, both sides apply Noise `Rekey()` to that direction: encrypt 32 zero bytes
under nonce 2^64-1 and keep the first 32 bytes. The counter goes on and is not
reset.

- A sender MUST rekey after at most 4,096 records that are not rekey records, and
  before the next record once a used key is an hour old.
- A receiver MUST reject a rekey record that has other bytes, a rekey record when
  no other record arrived under the current key, and more than 4,096 records
  under one key.
- Counters MUST stay below 2^53.

Any error in this section or the next ends the channel.

## 5. Streams

A stream frame is a type byte, a nonzero stream ID (u32), and a body. The
initiator opens odd IDs and the responder even ones, each in increasing order.

| Type | Name | Body |
|---|---|---|
| 0x10 | OPEN | priority (u8), flags (u8), 0 to 1,024 bytes of metadata |
| 0x11 | DATA | flags (u8), then a chunk; see below |
| 0x12 | CREDIT | complete (u8, 0 or 1), amount (u32) |
| 0x13 | CLOSE | empty |
| 0x14 | RESET | empty |

**OPEN.** Priorities are 0 control, 1 interactive terminal, 2 metadata, 3
background terminal, 4 bulk. Flag bit 0 allows compression and MUST NOT be set for
either terminal priority. Other bits MUST be zero.

**DATA.** Streams carry whole messages, split into chunks. Flag bit 0 marks the
first chunk, bit 1 the last, bit 2 a compressed message.

- After its flags, the first chunk carries the message's original length and its
  encoded length, both u32. The encoded length does not count chunk headers.
- Bit 2 is set only on the first chunk, and only on a stream opened with the
  compression flag.
- A chunk other than the first MUST NOT be empty.
- Messages on one stream do not overlap.

**CREDIT.** Each direction of a stream starts with 262,144 bytes of credit. A DATA
frame uses as much as its body is long, flags and lengths included. When 131,072
or less is left in the middle of a message, the receiver grants the credit back
with `complete` 0. When the application takes the finished message, the receiver
grants the rest with `complete` 1, and only then may the sender start the next
message. An amount of zero, or one that exceeds the initial credit, is an error.

**CLOSE** ends the sender's half after the data it queued. The other half stays
open. **RESET** aborts both halves. Frames that arrive for a stream after it was
reset are ignored.

**Compression** is raw DEFLATE, one independent stream per message. A sender
compresses only messages of at least 1,024 bytes, and only when the result is
smaller. The receiver MUST check the original length against its limits before it
inflates, and MUST reject a message that inflates to any other length. The
compressed bytes depend on the implementation; vectors compare the inflated
message.

**Limits.** A message is at most 64 MiB. A session has at most 128 streams open and
at most 128 MiB reserved for messages in both directions together. A receiver MAY
set a lower message limit; a message over that limit resets its stream and leaves
the session alone.

An implementation MAY also close a session whose unread carrier frames pile up. The
TypeScript one does at 256 frames or 1 MiB.

**Scheduling** is not visible to the peer. The implementations send one frame at a
time, of at most 16 KiB of stream frame, always from the most urgent stream that is
ready, and take turns within a priority.

## 6. Responder guarantees

Applications build device pairing on these. They are part of the interface of both
implementations, and each has a test in both languages
(`responder_guarantees.rs`, `responder-guarantees.test.ts`). Changing one is a
breaking change even when the wire format stays the same.

1. **Admission has three answers and is asked on every handshake**, after the
   device signature was verified. *Trusted* and *untrusted* complete the
   handshake. *Reject* fails it. The callback can answer from current state.
2. **An untrusted device never reaches an early-data handler.** Its early intent
   is still passed to the reply callback, together with the admission.
3. **The session names the device key whose signature was verified**, and the
   admission it was given.
4. **No stream from the peer reaches the application before the
   acknowledgement.** A replayed flight 1 therefore opens nothing.
5. **The limit on incoming messages can be set per session and per stream**, and
   is checked before a buffer is allocated.
6. **A replacement certificate is opaque**, 1 to 1,024 bytes.
7. **An environment ID is any printable ASCII of 1 to 255 bytes.**

A responder that pairs new devices can thus admit an unknown device as untrusted,
give it a small message limit, and wait for the acknowledgement before it reads a
pairing request from the stream.

## 7. Plaintext sessions

Both implementations can also run section 5 without encryption, over a carrier that
already authenticates its peer, such as a Unix socket with the right permissions.
There is no handshake, acknowledgement or rekey. This mode MUST NOT be used over a
relay.

## 8. Vectors

| File | Contents |
|---|---|
| `handshake.json` | Four handshakes with the transport records that follow, and 15 inputs that must fail, each with its error code |
| `mux.json` | Five scripted sessions with the frames each side sends, and 24 frame sequences that must end the session, each with its error code |
| `device-signature.json` | DER conversion, low-S normalization and strict verification |

Byte strings are lowercase hex. The private keys are the scalars 1 to 4: they are
public, and exist only so that the vectors can be reproduced. Both
implementations report the error code a vector names. How they report a closed
carrier or a local timeout is their own business.

Some vectors contain route names of the project the protocol came from. They are
sample data without meaning here.

A change to the vectors is a change to the wire format. Existing entries MUST NOT
change within a wire version; new entries may be added.
