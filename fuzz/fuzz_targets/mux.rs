//! A hostile peer after the handshake: any sequence of stream frames, against a session whose
//! application reads and answers every stream.
//!
//! Input: frames, each after its length as a u16. A length over 32 KiB is taken modulo that.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use sigla_channel::{MuxSession, SessionOptions, SessionRole, memory_carrier_pair};

/// Low enough that no input makes the fuzzer itself run out of memory.
const MESSAGE_LIMIT: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut peer, carrier) = memory_carrier_pair(65_536);
        let options = SessionOptions {
            max_incoming_message_bytes: Some(Arc::new(|_| MESSAGE_LIMIT)),
            ..SessionOptions::default()
        };
        let session = MuxSession::open_local(carrier, SessionRole::Responder, options);
        let serving = session.clone();
        let application = tokio::spawn(async move {
            while let Some(stream) = serving.accept_stream().await {
                tokio::spawn(async move {
                    while let Ok(Some(message)) = stream.recv().await {
                        assert!(message.len() <= MESSAGE_LIMIT);
                        if stream.send(message).await.is_err() {
                            break;
                        }
                    }
                    stream.close();
                });
            }
        });

        let mut rest = data;
        while let Some((len, tail)) = rest.split_first_chunk::<2>() {
            let len = usize::from(u16::from_be_bytes(*len) & 0x7fff).min(tail.len());
            let (frame, tail) = tail.split_at(len);
            rest = tail;
            if peer.sender.send(frame.to_vec()).await.is_err() {
                break;
            }
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        session.close("done");
        application.await.unwrap();
        assert_eq!(session.active_stream_count(), 0);
        assert_eq!(session.buffered_bytes(), 0);
    });
});
