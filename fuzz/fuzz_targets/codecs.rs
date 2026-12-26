//! Every stateless decoder: no input may panic, and what decodes must encode back.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sigla_channel::compression::decompress_message;
use sigla_channel::crypto::split_p256_point;
use sigla_channel::mux_frames::{decode_open, encode_open};
use sigla_channel::{
    der_to_device_signature, device_signature_to_der, is_low_s_device_signature,
    normalize_device_signature,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(signature) = der_to_device_signature(data) {
        assert!(is_low_s_device_signature(&signature));
        let der = device_signature_to_der(&signature).unwrap();
        assert_eq!(der_to_device_signature(&der), Ok(signature));
    }
    if let Ok(signature) = normalize_device_signature(data) {
        assert!(is_low_s_device_signature(&signature));
        assert_eq!(normalize_device_signature(&signature), Ok(signature));
    }
    if let Ok(options) = decode_open(data) {
        assert_eq!(encode_open(&options, 65_536).unwrap(), data);
    }
    let _ = split_p256_point(data);
    if let Some((len, wire)) = data.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len));
        if let Ok(message) = decompress_message(wire, len) {
            assert_eq!(message.len(), len);
        }
    }
});
