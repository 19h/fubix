#![no_main]

use fubix_proto::compress;
use fubix_proto::crypto::{SymmetricKey, aead};
use fubix_proto::padding;
use fubix_proto::recovery;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = padding::unpad(data);
    let _ = compress::decompress(data);

    let key = SymmetricKey::new([0x42; 32]);
    let _ = aead::open(&key, b"fuzz-aad", data);

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = recovery::decode(text);
        let _ = recovery::Share::decode(text);
    }
});
