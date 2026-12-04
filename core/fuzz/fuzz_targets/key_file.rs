//! A file found on a USB stick with the key-file extension.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(kf) = lockdown_core::decode_key_file(data) {
        assert_eq!(&lockdown_core::encode_key_file(&kf)[..], data, "a key file must read back as itself");
    }
});
