//! A vault file from anywhere (a planted or damaged file): every format version, the header, the KDF settings it
//! asks for, the wrapped key and the sealed body. Must fail cleanly, never panic or run away.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lockdown_core::{file_version, Kdf, Vault};

fuzz_target!(|data: &[u8]| {
    let _ = file_version(data);
    let _ = Vault::open(data, b"fuzz password", &[7u8; 32], Kdf::TEST);
});
