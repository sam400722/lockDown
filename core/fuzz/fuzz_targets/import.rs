//! An export file being imported into an open vault.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lockdown_core::{Kdf, Vault};

fuzz_target!(|data: &[u8]| {
    let mut v = Vault::create(b"fuzz password", &[7u8; 32], Kdf::TEST).expect("test vault");
    let _ = v.import(data, b"fuzz password");
});
