//! How long Paranoid's key derivation (Argon2id + scrypt + the key file) takes: `cargo run --release --example paranoid_time`
use lockdown_core::crypto::KdfParams;
use lockdown_core::paranoid::{new_key_file, KdfSettings, Roots, ScryptParams};
fn main() {
    let f = new_key_file();
    for (name, argon2, scrypt) in [("desktop", KdfParams::DESKTOP, ScryptParams::DESKTOP), ("mobile", KdfParams::MOBILE, ScryptParams::MOBILE)] {
        let s = KdfSettings { argon2: &argon2, salt_a: &[1; 32], scrypt: &scrypt, salt_b: &[2; 32] };
        let times: Vec<f64> = (0..3)
            .map(|_| {
                let t = std::time::Instant::now();
                Roots::from_password(b"benchmark password", &f, s).unwrap();
                t.elapsed().as_secs_f64()
            })
            .collect();
        println!("{name:8} Argon2id {} MiB + scrypt {} MiB: {:.2} / {:.2} / {:.2} s",
            argon2.m_kib / 1024, scrypt.memory() >> 20, times[0], times[1], times[2]);
    }
}
