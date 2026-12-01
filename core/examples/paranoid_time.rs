//! How long Paranoid's key derivation (Argon2id + scrypt + the key file) takes: `cargo run --release --example paranoid_time`
use lockdown_core::crypto::KdfParams;
use lockdown_core::paranoid::{new_key_file, KdfSettings, Roots, ScryptParams};
fn main() {
    // The four layers on vault-sized bodies (padded to 4 KiB, 64 KiB, 1 MiB).
    let r = Roots::from_vault_key(&[5u8; 64]);
    for size in [4usize << 10, 64 << 10, 1 << 20] {
        let data = vec![0x41u8; size];
        let t = std::time::Instant::now();
        let n = 20;
        for _ in 0..n {
            let s = lockdown_core::cascade::seal(&r, b"header", &data);
            lockdown_core::cascade::open(&r, b"header", &s, lockdown_core::Format::V3).unwrap();
        }
        println!("seal + open {:>5} KiB: {:.2} ms", size >> 10, t.elapsed().as_secs_f64() * 1000.0 / n as f64);
    }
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
