//! How long unlocking takes with each preset on this machine: `cargo run --release --example kdf_time`
use lockdown_core::{crypto::derive_root, KdfParams};
fn main() {
    for (name, p) in [("desktop", KdfParams::DESKTOP), ("mobile", KdfParams::MOBILE)] {
        for _ in 0..3 {
            let t = std::time::Instant::now();
            derive_root(b"benchmark password", &[7u8; 32], &p).unwrap();
            println!("{name:8} {:>5} MiB t={} p={}: {:.2} s", p.m_kib / 1024, p.t, p.p, t.elapsed().as_secs_f64());
        }
    }
}
