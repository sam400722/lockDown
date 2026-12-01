//! How long scrypt takes at candidate settings on this machine: `cargo run --release --example scrypt_time`
fn main() {
    for (log_n, r) in [(15u8, 8u32), (16, 8), (17, 8), (18, 8)] {
        let params = scrypt::Params::new(log_n, r, 1).unwrap();
        let mib = (128u64 * r as u64) << log_n >> 20;
        let mut times = Vec::new();
        for _ in 0..3 {
            let mut out = [0u8; 64];
            let t = std::time::Instant::now();
            scrypt::scrypt(b"benchmark password", &[7u8; 32], &params, &mut out).unwrap();
            times.push(t.elapsed().as_secs_f64());
        }
        println!("scrypt N=2^{log_n} r={r} ({mib} MiB): {:.2} / {:.2} / {:.2} s", times[0], times[1], times[2]);
    }
}
