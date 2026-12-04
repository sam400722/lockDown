//! Paranoid (format version 2), see PARANOID.md. This file is the key derivation (sections 3 and 4):
//!
//! ```text
//! A   = Argon2id(password, salt_a)            B   = scrypt(password, salt_b)          (side by side, 64 B each)
//! R_a = HKDF-SHA512-Extract(salt = F, A)      R_b = HKDF-SHA3-512-Extract(salt = F, B)  F = the key file
//! K(label) = HKDF-SHA512-Expand(R_a, label) XOR HKDF-SHA3-512-Expand(R_b, label)
//! ```
//!
//! XOR of two pseudorandom functions under independent keys is pseudorandom if either one is, so every key
//! survives a break of SHA-2 or of SHA-3. The layers that use these keys come in the next step.

use hkdf::{Hkdf, SimpleHkdf};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use sha3::{Digest as _, Sha3_256, Sha3_512};
use zeroize::Zeroizing;

use crate::crypto::{random_bytes, Key, KdfParams};
use crate::Error;

/// Every label starts with this, so Paranoid keys can never collide with v1's.
const PREFIX: &str = "lockDown paranoid v2 ";

/// Size of the key file's secret.
pub const KEY_FILE_LEN: usize = 32;

/// The key file's contents, wiped from memory when dropped.
pub type KeyFile = Zeroizing<[u8; KEY_FILE_LEN]>;

/// A new key file: 32 bytes from the operating system's secure random generator.
pub fn new_key_file() -> KeyFile {
    let mut f = Zeroizing::new([0u8; KEY_FILE_LEN]);
    random_bytes(f.as_mut());
    f
}

/// The key file on disk: a marker line, then the 32 secret bytes (50 bytes in all). The marker only lets the app
/// say "that's not a lockDown key file" instead of "wrong key"; it isn't secret.
pub const KEY_FILE_MAGIC: &[u8; 18] = b"lockDown key file\n";

pub fn encode_key_file(f: &[u8; KEY_FILE_LEN]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(KEY_FILE_MAGIC.len() + KEY_FILE_LEN));
    out.extend_from_slice(KEY_FILE_MAGIC);
    out.extend_from_slice(f);
    out
}

pub fn decode_key_file(bytes: &[u8]) -> Result<KeyFile, Error> {
    match bytes.strip_prefix(&KEY_FILE_MAGIC[..]) {
        Some(rest) if rest.len() == KEY_FILE_LEN => Ok(Zeroizing::new(rest.try_into().unwrap())),
        _ => Err(Error::Format("that isn't a lockDown key file")),
    }
}

/// What the desktop app remembers to recognise the key file on a USB stick (PARANOID.md 7.2). One-way, and the key
/// file is 256 random bits, so it can't be reversed or matched by guessing.
pub fn key_file_fingerprint(f: &[u8; KEY_FILE_LEN]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"lockDown key file id");
    h.update(f);
    h.finalize().into()
}

// ---------------------------------------------------------------------------------------------- scrypt settings

/// scrypt settings, stored (authenticated) in the header like Argon2's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScryptParams {
    /// N = 2^log_n.
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
}

impl ScryptParams {
    /// Desktop: N = 2^19, r = 8: 512 MiB, about 1.0 s on the RTX 5080 PC (measured 2026-11-30: 2^17 took 0.25 s,
    /// 2^18 0.51 s). With Argon2id's 1.24 s, unlocking stays under the 3 s budget.
    pub const DESKTOP: ScryptParams = ScryptParams { log_n: 19, r: 8, p: 1 };
    /// Phones: N = 2^17, r = 8: 128 MiB.
    pub const MOBILE: ScryptParams = ScryptParams { log_n: 17, r: 8, p: 1 };
    /// Tiny settings for unit tests only.
    pub const TEST: ScryptParams = ScryptParams { log_n: 10, r: 8, p: 1 };

    /// Bytes of memory scrypt will use.
    pub fn memory(&self) -> u64 {
        128 * self.r as u64 * (1u64 << self.log_n.min(40))
    }

    /// Refuses settings no honest file would carry: below a floor, or more work than twice the desktop setting
    /// (memory times passes at most 1 GiB). A crafted vault or export could otherwise make one unlock attempt run
    /// for minutes or exhaust a phone's memory (found by fuzzing: N = 2^20 with p = 4 used to be accepted).
    pub fn check(&self) -> Result<(), Error> {
        let ok = (10..=24).contains(&self.log_n)
            && (1..=32).contains(&self.r)
            && (1..=2).contains(&self.p)
            && self.memory().saturating_mul(self.p as u64) <= 1 << 30;
        if ok { Ok(()) } else { Err(Error::Format("unreasonable key-derivation settings")) }
    }
}

// ---------------------------------------------------------------------------------------------- the two roots

/// The two independent roots every Paranoid key comes from. Wiped from memory when dropped.
pub struct Roots {
    a: Zeroizing<[u8; 64]>,
    b: Zeroizing<[u8; 64]>,
}

/// What the password half of the key derivation needs, as stored in the header.
#[derive(Clone, Copy, Debug)]
pub struct KdfSettings<'a> {
    pub argon2: &'a KdfParams,
    pub salt_a: &'a [u8; 32],
    pub scrypt: &'a ScryptParams,
    pub salt_b: &'a [u8; 32],
}

impl Roots {
    /// From the master password and the key file (PARANOID.md 4.1). Slow on purpose: Argon2id then scrypt, one
    /// after the other so their memory doesn't add up.
    pub fn from_password(password: &[u8], key_file: &[u8; KEY_FILE_LEN], s: KdfSettings) -> Result<Roots, Error> {
        s.argon2.check()?;
        s.scrypt.check()?;
        let mut a = Zeroizing::new([0u8; 64]);
        let params = argon2::Params::new(s.argon2.m_kib, s.argon2.t, s.argon2.p, Some(64))
            .map_err(|_| Error::Format("bad Argon2 settings"))?;
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(password, s.salt_a, a.as_mut())
            .map_err(|_| Error::Format("Argon2 failed"))?;

        let mut b = Zeroizing::new([0u8; 64]);
        let params = scrypt::Params::new(s.scrypt.log_n, s.scrypt.r, s.scrypt.p).map_err(|_| Error::Format("bad scrypt settings"))?;
        scrypt::scrypt(password, s.salt_b, &params, b.as_mut()).map_err(|_| Error::Format("scrypt failed"))?;

        Ok(Roots::extract(key_file, a.as_ref(), b.as_ref()))
    }

    /// From a random vault key (PARANOID.md 4.3): its two halves are the two independent inputs, so here the
    /// combiner's keys are truly independent.
    pub fn from_vault_key(vault_key: &[u8; 64]) -> Roots {
        let (lo, hi) = vault_key.split_at(32);
        Roots::extract(b"lockDown paranoid v2 vault key salt", lo, hi)
    }

    /// Both roots as 128 bytes, so an unlocked vault can keep them protected in memory (memory.rs).
    pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; 128]> {
        let mut out = Zeroizing::new([0u8; 128]);
        out[..64].copy_from_slice(self.a.as_ref());
        out[64..].copy_from_slice(self.b.as_ref());
        out
    }

    /// The reverse of [`Roots::to_bytes`].
    pub(crate) fn from_bytes(bytes: &[u8; 128]) -> Roots {
        let mut a = Zeroizing::new([0u8; 64]);
        let mut b = Zeroizing::new([0u8; 64]);
        a.copy_from_slice(&bytes[..64]);
        b.copy_from_slice(&bytes[64..]);
        Roots { a, b }
    }

    fn extract(salt: &[u8], a_ikm: &[u8], b_ikm: &[u8]) -> Roots {
        let (prk_a, _) = Hkdf::<Sha512>::extract(Some(salt), a_ikm);
        let (prk_b, _) = SimpleHkdf::<Sha3_512>::extract(Some(salt), b_ikm);
        let mut a = Zeroizing::new([0u8; 64]);
        let mut b = Zeroizing::new([0u8; 64]);
        a.copy_from_slice(&prk_a);
        b.copy_from_slice(&prk_b);
        Roots { a, b }
    }

    /// The key for one purpose (PARANOID.md 4.2). Each label must be one of [`LABELS`].
    pub fn key(&self, label: &str) -> Key {
        debug_assert!(LABELS.contains(&label), "unregistered Paranoid key label {label:?}");
        let info = [PREFIX.as_bytes(), label.as_bytes()].concat();
        let mut x = Zeroizing::new([0u8; 32]);
        let mut y = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha512>::from_prk(self.a.as_ref()).expect("64-byte PRK").expand(&info, x.as_mut()).expect("32 bytes");
        SimpleHkdf::<Sha3_512>::from_prk(self.b.as_ref()).expect("64-byte PRK").expand(&info, y.as_mut()).expect("32 bytes");
        for (o, k) in x.iter_mut().zip(y.iter()) {
            *o ^= k;
        }
        x
    }
}

/// Every key label Paranoid uses. A test checks they're unique; [`Roots::key`] refuses others in debug builds.
pub const LABELS: &[&str] = &[
    "layer 1 aes-256-gcm-siv",
    "layer 2 xchacha20-poly1305",
    "layer 3 serpent-256-ctr",
    "layer 4 threefish-1024-ctr a",
    "layer 4 threefish-1024-ctr b",
    "layer 4 threefish-1024-ctr c",
    "layer 4 threefish-1024-ctr d",
    "mac hmac-sha3-512",
    "commit hmac-sha512",
];

#[cfg(test)]
mod tests {
    use super::*;

    const S_A: [u8; 32] = [1; 32];
    const S_B: [u8; 32] = [2; 32];

    fn roots(pw: &[u8], f: &[u8; 32]) -> Roots {
        let s = KdfSettings { argon2: &KdfParams::TEST, salt_a: &S_A, scrypt: &ScryptParams::TEST, salt_b: &S_B };
        Roots::from_password(pw, f, s).unwrap()
    }

    #[test]
    fn same_inputs_same_keys() {
        let f = [9u8; 32];
        assert_eq!(*roots(b"pw", &f).key(LABELS[0]), *roots(b"pw", &f).key(LABELS[0]));
    }

    #[test]
    fn password_and_key_file_both_matter() {
        let f = [9u8; 32];
        let mut g = f;
        g[31] ^= 1; // one bit of the key file
        let k = roots(b"pw", &f).key(LABELS[0]);
        assert_ne!(*k, *roots(b"pW", &f).key(LABELS[0]), "password ignored");
        assert_ne!(*k, *roots(b"pw", &g).key(LABELS[0]), "key file ignored");
    }

    #[test]
    fn every_label_gives_an_unrelated_key_and_labels_are_unique() {
        let r = roots(b"pw", &[9u8; 32]);
        let keys: Vec<[u8; 32]> = LABELS.iter().map(|l| *r.key(l)).collect();
        for i in 0..keys.len() {
            for j in i + 1..keys.len() {
                assert_ne!(LABELS[i], LABELS[j], "label used twice");
                assert_ne!(keys[i], keys[j], "two labels gave the same key");
            }
        }
    }

    #[test]
    fn both_hash_families_contribute() {
        // Rebuild K(label) by hand from each half: the result must be their XOR, and differ from either alone.
        let r = roots(b"pw", &[9u8; 32]);
        let info = [PREFIX.as_bytes(), LABELS[0].as_bytes()].concat();
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        Hkdf::<Sha512>::from_prk(r.a.as_ref()).unwrap().expand(&info, &mut x).unwrap();
        SimpleHkdf::<Sha3_512>::from_prk(r.b.as_ref()).unwrap().expand(&info, &mut y).unwrap();
        let k = r.key(LABELS[0]);
        let xor: Vec<u8> = x.iter().zip(&y).map(|(a, b)| a ^ b).collect();
        assert_eq!(&k[..], &xor[..]);
        assert_ne!(*k, x);
        assert_ne!(*k, y);
    }

    #[test]
    fn vault_key_halves_both_matter() {
        let vk = [5u8; 64];
        let k = Roots::from_vault_key(&vk).key(LABELS[2]);
        for i in [0usize, 63] {
            let mut v = vk;
            v[i] ^= 1;
            assert_ne!(*k, *Roots::from_vault_key(&v).key(LABELS[2]), "byte {i} of the vault key ignored");
        }
    }

    #[test]
    fn unreasonable_scrypt_settings_are_refused() {
        for p in [
            ScryptParams { log_n: 9, r: 8, p: 1 },  // below the floor
            ScryptParams { log_n: 30, r: 8, p: 1 }, // a memory bomb
            ScryptParams { log_n: 20, r: 0, p: 1 },
            ScryptParams { log_n: 22, r: 32, p: 1 }, // 16 GiB
            ScryptParams { log_n: 20, r: 8, p: 4 },  // found by fuzzing: 1 GiB four times over
            ScryptParams { log_n: 21, r: 8, p: 1 },  // 2 GiB
            ScryptParams { log_n: 19, r: 8, p: 16 }, // the old ceiling's 16 passes
        ] {
            assert!(p.check().is_err(), "{p:?} accepted");
        }
        for p in [ScryptParams::DESKTOP, ScryptParams::MOBILE, ScryptParams::TEST] {
            p.check().unwrap();
        }
    }

    #[test]
    fn key_file_encodes_and_decodes_and_rejects_other_files() {
        let f = new_key_file();
        let bytes = encode_key_file(&f);
        assert_eq!(bytes.len(), 50);
        assert_eq!(*decode_key_file(&bytes).unwrap(), *f);
        assert!(decode_key_file(&bytes[..49]).is_err());
        assert!(decode_key_file(&[&bytes[..], b"x"].concat()).is_err());
        assert!(decode_key_file(&f[..]).is_err(), "bare bytes without the marker");
        assert!(decode_key_file(b"hello").is_err());
    }

    #[test]
    fn key_file_fingerprint_is_stable_and_specific() {
        let f = [3u8; 32];
        let mut g = f;
        g[0] ^= 1;
        assert_eq!(key_file_fingerprint(&f), key_file_fingerprint(&f));
        assert_ne!(key_file_fingerprint(&f), key_file_fingerprint(&g));
        assert_ne!(&key_file_fingerprint(&f)[..], &f[..]);
        assert_ne!(*new_key_file(), *new_key_file());
    }
}
