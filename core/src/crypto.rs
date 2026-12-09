//! The cryptographic building blocks. Nothing here is invented: every primitive is a published, reviewed
//! algorithm from the RustCrypto project. What lockDown adds is the *chaining*:
//!
//! * password -> Argon2id (memory-hard, so every guess costs an attacker real RAM) -> 32-byte root key
//! * keys are split with HKDF-SHA512 so that no two layers ever share a key
//! * data is sealed twice, by two ciphers of unrelated design:
//!   XChaCha20-Poly1305 (an ARX stream cipher) inside AES-256-GCM-SIV (an SPN block cipher).
//!   Breaking the vault needs a break of *both*.
//! * a key commitment tag makes each ciphertext open under exactly one key.
//!
//! All of these are symmetric, which is why the vault is quantum-resistant: Shor's algorithm (the quantum attack on
//! RSA and elliptic curves) does not apply, and Grover's algorithm only halves the 256-bit keys to 128 bits.

use aes_gcm_siv::Aes256GcmSiv;
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;

/// A 256-bit secret key, wiped from memory when dropped.
pub type Key = Zeroizing<[u8; 32]>;

const COMMIT_LEN: usize = 32;
const SIV_NONCE: usize = 12;
const X_NONCE: usize = 24;
/// Bytes a sealed message adds to its plaintext: commitment, two nonces and two 16-byte tags.
pub const SEAL_OVERHEAD: usize = COMMIT_LEN + SIV_NONCE + X_NONCE + 16 + 16;

/// Fills a buffer from the operating system's secure random generator.
pub fn random_bytes(buf: &mut [u8]) {
    getrandom::fill(buf).expect("the OS random generator failed");
}

pub fn random_key() -> Key {
    let mut k = Zeroizing::new([0u8; 32]);
    random_bytes(k.as_mut());
    k
}

/// Derives an independent subkey for one purpose. Different labels give unrelated keys.
pub fn subkey(key: &[u8; 32], label: &[u8]) -> Key {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha512>::new(Some(b"lockDown v1"), key)
        .expand(label, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA512 length");
    out
}

// ---------------------------------------------------------------------------------------------- password -> key

/// Argon2id settings, stored (unencrypted but authenticated) in every vault file so any device can open it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes over that memory.
    pub t: u32,
    /// Lanes (threads).
    pub p: u32,
}

impl KdfParams {
    /// Desktop default: 1 GiB, 3 passes, 4 lanes. About 50x OWASP's minimum.
    pub const DESKTOP: KdfParams = KdfParams { m_kib: 1024 * 1024, t: 3, p: 4 };
    /// Phone default: 256 MiB, 4 passes, 2 lanes; still far beyond OWASP's minimum and safe for phone RAM.
    pub const MOBILE: KdfParams = KdfParams { m_kib: 256 * 1024, t: 4, p: 2 };
    /// Tiny settings for unit tests only.
    pub const TEST: KdfParams = KdfParams { m_kib: 8 * 1024, t: 1, p: 1 };

    /// Refuses settings no honest lockDown file would carry, so a crafted file can't make a device allocate
    /// unbounded memory or work for minutes, nor be weakened below a floor. The ceiling is memory up to 2 GiB and
    /// memory times passes up to 8 GiB: room above the desktop setting (1 GiB, 3 passes), no more.
    pub fn check(&self) -> Result<(), Error> {
        let ok = (8 * 1024..=2 * 1024 * 1024).contains(&self.m_kib)
            && (1..=8).contains(&self.t)
            && (1..=16).contains(&self.p)
            && (self.m_kib as u64) * (self.t as u64) <= 8 * 1024 * 1024;
        if ok { Ok(()) } else { Err(Error::Format("unreasonable key-derivation settings")) }
    }
}

/// Turns the master password into a 32-byte root key. Deliberately slow and memory-hungry.
pub fn derive_root(password: &[u8], salt: &[u8; 32], p: &KdfParams) -> Result<Key, Error> {
    p.check()?;
    let params = argon2::Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| Error::Format("bad Argon2 settings"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| Error::Format("Argon2 failed"))?;
    Ok(out)
}

// ---------------------------------------------------------------------------------------------- the double seal

/// Encrypts and authenticates `plaintext` (and authenticates `aad`, which stays readable) under `key`, with
/// two independent ciphers. Fresh random nonces every call, so sealing the same data twice looks different.
///
/// Layout: commitment (32) | AES-GCM-SIV nonce (12) | AES-GCM-SIV( XChaCha nonce (24) | XChaCha20-Poly1305(plaintext) )
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    use aes_gcm_siv::aead::{Aead as _, KeyInit as _, Payload};
    let k_inner = subkey(key, b"layer 1: xchacha20-poly1305");
    let k_outer = subkey(key, b"layer 2: aes-256-gcm-siv");
    let commit = subkey(key, b"key commitment");

    let mut xn = [0u8; X_NONCE];
    random_bytes(&mut xn);
    let inner = XChaCha20Poly1305::new_from_slice(k_inner.as_ref()).expect("32-byte key");
    let c1 = chacha20poly1305::aead::Aead::encrypt(
        &inner,
        &xn.into(),
        chacha20poly1305::aead::Payload { msg: plaintext, aad },
    )
    .expect("XChaCha20-Poly1305 encryption");

    let mut layer1 = Zeroizing::new(Vec::with_capacity(X_NONCE + c1.len()));
    layer1.extend_from_slice(&xn);
    layer1.extend_from_slice(&c1);

    let mut sn = [0u8; SIV_NONCE];
    random_bytes(&mut sn);
    let outer = Aes256GcmSiv::new_from_slice(k_outer.as_ref()).expect("32-byte key");
    let c2 = outer.encrypt(&sn.into(), Payload { msg: &layer1, aad }).expect("AES-GCM-SIV encryption");

    let mut out = Vec::with_capacity(COMMIT_LEN + SIV_NONCE + c2.len());
    out.extend_from_slice(commit.as_ref());
    out.extend_from_slice(&sn);
    out.extend_from_slice(&c2);
    out
}

/// Reverses [`seal`]. A wrong key is reported as [`Error::WrongKey`]; any other change to the bytes or the
/// `aad` is [`Error::Tampered`]. Nothing is returned unless both layers verify.
pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    use aes_gcm_siv::aead::{Aead as _, KeyInit as _, Payload};
    if sealed.len() < SEAL_OVERHEAD {
        return Err(Error::Tampered);
    }
    let commit = subkey(key, b"key commitment");
    if !bool::from(commit.as_ref().ct_eq(&sealed[..COMMIT_LEN])) {
        return Err(Error::WrongKey);
    }
    let k_inner = subkey(key, b"layer 1: xchacha20-poly1305");
    let k_outer = subkey(key, b"layer 2: aes-256-gcm-siv");

    let sn: [u8; SIV_NONCE] = sealed[COMMIT_LEN..COMMIT_LEN + SIV_NONCE].try_into().unwrap();
    let outer = Aes256GcmSiv::new_from_slice(k_outer.as_ref()).expect("32-byte key");
    let layer1 = Zeroizing::new(
        outer
            .decrypt(&sn.into(), Payload { msg: &sealed[COMMIT_LEN + SIV_NONCE..], aad })
            .map_err(|_| Error::Tampered)?,
    );
    if layer1.len() < X_NONCE + 16 {
        return Err(Error::Tampered);
    }
    let xn: [u8; X_NONCE] = layer1[..X_NONCE].try_into().unwrap();
    let inner = XChaCha20Poly1305::new_from_slice(k_inner.as_ref()).expect("32-byte key");
    let pt = chacha20poly1305::aead::Aead::decrypt(
        &inner,
        &xn.into(),
        chacha20poly1305::aead::Payload { msg: &layer1[X_NONCE..], aad },
    )
    .map_err(|_| Error::Tampered)?;
    Ok(Zeroizing::new(pt))
}
