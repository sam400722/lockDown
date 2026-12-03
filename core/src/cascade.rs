//! Paranoid's seal (PARANOID.md section 6): four encryption layers of unrelated design, each under its own key,
//! then a key commitment and an HMAC-SHA3-512 over everything.
//!
//! ```text
//! sealed = commit (32) | n1 (12) | n2 (24) | iv3 (16) | tweak4 (16) | layer-4 ciphertext | mac (64)
//!
//! layer 1  AES-256-GCM-SIV        from AWS-LC (C, a different team: the layer that touches the plaintext)
//! layer 2  XChaCha20-Poly1305     RustCrypto
//! layer 3  Serpent-256 in CTR mode    RustCrypto
//! layer 4  Threefish-1024 in CTR mode, the random nonce as its tweak    RustCrypto
//! ```
//!
//! Opening checks the commitment (wrong password or key file), then the MAC (changed or damaged) before
//! decrypting anything, then peels the layers; the tags of layers 1 and 2 are checked too.
//!
//! **Format 3 (current):** layers 1 and 2 authenticate the caller's `aad` *and the seal's own head* (commitment
//! and all four nonces). Then every layer's decryption is deterministic and one-to-one on what it accepts, so a
//! forged seal is a forgery against each AEAD layer and against the MAC: integrity holds if any one of the three
//! holds (PARANOID.md 8.2). **Format 2** (v0.2.0) authenticated only `aad` in layers 1 and 2; it is read, never
//! written, so files from v0.2.0 open and are re-saved as format 3.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM_SIV};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ctr::cipher::{InnerIvInit as _, StreamCipher as _};
use hmac::{Hmac, Mac as _, SimpleHmac};
use serpent::Serpent;
use sha2::Sha512;
use sha3::Sha3_512;
use subtle::ConstantTimeEq;
use threefish::Threefish1024;
use zeroize::Zeroizing;

use crate::crypto::{random_bytes, Key};
use crate::paranoid::Roots;
use crate::Error;

const COMMIT: usize = 32;
const N1: usize = 12;
const N2: usize = 24;
const IV3: usize = 16;
const T4: usize = 16;
const TAG: usize = 16;
const MAC: usize = 64;
/// Everything before the layer-4 ciphertext.
const HEAD: usize = COMMIT + N1 + N2 + IV3 + T4;
/// Bytes a seal adds to its plaintext: commitment, four nonces, two tags and the MAC.
pub const OVERHEAD: usize = HEAD + TAG + TAG + MAC;

type SerpentCtr = ctr::Ctr128BE<Serpent>;
type ThreefishCtr = ctr::Ctr64LE<Threefish1024>;

/// One key per job, all from the dual-hash expander, all wiped when dropped.
struct Keys {
    l1: Key,
    l2: Key,
    l3: Key,
    l4: Zeroizing<[u8; 128]>,
    mac: Key,
    commit: Key,
}

impl Keys {
    fn new(r: &Roots) -> Keys {
        let mut l4 = Zeroizing::new([0u8; 128]);
        for (i, part) in ["a", "b", "c", "d"].iter().enumerate() {
            l4[i * 32..(i + 1) * 32].copy_from_slice(r.key(&format!("layer 4 threefish-1024-ctr {part}")).as_ref());
        }
        Keys {
            l1: r.key("layer 1 aes-256-gcm-siv"),
            l2: r.key("layer 2 xchacha20-poly1305"),
            l3: r.key("layer 3 serpent-256-ctr"),
            l4,
            mac: r.key("mac hmac-sha3-512"),
            commit: r.key("commit hmac-sha512"),
        }
    }
}

// Tests can switch single layers off to show that the others still hold (PARANOID.md 11, "layer ablation").
// In every non-test build this is a constant `false`, so the switch doesn't exist in the app.
#[cfg(not(test))]
#[inline(always)]
fn off(_skip: u8, _bit: u8) -> bool {
    false
}
#[cfg(test)]
fn off(skip: u8, bit: u8) -> bool {
    skip & (1 << bit) != 0
}

fn layer3(k: &Key, iv: &[u8; IV3], data: &mut [u8]) {
    // The crate's nominal key size is 128 bits; the full 256-bit key only goes in through `new_from_slice`.
    // A test checks that every one of the 32 bytes changes the output.
    let cipher = Serpent::new_from_slice(k.as_ref()).expect("Serpent takes 256-bit keys");
    let core = ctr::CtrCore::<Serpent, ctr::flavors::Ctr128BE>::inner_iv_init(cipher, iv.into());
    SerpentCtr::from_core(core).apply_keystream(data);
}

fn layer4(k: &[u8; 128], tweak: &[u8; T4], data: &mut [u8]) {
    let cipher = Threefish1024::new_with_tweak(k, tweak);
    let core = ctr::CtrCore::<Threefish1024, ctr::flavors::Ctr64LE>::inner_iv_init(cipher, &Default::default());
    ThreefishCtr::from_core(core).apply_keystream(data);
}

fn commitment(keys: &Keys, aad: &[u8]) -> [u8; COMMIT] {
    let mut m = <Hmac<Sha512>>::new_from_slice(keys.commit.as_ref()).expect("any key length");
    m.update(aad);
    m.update(b"commit");
    m.finalize().into_bytes()[..COMMIT].try_into().unwrap()
}

fn mac(keys: &Keys, aad: &[u8], body: &[u8]) -> [u8; MAC] {
    let mut m = <SimpleHmac<Sha3_512>>::new_from_slice(keys.mac.as_ref()).expect("any key length");
    m.update(aad);
    m.update(body);
    m.finalize().into_bytes().into()
}

/// Which seal layout to read. Only [`Format::V3`] is ever written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// v0.2.0: layers 1 and 2 authenticate `aad` only. Read-only.
    V2,
    /// Layers 1 and 2 authenticate `aad` followed by the seal's head (commitment and nonces).
    V3,
}

/// What layers 1 and 2 authenticate.
fn inner_aad(format: Format, aad: &[u8], head: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(aad.to_vec());
    if format == Format::V3 {
        v.extend_from_slice(head);
    }
    v
}

/// Encrypts and authenticates `plaintext` (and authenticates `aad`, which stays readable). Fresh random nonces
/// every call. Always format 3.
pub fn seal(roots: &Roots, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    seal_with(roots, aad, plaintext, 0, Format::V3)
}

/// Opens a seal: `WrongKey` if the commitment doesn't match (wrong password or key file), `Tampered` for any
/// other failure.
pub fn open(roots: &Roots, aad: &[u8], sealed: &[u8], format: Format) -> Result<Zeroizing<Vec<u8>>, Error> {
    open_with(roots, aad, sealed, 0, format)
}

/// Tests only: a format 2 seal, as v0.2.0 wrote it, to test reading and upgrading old files.
#[cfg(test)]
pub(crate) fn seal_v2(roots: &Roots, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    seal_with(roots, aad, plaintext, 0, Format::V2)
}

fn seal_with(roots: &Roots, aad: &[u8], plaintext: &[u8], skip: u8, format: Format) -> Vec<u8> {
    let k = Keys::new(roots);
    let mut head = [0u8; HEAD];
    random_bytes(&mut head[COMMIT..]);
    head[..COMMIT].copy_from_slice(&commitment(&k, aad));
    let ad = inner_aad(format, aad, &head);
    let ad: &[u8] = &ad;
    let n1: [u8; N1] = head[COMMIT..COMMIT + N1].try_into().unwrap();
    let n2: [u8; N2] = head[COMMIT + N1..COMMIT + N1 + N2].try_into().unwrap();
    let iv3: [u8; IV3] = head[HEAD - T4 - IV3..HEAD - T4].try_into().unwrap();
    let t4: [u8; T4] = head[HEAD - T4..].try_into().unwrap();

    // Layer 1, AES-256-GCM-SIV (AWS-LC). Room for both tags is reserved up front: appending a tag to a full buffer
    // would move it and leave the plaintext behind, unwiped, in the old one.
    let mut data = Zeroizing::new(Vec::with_capacity(plaintext.len() + 2 * TAG));
    data.extend_from_slice(plaintext);
    if off(skip, 1) {
        data.extend_from_slice(&[0; TAG]);
    } else {
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM_SIV, k.l1.as_ref()).expect("32-byte key"));
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(n1), Aad::from(ad), &mut *data).expect("seal");
    }
    // Layer 2, XChaCha20-Poly1305
    let mut data = if off(skip, 2) {
        let mut d = Zeroizing::new(data.to_vec());
        d.extend_from_slice(&[0; TAG]);
        d
    } else {
        let c = XChaCha20Poly1305::new_from_slice(k.l2.as_ref()).expect("32-byte key");
        Zeroizing::new(c.encrypt(&XNonce::try_from(&n2[..]).expect("24 bytes"), Payload { msg: &data, aad: ad }).expect("seal"))
    };
    // Layers 3 and 4, Serpent-256 and Threefish-1024 in CTR mode (covered by the MAC)
    if !off(skip, 3) {
        layer3(&k.l3, &iv3, &mut data);
    }
    if !off(skip, 4) {
        layer4(&k.l4, &t4, &mut data);
    }

    let mut out = Vec::with_capacity(HEAD + data.len() + MAC);
    out.extend_from_slice(&head);
    out.extend_from_slice(&data);
    let tag = mac(&k, aad, &out);
    out.extend_from_slice(&tag);
    out
}

fn open_with(roots: &Roots, aad: &[u8], sealed: &[u8], skip: u8, format: Format) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.len() < OVERHEAD {
        return Err(Error::Tampered);
    }
    let k = Keys::new(roots);
    let (body, tag) = sealed.split_at(sealed.len() - MAC);
    if !bool::from(commitment(&k, aad).ct_eq(&body[..COMMIT])) {
        return Err(Error::WrongKey);
    }
    if !off(skip, 5) && !bool::from(mac(&k, aad, body).ct_eq(tag)) {
        return Err(Error::Tampered);
    }
    let n1: [u8; N1] = body[COMMIT..COMMIT + N1].try_into().unwrap();
    let n2: [u8; N2] = body[COMMIT + N1..COMMIT + N1 + N2].try_into().unwrap();
    let iv3: [u8; IV3] = body[HEAD - T4 - IV3..HEAD - T4].try_into().unwrap();
    let t4: [u8; T4] = body[HEAD - T4..HEAD].try_into().unwrap();
    let ad = inner_aad(format, aad, &body[..HEAD]);
    let ad: &[u8] = &ad;

    let mut data = Zeroizing::new(body[HEAD..].to_vec());
    if !off(skip, 4) {
        layer4(&k.l4, &t4, &mut data);
    }
    if !off(skip, 3) {
        layer3(&k.l3, &iv3, &mut data);
    }
    let mut data = if off(skip, 2) {
        Zeroizing::new(data[..data.len() - TAG].to_vec())
    } else {
        let c = XChaCha20Poly1305::new_from_slice(k.l2.as_ref()).expect("32-byte key");
        Zeroizing::new(c.decrypt(&XNonce::try_from(&n2[..]).expect("24 bytes"), Payload { msg: &data, aad: ad }).map_err(|_| Error::Tampered)?)
    };
    if off(skip, 1) {
        let n = data.len().checked_sub(TAG).ok_or(Error::Tampered)?;
        data.truncate(n);
        return Ok(data);
    }
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM_SIV, k.l1.as_ref()).expect("32-byte key"));
    let n = key.open_in_place(Nonce::assume_unique_for_key(n1), Aad::from(ad), &mut data).map_err(|_| Error::Tampered)?.len();
    data.truncate(n);
    Ok(data)
}

#[cfg(test)]
mod tests;
