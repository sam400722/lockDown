//! Project Wycheproof's test vectors (core/tests/wycheproof/README.md) against the exact crates and types lockDown's
//! encryption uses. Every case runs: "valid" ones must give exactly the expected output, "invalid" ones (modified
//! tags, edge cases, wrong nonce sizes) must be refused. Each test prints how many cases passed.

use serde_json::Value;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn load(name: &str) -> Value {
    let path = format!("{}/tests/wycheproof/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).expect("vector file")).expect("json")
}

struct Case<'a> {
    group: &'a Value,
    t: &'a Value,
}

impl Case<'_> {
    fn b(&self, k: &str) -> Vec<u8> {
        hex(self.t[k].as_str().unwrap_or_else(|| panic!("tcId {} has no {k}", self.id())))
    }
    fn id(&self) -> u64 {
        self.t["tcId"].as_u64().unwrap()
    }
    fn valid(&self) -> bool {
        match self.t["result"].as_str().unwrap() {
            "valid" => true,
            "invalid" => false,
            other => panic!("tcId {}: unexpected result {other}", self.id()),
        }
    }
    fn group_num(&self, k: &str) -> u64 {
        self.group[k].as_u64().unwrap()
    }
}

/// Runs `check` on every case; `check` returns whether the implementation's behaviour matched the expected result.
fn run(file: &str, name: &str, check: impl Fn(&Case) -> bool) {
    let v = load(file);
    let (mut pass, mut valid, mut invalid, mut failed) = (0, 0, 0, Vec::new());
    for group in v["testGroups"].as_array().unwrap() {
        for t in group["tests"].as_array().unwrap() {
            let c = Case { group, t };
            if c.valid() { valid += 1 } else { invalid += 1 }
            if check(&c) {
                pass += 1;
            } else {
                failed.push(format!("{} ({})", c.id(), t["comment"].as_str().unwrap_or("")));
            }
        }
    }
    let total = valid + invalid;
    println!("{name}: {pass}/{total} passed ({valid} valid, {invalid} invalid)");
    assert!(total > 0, "{name}: no cases ran");
    assert!(failed.is_empty(), "{name}: {} failed: {}", failed.len(), failed.join(", "));
}

// ------------------------------------------------------------------------------------------------- AEADs

/// The common AEAD rule: valid → encrypt gives ct‖tag and decrypt gives msg back; invalid → decrypt refuses.
/// `None` from either function means the key or nonce size was refused before anything ran.
fn aead_case(
    c: &Case,
    encrypt: impl Fn(&[u8], &[u8], &[u8], &[u8]) -> Option<Vec<u8>>,
    decrypt: impl Fn(&[u8], &[u8], &[u8], &[u8]) -> Option<Result<Vec<u8>, ()>>,
) -> bool {
    let (key, iv, aad, msg) = (c.b("key"), c.b("iv"), c.b("aad"), c.b("msg"));
    let mut sealed = c.b("ct");
    sealed.extend_from_slice(&c.b("tag"));
    if c.valid() {
        encrypt(&key, &iv, &aad, &msg).as_deref() == Some(&sealed[..])
            && matches!(decrypt(&key, &iv, &aad, &sealed), Some(Ok(p)) if p == msg)
    } else {
        !matches!(decrypt(&key, &iv, &aad, &sealed), Some(Ok(_)))
    }
}

#[test]
fn aes_gcm_siv_rustcrypto() {
    use aes_gcm_siv::aead::{Aead as _, KeyInit as _, Payload};
    use aes_gcm_siv::{Aes128GcmSiv, Aes256GcmSiv, Nonce};
    run("aes_gcm_siv_test.json", "AES-GCM-SIV (RustCrypto aes-gcm-siv)", |c| {
        let bits = c.group_num("keySize");
        aead_case(
            c,
            |k, n, aad, m| {
                let n = Nonce::try_from(n).ok()?;
                let p = Payload { msg: m, aad };
                match bits {
                    128 => Aes128GcmSiv::new_from_slice(k).ok()?.encrypt(&n, p).ok(),
                    _ => Aes256GcmSiv::new_from_slice(k).ok()?.encrypt(&n, p).ok(),
                }
            },
            |k, n, aad, s| {
                let n = Nonce::try_from(n).ok()?;
                let p = Payload { msg: s, aad };
                Some(match bits {
                    128 => Aes128GcmSiv::new_from_slice(k).ok()?.decrypt(&n, p).map_err(|_| ()),
                    _ => Aes256GcmSiv::new_from_slice(k).ok()?.decrypt(&n, p).map_err(|_| ()),
                })
            },
        )
    });
}

#[test]
fn aes_gcm_siv_aws_lc() {
    use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM_SIV, AES_256_GCM_SIV};
    run("aes_gcm_siv_test.json", "AES-GCM-SIV (aws-lc-rs, layer 1 of the seal)", |c| {
        let alg = if c.group_num("keySize") == 128 { &AES_128_GCM_SIV } else { &AES_256_GCM_SIV };
        aead_case(
            c,
            |k, n, aad, m| {
                let key = LessSafeKey::new(UnboundKey::new(alg, k).ok()?);
                let mut buf = m.to_vec();
                key.seal_in_place_append_tag(Nonce::try_assume_unique_for_key(n).ok()?, Aad::from(aad), &mut buf).ok()?;
                Some(buf)
            },
            |k, n, aad, s| {
                let key = LessSafeKey::new(UnboundKey::new(alg, k).ok()?);
                let mut buf = s.to_vec();
                let n = Nonce::try_assume_unique_for_key(n).ok()?;
                Some(key.open_in_place(n, Aad::from(aad), &mut buf).map(|p| p.to_vec()).map_err(|_| ()))
            },
        )
    });
}

#[test]
fn xchacha20_poly1305() {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    run("xchacha20_poly1305_test.json", "XChaCha20-Poly1305", |c| {
        aead_case(
            c,
            |k, n, aad, m| {
                XChaCha20Poly1305::new_from_slice(k).ok()?.encrypt(&XNonce::try_from(n).ok()?, Payload { msg: m, aad }).ok()
            },
            |k, n, aad, s| {
                let cipher = XChaCha20Poly1305::new_from_slice(k).ok()?;
                Some(cipher.decrypt(&XNonce::try_from(n).ok()?, Payload { msg: s, aad }).map_err(|_| ()))
            },
        )
    });
}

// ------------------------------------------------------------------------------------------------- MACs

/// Valid → the MAC's first tagSize bits equal the tag and verifying accepts it; invalid → verifying refuses.
fn mac_case<M: hmac::Mac + hmac::digest::KeyInit>(c: &Case) -> bool {
    let (key, msg, tag) = (c.b("key"), c.b("msg"), c.b("tag"));
    let bytes = (c.group_num("tagSize") / 8) as usize;
    let mac = || {
        let mut m = <M as hmac::digest::KeyInit>::new_from_slice(&key).expect("any key length");
        m.update(&msg);
        m
    };
    let verifies = tag.len() == bytes && mac().verify_truncated_left(&tag).is_ok();
    if c.valid() {
        mac().finalize().into_bytes()[..bytes] == tag[..] && verifies
    } else {
        !verifies
    }
}

#[test]
fn hmac_sha512() {
    run("hmac_sha512_test.json", "HMAC-SHA-512 (the seal's commitment)", mac_case::<hmac::Hmac<sha2::Sha512>>);
}

#[test]
fn hmac_sha3_512() {
    run("hmac_sha3_512_test.json", "HMAC-SHA3-512 (the seal's outer MAC)", mac_case::<hmac::SimpleHmac<sha3::Sha3_512>>);
}

// ------------------------------------------------------------------------------------------------- HKDF

#[test]
fn hkdf_sha512() {
    run("hkdf_sha512_test.json", "HKDF-SHA-512 (key derivation)", |c| {
        let (ikm, salt, info) = (c.b("ikm"), c.b("salt"), c.b("info"));
        let size = c.t["size"].as_u64().unwrap() as usize;
        let mut okm = vec![0u8; size];
        let ok = hkdf::Hkdf::<sha2::Sha512>::new(Some(&salt), &ikm).expand(&info, &mut okm).is_ok();
        if c.valid() {
            ok && okm == c.b("okm")
        } else {
            !ok
        }
    });
}
