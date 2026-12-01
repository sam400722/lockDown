//! Tests for Paranoid's seal: official test vectors for every layer, the usual attacks (wrong key, every
//! flipped byte, cut or extended), and layer ablation: switch layers off one at a time and show the rest still
//! hide the data and still catch tampering (PARANOID.md 11).

use super::*;
use crate::paranoid::Roots;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Skein's KAT files write Threefish values as little-endian 64-bit words in big-endian hex.
fn words(s: &str) -> Vec<u8> {
    s.split_whitespace().flat_map(|w| hex(w).into_iter().rev()).collect()
}

fn roots(seed: u8) -> Roots {
    Roots::from_vault_key(&[seed; 64])
}

const SECRET: &[u8] = b"example-test-secret-not-real router password is on the fridge";
const AAD: &[u8] = b"LOCKDOWN header";

// ---------------------------------------------------------------------------------------------- official vectors

#[test]
fn layer1_aes_256_gcm_siv_matches_rfc_8452() {
    // RFC 8452, appendix C.2, the 8-byte plaintext vector. Through AWS-LC, exactly as layer 1 calls it.
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM_SIV, &hex("0100000000000000000000000000000000000000000000000000000000000000")).unwrap());
    let mut data = hex("0100000000000000");
    let nonce: [u8; 12] = hex("030000000000000000000000").try_into().unwrap();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data).unwrap();
    assert_eq!(data, hex("c2ef328e5c71c83b843122130f7364b761e0b97427e3df28"));
}

#[test]
fn layer2_xchacha20_poly1305_matches_the_ietf_draft() {
    // draft-irtf-cfrg-xchacha-03, appendix A.3.1.
    let pt = hex("4c616469657320616e642047656e746c656d656e206f662074686520636c6173
                  73206f66202739393a204966204920636f756c64206f6666657220796f75206f
                  6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73
                  637265656e20776f756c642062652069742e");
    let c = XChaCha20Poly1305::new_from_slice(&hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")).unwrap();
    let out = c
        .encrypt(&XNonce::try_from(&hex("404142434445464748494a4b4c4d4e4f5051525354555657")[..]).unwrap(), Payload { msg: &pt, aad: &hex("50515253c0c1c2c3c4c5c6c7") })
        .unwrap();
    let expected = hex("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
                        731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
                        2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
                        21f9664c97637da9768812f615c68b13b52e
                        c0875924c1c7987947deafd8780acf49");
    assert_eq!(out, expected);
}

#[test]
fn layer3_serpent_256_matches_published_vectors() {
    // 256-bit-key vectors from Crypto++'s TestData/serpentv.dat (key, plaintext, ciphertext). Serpent's
    // reference code and most libraries disagree on byte order, so this records which one RustCrypto uses.
    use ctr::cipher::{BlockCipherEncrypt as _, KeyInit as _};
    let vectors = [
        ("0000000000000000000000000000000000000000000000000000000000000000", "92074732d84e1841a013a0034c52bf50", "81c4eb7b8ad9a8d0f2aa5d7bd626b560"),
        ("00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100", "1032547698badcfeefcdab8967452301", "93df9a3cafe387bd999eebe393a17fca"),
        ("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "3DA46FFA6F4D6F30CD258333E5A61369", "00112233445566778899AABBCCDDEEFF"),
    ];
    let run = |rev: bool| {
        vectors.iter().all(|(k, p, c)| {
            let fix = |v: Vec<u8>| if rev { v.into_iter().rev().collect() } else { v };
            let cipher = Serpent::new_from_slice(&fix(hex(k))).unwrap();
            let mut block = fix(hex(p));
            cipher.encrypt_block(block.as_mut_slice().try_into().unwrap());
            block == fix(hex(c))
        })
    };
    let (direct, reversed) = (run(false), run(true));
    assert!(direct || reversed, "Serpent-256 matches the published vectors in neither byte order");
    println!("Serpent byte order: {}", if direct { "as published" } else { "byte-reversed (the reference-code convention)" });
}

#[test]
fn layer4_threefish_1024_matches_the_skein_kat() {
    // Skein's golden KAT (skein_golden_kat_internals.txt), Threefish-1024 with a tweak, via Crypto++'s
    // TestVectors/threefish.txt, test vector 10.
    use ctr::cipher::BlockCipherEncrypt as _;
    let tweak: [u8; 16] = words("0706050403020100 0F0E0D0C0B0A0908").try_into().unwrap();
    let key: [u8; 128] = words(
        "1716151413121110 1F1E1D1C1B1A1918 2726252423222120 2F2E2D2C2B2A2928 3736353433323130 3F3E3D3C3B3A3938
         4746454443424140 4F4E4D4C4B4A4948 5756555453525150 5F5E5D5C5B5A5958 6766656463626160 6F6E6D6C6B6A6968
         7776757473727170 7F7E7D7C7B7A7978 8786858483828180 8F8E8D8C8B8A8988",
    )
    .try_into()
    .unwrap();
    let mut block: [u8; 128] = words(
        "F8F9FAFBFCFDFEFF F0F1F2F3F4F5F6F7 E8E9EAEBECEDEEEF E0E1E2E3E4E5E6E7 D8D9DADBDCDDDEDF D0D1D2D3D4D5D6D7
         C8C9CACBCCCDCECF C0C1C2C3C4C5C6C7 B8B9BABBBCBDBEBF B0B1B2B3B4B5B6B7 A8A9AAABACADAEAF A0A1A2A3A4A5A6A7
         98999A9B9C9D9E9F 9091929394959697 88898A8B8C8D8E8F 8081828384858687",
    )
    .try_into()
    .unwrap();
    let expected = words(
        "B0C33CD7DB4D65A6 BC49A85A1077D75D 6855FCAFEA7293E4 1C5385AB1B7754D2 30E4AAFFE780F794 E1BBEE708CAFD8D5
         9CA837B7423B0F76 BD1403670D4963B3 451F2E3CE61EA48A B360832F9277D4FB 0AAFC7A65E12D688 C8906E79016D05D7
         B316570A15F41333 74E98A2869F5D50E 57CE6F9247432BCE DE7CDD77215144DE",
    );
    Threefish1024::new_with_tweak(&key, &tweak).encrypt_block((&mut block).into());
    assert_eq!(block.to_vec(), expected);
}

// ---------------------------------------------------------------------------------------------- the seal

#[test]
fn round_trip_overhead_and_fresh_nonces() {
    let r = roots(1);
    let a = seal(&r, AAD, SECRET);
    let b = seal(&r, AAD, SECRET);
    assert_eq!(a.len(), SECRET.len() + OVERHEAD);
    assert_eq!(OVERHEAD, 196);
    assert_ne!(a, b, "two seals of the same data must look different");
    assert_eq!(&open(&r, AAD, &a, Format::V3).unwrap()[..], SECRET);
    assert_eq!(&open(&r, AAD, &seal(&r, AAD, b""), Format::V3).unwrap()[..], b"");
}

#[test]
fn wrong_key_is_reported_as_such_and_wrong_header_fails() {
    let s = seal(&roots(1), AAD, SECRET);
    assert_eq!(open(&roots(2), AAD, &s, Format::V3).err(), Some(Error::WrongKey));
    assert!(open(&roots(1), b"LOCKDOWN headeR", &s, Format::V3).is_err());
}

#[test]
fn every_flipped_byte_is_caught() {
    let r = roots(1);
    let s = seal(&r, AAD, SECRET);
    for i in 0..s.len() {
        let mut t = s.clone();
        t[i] ^= 0x01;
        assert!(open(&r, AAD, &t, Format::V3).is_err(), "flipped byte {i} went unnoticed");
    }
}

#[test]
fn cut_short_or_extended_is_caught() {
    let r = roots(1);
    let s = seal(&r, AAD, SECRET);
    for n in [0, 1, OVERHEAD - 1, OVERHEAD, s.len() - 1] {
        assert!(open(&r, AAD, &s[..n], Format::V3).is_err(), "cut to {n} bytes went unnoticed");
    }
    let mut longer = s.clone();
    longer.push(0);
    assert!(open(&r, AAD, &longer, Format::V3).is_err());
}

#[test]
fn nothing_readable_in_the_output() {
    let s = seal(&roots(1), AAD, SECRET);
    assert!(!s.windows(8).any(|w| SECRET.windows(8).any(|x| x == w)));
}

// ---------------------------------------------------------------------------------------------- layer ablation

fn hides(s: &[u8]) -> bool {
    !s.windows(8).any(|w| SECRET.windows(8).any(|x| x == w))
}

#[test]
fn each_layer_alone_hides_the_data() {
    // Only layer i on (all other layers off): the plaintext still doesn't appear.
    let r = roots(1);
    for i in 1..=4u8 {
        let skip = 0b11110 & !(1 << i);
        let s = seal_with(&r, AAD, SECRET, skip, Format::V3);
        assert!(hides(&s), "layer {i} on its own leaves the plaintext readable");
        assert_eq!(&open_with(&r, AAD, &s, skip, Format::V3).unwrap()[..], SECRET);
    }
    // And the test can tell: with every layer off, the plaintext does show.
    assert!(!hides(&seal_with(&r, AAD, SECRET, 0b11110, Format::V3)));
}

#[test]
fn any_one_layer_off_the_rest_still_hide_and_catch_tampering() {
    let r = roots(1);
    for i in 1..=4u8 {
        let skip = 1 << i;
        let s = seal_with(&r, AAD, SECRET, skip, Format::V3);
        assert!(hides(&s), "with layer {i} off the plaintext shows");
        for b in 0..s.len() {
            let mut t = s.clone();
            t[b] ^= 0x01;
            assert!(open_with(&r, AAD, &t, skip, Format::V3).is_err(), "layer {i} off: flipped byte {b} went unnoticed");
        }
    }
}

#[test]
fn without_the_outer_mac_layers_1_and_2_still_catch_every_flip() {
    // PARANOID.md 8.2: if the HMAC-SHA3-512 were broken, the inner AEAD tags remain. Simulated by skipping the
    // MAC check (bit 5); also with one of the two AEADs off as well.
    let r = roots(1);
    for skip in [1 << 5, 1 << 5 | 1 << 1, 1 << 5 | 1 << 2] {
        let s = seal_with(&r, AAD, SECRET, skip & !(1 << 5), Format::V3);
        for b in 0..s.len() - MAC {
            // A switched-off layer never reads its own nonce, so flipping it changes nothing to catch (with
            // every layer on, each nonce is covered by its layer's tag and by the MAC)...
            if skip & (1 << 1) != 0 && (COMMIT..COMMIT + N1).contains(&b) {
                continue;
            }
            if skip & (1 << 2) != 0 && (COMMIT + N1..COMMIT + N1 + N2).contains(&b) {
                continue;
            }
            // ...nor the 16 bytes of padding that stand in for its tag.
            if skip & (1 << 2) != 0 && (s.len() - MAC - TAG..s.len() - MAC).contains(&b) {
                continue;
            }
            let mut t = s.clone();
            t[b] ^= 0x01;
            assert!(open_with(&r, AAD, &t, skip, Format::V3).is_err(), "skip {skip:#b}: flipped byte {b} went unnoticed");
        }
    }
}

#[test]
fn layer3_really_uses_a_256_bit_serpent_key() {
    // Serpent's crate defaults to 128-bit keys; make sure all 32 bytes of ours count.
    let k: Key = Zeroizing::new([7u8; 32]);
    let mut base = [0u8; 64];
    layer3(&k, &[1; 16], &mut base);
    for i in [0usize, 15, 16, 31] {
        let mut k2 = k.clone();
        k2[i] ^= 1;
        let mut out = [0u8; 64];
        layer3(&k2, &[1; 16], &mut out);
        assert_ne!(out, base, "key byte {i} is ignored");
    }
}

#[test]
fn layer4_uses_every_key_part_and_the_tweak() {
    let k = Zeroizing::new([7u8; 128]);
    let mut base = [0u8; 256];
    layer4(&k, &[1; 16], &mut base);
    for i in [0usize, 31, 32, 63, 64, 95, 96, 127] {
        let mut k2 = k.clone();
        k2[i] ^= 1;
        let mut out = [0u8; 256];
        layer4(&k2, &[1; 16], &mut out);
        assert_ne!(out, base, "key byte {i} is ignored");
    }
    let mut out = [0u8; 256];
    layer4(&k, &[2; 16], &mut out);
    assert_ne!(out, base, "the tweak is ignored");
    // Second block differs from the first: the counter really moves.
    assert_ne!(base[..128], base[128..]);
}

#[test]
fn layer4_ctr_feeds_threefish_the_block_counter_under_the_random_tweak() {
    // PARANOID.md 12.3: keystream block i is Threefish-1024(key, tweak = the seal's random 16 bytes) applied to the
    // block (i as a little-endian u64, then zeros). Distinct (tweak, counter) pairs never repeat within a key, so
    // this is ordinary CTR mode over a tweakable block cipher.
    use ctr::cipher::BlockCipherEncrypt as _;
    let k = Zeroizing::new([7u8; 128]);
    let tweak = [0xA5u8; 16];
    let mut ks = [0u8; 3 * 128];
    layer4(&k, &tweak, &mut ks);
    let cipher = Threefish1024::new_with_tweak(&k, &tweak);
    for i in 0..3u64 {
        let mut block = [0u8; 128];
        block[..8].copy_from_slice(&i.to_le_bytes());
        cipher.encrypt_block((&mut block).into());
        assert_eq!(block[..], ks[i as usize * 128..(i as usize + 1) * 128], "keystream block {i}");
    }
}

#[test]
fn format_2_and_3_seals_only_open_as_themselves() {
    let r = roots(1);
    let v2 = seal_v2(&r, AAD, SECRET);
    let v3 = seal(&r, AAD, SECRET);
    assert_eq!(&open(&r, AAD, &v2, Format::V2).unwrap()[..], SECRET);
    assert_eq!(&open(&r, AAD, &v3, Format::V3).unwrap()[..], SECRET);
    // The MAC is the same construction in both, so it passes; the inner AEADs tell the formats apart.
    assert_eq!(open(&r, AAD, &v2, Format::V3).err(), Some(Error::Tampered));
    assert_eq!(open(&r, AAD, &v3, Format::V2).err(), Some(Error::Tampered));
}

/// An attacker who has broken the MAC and layers 3 and 4 (simulated: the test knows their keys) re-encrypts those
/// layers under new nonces. The result is a different seal of the same inner ciphertext.
fn renonce_outer_layers(r: &Roots, s: &[u8]) -> Vec<u8> {
    let k = Keys::new(r);
    let (body, _) = s.split_at(s.len() - MAC);
    let iv3: [u8; IV3] = body[HEAD - T4 - IV3..HEAD - T4].try_into().unwrap();
    let t4: [u8; T4] = body[HEAD - T4..HEAD].try_into().unwrap();
    let mut inner = body[HEAD..].to_vec();
    layer4(&k.l4, &t4, &mut inner);
    layer3(&k.l3, &iv3, &mut inner);
    let (new_iv3, new_t4) = ([0x33u8; IV3], [0x44u8; T4]);
    layer3(&k.l3, &new_iv3, &mut inner);
    layer4(&k.l4, &new_t4, &mut inner);
    let mut out = body[..HEAD - T4 - IV3].to_vec();
    out.extend_from_slice(&new_iv3);
    out.extend_from_slice(&new_t4);
    out.extend_from_slice(&inner);
    let tag = mac(&k, AAD, &out);
    out.extend_from_slice(&tag);
    out
}

#[test]
fn format_3_binds_the_head_so_layers_1_and_2_alone_catch_a_re_nonced_seal() {
    // PARANOID.md 8.2. In format 2 this forgery opens (to the same plaintext, but it is a new, accepted
    // ciphertext: exactly what chosen-ciphertext attacks on cascades exploit). In format 3 layers 1 and 2
    // authenticate the head, so it is refused even with the MAC and layers 3 and 4 broken.
    let r = roots(1);
    let v2 = seal_v2(&r, AAD, SECRET);
    let forged2 = renonce_outer_layers(&r, &v2);
    assert_ne!(forged2, v2);
    assert_eq!(&open(&r, AAD, &forged2, Format::V2).unwrap()[..], SECRET, "the format 2 gap");

    let v3 = seal(&r, AAD, SECRET);
    let forged3 = renonce_outer_layers(&r, &v3);
    assert_eq!(open(&r, AAD, &forged3, Format::V3).err(), Some(Error::Tampered));
    // Still refused with layer 1 off (layer 2 alone) or layer 2 off (layer 1 alone).
    for skip in [1u8 << 1, 1 << 2] {
        let s = seal_with(&r, AAD, SECRET, skip, Format::V3);
        assert!(open_with(&r, AAD, &renonce_outer_layers(&r, &s), skip, Format::V3).is_err(), "skip {skip:#b}");
    }
}
