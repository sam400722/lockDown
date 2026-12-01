//! Tests that try to break the vault: wrong passwords, every byte flipped, cut-short files, downgraded
//! settings, and moving items between two devices.

use super::*;

const T: KdfParams = KdfParams::TEST;

fn login(title: &str, pw: &str) -> Item {
    Item {
        id: String::new(),
        kind: "login".into(),
        title: title.into(),
        fields: vec![
            Field { name: "Username".into(), value: "sam".into(), secret: false },
            Field { name: "Password".into(), value: pw.into(), secret: true },
        ],
        favorite: false,
        created: 0,
        modified: 0,
        deleted: false,
    }
}

fn sample() -> (Vault, Vec<u8>) {
    let mut v = Vault::create(b"correct horse battery staple", T).unwrap();
    v.upsert(login("Email", "hunter2")).unwrap();
    v.upsert(Item { kind: "note".into(), title: "Safe code".into(), ..login("", "") }).unwrap();
    let bytes = v.to_bytes();
    (v, bytes)
}

#[test]
fn seal_round_trip_and_fresh_nonces() {
    let k = crypto::random_key();
    let a = crypto::seal(&k, b"aad", b"secret");
    let b = crypto::seal(&k, b"aad", b"secret");
    assert_ne!(a, b, "same plaintext must not give the same ciphertext");
    assert_eq!(&crypto::open(&k, b"aad", &a).unwrap()[..], b"secret");
    assert_eq!(a.len(), 6 + crypto::SEAL_OVERHEAD);
}

#[test]
fn seal_rejects_wrong_key_wrong_aad_and_every_flipped_byte() {
    let k = crypto::random_key();
    let s = crypto::seal(&k, b"aad", b"some secret text");
    assert!(matches!(crypto::open(&crypto::random_key(), b"aad", &s), Err(Error::WrongKey)));
    assert!(crypto::open(&k, b"aad!", &s).is_err());
    for i in 0..s.len() {
        let mut t = s.clone();
        t[i] ^= 0x01;
        assert!(crypto::open(&k, b"aad", &t).is_err(), "flipping byte {i} went unnoticed");
    }
    for cut in 0..s.len() {
        assert!(crypto::open(&k, b"aad", &s[..cut]).is_err(), "cut at {cut} went unnoticed");
    }
}

#[test]
fn vault_round_trip() {
    let (_, bytes) = sample();
    let v = Vault::open(&bytes, b"correct horse battery staple").unwrap();
    let items = v.items();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].title, "Email");
    assert_eq!(items[0].fields[1].value, "hunter2");
}

#[test]
fn wrong_password_is_reported_as_such() {
    let (_, bytes) = sample();
    assert_eq!(Vault::open(&bytes, b"correct horse battery stapler").err(), Some(Error::WrongKey));
}

#[test]
fn nothing_readable_in_the_file() {
    let (_, bytes) = sample();
    for needle in [&b"hunter2"[..], b"Email", b"Safe code", b"login", b"Username"] {
        assert!(!bytes.windows(needle.len()).any(|w| w == needle), "{:?} is visible", String::from_utf8_lossy(needle));
    }
}

#[test]
fn every_flipped_byte_of_the_file_is_caught() {
    let (_, bytes) = sample();
    // Argon2 runs for each attempt, so test a spread of positions in every region rather than all of them.
    let step = (bytes.len() / 300).max(1);
    let positions: Vec<usize> = (0..60).chain((60..bytes.len()).step_by(step)).chain([bytes.len() - 1]).collect();
    for i in positions {
        let mut t = bytes.clone();
        t[i] ^= 0x80;
        assert!(Vault::open(&t, b"correct horse battery staple").is_err(), "flipping byte {i} went unnoticed");
    }
}

#[test]
fn cut_short_or_extended_files_are_caught() {
    let (_, bytes) = sample();
    for cut in [0, 5, 9, 13, 40, bytes.len() / 2, bytes.len() - 1] {
        assert!(Vault::open(&bytes[..cut], b"correct horse battery staple").is_err(), "cut at {cut}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Vault::open(&longer, b"correct horse battery staple").is_err());
}

#[test]
fn argon2_settings_cannot_be_downgraded_or_bombed() {
    let (_, bytes) = sample();
    let text = String::from_utf8_lossy(&bytes[13..13 + 200]).to_string();
    let hdr_end = 13 + text.find('}').unwrap() + 1;
    let header = std::str::from_utf8(&bytes[13..hdr_end]).unwrap().to_string();
    // A lighter setting of the same length would let an attacker guess faster; it must not open.
    let lighter = header.replace("\"t\":1", "\"t\":2");
    assert_ne!(lighter, header);
    let mut t = bytes.clone();
    t[13..hdr_end].copy_from_slice(lighter.as_bytes());
    assert!(Vault::open(&t, b"correct horse battery staple").is_err());
    // Absurd memory settings are refused before any work is done.
    assert!(KdfParams { m_kib: u32::MAX, t: 1, p: 1 }.check().is_err());
    assert!(KdfParams { m_kib: 1024, t: 1, p: 1 }.check().is_err(), "below the floor");
}

#[test]
fn size_is_padded() {
    let a = Vault::create(b"pw", T).unwrap().to_bytes();
    let mut v = Vault::create(b"pw", T).unwrap();
    for i in 0..10 {
        v.upsert(login(&format!("site {i}"), "x")).unwrap();
    }
    assert_eq!(a.len(), v.to_bytes().len(), "0 and 10 items should be the same size");
}

#[test]
fn change_password_keeps_items() {
    let (mut v, _) = sample();
    v.change_password(b"new password", T).unwrap();
    let bytes = v.to_bytes();
    assert_eq!(Vault::open(&bytes, b"correct horse battery staple").err(), Some(Error::WrongKey));
    assert_eq!(Vault::open(&bytes, b"new password").unwrap().items().len(), 2);
}

#[test]
fn export_and_import_between_two_devices() {
    // Phone and PC each have a vault with their own master password.
    let (mut pc, _) = sample();
    let mut phone = Vault::create(b"phone pin phrase", T).unwrap();
    phone.upsert(login("Bank", "b4nk")).unwrap();

    // PC -> phone.
    let file = pc.export(b"transfer pw", T).unwrap();
    assert_eq!(phone.import(&file, b"wrong").err(), Some(Error::WrongKey));
    let r = phone.import(&file, b"transfer pw").unwrap();
    assert_eq!((r.added, r.updated), (2, 0));
    assert_eq!(phone.items().len(), 3);

    // Edit on the phone, delete on the phone, then phone -> PC.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let email = phone.items().iter().find(|i| i.title == "Email").unwrap().id.clone();
    let note = phone.items().iter().find(|i| i.title == "Safe code").unwrap().id.clone();
    let mut e = phone.get(&email).unwrap().clone();
    e.fields[1].value = "new-pass".into();
    phone.upsert(e).unwrap();
    phone.delete(&note).unwrap();
    let back = phone.export(b"transfer pw", T).unwrap();
    let r = pc.import(&back, b"transfer pw").unwrap();
    assert_eq!((r.added, r.updated, r.deleted), (1, 1, 1));
    let titles: Vec<_> = pc.items().iter().map(|i| i.title.clone()).collect();
    assert_eq!(titles, ["Bank", "Email"]);
    assert_eq!(pc.get(&email).unwrap().fields[1].value, "new-pass");

    // Importing the same file again changes nothing; an older copy never overwrites a newer edit.
    assert_eq!(pc.import(&back, b"transfer pw").unwrap().unchanged, 3);
    assert_eq!(pc.import(&file, b"transfer pw").unwrap().updated, 0);
    assert_eq!(pc.get(&email).unwrap().fields[1].value, "new-pass");
}

#[test]
fn deleted_items_are_wiped_not_hidden() {
    let (mut v, _) = sample();
    let id = v.items()[0].id.clone();
    v.delete(&id).unwrap();
    assert!(v.get(&id).is_none());
    let t = v.data.items.iter().find(|i| i.id == id).unwrap();
    assert!(t.title.is_empty() && t.fields.is_empty());
}

#[test]
fn generated_passwords() {
    for _ in 0..200 {
        let p = generate_password(20, true);
        assert_eq!(p.len(), 20);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()) && p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| !c.is_ascii_alphanumeric()));
    }
    assert_ne!(*generate_password(20, true), *generate_password(20, true));
}

#[test]
fn an_old_copy_of_the_vault_is_caught() {
    let (mut v, _) = sample();
    let old = v.next_bytes(); // save 1: has "Email" with hunter2
    v.upsert(login("Bank", "s3cret")).unwrap();
    let new = v.next_bytes(); // save 2
    let device = Vault::open(&new, b"correct horse battery staple").unwrap().seen();
    assert_eq!(device.generation, 2);

    let back = Vault::open(&old, b"correct horse battery staple").unwrap();
    assert_eq!(back.check_rollback(Some(&device)), Err(Error::RolledBack { found: 1, expected: 2 }));
    // The current file, a newer one, a first open and a different vault all pass.
    assert!(Vault::open(&new, b"correct horse battery staple").unwrap().check_rollback(Some(&device)).is_ok());
    assert!(back.check_rollback(None).is_ok());
    let other = Vault::create(b"another vault", T).unwrap();
    assert!(other.check_rollback(Some(&device)).is_ok());
    // The counter is inside the encrypted body: editing it means breaking the seal.
    assert!(!new.windows(12).any(|w| w == b"\"generation\""));
}

#[test]
fn vaults_from_older_versions_get_an_id_on_first_save() {
    let (mut v, _) = sample();
    v.data.vault_id.clear();
    let legacy = v.to_bytes();
    let mut opened = Vault::open(&legacy, b"correct horse battery staple").unwrap();
    assert!(opened.needs_save() && !opened.seen().vault_id.is_empty());
    let id = opened.seen().vault_id;
    let saved = opened.next_bytes();
    assert!(!opened.needs_save());
    let again = Vault::open(&saved, b"correct horse battery staple").unwrap();
    assert_eq!(again.seen().vault_id, id);
    assert_eq!(again.items().len(), 2);
}

#[test]
fn exports_get_their_own_id() {
    let (v, _) = sample();
    let e = Vault::open(&v.export(b"transfer", T).unwrap(), b"transfer").unwrap();
    assert_ne!(e.seen().vault_id, v.seen().vault_id);
    assert_eq!(e.items().len(), 2);
}

#[test]
fn changing_the_password_replaces_the_vault_key() {
    let (mut v, _) = sample();
    let old_vault_key = v.vault_key.clone();
    v.change_password(b"new password", T).unwrap();
    let bytes = v.to_bytes();
    // Someone holding the old vault key can't open the body saved after the change.
    let f = parse(&bytes).unwrap();
    assert!(open(&subkey(&old_vault_key, b"vault body"), f.body_aad, f.body).is_err());
    // ...but the new password still opens everything.
    assert_eq!(Vault::open(&bytes, b"new password").unwrap().items().len(), 2);
}
