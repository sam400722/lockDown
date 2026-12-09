//! Tests that try to break the vault: wrong passwords and key files, every byte flipped, cut-short files,
//! downgraded or rewritten settings, old copies, the upgrade from lockDown v0.1, moving items between two
//! devices, and decoy vaults that mustn't give themselves away. (The seal's own tests, with official vectors and layer ablation, are in cascade/tests.rs.)

use super::*;

const T: Kdf = Kdf::TEST;
const PW: &[u8] = b"correct horse battery staple";
const KF: [u8; 32] = [0x4b; 32];

fn login(title: &str, pw: &str) -> Item {
    Item {
        id: String::new(),
        kind: "login".into(),
        title: title.into(),
        fields: vec![
            Field::new("Username", "sam", false),
            Field::new("Password", pw, true),
        ],
        favorite: false,
        created: 0,
        modified: 0,
        deleted: false,
    }
}

fn sample() -> (Vault, Vec<u8>) {
    let mut v = Vault::create(PW, &KF, T).unwrap();
    v.upsert(login("Email", "hunter2")).unwrap();
    v.upsert(Item { kind: "note".into(), title: "Safe code".into(), ..login("", "") }).unwrap();
    let bytes = v.to_bytes();
    (v, bytes)
}

fn open(bytes: &[u8], pw: &[u8]) -> Result<Vault, Error> {
    Vault::open(bytes, pw, &KF, T)
}

/// The header JSON and where it ends, for tests that rewrite it.
fn header_of(bytes: &[u8]) -> (String, usize) {
    let hlen = read_u32(bytes, 9).unwrap();
    (String::from_utf8(bytes[13..13 + hlen].to_vec()).unwrap(), 13 + hlen)
}

/// The file with its header replaced (lengths kept consistent).
fn with_header(bytes: &[u8], header: &str) -> Vec<u8> {
    let (_, end) = header_of(bytes);
    let mut out = bytes[..9].to_vec();
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&bytes[end..]);
    out
}

// ---------------------------------------------------------------------------------------------- the v1 seal (legacy)

#[test]
fn v1_seal_still_round_trips_for_reading_old_files() {
    let k = crypto::random_key();
    let a = crypto::seal(&k, b"aad", b"secret");
    assert_eq!(&crypto::open(&k, b"aad", &a).unwrap()[..], b"secret");
    assert!(crypto::open(&crypto::random_key(), b"aad", &a).is_err());
}

// ---------------------------------------------------------------------------------------------- the vault

#[test]
fn vault_round_trip_is_version_4() {
    let (_, bytes) = sample();
    assert_eq!(file_version(&bytes).unwrap(), 4);
    let v = open(&bytes, PW).unwrap();
    let items = v.items();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].title, "Email");
    assert_eq!(&*v.secret(&items[0].id, 1).unwrap(), "hunter2");
}

#[test]
fn wrong_password_or_wrong_key_file_is_reported_as_such() {
    let (_, bytes) = sample();
    assert_eq!(open(&bytes, b"correct horse battery stapler").err(), Some(Error::WrongKey));
    let mut other = KF;
    other[17] ^= 1;
    assert_eq!(Vault::open(&bytes, PW, &other, T).err(), Some(Error::WrongKey), "one bit of the key file");
    assert_eq!(Error::WrongKey.to_string(), "wrong password or key file");
}

#[test]
fn nothing_readable_in_the_file() {
    let (_, bytes) = sample();
    for needle in [&b"hunter2"[..], b"Email", b"Safe code", b"login", b"Username", b"generation", &KF[..8]] {
        assert!(!bytes.windows(needle.len()).any(|w| w == needle), "{:?} is visible", String::from_utf8_lossy(needle));
    }
}

/// Where this vault's own bytes are in a version 4 file: the header, its slot, and its sealed body.
fn own_bytes(v: &Vault, bytes: &[u8]) -> Vec<usize> {
    let f = parse_v4(bytes).unwrap();
    let base = |s: &[u8]| s.as_ptr() as usize - bytes.as_ptr() as usize;
    let slot = base(f.slots[v.space]);
    let region = base(f.regions[v.space]);
    let sealed = pad(&v.plain_data()).len() + cascade::OVERHEAD;
    (0..f.header.len()).chain(slot..slot + SLOT).chain(region..region + sealed).collect()
}

#[test]
fn every_flipped_byte_of_the_file_is_caught() {
    let (v, bytes) = sample();
    // Every byte the vault depends on: the header, its slot and its sealed body. (The other space and the random
    // bytes after the body can't be checked by this vault: they may be another vault's. Flipping them changes nothing
    // here, as the next test shows.) The KDFs run for each attempt, so every header byte and a spread of the rest.
    let own = own_bytes(&v, &bytes);
    let (_, hend) = header_of(&bytes);
    let rest: Vec<usize> = own.iter().copied().filter(|&i| i >= hend).collect();
    let step = (rest.len() / 300).max(1);
    let positions: Vec<usize> = (0..hend).chain(rest.iter().copied().step_by(step)).chain([*rest.last().unwrap()]).collect();
    for i in positions {
        let mut t = bytes.clone();
        t[i] ^= 0x01;
        assert!(open(&t, PW).is_err(), "flipping byte {i} went unnoticed");
    }
}

#[test]
fn bytes_outside_the_vault_change_nothing_in_it() {
    let (v, bytes) = sample();
    let own: std::collections::HashSet<usize> = own_bytes(&v, &bytes).into_iter().collect();
    let mut t = bytes.clone();
    for (i, b) in t.iter_mut().enumerate() {
        if !own.contains(&i) {
            *b ^= 0xff;
        }
    }
    let back = open(&t, PW).unwrap();
    assert_eq!(back.items().len(), 2);
    assert_eq!(&*back.secret(&back.items()[0].id, 1).unwrap(), "hunter2");
}

#[test]
fn cut_short_or_extended_files_are_caught() {
    let (_, bytes) = sample();
    for cut in [0, 5, 9, 13, 40, bytes.len() / 2, bytes.len() - 1] {
        assert!(open(&bytes[..cut], PW).is_err(), "cut at {cut}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(open(&longer, PW).is_err(), "the two regions must be the same size");
}

#[test]
fn header_cannot_be_rewritten_to_weaker_settings() {
    let (_, bytes) = sample();
    let (h, _) = header_of(&bytes);
    let attempts = [
        // fewer or different layers, LD-1 switched on, no key file, another mode
        h.replace(",\"threefish-1024-ctr\"", ""),
        h.replace("serpent-256-ctr", "identity"),
        h.replace("\"ld1\":false", "\"ld1\":true"),
        h.replace("\"factor\":\"keyfile\"", "\"factor\":\"none\""),
        h.replace("\"mode\":\"paranoid\"", "\"mode\":\"v1\""),
        // lighter key derivation (same length, so only the seals can catch it) and an unknown extra field
        h.replace("\"t\":1", "\"t\":2"),
        h.replace("\"log_n\":10", "\"log_n\":11"),
        h.replacen('{', "{\"extra\":1,", 1),
    ];
    for a in attempts {
        assert_ne!(a, h, "test didn't change the header");
        assert!(open(&with_header(&bytes, &a), PW).is_err(), "accepted header {a}");
    }
    // Absurd settings are refused before any work is done.
    assert!(KdfParams { m_kib: u32::MAX, t: 1, p: 1 }.check().is_err());
    // The old ceiling (4 GiB, 32 passes) would keep a crafted file's unlock attempt busy for minutes.
    assert!(KdfParams { m_kib: 4 * 1024 * 1024, t: 32, p: 16 }.check().is_err());
    assert!(KdfParams { m_kib: 2 * 1024 * 1024, t: 8, p: 4 }.check().is_err());
    for honest in [KdfParams::DESKTOP, KdfParams::MOBILE, KdfParams::TEST] {
        honest.check().unwrap();
    }
    assert!(ScryptParams { log_n: 30, r: 8, p: 1 }.check().is_err());
}

#[test]
fn a_file_cant_be_relabelled_another_version() {
    let (v, bytes) = sample();
    let mut t = bytes.clone();
    for other in [1, 2, 3] {
        t[8] = other;
        assert!(open(&t, PW).is_err(), "version 4 relabelled {other} opened");
    }
    // ...nor a version 2 file relabelled 3, or a version 3 file relabelled 2 or 4.
    let mut old = v.to_bytes_old(2);
    old[8] = 3;
    assert!(open(&old, PW).is_err());
    let mut old = v.to_bytes_old(3);
    for other in [2, 4] {
        old[8] = other;
        assert!(open(&old, PW).is_err(), "version 3 relabelled {other} opened");
    }
    t[8] = 5;
    assert_eq!(open(&t, PW).err(), Some(Error::Format("made by a newer version of lockDown")));
}

#[test]
fn version_2_and_3_files_open_and_are_saved_as_version_4() {
    for version in [2, 3] {
        let (mut v, _) = sample();
        v.next_bytes();
        let old = v.to_bytes_old(version);
        assert_eq!(file_version(&old).unwrap(), version);
        assert_eq!(open(&old, b"nope").err(), Some(Error::WrongKey));
        let mut back = open(&old, PW).unwrap();
        assert!(back.needs_save(), "a version {version} file must be re-saved");
        assert_eq!(back.items().len(), 2);
        assert_eq!(back.seen(), v.seen(), "same vault id and save count");
        let new = back.next_bytes();
        assert_eq!(file_version(&new).unwrap(), 4);
        assert_eq!(header_of(&new).0, header_of(&old).0, "same settings and salts");
        assert!(!open(&new, PW).unwrap().needs_save());
    }
}

#[test]
fn size_is_padded() {
    let a = Vault::create(b"pw", &KF, T).unwrap().to_bytes();
    let mut v = Vault::create(b"pw", &KF, T).unwrap();
    for i in 0..10 {
        v.upsert(login(&format!("site {i}"), "x")).unwrap();
    }
    assert_eq!(a.len(), v.to_bytes().len(), "0 and 10 items should be the same size");
}

#[test]
fn change_password_keeps_items_and_the_key_file() {
    let (mut v, _) = sample();
    v.change_password(b"new password").unwrap();
    let bytes = v.to_bytes();
    assert_eq!(open(&bytes, PW).err(), Some(Error::WrongKey));
    assert_eq!(open(&bytes, b"new password").unwrap().items().len(), 2);
    assert_eq!(Vault::open(&bytes, b"new password", &[0; 32], T).err(), Some(Error::WrongKey), "key file still needed");
}

#[test]
fn changing_the_password_replaces_the_vault_key() {
    let (mut v, _) = sample();
    let old_vault_key = v.vault_key.open_array::<64>();
    v.change_password(b"new password").unwrap();
    let bytes = v.to_bytes();
    // Someone holding the old vault key can't open the body saved after the change.
    let f = parse_v4(&bytes).unwrap();
    let sealed = pad(&v.plain_data()).len() + cascade::OVERHEAD;
    let aad = body_aad(f.header, v.space, f.slots[v.space]);
    assert!(cascade::open(&Roots::from_vault_key(&old_vault_key), &aad, &f.regions[v.space][..sealed], Format::V3).is_err());
    // ...but the new password still opens everything.
    assert_eq!(open(&bytes, b"new password").unwrap().items().len(), 2);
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

// ---------------------------------------------------------------------------------------------- old copies

#[test]
fn an_old_copy_of_the_vault_is_caught() {
    let (mut v, _) = sample();
    let old = v.next_bytes(); // save 1: has "Email" with hunter2
    v.upsert(login("Bank", "s3cret")).unwrap();
    let new = v.next_bytes(); // save 2
    let device = open(&new, PW).unwrap().seen();
    assert_eq!(device.generation, 2);

    let back = open(&old, PW).unwrap();
    assert_eq!(back.check_rollback(Some(&device)), Err(Error::RolledBack { found: 1, expected: 2 }));
    // The current file, a newer one, a first open and a different vault all pass.
    assert!(open(&new, PW).unwrap().check_rollback(Some(&device)).is_ok());
    assert!(back.check_rollback(None).is_ok());
    let other = Vault::create(b"another vault", &KF, T).unwrap();
    assert!(other.check_rollback(Some(&device)).is_ok());
}

// ---------------------------------------------------------------------------------------------- upgrading v0.1

fn v1_data() -> VaultData {
    let (v, _) = sample();
    { let mut d = VaultData::default(); d.items = v.plain_data().items.clone(); d.generation = 7; d }
}

#[test]
fn a_v1_vault_is_upgraded_on_first_open() {
    let old = legacy::write_v1(&v1_data(), PW, KdfParams::TEST);
    assert_eq!(file_version(&old).unwrap(), 1);
    // Wrong password still says so.
    assert_eq!(open(&old, b"nope").err(), Some(Error::WrongKey));

    let mut v = open(&old, PW).unwrap();
    assert!(v.needs_save(), "an upgraded vault must be saved");
    assert_eq!(v.items().len(), 2);
    assert!(!v.seen().vault_id.is_empty(), "the upgrade gives it a vault id");
    let id = v.seen().vault_id;
    let new = v.next_bytes();
    assert!(!v.needs_save());

    // The saved file is Paranoid: version 3, needs the key file, keeps the items, id and save count.
    assert_eq!(file_version(&new).unwrap(), 4);
    assert_eq!(Vault::open(&new, PW, &[0; 32], T).err(), Some(Error::WrongKey), "key file now required");
    let again = open(&new, PW).unwrap();
    assert_eq!(again.items().len(), 2);
    assert_eq!(again.seen(), Seen { vault_id: id, generation: 8 });
}

#[test]
fn old_v1_exports_still_import() {
    let old_export = legacy::write_v1(&v1_data(), b"transfer pw", KdfParams::TEST);
    let mut v = Vault::create(PW, &KF, T).unwrap();
    assert_eq!(v.import(&old_export, b"wrong").err(), Some(Error::WrongKey));
    assert_eq!(v.import(&old_export, b"transfer pw").unwrap().added, 2);
}

// ---------------------------------------------------------------------------------------------- moving between devices

#[test]
fn export_and_import_between_two_devices() {
    // Phone and PC each have a vault with their own master password, and the same key file.
    let (mut pc, _) = sample();
    let mut phone = Vault::create(b"phone pin phrase", &KF, T).unwrap();
    phone.upsert(login("Bank", "b4nk")).unwrap();

    // PC -> phone.
    let file = pc.export(b"transfer pw").unwrap();
    assert_eq!(file_version(&file).unwrap(), 4);
    assert_eq!(phone.import(&file, b"wrong").err(), Some(Error::WrongKey));
    let r = phone.import(&file, b"transfer pw").unwrap();
    assert_eq!((r.added, r.updated), (2, 0));
    assert_eq!(phone.items().len(), 3);

    // Edit on the phone, delete on the phone, then phone -> PC.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let email = phone.items().iter().find(|i| i.title == "Email").unwrap().id.clone();
    let note = phone.items().iter().find(|i| i.title == "Safe code").unwrap().id.clone();
    let mut e = phone.get(&email).unwrap().clone();
    e.fields[1].value = "new-pass".into(); // a new value replaces the sealed one
    phone.upsert(e).unwrap();
    phone.delete(&note).unwrap();
    let back = phone.export(b"transfer pw").unwrap();
    let r = pc.import(&back, b"transfer pw").unwrap();
    assert_eq!((r.added, r.updated, r.deleted), (1, 1, 1));
    let titles: Vec<_> = pc.items().iter().map(|i| i.title.clone()).collect();
    assert_eq!(titles, ["Bank", "Email"]);
    assert_eq!(&*pc.secret(&email, 1).unwrap(), "new-pass");

    // Importing the same file again changes nothing; an older copy never overwrites a newer edit.
    assert_eq!(pc.import(&back, b"transfer pw").unwrap().unchanged, 3);
    assert_eq!(pc.import(&file, b"transfer pw").unwrap().updated, 0);
    assert_eq!(&*pc.secret(&email, 1).unwrap(), "new-pass");
}

// ---------------------------------------------------------------------------------------------- secrets in memory

#[test]
fn passwords_and_keys_are_sealed_in_memory_while_unlocked() {
    let (_, bytes) = sample();
    let v = open(&bytes, PW).unwrap();
    let item = v.items()[0];
    assert_eq!(item.title, "Email");
    // The password isn't in the item at all: its value is empty and the sealed copy isn't the plaintext.
    let pw = &item.fields[1];
    assert!(pw.secret && pw.value.is_empty() && pw.has_value());
    let raw = pw.sealed.as_ref().unwrap().raw();
    assert!(!raw.windows(7).any(|w| w == b"hunter2"));
    // Non-secret fields stay as they are.
    assert_eq!(item.fields[0].value, "sam");
    // Keys: none of the in-memory buffers is the key file.
    assert!(!v.key_file.raw().windows(8).any(|w| w == &KF[..8]));
    assert_eq!(*v.key_file(), KF);
    // One field decrypts on demand; a wrong index or id gives nothing.
    assert_eq!(&*v.secret(&item.id, 1).unwrap(), "hunter2");
    assert_eq!(&*v.secret(&item.id, 0).unwrap(), "sam");
    assert!(v.secret(&item.id, 9).is_none() && v.secret("nope", 1).is_none());
}

#[test]
fn saving_an_item_without_its_password_keeps_the_password() {
    // The edit form never receives the password: it sends the field back empty, which means "unchanged".
    let (mut v, _) = sample();
    let id = v.items()[0].id.clone();
    let mut form = v.get(&id).unwrap().clone();
    for f in &mut form.fields {
        f.sealed = None; // what the page sends: plain JSON, no sealed values
    }
    form.fields.push(Field::new("Password", "", true)); // a second, new password field left empty
    form.title = "Email (work)".into();
    v.upsert(form.clone()).unwrap();
    assert_eq!(&*v.secret(&id, 1).unwrap(), "hunter2", "the password survived an edit that didn't send it");
    assert_eq!(&*v.secret(&id, 2).unwrap(), "", "a new empty password field stays empty");
    let reopened = open(&v.to_bytes(), PW).unwrap();
    assert_eq!(&*reopened.secret(&id, 1).unwrap(), "hunter2", "and it is saved");
    // A new value replaces it.
    form.fields[1].value = "changed".into();
    v.upsert(form).unwrap();
    assert_eq!(&*v.secret(&id, 1).unwrap(), "changed");
}

#[test]
fn only_password_fields_are_secret_whatever_the_caller_says() {
    let mut v = Vault::create(PW, &KF, T).unwrap();
    let mut it = login("Site", "pw1");
    it.fields.push(Field::new("Notes", "not secret", true)); // a caller claiming a note is secret
    it.fields.push(Field::new("Wifi password", "pw2", false)); // ...or a password isn't
    let id = v.upsert(it).unwrap();
    let f = &v.get(&id).unwrap().fields;
    assert_eq!(f.iter().map(|f| f.secret).collect::<Vec<_>>(), [false, true, false, true]);
    assert_eq!(f[2].value, "not secret");
    assert!(f[3].value.is_empty());
    assert_eq!(&*v.secret(&id, 3).unwrap(), "pw2");
}

#[test]
fn an_export_needs_the_key_file_too() {
    let (pc, _) = sample();
    let file = pc.export(b"transfer pw").unwrap();
    // A device with a different key file can't import it, even with the right export password.
    let mut stranger = Vault::create(b"stranger", &[9; 32], T).unwrap();
    assert_eq!(stranger.import(&file, b"transfer pw").err(), Some(Error::WrongKey));
    // Nor can anyone open it as a vault without the key file.
    assert_eq!(Vault::open(&file, b"transfer pw", &[9; 32], T).err(), Some(Error::WrongKey));
}

#[test]
fn exports_get_their_own_id_and_keys() {
    let (v, bytes) = sample();
    let file = v.export(b"transfer").unwrap();
    let e = open(&file, b"transfer").unwrap();
    assert_ne!(e.seen().vault_id, v.seen().vault_id);
    assert_eq!(e.items().len(), 2);
    assert_ne!(header_of(&file).0, header_of(&bytes).0, "fresh salts");
}

/// Not a test: writes a lockDown v0.1 vault for the desktop end-to-end test of the upgrade
/// (tests/e2e_desktop.py runs it with `--ignored`). The app itself can't write this format.
#[test]
#[ignore]
fn write_v1_fixture() {
    let path = std::env::var("LOCKDOWN_V1_FIXTURE").expect("set LOCKDOWN_V1_FIXTURE");
    let pw = std::env::var("LOCKDOWN_V1_PASSWORD").expect("set LOCKDOWN_V1_PASSWORD");
    let mut data = VaultData::default(); data.items = vec![login("Old Bank", "old-secret-pw")]; data.generation = 3;
    std::fs::write(path, legacy::write_v1(&data, pw.as_bytes(), KdfParams::TEST)).unwrap();
}

// ---------------------------------------------------------------------------------------------- email aliases

#[test]
fn alias_domains_are_checked_and_tidied() {
    for (input, want) in [
        ("yourname.anonaddy.com", "yourname.anonaddy.com"),
        ("  @YourName.AnonAddy.com. ", "yourname.anonaddy.com"),
        ("my-domain.co.uk", "my-domain.co.uk"),
        // A pasted alias on your own domain: its domain is used.
        ("github.k7x2m9@YourName.anonaddy.me", "yourname.anonaddy.me"),
    ] {
        assert_eq!(normalize_alias_domain(input).as_deref(), Ok(want), "{input:?}");
    }
    for bad in ["", "localhost", "no spaces.com", "-bad.com", "bad-.com", "a..com", "x.123", "émail.fr", "a.b/c", "a@b@", "@"] {
        assert_eq!(normalize_alias_domain(bad), Err(AliasError::BadDomain), "{bad:?}");
    }
    assert_eq!(normalize_alias_domain(&format!("{}.com", "a".repeat(64))), Err(AliasError::BadDomain));
    // A service's shared domain, typed or as part of an alias made on its website, is explained, not just refused.
    for shared in ["anonaddy.me", "h6m1rtes@anonaddy.me", " AnonAddy.com ", "x.y@passmail.net", "duck.com"] {
        assert!(matches!(normalize_alias_domain(shared), Err(AliasError::SharedDomain(_))), "{shared:?}");
    }
    assert_eq!(
        normalize_alias_domain("h6m1rtes@anonaddy.me").unwrap_err().to_string(),
        "the domain anonaddy.me is shared by everyone on the service, so new aliases can't be made on it. Use your own username \
         domain instead, like yourname.anonaddy.me (on addy.io it's on the Usernames page)"
    );
}

#[test]
fn aliases_are_random_well_formed_and_need_a_domain() {
    assert_eq!(generate_alias(""), Err(AliasError::NoDomain));
    assert_eq!(generate_alias("not a domain"), Err(AliasError::BadDomain));

    let a = generate_alias("Me.AnonAddy.com").unwrap();
    let (local, domain) = a.split_once('@').unwrap();
    assert_eq!(domain, "me.anonaddy.com");
    assert_eq!(local.len(), 10);
    assert!(local.bytes().all(|b| b"abcdefghijkmnpqrstuvwxyz23456789".contains(&b)), "{local}");

    let many: std::collections::HashSet<String> = (0..200).map(|_| generate_alias("me.anonaddy.com").unwrap()).collect();
    assert_eq!(many.len(), 200, "aliases repeat");
}

#[test]
fn the_screenshot_setting_is_inside_the_encrypted_body() {
    let (mut v, _) = sample();
    assert!(!v.allow_screenshots(), "off unless turned on");
    let before = v.to_bytes();
    v.set_allow_screenshots(true);
    let bytes = v.to_bytes();
    assert!(open(&bytes, PW).unwrap().allow_screenshots(), "saved");
    // Tampering with the file to turn it on is caught like any other edit.
    let mut forged = before.clone();
    let last = *own_bytes(&v, &before).last().unwrap();
    forged[last - 40] ^= 1;
    assert!(open(&forged, PW).is_err());
    // Exports don't carry it: each vault decides for itself.
    let mut fresh = Vault::create(b"another device", &KF, T).unwrap();
    fresh.import(&v.export(b"transfer pw").unwrap(), b"transfer pw").unwrap();
    assert!(!fresh.allow_screenshots());
}

#[test]
fn the_alias_domain_is_saved_encrypted_and_carried_by_exports() {
    let (mut v, _) = sample();
    assert_eq!(v.alias_domain(), "");
    assert_eq!(v.set_alias_domain("bad domain"), Err(AliasError::BadDomain));
    assert_eq!(v.set_alias_domain(" @Me.AnonAddy.com ").as_deref(), Ok("me.anonaddy.com"));
    let bytes = v.to_bytes();
    assert!(!bytes.windows(7).any(|w| w == b"anonadd"), "the alias domain is visible in the file");
    assert_eq!(open(&bytes, PW).unwrap().alias_domain(), "me.anonaddy.com");

    // An export brings it to a device that has none, and never overwrites one that does.
    let file = v.export(b"transfer pw").unwrap();
    let mut fresh = Vault::create(b"another device", &KF, T).unwrap();
    fresh.import(&file, b"transfer pw").unwrap();
    assert_eq!(fresh.alias_domain(), "me.anonaddy.com");
    let mut other = Vault::create(b"third device", &KF, T).unwrap();
    other.set_alias_domain("mine.example.org").unwrap();
    other.import(&file, b"transfer pw").unwrap();
    assert_eq!(other.alias_domain(), "mine.example.org");

    // Clearing it works, and a vault without one is written without the field.
    assert_eq!(v.set_alias_domain("  ").as_deref(), Ok(""));
    assert_eq!(open(&v.to_bytes(), PW).unwrap().alias_domain(), "");
}

#[test]
fn recovery_words_match_the_bip39_test_vectors() {
    // From BIP39's published vectors (256-bit entropy).
    for (bytes, want) in [
        ([0x00u8; 32], "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"),
        ([0x7f; 32], "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"),
        ([0x80; 32], "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"),
        ([0xff; 32], "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"),
    ] {
        assert_eq!(key_file_to_words(&bytes).as_str(), want);
        assert_eq!(*words_to_key_file(want).unwrap(), bytes);
    }
}

#[test]
fn recovery_words_round_trip_and_forgive_how_they_are_typed() {
    for _ in 0..50 {
        let kf = new_key_file();
        let words = key_file_to_words(&kf);
        assert_eq!(words.split(' ').count(), WORD_COUNT);
        assert_eq!(*words_to_key_file(&words).unwrap(), *kf);
        // Capitals, numbering, commas, new lines, and only the first four letters.
        let messy: String = words.split(' ').enumerate()
            .map(|(i, w)| format!("{}. {}{}", i + 1, w[..w.len().min(4)].to_uppercase(), if i % 6 == 5 { "\n" } else { ", " }))
            .collect();
        assert_eq!(*words_to_key_file(&messy).unwrap(), *kf, "{messy}");
        assert!(check_words(&messy).complete);
    }
}

#[test]
fn recovery_word_mistakes_are_caught_without_repeating_the_words() {
    let kf = [0x5au8; 32];
    let words = key_file_to_words(&kf);
    let list: Vec<&str> = words.split(' ').collect();

    assert_eq!(words_to_key_file(&list[..23].join(" ")), Err(WordsError::WrongCount(23)));
    assert_eq!(words_to_key_file(""), Err(WordsError::WrongCount(0)));
    let mut typo = list.clone();
    typo[6] = "qqqq";
    assert_eq!(words_to_key_file(&typo.join(" ")), Err(WordsError::UnknownWord(7)));
    // "ab" is too short to name one word.
    typo[6] = "ab";
    assert_eq!(words_to_key_file(&typo.join(" ")), Err(WordsError::UnknownWord(7)));
    // Two different words swapped: still all real words, so the checksum has to catch it (it misses 1 in 256).
    let mut swapped = list.clone();
    let j = (1..24).find(|&j| swapped[j] != swapped[0]).unwrap();
    swapped.swap(0, j);
    assert_eq!(words_to_key_file(&swapped.join(" ")), Err(WordsError::Checksum));
    for e in [WordsError::UnknownWord(7), WordsError::Checksum, WordsError::WrongCount(3)] {
        assert!(list.iter().all(|w| !e.to_string().contains(&format!(" {w} "))), "{e}");
    }

    let c = check_words(&list[..5].join(" "));
    assert_eq!(c, WordsCheck { count: 5, unknown: None, complete: false });
    let c = check_words(&format!("{} zzzz {}", list[0], list[1]));
    assert_eq!(c, WordsCheck { count: 3, unknown: Some(2), complete: false });
    assert!(check_words(&words).complete);
}

#[test]
fn recovery_words_survive_tricky_input() {
    let kf = new_key_file();
    let words = key_file_to_words(&kf);
    let list: Vec<&str> = words.split(' ').collect();
    let ok = |text: &str| assert_eq!(*words_to_key_file(text).unwrap(), *kf, "{text:?}");

    // Tabs, new lines, Windows line ends, runs of spaces, leading and trailing space.
    ok(&format!("  {}  ", list.join("\t")));
    ok(&list.join("\r\n"));
    ok(&list.join("   ,  "));
    ok(&list.join(";"));
    // Numbering in its usual forms, glued on or spaced.
    ok(&list.iter().enumerate().map(|(i, w)| format!("{}){w}", i + 1)).collect::<Vec<_>>().join(" "));
    ok(&list.iter().enumerate().map(|(i, w)| format!("{}: {w}", i + 1)).collect::<Vec<_>>().join("\n"));
    // The longest list there can be, numbered and comma-separated, fits in a password box (512 characters).
    let mut longest: Vec<&str> = include_str!("bip39_english.txt").split_whitespace().collect();
    longest.sort_by_key(|w| std::cmp::Reverse(w.len()));
    let pasted: String = longest[..24].iter().enumerate().map(|(i, w)| format!("{}. {w},\n", i + 1)).collect();
    assert!(pasted.chars().count() < 512, "{}", pasted.len());
    assert_eq!(check_words(&pasted).count, 24);

    // Too many words, empty, only separators.
    assert_eq!(words_to_key_file(&format!("{} zoo", words.as_str())), Err(WordsError::WrongCount(25)));
    for blank in ["", "   ", "\n\t", ",,, ;;", "1. 2. 3."] {
        assert_eq!(words_to_key_file(blank), Err(WordsError::WrongCount(0)), "{blank:?}");
    }
    // A word with letters past the real one, or a near miss, isn't guessed at.
    let mut bad = list.clone();
    let longer = format!("{}x", list[3]);
    bad[3] = &longer;
    assert_eq!(words_to_key_file(&bad.join(" ")), Err(WordsError::UnknownWord(4)));
    // Accents, other scripts, emoji, control characters and a lone combining mark: refused, never a panic.
    for odd in ["abandón", "абандон", "aban\u{301}", "🔑", "zoo\u{0}", "\u{301}", "ＡＢＡＮＤＯＮ"] {
        let mut t = list.clone();
        t[0] = odd;
        assert!(matches!(words_to_key_file(&t.join(" ")), Err(WordsError::UnknownWord(1))), "{odd:?}");
        let _ = check_words(odd);
    }
    // A three-letter word that starts longer ones ("act", "action") is read as itself.
    assert_eq!(check_words("act").unknown, None);
    let mut withact = vec!["act"; 23];
    withact.push("act");
    let _ = words_to_key_file(&withact.join(" ")); // checksum decides; no panic either way
    // A huge paste doesn't hang or panic.
    let _ = check_words(&"abandon ".repeat(100_000));
}

// ---------------------------------------------------------------------------------------------- decoy vaults

const DECOY: &[u8] = b"a decoy password for show";

/// The sample vault with a decoy holding one harmless login, saved. Returns the real vault and the file.
fn with_decoy() -> (Vault, Vec<u8>) {
    let (mut v, _) = sample();
    v.create_decoy(DECOY).unwrap();
    let bytes = v.next_bytes();
    let mut d = open(&bytes, DECOY).unwrap();
    d.upsert(login("Weather forum", "sunny123")).unwrap();
    let bytes = d.next_bytes();
    (v, bytes)
}

#[test]
fn each_password_opens_its_own_vault_and_only_that() {
    let (_, bytes) = with_decoy();
    let real = open(&bytes, PW).unwrap();
    let decoy = open(&bytes, DECOY).unwrap();
    assert_eq!(real.items().iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Email", "Safe code"]);
    assert_eq!(decoy.items().iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Weather forum"]);
    assert_ne!(real.seen().vault_id, decoy.seen().vault_id);
    assert_ne!(real.space, decoy.space);
    assert_eq!(open(&bytes, b"neither").err(), Some(Error::WrongKey));
    assert_eq!(Vault::open(&bytes, DECOY, &[1; 32], T).err(), Some(Error::WrongKey), "the decoy needs the key file too");
}

#[test]
fn saving_either_vault_keeps_the_other_intact() {
    let (_, bytes) = with_decoy();
    // The real vault grows well past the regions' size; the decoy must survive being moved along.
    let mut real = open(&bytes, PW).unwrap();
    for i in 0..1500 {
        real.upsert(login(&format!("site {i} with a longish title to fill the body"), "pw")).unwrap();
    }
    let grown = real.next_bytes();
    assert!(grown.len() > bytes.len());
    let mut decoy = open(&grown, DECOY).unwrap();
    assert_eq!(decoy.items().len(), 1);
    decoy.upsert(login("Recipes", "pasta")).unwrap();
    let after = decoy.next_bytes();
    assert_eq!(after.len(), grown.len(), "a small vault doesn't shrink the file");
    assert_eq!(open(&after, PW).unwrap().items().len(), 1502);
    assert_eq!(open(&after, DECOY).unwrap().items().len(), 2);
}

#[test]
fn a_file_with_a_decoy_looks_like_one_without() {
    // Same size and layout, the same header, and no byte statistic that sets the used space apart from filler.
    let (v, plain) = sample();
    let (_, decoyed) = with_decoy();
    assert_eq!(plain.len(), decoyed.len(), "same size with and without a decoy");
    let (h1, _) = header_of(&plain);
    let (h2, _) = header_of(&decoyed);
    assert_eq!(h1.len(), h2.len());
    // Each space of the decoyed file (slot, then body and filler) should look like random bytes: count how often
    // each byte value appears and compare with what random data gives (a chi-squared test, loose bound).
    let f = parse_v4(&decoyed).unwrap();
    for space in [0, 1] {
        for part in [f.slots[space], f.regions[space]] {
            let mut counts = [0f64; 256];
            for &b in part {
                counts[b as usize] += 1.0;
            }
            let e = part.len() as f64 / 256.0;
            let chi: f64 = counts.iter().map(|c| (c - e) * (c - e) / e).sum();
            assert!(chi < 400.0, "space {space} doesn't look random (chi² {chi:.0})");
        }
    }
    let _ = v;
}

#[test]
fn small_and_middling_vaults_make_files_of_one_size() {
    let empty = Vault::create(b"pw", &KF, T).unwrap().to_bytes();
    let mut v = Vault::create(b"pw", &KF, T).unwrap();
    for i in 0..500 {
        v.upsert(login(&format!("site {i}"), "a password of some length")).unwrap();
    }
    assert_eq!(empty.len(), v.to_bytes().len(), "an empty vault and one with 500 logins should be the same size");
}

#[test]
fn the_vault_lands_in_a_random_space() {
    let spaces: std::collections::HashSet<usize> = (0..40).map(|_| Vault::create(b"pw", &KF, T).unwrap().space).collect();
    assert_eq!(spaces.len(), 2, "always the same space would tell an attacker where to look");
}

#[test]
fn a_decoy_password_must_differ_and_a_new_password_mustnt_open_the_other_space() {
    let (mut v, _) = sample();
    assert_eq!(v.create_decoy(PW).err(), Some(Error::PasswordInUse));
    v.create_decoy(DECOY).unwrap();
    assert_eq!(v.change_password(DECOY).err(), Some(Error::PasswordInUse), "both spaces would open with it");
    v.change_password(b"a fresh master password").unwrap();
    let bytes = v.to_bytes();
    assert_eq!(open(&bytes, b"a fresh master password").unwrap().items().len(), 2);
    assert_eq!(open(&bytes, DECOY).unwrap().items().len(), 0, "the decoy survives the real password's change");
    // ...and the other way round: changing the decoy's password leaves the real vault alone.
    let mut d = open(&bytes, DECOY).unwrap();
    d.change_password(b"another decoy").unwrap();
    let bytes = d.next_bytes();
    assert_eq!(open(&bytes, b"a fresh master password").unwrap().items().len(), 2);
    assert_eq!(open(&bytes, b"another decoy").unwrap().items().len(), 0);
}

#[test]
fn a_new_decoy_replaces_the_old_one() {
    let (mut v, bytes) = with_decoy();
    v = open(&bytes, PW).map(|_| v).unwrap();
    let mut real = open(&bytes, PW).unwrap();
    real.create_decoy(b"second decoy").unwrap();
    let bytes = real.next_bytes();
    assert_eq!(open(&bytes, DECOY).err(), Some(Error::WrongKey), "the first decoy is gone");
    assert_eq!(open(&bytes, b"second decoy").unwrap().items().len(), 0);
    assert_eq!(open(&bytes, PW).unwrap().items().len(), 2);
    let _ = v;
}

#[test]
fn the_spaces_cant_be_swapped() {
    let (_, bytes) = with_decoy();
    let f = parse_v4(&bytes).unwrap();
    let mut swapped = f.header.to_vec();
    for part in [f.slots[1], f.slots[0], f.regions[1], f.regions[0]] {
        swapped.extend_from_slice(part);
    }
    assert!(open(&swapped, PW).is_err());
    assert!(open(&swapped, DECOY).is_err());
}

#[test]
fn rollback_records_say_nothing_without_the_vault_id() {
    let s = Seen { vault_id: "0123456789abcdef0123456789abcdef".into(), generation: 41 };
    let r = s.seal();
    assert_eq!(Seen::open(&r, &s.vault_id), Some(41));
    assert_eq!(Seen::open(&r, "fedcba9876543210fedcba9876543210"), None);
    assert_ne!(r, s.seal(), "fresh nonce each time, so two records of one vault can't be matched");
    assert!(!r.contains("0123") && !r.contains("41"));
    let filler = Seen::filler();
    assert_eq!(filler.len(), r.len(), "filler looks like a record");
    assert_eq!(Seen::open(&filler, &s.vault_id), None);
    assert_eq!(Seen::open("not base64!", &s.vault_id), None);
}
