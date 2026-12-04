//! Writes a real vault, export and key file into corpus/ so the fuzzer starts from valid structure.
use lockdown_core::{encode_key_file, key_file_to_words, Field, Item, Kdf, Vault};

fn main() {
    let kf = [7u8; 32];
    let mut v = Vault::create(b"fuzz password", &kf, Kdf::TEST).unwrap();
    let it = Item {
        kind: "login".into(),
        title: "Example".into(),
        fields: vec![Field::new("Username", "me@example.com", false), Field::new("Password", "hunter2", true)],
        id: String::new(),
        favorite: false,
        created: 0,
        modified: 0,
        deleted: false,
    };
    v.upsert(it).unwrap();
    let put = |dir: &str, name: &str, bytes: &[u8]| {
        std::fs::create_dir_all(format!("corpus/{dir}")).unwrap();
        std::fs::write(format!("corpus/{dir}/{name}"), bytes).unwrap();
    };
    put("open_vault", "vault", &v.to_bytes());
    put("import", "export", &v.export(b"fuzz password").unwrap());
    put("key_file", "keyfile", &encode_key_file(&kf));
    put("recovery_words", "words", key_file_to_words(&kf).as_bytes());
}
