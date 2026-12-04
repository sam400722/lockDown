# Wycheproof test vectors

Known-answer and edge-case tests from [Project Wycheproof](https://github.com/C2SP/wycheproof) (started at Google,
now maintained by C2SP), for the building blocks of lockDown's encryption that it covers. Run by
`core/tests/wycheproof.rs` with `cargo test -p lockdown-core --test wycheproof`.

Copied unchanged from `testvectors_v1/` at commit `c0cfeee0654850a5f407628a00381e6e685227cd`.
Licence: Apache 2.0 (Wycheproof's).

| File | SHA-256 | Tests |
|---|---|---|
| `aes_gcm_siv_test.json` | `d96e4f8c0db1a5e3b395907120f9d417d599507e7a08a1f60babff09ae276a8d` | AES-GCM-SIV (RustCrypto `aes-gcm-siv` and `aws-lc-rs`) |
| `xchacha20_poly1305_test.json` | `a79de072571b90eb40c3a63ce0c7f75dcb4b62323c8870228e1f61dcc61d63a9` | XChaCha20-Poly1305 |
| `hmac_sha512_test.json` | `b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207` | HMAC-SHA-512 |
| `hmac_sha3_512_test.json` | `60cd4c3be286a9c6ce49d93ce6901762e3cd0ebbfc4f08ccfd5f2b595c641860` | HMAC-SHA3-512 |
| `hkdf_sha512_test.json` | `bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f` | HKDF-SHA-512 |

Not covered by Wycheproof, so not here: Serpent, Threefish-1024, Argon2id, scrypt, HKDF over SHA3-512. Serpent and
Threefish-1024 are checked against published vectors in `core/src/cascade/tests.rs`; Argon2id and scrypt rely on
their crates' own test suites.
