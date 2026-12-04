//! Whatever is typed or pasted as recovery words.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lockdown_core::{check_words, key_file_to_words, words_to_key_file};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let c = check_words(&text);
    match words_to_key_file(&text) {
        Ok(kf) => {
            assert!(c.complete, "words that rebuild a key file must check out");
            // Whatever form they were typed in, the key file they make writes out to words that make it again.
            assert_eq!(*words_to_key_file(&key_file_to_words(&kf)).unwrap(), *kf);
        }
        Err(_) => assert!(!c.complete, "words that check out must rebuild a key file"),
    }
});
