//! Recovery words: the key file written out as 24 words, so a lost key file can be rebuilt from paper.
//!
//! The words *are* the key file, not a second way in: the vault still needs the master password with them, so a
//! sheet of words found by someone else opens nothing on its own. The encoding is BIP39's (the standard English
//! list of 2048 words, `bip39_english.txt`, unchanged): 256 bits of key file plus the first 8 bits of its SHA-256,
//! 11 bits a word. The checksum catches a mistyped or swapped word, and every word is told apart by its first four
//! letters, so those are enough when typing them back.

use crate::{KeyFile, KEY_FILE_LEN};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// How many words a key file takes.
pub const WORD_COUNT: usize = 24;

const LIST: &str = include_str!("bip39_english.txt");

fn list() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| LIST.lines().map(str::trim).filter(|w| !w.is_empty()).collect())
}

/// What's wrong with a set of recovery words. Never repeats a word back, so an error message carries no part of it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WordsError {
    #[error("there should be 24 recovery words; that's {0}")]
    WrongCount(usize),
    #[error("word {0} isn't one of the recovery words; check its spelling")]
    UnknownWord(usize),
    #[error("the words don't check out: one is probably mistyped or two are swapped")]
    Checksum,
}

/// The key file as 24 words, separated by single spaces.
pub fn key_file_to_words(kf: &[u8; KEY_FILE_LEN]) -> Zeroizing<String> {
    let check = Sha256::digest(kf)[0];
    let mut bits = Zeroizing::new([0u8; KEY_FILE_LEN + 1]);
    bits[..KEY_FILE_LEN].copy_from_slice(kf);
    bits[KEY_FILE_LEN] = check;
    let words = list();
    let mut out = Zeroizing::new(String::with_capacity(WORD_COUNT * 9));
    for i in 0..WORD_COUNT {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(words[index_at(&bits[..], i * 11)]);
    }
    out
}

/// The 11-bit number starting at bit `at` (most significant bit first).
fn index_at(bits: &[u8], at: usize) -> usize {
    (0..11).fold(0, |n, k| {
        let b = at + k;
        (n << 1) | ((bits[b / 8] >> (7 - b % 8)) & 1) as usize
    })
}

/// The position in the list of one typed word: the whole word, or at least its first four letters (three-letter
/// words are whole already). Case doesn't matter.
fn lookup(typed: &str) -> Option<usize> {
    let w = typed.to_ascii_lowercase();
    let words = list();
    if let Ok(i) = words.binary_search(&w.as_str()) {
        return Some(i);
    }
    if w.len() < 4 {
        return None;
    }
    // Every word is unique in its first four letters, so a typed start that long names at most one.
    let mut hits = words.iter().enumerate().filter(|(_, x)| x.starts_with(w.as_str()));
    match (hits.next(), hits.next()) {
        (Some((i, _)), None) => Some(i),
        _ => None,
    }
}

/// Splits typed words: any spaces, commas or new lines between them, and numbering such as `1.` or `12)` dropped.
pub fn split(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .map(|w| w.trim_start_matches(|c: char| c.is_ascii_digit()).trim_start_matches(['.', ')', ':']))
        .filter(|w| !w.is_empty())
}

/// How far along typed recovery words are, for the page to show while they're typed: how many words there are,
/// the first one (counted from 1) that isn't a recovery word, and whether all 24 check out. The words themselves
/// stay out of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct WordsCheck {
    pub count: usize,
    pub unknown: Option<usize>,
    pub complete: bool,
}

pub fn check_words(text: &str) -> WordsCheck {
    let mut count = 0;
    let mut unknown = None;
    for w in split(text) {
        count += 1;
        if unknown.is_none() && lookup(w).is_none() {
            unknown = Some(count);
        }
    }
    WordsCheck { count, unknown, complete: count == WORD_COUNT && unknown.is_none() && words_to_key_file(text).is_ok() }
}

/// The key file back from its 24 words (typed with any spacing, case or numbering; first four letters are enough).
pub fn words_to_key_file(text: &str) -> Result<KeyFile, WordsError> {
    let mut idx = Zeroizing::new([0usize; WORD_COUNT]);
    let mut n = 0;
    for w in split(text) {
        n += 1;
        if n <= WORD_COUNT {
            idx[n - 1] = lookup(w).ok_or(WordsError::UnknownWord(n))?;
        }
    }
    if n != WORD_COUNT {
        return Err(WordsError::WrongCount(n));
    }
    let mut bits = Zeroizing::new([0u8; KEY_FILE_LEN + 1]);
    for (i, &v) in idx.iter().enumerate() {
        for k in 0..11 {
            if (v >> (10 - k)) & 1 == 1 {
                let b = i * 11 + k;
                bits[b / 8] |= 1 << (7 - b % 8);
            }
        }
    }
    let mut kf = KeyFile::default();
    kf.copy_from_slice(&bits[..KEY_FILE_LEN]);
    if Sha256::digest(&kf[..])[0] != bits[KEY_FILE_LEN] {
        return Err(WordsError::Checksum);
    }
    Ok(kf)
}
