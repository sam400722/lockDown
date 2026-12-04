//! Secrets kept encrypted in memory while the vault is unlocked (RESEARCH.md 2).
//!
//! An unlocked vault holds its keys and every password. Instead of keeping them as plaintext for the whole session,
//! each one is held as a [`Protected`] buffer and decrypted only for the moment it is used (one password when it's
//! revealed or copied; the keys while saving), into a buffer that is wiped straight after.
//!
//! * **Windows:** `CryptProtectMemory` with `CRYPTPROTECTMEMORY_SAME_PROCESS`. The key lives in the operating
//!   system (the kernel's security driver), not in our memory, so a crash dump, the pagefile, a hibernation file or
//!   a tool that reads our memory sees only ciphertext. Someone who can run code *inside* our process can still ask
//!   Windows to decrypt; nothing in user mode stops that.
//! * **Elsewhere (Linux, Android):** XChaCha20-Poly1305 under a random key made once per process. That key is in
//!   our own memory, so this only keeps plaintext out of casual dumps and swapped pages; a memory reader who finds
//!   the key gets everything. Android's Keystore is the planned replacement. On Linux the key sits on a page of
//!   its own that is locked in RAM (never swapped), left out of core dumps and wiped in a forked child; other
//!   programs are kept from reading our memory at all by the app's process hardening (`PR_SET_DUMPABLE`).

use std::fmt;

use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing};

/// A secret held encrypted in memory. Cloning copies the ciphertext; dropping wipes it.
#[derive(Clone)]
pub struct Protected {
    buf: Vec<u8>,
    len: usize,
}

impl Protected {
    /// Encrypts `plain` into a new protected buffer. The caller should wipe its own copy.
    pub fn new(plain: &[u8]) -> Protected {
        Protected { buf: imp::protect(plain), len: plain.len() }
    }

    /// Decrypts into a buffer that is wiped when dropped. Panics only if the platform refuses to decrypt its own
    /// ciphertext, which means memory corruption.
    pub fn open(&self) -> Zeroizing<Vec<u8>> {
        let mut out = imp::unprotect(&self.buf);
        out.truncate(self.len);
        out
    }

    /// [`Protected::open`] as text (protected text always comes from a `&str`).
    pub fn open_string(&self) -> Zeroizing<String> {
        let bytes = self.open();
        Zeroizing::new(String::from_utf8(bytes.to_vec()).expect("protected text is UTF-8"))
    }

    /// A fixed-size secret, such as a key.
    pub fn open_array<const N: usize>(&self) -> Zeroizing<[u8; N]> {
        let bytes = self.open();
        let mut out = Zeroizing::new([0u8; N]);
        out.copy_from_slice(&bytes);
        out
    }

    /// Whether the secret is empty (its length isn't secret).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The protected buffer as it sits in memory (tests check it isn't the plaintext).
    #[cfg(test)]
    pub(crate) fn raw(&self) -> &[u8] {
        &self.buf
    }
}

impl PartialEq for Protected {
    fn eq(&self, other: &Protected) -> bool {
        self.len == other.len && bool::from(self.open().ct_eq(&other.open()))
    }
}

impl fmt::Debug for Protected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Protected({} bytes)", self.len)
    }
}

impl Zeroize for Protected {
    fn zeroize(&mut self) {
        self.buf.zeroize();
        self.len = 0;
    }
}

impl Drop for Protected {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectMemory, CryptUnprotectMemory, CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS,
    };
    use zeroize::Zeroizing;

    const BLOCK: usize = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;

    pub fn protect(plain: &[u8]) -> Vec<u8> {
        // CryptProtectMemory works in place on whole 16-byte blocks; allocate the final size up front so the
        // plaintext is never left behind in a reallocated buffer.
        let size = plain.len().div_ceil(BLOCK).max(1) * BLOCK;
        let mut buf = Vec::with_capacity(size);
        buf.extend_from_slice(plain);
        buf.resize(size, 0);
        let ok = unsafe { CryptProtectMemory(buf.as_mut_ptr().cast(), size as u32, CRYPTPROTECTMEMORY_SAME_PROCESS) };
        assert!(ok != 0, "CryptProtectMemory failed");
        buf
    }

    pub fn unprotect(buf: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(buf.len()));
        out.extend_from_slice(buf);
        let ok = unsafe { CryptUnprotectMemory(out.as_mut_ptr().cast(), out.len() as u32, CRYPTPROTECTMEMORY_SAME_PROCESS) };
        assert!(ok != 0, "CryptUnprotectMemory failed");
        out
    }
}

#[cfg(not(windows))]
mod imp {
    use std::sync::OnceLock;

    use chacha20poly1305::aead::{Aead as _, KeyInit as _};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use zeroize::Zeroizing;

    use crate::crypto::{random_bytes, random_key};
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    use crate::crypto::Key;

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn key() -> &'static [u8] {
        static KEY: OnceLock<Key> = OnceLock::new();
        KEY.get_or_init(random_key).as_ref()
    }

    /// Linux and Android: the key on a page of its own, locked in RAM (not swapped), excluded from core dumps and zeroed in a
    /// forked child. Kept for the whole run. If the page can't be had, falls back to an ordinary allocation.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn key() -> &'static [u8] {
        static KEY: OnceLock<&'static [u8]> = OnceLock::new();
        KEY.get_or_init(|| {
            // SAFETY: a fresh private anonymous mapping of one page; only used through the slice made below.
            unsafe {
                let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
                let p = libc::mmap(std::ptr::null_mut(), page, libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
                if p == libc::MAP_FAILED {
                    return &Box::leak(Box::new(random_key()))[..];
                }
                // Best effort: an old kernel may lack WIPEONFORK, a tight RLIMIT_MEMLOCK may refuse mlock.
                libc::madvise(p, page, libc::MADV_DONTDUMP);
                libc::madvise(p, page, libc::MADV_WIPEONFORK);
                libc::mlock(p, page);
                let k = std::slice::from_raw_parts_mut(p.cast::<u8>(), 32);
                random_bytes(k);
                k
            }
        })
    }

    pub fn protect(plain: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 24];
        random_bytes(&mut nonce);
        let c = XChaCha20Poly1305::new_from_slice(key()).expect("32-byte key");
        let mut out = nonce.to_vec();
        out.extend(c.encrypt(&XNonce::try_from(&nonce[..]).expect("24 bytes"), plain).expect("encrypt"));
        out
    }

    pub fn unprotect(buf: &[u8]) -> Zeroizing<Vec<u8>> {
        let c = XChaCha20Poly1305::new_from_slice(key()).expect("32-byte key");
        Zeroizing::new(c.decrypt(&XNonce::try_from(&buf[..24]).expect("24 bytes"), &buf[24..]).expect("our own ciphertext"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_any_length_and_hides_the_plaintext() {
        for s in ["", "x", "exactly sixteen!", "example-test-secret-not-real a longer one, past one block"] {
            let p = Protected::new(s.as_bytes());
            assert_eq!(&*p.open_string(), s);
            if s.len() >= 4 {
                assert!(!p.raw().windows(4).any(|w| s.as_bytes().windows(4).any(|x| x == w)), "{s:?} visible in memory");
            }
        }
    }

    #[test]
    fn clones_and_comparisons_work_and_debug_shows_nothing() {
        let a = Protected::new(b"hunter2");
        let b = a.clone();
        assert_eq!(a, b);
        assert_ne!(a, Protected::new(b"hunter3"));
        assert_eq!(format!("{a:?}"), "Protected(7 bytes)");
        assert_eq!(*Protected::new(&[7u8; 32]).open_array::<32>(), [7u8; 32]);
    }
}
