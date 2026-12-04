//! Keeping secrets out of the page (RESEARCH.md 2). JavaScript strings can't be wiped and may stay in memory until
//! garbage collection or longer, so no password ever becomes one:
//!
//! * **Typing.** Password boxes send each keystroke here as it happens; the characters are appended to a buffer
//!   in Rust (one per box, a "slot") and the page only learns how many there are. Paste is read from the clipboard
//!   by Rust, not by the page. Commands that need a password take the slot's name and empty it.
//! * **Showing.** A password the user asks to see is drawn here (GDI, the system's own text renderer) and the page
//!   gets pixels for a `<canvas>`, never text.
//! * **Copying.** Rust writes the clipboard itself, marked so Windows leaves it out of clipboard history and cloud
//!   sync, and clears it after 30 seconds if it still holds what we put there (by the clipboard's sequence number,
//!   so we don't keep the password to compare).
//!
//! Honest limit: single keystrokes still pass through the page one at a time (the browser engine delivers them),
//! and the pixels of a shown password are in the page while it's shown.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

/// Longest password a box takes, in characters. Room for 24 recovery words pasted with numbering and commas
/// (the longest such list is about 310 characters).
pub const MAX_CHARS: usize = 512;
/// Bytes reserved up front for each slot (UTF-8 worst case), so typing never reallocates the buffer and leaves an
/// unwiped copy of the first characters behind.
const CAPACITY: usize = MAX_CHARS * 4;

/// The password boxes' contents, by slot name. Wiped when taken, cleared and on lock.
#[derive(Default)]
pub struct Inputs(Mutex<HashMap<String, Zeroizing<String>>>);

/// What the page may know about a box: its length, and a rough strength (for the meter when choosing one).
#[derive(Serialize, Debug, PartialEq)]
pub struct InputState {
    pub len: usize,
    pub bits: u32,
}

fn new_buf() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(CAPACITY))
}

fn state(s: &str) -> InputState {
    InputState { len: s.chars().count(), bits: strength(s) }
}

impl Inputs {
    fn with<T>(&self, slot: &str, f: impl FnOnce(&mut Zeroizing<String>) -> T) -> Result<T, String> {
        if slot.is_empty() || slot.len() > 64 {
            return Err("bad input slot".into());
        }
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        Ok(f(m.entry(slot.to_string()).or_insert_with(new_buf)))
    }

    /// Appends typed or pasted text (control characters dropped), refusing to go past [`MAX_CHARS`].
    pub fn insert(&self, slot: &str, text: &str) -> Result<InputState, String> {
        self.with(slot, |b| {
            for c in text.chars().filter(|c| !c.is_control()) {
                if b.chars().count() >= MAX_CHARS || b.len() + c.len_utf8() > CAPACITY {
                    break;
                }
                b.push(c); // within the reserved capacity: never reallocates
            }
            state(b)
        })
    }

    /// Deletes the last character, wiping its bytes.
    pub fn back(&self, slot: &str) -> Result<InputState, String> {
        self.with(slot, |b| {
            if let Some(c) = b.chars().last() {
                let new_len = b.len() - c.len_utf8();
                // SAFETY: zeroing then cutting off the last character's bytes leaves valid UTF-8.
                let v = unsafe { b.as_mut_vec() };
                v[new_len..].zeroize();
                v.truncate(new_len);
            }
            state(b)
        })
    }

    pub fn clear(&self, slot: &str) -> Result<InputState, String> {
        self.with(slot, |b| {
            b.zeroize();
            state(b)
        })
    }

    /// Replaces a slot's contents (a generated password).
    pub fn set(&self, slot: &str, value: &str) -> Result<InputState, String> {
        self.clear(slot)?;
        self.insert(slot, value)
    }

    /// Moves one slot's contents into another (the generator's preview into the box it was opened from).
    pub fn move_to(&self, from: &str, to: &str) -> Result<InputState, String> {
        let v = self.take(from)?;
        self.set(to, &v)
    }

    /// Empties a slot and hands back what it held, for the command that needs it.
    pub fn take(&self, slot: &str) -> Result<Zeroizing<String>, String> {
        let mut m = self.0.lock().map_err(|e| e.to_string())?;
        Ok(m.remove(slot).unwrap_or_else(new_buf))
    }

    /// A copy of a slot's contents without emptying it (to draw it when shown). Wiped when dropped.
    pub fn peek(&self, slot: &str) -> Result<Zeroizing<String>, String> {
        self.with(slot, |b| Zeroizing::new(b.to_string()))
    }

    pub fn equal(&self, a: &str, b: &str) -> Result<bool, String> {
        use subtle::ConstantTimeEq as _;
        let (x, y) = (self.peek(a)?, self.peek(b)?);
        Ok(x.len() == y.len() && bool::from(x.as_bytes().ct_eq(y.as_bytes())))
    }

    /// Wipes every box (on lock).
    pub fn clear_all(&self) {
        if let Ok(mut m) = self.0.lock() {
            m.clear(); // each buffer wipes itself as it's dropped
        }
    }
}

/// A rough strength estimate in bits, for the meter shown while choosing a master password: the character pool
/// raised to the length, halved for repeats or a well-known start, and a passphrase of 4+ words counted as
/// random words (12.9 bits each, a 7,776-word list).
pub fn strength(pw: &str) -> u32 {
    let mut pool = 0u32;
    if pw.chars().any(|c| c.is_ascii_lowercase()) { pool += 26 }
    if pw.chars().any(|c| c.is_ascii_uppercase()) { pool += 26 }
    if pw.chars().any(|c| c.is_ascii_digit()) { pool += 10 }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) { pool += 33 }
    let len = pw.chars().count() as f64;
    let mut bits = len * f64::from(pool.max(1)).log2();
    let chars: Vec<char> = pw.chars().collect();
    let repeats = chars.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]);
    let lower = Zeroizing::new(pw.to_lowercase());
    let common = ["password", "1234", "qwerty", "letmein"].iter().any(|p| lower.starts_with(p));
    if repeats || common {
        bits *= 0.5;
    }
    let words = pw.split(|c: char| c.is_whitespace() || "-_.".contains(c)).filter(|w| w.chars().count() >= 3).count();
    if words >= 4 {
        bits = bits.max(words as f64 * 12.9);
    }
    bits.round() as u32
}

// ---------------------------------------------------------------------------------------------- drawing a secret

/// A drawn secret: one coverage byte per pixel, row by row. The page colours it in on a canvas.
#[derive(Serialize)]
pub struct Bitmap {
    pub width: u32,
    pub height: u32,
    /// Base64 of `width * height` coverage bytes.
    pub alpha: String,
}

#[cfg(windows)]
pub fn render(text: &str, px: i32) -> Result<Bitmap, String> {
    use base64::Engine as _;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::SIZE;
    use windows_sys::Win32::Graphics::Gdi::*;

    let px = px.clamp(8, 96);
    let wide: Zeroizing<Vec<u16>> = Zeroizing::new(text.encode_utf16().collect());
    let face: Vec<u16> = "Consolas\0".encode_utf16().collect();
    unsafe {
        let hdc = CreateCompatibleDC(null_mut());
        if hdc.is_null() {
            return Err("can't draw the password".into());
        }
        let font = CreateFontW(-px, 0, 0, 0, FW_NORMAL as i32, 0, 0, 0, DEFAULT_CHARSET as u32, OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32, ANTIALIASED_QUALITY as u32, (FIXED_PITCH | FF_MODERN) as u32, face.as_ptr());
        let old_font = SelectObject(hdc, font);
        let mut size = SIZE { cx: 0, cy: 0 };
        GetTextExtentPoint32W(hdc, wide.as_ptr(), wide.len() as i32, &mut size);
        let pad = (px / 4).max(2);
        let (w, h) = ((size.cx + 2 * pad).max(1), (size.cy + pad).max(1));

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h; // top-down rows
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut core::ffi::c_void = null_mut();
        let bmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if bmp.is_null() || bits.is_null() {
            SelectObject(hdc, old_font);
            DeleteObject(font);
            DeleteDC(hdc);
            return Err("can't draw the password".into());
        }
        let old_bmp = SelectObject(hdc, bmp);
        // White text on black: the green channel is then the coverage of each pixel.
        SetBkMode(hdc, OPAQUE as i32);
        SetBkColor(hdc, 0x000000);
        SetTextColor(hdc, 0xFFFFFF);
        TextOutW(hdc, pad, pad / 2, wide.as_ptr(), wide.len() as i32);
        GdiFlush();
        let pixels = std::slice::from_raw_parts_mut(bits as *mut u8, (w * h * 4) as usize);
        let alpha: Zeroizing<Vec<u8>> = Zeroizing::new(pixels.chunks_exact(4).map(|p| p[1]).collect());
        pixels.zeroize();
        SelectObject(hdc, old_bmp);
        DeleteObject(bmp);
        SelectObject(hdc, old_font);
        DeleteObject(font);
        DeleteDC(hdc);
        Ok(Bitmap { width: w as u32, height: h as u32, alpha: base64::engine::general_purpose::STANDARD.encode(&*alpha) })
    }
}

/// Other platforms: the device's own monospace font, rasterized in Rust (fontdue), so no font is bundled.
#[cfg(not(windows))]
pub fn render(text: &str, px: i32) -> Result<Bitmap, String> {
    use std::sync::OnceLock;
    static FONT: OnceLock<Option<fontdue::Font>> = OnceLock::new();
    const FONTS: &[&str] = &[
        "/system/fonts/DroidSansMono.ttf", // Android
        "/system/fonts/CutiveMono.ttf",
        "/system/fonts/Roboto-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", // Linux
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf", // Arch
        "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf", // Fedora
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/System/Library/Fonts/Menlo.ttc", // macOS
    ];
    let load = |p: &str| std::fs::read(p).ok().and_then(|b| fontdue::Font::from_bytes(b, fontdue::FontSettings::default()).ok());
    let font = FONT.get_or_init(|| {
        FONTS.iter().find_map(|p| load(p)).or_else(|| {
            // Linux without any of those: ask fontconfig for the desktop's monospace font.
            let out = std::process::Command::new("fc-match").args(["-f", "%{file}", "monospace"]).output().ok()?;
            load(String::from_utf8(out.stdout).ok()?.trim())
        })
    });
    let font = font.as_ref().ok_or("no font to draw the password with; copy it instead")?;
    Ok(draw(font, text, px))
}

/// Draws `text` in one line with `font`: a coverage bitmap like [`render`]'s on Windows.
#[cfg(any(not(windows), test))]
fn draw(font: &fontdue::Font, text: &str, px: i32) -> Bitmap {
    use base64::Engine as _;
    let size = px.clamp(8, 96) as f32;
    let pad = ((size / 4.0) as i32).max(2);
    let lm = font.horizontal_line_metrics(size);
    let (ascent, descent) = lm.map(|m| (m.ascent, m.descent)).unwrap_or((size * 0.8, -size * 0.2));
    let glyphs: Vec<(fontdue::Metrics, Zeroizing<Vec<u8>>)> =
        text.chars().map(|c| { let (m, b) = font.rasterize(c, size); (m, Zeroizing::new(b)) }).collect();
    let width = glyphs.iter().map(|(m, _)| m.advance_width).sum::<f32>().ceil() as i32 + 2 * pad;
    let height = (ascent - descent).ceil() as i32 + pad;
    let (w, h) = (width.max(1), height.max(1));
    let mut alpha = Zeroizing::new(vec![0u8; (w * h) as usize]);
    let baseline = pad / 2 + ascent.round() as i32;
    let mut pen = pad as f32;
    for (m, bmp) in &glyphs {
        let x0 = pen.round() as i32 + m.xmin;
        let y0 = baseline - m.height as i32 - m.ymin;
        for gy in 0..m.height as i32 {
            for gx in 0..m.width as i32 {
                let (x, y) = (x0 + gx, y0 + gy);
                if x >= 0 && y >= 0 && x < w && y < h {
                    let a = &mut alpha[(y * w + x) as usize];
                    *a = (*a).max(bmp[(gy * m.width as i32 + gx) as usize]);
                }
            }
        }
        pen += m.advance_width;
    }
    Bitmap { width: w as u32, height: h as u32, alpha: base64::engine::general_purpose::STANDARD.encode(&*alpha) }
}

// ---------------------------------------------------------------------------------------------- the clipboard

#[cfg(windows)]
mod clip {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::*;
    use windows_sys::Win32::System::Memory::*;
    use zeroize::Zeroizing;

    const CF_UNICODETEXT: u32 = 13;
    /// GlobalFlags: the handle has been freed (winbase.h).
    const GMEM_INVALID_HANDLE: u32 = 0x8000;

    fn open() -> Result<(), String> {
        for _ in 0..10 {
            if unsafe { OpenClipboard(null_mut()) } != 0 {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(20)); // another app has it open
        }
        Err("the clipboard is busy; try again".into())
    }

    /// Puts `data` on the clipboard in `format` (the clipboard must be open). Returns our buffer's handle.
    unsafe fn put(format: u32, data: &[u8]) -> Option<HGLOBAL> {
        let h = GlobalAlloc(GMEM_MOVEABLE, data.len().max(1));
        if h.is_null() {
            return None;
        }
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() {
            GlobalFree(h);
            return None;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
        GlobalUnlock(h);
        if SetClipboardData(format, h as _).is_null() {
            GlobalFree(h);
            return None;
        }
        Some(h)
    }

    /// Wipes our buffer once the clipboard is closed. Windows has copied the data into its own storage by then
    /// (readers, this process included, get a different handle), but it frees our buffer only when the clipboard
    /// is next emptied, and without wiping it: left alone, the password would sit in our memory. Microsoft's
    /// documentation says not to touch the buffer after handing it over; the ignored test
    /// `clipboard_keeps_its_own_copy` checks that the clipboard still holds the text after the wipe, for re-checking
    /// on new Windows versions.
    unsafe fn wipe(h: HGLOBAL) {
        if GlobalFlags(h) & GMEM_INVALID_HANDLE != 0 {
            return;
        }
        let p = GlobalLock(h) as *mut u8;
        if !p.is_null() {
            std::ptr::write_bytes(p, 0, GlobalSize(h));
            GlobalUnlock(h);
        }
    }

    fn format(name: &str) -> u32 {
        let w: Vec<u16> = name.encode_utf16().chain([0]).collect();
        unsafe { RegisterClipboardFormatW(w.as_ptr()) }
    }

    /// Copies text, marked so clipboard history, cloud clipboard and clipboard monitors leave it alone (the
    /// formats Windows documents for password managers). Returns the clipboard's sequence number afterwards.
    pub fn copy(text: &str) -> Result<u32, String> {
        let wide: Zeroizing<Vec<u8>> = Zeroizing::new(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect());
        open()?;
        let ours = unsafe {
            EmptyClipboard();
            let ours = put(CF_UNICODETEXT, &wide);
            put(format("ExcludeClipboardContentFromMonitorProcessing"), &[0; 4]);
            put(format("CanIncludeInClipboardHistory"), &0u32.to_le_bytes());
            put(format("CanUploadToCloudClipboard"), &0u32.to_le_bytes());
            CloseClipboard();
            ours
        };
        let Some(h) = ours else { return Err("couldn't copy to the clipboard".into()) };
        unsafe { wipe(h) };
        Ok(unsafe { GetClipboardSequenceNumber() })
    }

    /// Empties the clipboard if nothing has been put on it since `seq`.
    pub fn clear_if_unchanged(seq: u32) {
        if unsafe { GetClipboardSequenceNumber() } == seq && open().is_ok() {
            unsafe {
                EmptyClipboard();
                CloseClipboard();
            }
        }
    }

    /// The clipboard's text, for pasting into a password box. Wiped when dropped.
    pub fn read() -> Result<Zeroizing<String>, String> {
        open()?;
        let out = unsafe {
            let h = GetClipboardData(CF_UNICODETEXT);
            let p = if h.is_null() { null_mut() } else { GlobalLock(h as _) as *const u16 };
            let text = if p.is_null() {
                Zeroizing::new(String::new())
            } else {
                let mut n = 0;
                while *p.add(n) != 0 {
                    n += 1;
                }
                let s = Zeroizing::new(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                GlobalUnlock(h as _);
                s
            };
            CloseClipboard();
            text
        };
        Ok(out)
    }
}

/// Linux (X11, and Wayland through XWayland): arboard directly, so the copy can carry KDE's password-manager hint
/// (`x-kde-passwordManagerHint: secret`), which Klipper, CopyQ and other clipboard managers honour by not keeping
/// it in their history. On X11 the text is served by our process while it owns the clipboard, so one clipboard
/// handle is kept for the whole run; arboard also won't hand text marked this way to a clipboard manager on exit.
#[cfg(target_os = "linux")]
mod linux_clip {
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    use sha2::Digest as _;

    struct State {
        clip: Option<arboard::Clipboard>,
        /// What we last copied, as a hash and a counter: cleared only if the clipboard still holds it.
        last: Option<(u64, [u8; 32])>,
        next: u64,
    }

    static STATE: Mutex<State> = Mutex::new(State { clip: None, last: None, next: 0 });

    fn with<T>(f: impl FnOnce(&mut arboard::Clipboard, &mut State) -> Result<T, String>) -> Result<T, String> {
        let mut st = STATE.lock().map_err(|e| e.to_string())?;
        let mut clip = match st.clip.take() {
            Some(c) => c,
            None => arboard::Clipboard::new().map_err(|e| format!("no clipboard: {e}"))?,
        };
        let out = f(&mut clip, &mut st);
        st.clip = Some(clip);
        out
    }

    fn hash(text: &str) -> [u8; 32] {
        sha2::Sha256::digest(text.as_bytes()).into()
    }

    /// Copies text marked secret. Returns an id for [`clear_if_unchanged`].
    pub fn copy(text: &str) -> Result<u64, String> {
        use arboard::SetExtLinux as _;
        with(|c, st| {
            c.set().exclude_from_history().text(text.to_string()).map_err(|e| format!("couldn't copy to the clipboard: {e}"))?;
            st.next += 1;
            st.last = Some((st.next, hash(text)));
            Ok(st.next)
        })
    }

    /// Empties the clipboard if it still holds what copy `id` put there.
    pub fn clear_if_unchanged(id: u64) {
        let _ = with(|c, st| {
            let Some((last, h)) = st.last else { return Ok(()) };
            let still = c.get_text().map(|t| hash(&Zeroizing::new(t)) == h).unwrap_or(false);
            if last == id && still {
                // Replaced with empty text rather than cleared: arboard's clear() leaves an X11 selection with no
                // data, and WebKitGTK crashed (SIGSEGV) pasting from it into one of lockDown's own text boxes.
                use arboard::SetExtLinux as _;
                let _ = c.set().exclude_from_history().text(String::new());
                st.last = None;
            }
            Ok(())
        });
    }

    /// The clipboard's text, for pasting into a password box. Wiped when dropped.
    pub fn read() -> Result<Zeroizing<String>, String> {
        with(|c, _| Ok(Zeroizing::new(c.get_text().unwrap_or_default())))
    }
}

/// Copies a secret and clears it again after `secs` seconds if it's still there.
/// The latest secret copy that hasn't been cleared yet (Windows: the clipboard sequence number; Linux: the copy's
/// id), so locking or quitting can clear it at once. The 30-second timer thread dies with the app, and on Windows
/// the clipboard outlives it: a password copied just before quitting used to stay there.
#[cfg(any(windows, target_os = "linux"))]
static PENDING: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

#[cfg(any(windows, target_os = "linux"))]
fn set_pending(token: u64) {
    if let Ok(mut p) = PENDING.lock() {
        *p = Some(token);
    }
}

/// Clears lockDown's latest copied secret now, if the clipboard still holds it (something copied since is left
/// alone). Called on lock and when the app exits.
pub fn clear_copied_now(app: &tauri::AppHandle) {
    #[cfg(any(windows, target_os = "linux"))]
    {
        let _ = app;
        let Some(token) = PENDING.lock().ok().and_then(|mut p| p.take()) else { return };
        #[cfg(windows)]
        clip::clear_if_unchanged(token as u32);
        #[cfg(target_os = "linux")]
        linux_clip::clear_if_unchanged(token);
    }
    #[cfg(target_os = "android")]
    crate::phone::clear_copied_now(app);
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
    let _ = app;
}

pub fn copy_secret(app: &tauri::AppHandle, text: &str, secs: u64) -> Result<(), String> {
    #[cfg(windows)]
    {
        let _ = app;
        let seq = clip::copy(text)?;
        set_pending(seq as u64);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            clip::clear_if_unchanged(seq);
        });
        Ok(())
    }
    #[cfg(target_os = "android")]
    {
        crate::phone::copy_secret(app, text, secs)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = app;
        let id = linux_clip::copy(text)?;
        set_pending(id);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            linux_clip::clear_if_unchanged(id);
        });
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "android", target_os = "linux")))]
    {
        use sha2::Digest as _;
        use tauri_plugin_clipboard_manager::ClipboardExt;
        app.clipboard().write_text(text.to_string()).map_err(|e| e.to_string())?;
        let hash: [u8; 32] = sha2::Sha256::digest(text.as_bytes()).into();
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            let same = app.clipboard().read_text().map(|t| <[u8; 32]>::from(sha2::Sha256::digest(t.as_bytes())) == hash);
            if same.unwrap_or(false) {
                let _ = app.clipboard().write_text(String::new());
            }
        });
        Ok(())
    }
}

/// The clipboard's text, read by Rust for pasting into a password box (the page never sees it).
pub fn paste_text(app: &tauri::AppHandle) -> Result<Zeroizing<String>, String> {
    #[cfg(windows)]
    {
        let _ = app;
        clip::read()
    }
    #[cfg(target_os = "linux")]
    {
        let _ = app;
        linux_clip::read()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        use tauri_plugin_clipboard_manager::ClipboardExt;
        Ok(Zeroizing::new(app.clipboard().read_text().unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_backspace_clear_and_take() {
        let i = Inputs::default();
        for c in ["p", "w", "é", "1"] {
            i.insert("a", c).unwrap();
        }
        assert_eq!(i.back("a").unwrap().len, 3);
        assert_eq!(&*i.peek("a").unwrap(), "pwé");
        assert_eq!(i.back("a").unwrap().len, 2, "a two-byte character goes in one backspace");
        assert_eq!(&*i.take("a").unwrap(), "pw");
        assert_eq!(i.peek("a").unwrap().len(), 0, "taking empties the slot");
        i.insert("b", "x\u{7}y\n").unwrap();
        assert_eq!(&*i.peek("b").unwrap(), "xy", "control characters are dropped");
        assert_eq!(i.clear("b").unwrap(), InputState { len: 0, bits: 0 });
    }

    #[test]
    fn slots_compare_move_and_stop_at_the_limit() {
        let i = Inputs::default();
        i.set("a", "same").unwrap();
        i.set("b", "same").unwrap();
        assert!(i.equal("a", "b").unwrap());
        i.insert("b", "!").unwrap();
        assert!(!i.equal("a", "b").unwrap());
        assert_eq!(i.move_to("b", "c").unwrap().len, 5);
        assert_eq!(i.peek("b").unwrap().len(), 0);
        let st = i.insert("long", &"x".repeat(MAX_CHARS + 50)).unwrap();
        assert_eq!(st.len, MAX_CHARS);
        assert!(i.insert("", "x").is_err());
        i.clear_all();
        assert_eq!(i.peek("c").unwrap().len(), 0);
    }

    #[test]
    fn a_slot_never_reallocates_while_typing() {
        let i = Inputs::default();
        i.insert("a", "x").unwrap();
        let ptr = i.0.lock().unwrap()["a"].as_ptr();
        for _ in 0..MAX_CHARS {
            i.insert("a", "€").unwrap(); // 3 bytes each
        }
        assert_eq!(i.0.lock().unwrap()["a"].as_ptr(), ptr, "the buffer moved, leaving a copy behind");
    }

    #[test]
    fn strength_matches_the_old_meter() {
        assert_eq!(strength(""), 0);
        assert!(strength("password123") < 50);
        assert!(strength("example test passphrase not a real one") >= 70);
        assert!(strength("example-test-secret-not-real") >= 90);
    }

    #[cfg(windows)]
    #[test]
    fn a_secret_is_drawn_as_pixels() {
        let b = render("Zq9-secret", 16).unwrap();
        assert!(b.width > 40 && b.height > 10);
        use base64::Engine as _;
        let alpha = base64::engine::general_purpose::STANDARD.decode(&b.alpha).unwrap();
        assert_eq!(alpha.len(), (b.width * b.height) as usize);
        assert!(alpha.iter().any(|&a| a > 200), "nothing drawn");
        assert!(render("Zq9-secret-longer", 16).unwrap().width > b.width);
    }

    /// The font drawing other platforms use (Android: the phone's DroidSansMono), here with Windows' Consolas.
    #[cfg(windows)]
    #[test]
    fn the_font_drawing_for_phones_draws_the_same_kind_of_bitmap() {
        let font = fontdue::Font::from_bytes(std::fs::read(r"C:\Windows\Fonts\consola.ttf").unwrap(), fontdue::FontSettings::default()).unwrap();
        use base64::Engine as _;
        let decode = |b: &Bitmap| base64::engine::general_purpose::STANDARD.decode(&b.alpha).unwrap();
        let b = draw(&font, "Zq9-secret", 16);
        let gdi = render("Zq9-secret", 16).unwrap();
        assert_eq!(decode(&b).len(), (b.width * b.height) as usize);
        assert!(decode(&b).iter().any(|&a| a > 200), "nothing drawn");
        assert!(b.width.abs_diff(gdi.width) <= 4 && b.height.abs_diff(gdi.height) <= 6, "about GDI's size: {}x{} vs {}x{}", b.width, b.height, gdi.width, gdi.height);
        // Monospace: as wide for thin letters as for wide ones; descenders, accents and odd characters stay inside.
        assert_eq!(draw(&font, "iiii", 16).width, draw(&font, "WWWW", 16).width);
        for t in ["gjpqy", "ÉÅÇ", "\u{1F512}", ""] {
            let b = draw(&font, t, 40);
            assert_eq!(decode(&b).len(), (b.width * b.height) as usize);
        }
    }
}

/// Re-check for `clip::wipe` (run with `--ignored`; it uses the real clipboard): after our buffer is wiped, the
/// clipboard must still hold the text, for this process and for another one.
#[cfg(all(test, windows))]
mod clip_experiment {
    use windows_sys::Win32::System::DataExchange::*;
    use windows_sys::Win32::System::Memory::*;
    #[test]
    #[ignore]
    fn clipboard_keeps_its_own_copy() {
        unsafe {
            assert!(OpenClipboard(std::ptr::null_mut()) != 0);
            EmptyClipboard();
            let data: Vec<u8> = "EXPERIMENT-123\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            let h = GlobalAlloc(GMEM_MOVEABLE, data.len());
            let p = GlobalLock(h) as *mut u8;
            std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
            GlobalUnlock(h);
            let r = SetClipboardData(13, h as _);
            println!("our handle {h:?}, SetClipboardData returned {r:?}, flags after set {:#x}", GlobalFlags(h));
            CloseClipboard();
            println!("flags after close {:#x}", GlobalFlags(h));
            // Wipe our buffer now: does the clipboard still hold the text?
            let p = GlobalLock(h) as *mut u8;
            std::ptr::write_bytes(p, 0, GlobalSize(h));
            GlobalUnlock(h);
            let other = std::process::Command::new("powershell").args(["-NoProfile", "-Command", "Get-Clipboard"]).output().unwrap();
            println!("another process reads after the wipe: {:?}", String::from_utf8_lossy(&other.stdout).trim());
            assert_eq!(String::from_utf8_lossy(&other.stdout).trim(), "EXPERIMENT-123");
            assert!(OpenClipboard(std::ptr::null_mut()) != 0);
            let g = GetClipboardData(13);
            let q = GlobalLock(g) as *const u16;
            let mut n = 0; while *q.add(n) != 0 { n += 1; }
            println!("we read after the wipe: {:?}", String::from_utf16_lossy(std::slice::from_raw_parts(q, n)));
            GlobalUnlock(g);
            CloseClipboard();
            assert!(OpenClipboard(std::ptr::null_mut()) != 0);
            let g = GetClipboardData(13);
            println!("GetClipboardData {g:?} (same as ours: {})", g == h as _);
            EmptyClipboard();
            CloseClipboard();
            println!("flags after empty {:#x}", GlobalFlags(h));
        }
    }
}
