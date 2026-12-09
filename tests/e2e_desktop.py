"""End-to-end test of the desktop app: build with `cargo build` first, then `python tests/e2e_desktop.py`. Uses throwaway
folders (LOCKDOWN_TEST_DIR for the vault and LOCKDOWN_TEST_KEYDIR standing in for a USB stick; debug builds only) and
drives the window through WebView2's DevTools port."""
import os, shutil, subprocess, sys, time
from playwright.sync_api import sync_playwright

import tempfile
SCR = tempfile.mkdtemp(prefix="lockdown-e2e-")
DATA = os.path.join(SCR, "ldtest")
USB = os.path.join(SCR, "usb")
EXE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "debug", "lockdown.exe")
shutil.rmtree(DATA, ignore_errors=True); os.makedirs(DATA); os.makedirs(USB)
env = dict(os.environ, LOCKDOWN_TEST_READABLE="1", LOCKDOWN_TEST_DIR=DATA, LOCKDOWN_TEST_KEYDIR=USB, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9333")
proc = subprocess.Popen([EXE], env=env)
print("pid", proc.pid)
MASTER = "example test passphrase not a real one"
SECRET = "example-test-secret-not-real"
DECOY = "example decoy passphrase for show"
ok = True
def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg); ok &= bool(cond)

def type_secret(page, sel, text):
    """Types into a password box key by key, as a person does (password boxes take keystrokes, not a value)."""
    page.click(sel); page.keyboard.press("Control+a"); page.keyboard.press("Backspace"); page.keyboard.type(text)
    # Each keystroke makes a round trip to Rust; wait until the box shows them all.
    page.wait_for_function("(a) => document.querySelector(a[0]).value.length === a[1]", arg=[sel, len(text)])

def clipboard():
    return subprocess.run(["powershell", "-NoProfile", "-Command", "Get-Clipboard"], capture_output=True, text=True).stdout.strip()

# ---------------------------------------------------------------------------------------------- memory scan
import ctypes, ctypes.wintypes as wt
class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p), ("AllocationProtect", wt.DWORD),
                ("PartitionId", wt.WORD), ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]
K32 = ctypes.WinDLL("kernel32", use_last_error=True)
K32.OpenProcess.restype = wt.HANDLE
K32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]; K32.VirtualQueryEx.restype = ctypes.c_size_t
K32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

def process_tree(root):
    out = subprocess.run(["powershell", "-NoProfile", "-Command",
                          "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId) $($_.ParentProcessId) $($_.Name)\" }"],
                         capture_output=True, text=True).stdout
    kids, names = {}, {}
    for line in out.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3:
            kids.setdefault(int(parts[1]), []).append(int(parts[0])); names[int(parts[0])] = parts[2]
    found, todo = [], [root]
    while todo:
        pid = todo.pop(); found.append((pid, names.get(pid, "?"))); todo += kids.get(pid, [])
    return found

U32 = ctypes.WinDLL("user32", use_last_error=True)
WNDENUM = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

def window_affinity(pid):
    """The display affinity of the app's windows (0x11: hidden from capture)."""
    found = []
    def cb(hwnd, _):
        p = wt.DWORD(); U32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        cls = ctypes.create_unicode_buffer(64); U32.GetClassNameW(hwnd, cls, 64)
        # Only the app's window: Tauri's own 16x16 event window draws nothing.
        if p.value == pid and U32.IsWindowVisible(hwnd) and cls.value == "Tauri Window":
            a = wt.DWORD(); U32.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)); found.append(a.value)
        return True
    U32.EnumWindows(WNDENUM(cb), 0)
    return found

def kill_tree(pid):
    """Ends the app and its WebView2 processes. taskkill is refused by the hardened app (it asks for more than
    PROCESS_TERMINATE), so the app is ended with terminate-only access, like Task Manager's End task."""
    tree = process_tree(pid)
    for p, _ in tree:
        h = K32.OpenProcess(0x0001, False, p)
        if h: K32.TerminateProcess(h, 1); K32.CloseHandle(h)

def can_open(pid, rights):
    h = K32.OpenProcess(rights, False, pid)
    if h: K32.CloseHandle(h)
    return bool(h)

def scan_memory(pid, needles):
    """How many times each needle (UTF-8 and UTF-16) appears in a process's committed, readable memory."""
    h = K32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
    counts = {n: 0 for n in needles}
    if not h: return None
    variants = {n: [n.encode(), n.encode("utf-16-le")] for n in needles}
    addr = 0
    while addr < 0x7FFFFFFF0000:
        mbi = MBI()
        if not K32.VirtualQueryEx(h, addr, ctypes.byref(mbi), ctypes.sizeof(mbi)): break
        base, size = mbi.BaseAddress or 0, mbi.RegionSize
        if mbi.State == 0x1000 and not (mbi.Protect & 0x101) and size < (1 << 30):
            buf = ctypes.create_string_buffer(size); n = ctypes.c_size_t()
            if K32.ReadProcessMemory(h, base, buf, size, ctypes.byref(n)):
                data = buf.raw[:n.value]
                for k, vs in variants.items():
                    for v in vs:
                        i = data.find(v)
                        while i >= 0:
                            counts[k] += 1
                            if os.environ.get("LOCKDOWN_SCAN_DEBUG"):
                                print("      hit", "utf-16" if len(v) > len(k) else "utf-8", hex(base + i), data[max(0, i - 48):i + len(v) + 48])
                            i = data.find(v, i + 1)
        addr = base + size
    K32.CloseHandle(h)
    return counts

try:
    with sync_playwright() as p:
        for _ in range(40):
            try: b = p.chromium.connect_over_cdp("http://127.0.0.1:9333"); break
            except Exception: time.sleep(0.5)
        page = b.contexts[0].pages[0]
        page.wait_for_selector("#lockBtn:has-text('Create vault')")
        page.screenshot(path=os.path.join(SCR, "ld_1_create.png"))
        # Creating asks for the master password twice
        check(page.is_visible("#pw2"), "creating shows a second box to confirm the master password")
        check(page.evaluate("document.getElementById('lockBtn').parentElement.id") == "pw2Line", "the go arrow sits beside the confirm box")
        type_secret(page, "#pw1", MASTER); page.press("#pw1", "Enter")
        check(page.evaluate("document.getElementById('pw1').value") == "\u2022" * len(MASTER), "the password box only holds dots, one per character")
        check(page.evaluate("document.activeElement.id") == "pw2", "Enter in the first box moves to the confirm box")
        page.click("#lockBtn"); page.wait_for_selector("#lockErr:has-text('second box to confirm')")
        check(True, "submitting without the confirmation is refused")
        type_secret(page, "#pw2", MASTER + "x"); page.click("#lockBtn"); page.wait_for_selector("#lockErr:has-text(\"don't match\")")
        check(True, "a confirmation that doesn't match is refused")
        type_secret(page, "#pw2", MASTER)
        page.click("#lockBtn")
        # The key-file step: explained first, then saved (to the stand-in USB folder in tests)
        page.wait_for_selector("#modalTitle:has-text('Your key file')")
        check(True, "creating explains the key file before saving it")
        t = time.time(); page.click("#modalBody button:has-text('Continue')")
        page.wait_for_selector("#vaultScreen:not(.hidden)", timeout=30000)
        print(f"create took {time.time()-t:.1f}s")
        page.wait_for_selector("#modalTitle:has-text('A second copy')")
        check(True, "after creating, a second copy of the key file is offered")
        page.click("#modalBody button:has-text('Not now')")
        page.wait_for_selector("#modalTitle:has-text('Recovery words')")
        check(True, "then the recovery words are offered")
        page.click("#modalBody button:has-text('Later')")
        keys = [f for f in os.listdir(USB) if f.endswith(".ldkey")]
        check(len(keys) == 1, f"one key file saved where chosen: {keys}")
        KEYFILE = os.path.join(USB, keys[0])
        kf = open(KEYFILE, "rb").read()
        check(len(kf) == 50 and kf.startswith(b"lockDown key file\n"), "the key file is a marker plus 32 random bytes")
        check(not any(f.endswith(".ldkey") for f in os.listdir(DATA)), "no key file next to the vault")
        memo = open(os.path.join(DATA, "keyfile.json"), "rb").read()
        check(kf[18:26] not in memo and kf[18:].hex() not in memo.decode(), "keyfile.json remembers where, never the key")

        # New login
        page.click("#newBtn"); page.click("#modalBody button:has-text('Login')")
        page.fill(".edit input[placeholder=Title]", "Example Bank")
        page.fill(".efield input[placeholder=Username]", "sam@example.com")
        type_secret(page, ".efield input[placeholder=Password]", SECRET)
        page.fill(".efield input[placeholder=Website]", "https://bank.example")
        check(page.locator(".efield input.nm").count() == 0, "field names are fixed labels, not editable")
        page.click(".edit .addBar button:has-text('Email')")
        check(page.evaluate("[...document.querySelectorAll('.efield .nm')].map(e => e.textContent).includes('Email')"),
              "Add: Email adds an Email field")
        check(page.locator(".edit .addBar button:has-text('Email')").count() == 0, "the Email button goes away once there's an Email field")
        page.fill(".efield input[placeholder=Email]", "sam.mail@example.com")
        page.click(".edit .addBar button:has-text('Other field')")
        check(page.locator(".efield input.nm").count() == 1, "a field added with 'Other field' can be named")
        page.click(".edit button:has-text('Save')")
        page.wait_for_selector(".list li:has-text('Example Bank')")
        page.wait_for_selector(".detail .val:has-text('sam.mail@example.com')")
        check(True, "the email is saved with the login")
        # New note and identity
        page.click("#newBtn"); page.click("#modalBody button:has-text('Note')")
        page.fill(".edit input[placeholder=Title]", "Wifi"); page.fill(".efield textarea", "router pw is on the fridge")
        page.click(".edit button:has-text('Save')"); page.wait_for_selector(".list li:has-text('Wifi')")
        page.click("#newBtn"); page.click("#modalBody button:has-text('Identity')")
        page.fill(".edit input[placeholder=Title]", "Me"); page.fill(".efield input[placeholder='Full name']", "Sam Test")
        check(page.locator(".edit input[type=checkbox]").count() == 0, "no secret checkboxes in the edit form")
        page.fill(".efield input[placeholder='ID / passport number']", "P1234567")
        page.click(".edit button:has-text('Save')"); page.wait_for_selector(".list li:has-text('Me')")

        listed = page.evaluate("window.__TAURI__.core.invoke('list_items')")
        check(len(listed) == 3, "3 items listed")
        check("P1234567" in str(listed), "non-password fields (ID number) are sent to the list as normal")
        page.click(".list li:has-text('Me')")
        page.wait_for_selector(".detail .val:has-text('P1234567')")
        check(page.locator(".detail .field:has-text('ID / passport') button[title=Show]").count() == 0, "ID number shown without masking")
        check(SECRET not in str(listed), "list_items never carries the secret password")
        check(SECRET not in page.inner_text("body"), "secret not shown on the page before reveal")

        page.click(".list li:has-text('Example Bank')")
        page.wait_for_selector(".detail .field:has-text('Password')")
        page.click(".detail .field:has-text('Password') button[title=Show]")
        page.wait_for_selector(".detail .field:has-text('Password') .val canvas")
        check(SECRET not in page.inner_text("body") and SECRET not in page.content(), "Show draws the password as a picture, not text")
        page.click(".detail .field:has-text('Password') button[title=Copy]")
        time.sleep(0.5)
        check(clipboard() == SECRET, "copy puts the password on the clipboard")
        fmts = subprocess.run(["powershell", "-NoProfile", "-Command", "Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join ','"],
                              capture_output=True, text=True).stdout
        check("CanIncludeInClipboardHistory" in fmts and "CanUploadToCloudClipboard" in fmts, "a copied password is kept out of clipboard history and cloud sync")
        try:
            page.evaluate("window.__TAURI__.core.invoke('reveal', {id: 'x', field: 1})"); check(False, "no command hands a password to the page")
        except Exception as e: check("not found" in str(e).lower() or "unknown" in str(e).lower(), "no command hands a password to the page as text")
        # Editing: the form never receives the password, and saving without typing one keeps it
        page.click(".detail button:has-text('Edit')")
        page.wait_for_selector(".efield input[placeholder^='Unchanged']")
        got = page.evaluate("window.__TAURI__.core.invoke('list_items').then(l => window.__TAURI__.core.invoke('get_item', {id: l.find(i => i.title === 'Example Bank').id}))")
        check(SECRET not in str(got), "the edit form's data doesn't carry the password")
        # Paste goes through Rust: the page never reads the clipboard
        subprocess.run(["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value 'pasted-pw-123'"])
        page.click(".efield input[placeholder^='Unchanged']"); page.keyboard.press("Control+v"); time.sleep(0.3)
        check(page.evaluate("document.querySelector(\".efield input[placeholder^='Unchanged']\").value") == "\u2022" * 13,
              "pasting into a password box fills it from Rust (13 dots)")
        page.keyboard.press("Control+a"); page.keyboard.press("Backspace"); time.sleep(0.2)
        page.click(".edit button:has-text('Save')")
        page.wait_for_selector(".detail .field:has-text('Password')")
        page.click(".detail .field:has-text('Password') button[title=Copy]"); time.sleep(0.5)
        check(clipboard() == SECRET, "saving the form without typing a password keeps it")
        # The generator fills a password box without the page seeing the password
        page.click(".detail button:has-text('Edit')")
        page.click(".efield button[title='Generate a password']")
        page.wait_for_selector(".genOut canvas")
        page.click("#modalBody button:has-text('Use it')")
        page.wait_for_selector(".efield .peek canvas")
        check(True, "a generated password is previewed as a picture and put in the box")
        page.click(".edit button:has-text('Save')"); page.wait_for_selector(".detail .field:has-text('Password')")
        page.click(".detail .field:has-text('Password') button[title=Copy]"); time.sleep(0.5)
        gen = clipboard()
        check(len(gen) == 24 and gen != SECRET, "the generated password replaced the old one")
        # Put the original back for the rest of the test
        page.click(".detail button:has-text('Edit')")
        type_secret(page, ".efield input[placeholder^='Unchanged']", SECRET)
        page.click(".edit button:has-text('Save')"); page.wait_for_selector(".detail .field:has-text('Password')")
        page.click(".detail .field:has-text('Password') button[title=Copy]"); time.sleep(0.5)
        check(clipboard() == SECRET, "a typed password replaces the saved one")
        page.screenshot(path=os.path.join(SCR, "ld_2_item.png"))

        # The file on disk shows nothing
        raw = open(os.path.join(DATA, "vault.lockdown"), "rb").read()
        raw_seen = open(os.path.join(DATA, "vault.seen"), "rb").read()
        check(os.path.exists(DATA + ".local") and os.path.exists(KEYFILE[:-len("ldkey")] + "ldseen"),
              "the newest save is also recorded in the local folder and next to the key file")
        check(all(s.encode() not in raw for s in [SECRET, "Example Bank", "sam@example.com", "fridge", "Sam Test"]), f"vault file ({len(raw)} bytes) reveals nothing")
        check(raw[:9] == b"LOCKDOWN\x04" and b'"mode":"paranoid"' in raw[:400], "the vault is format 4, Paranoid")
        check(kf[18:] not in raw, "the key file's secret isn't in the vault")

        # A second copy of the key file, through the command the Tools menu uses
        copy = os.path.join(USB, "copy.ldkey")
        page.evaluate("(p) => window.__TAURI__.core.invoke('save_key_file_copy', {path: p})", copy)
        check(open(copy, "rb").read() == kf, "a saved copy of the key file is identical")
        for where, msg in [(copy, "already there"), (os.path.join(DATA, "x.ldkey"), "next to the vault")]:
            try:
                page.evaluate("(p) => window.__TAURI__.core.invoke('save_key_file_copy', {path: p})", where); check(False, f"refused: {msg}")
            except Exception as e: check(msg in str(e), f"a key file copy is refused when {msg}")

        # Export / import round trip through the commands (the native file dialog can't be driven here)
        fill_slot = "(a) => window.__TAURI__.core.invoke('secure_input', {slot: a[0], op: 'insert', text: a[1]})"
        page.evaluate(fill_slot, ["t1", "transfer password 1"])
        export = os.path.join(USB, "transfer.lockdown")
        page.evaluate("(p) => window.__TAURI__.core.invoke('export_vault', {passwordSlot: 't1', path: p})", export)
        check(os.path.exists(export) and open(export, "rb").read()[:9] == b"LOCKDOWN\x04", "the export is written where chosen, format 4")
        page.evaluate(fill_slot, ["t2", "transfer password 1"])
        r = page.evaluate("(p) => window.__TAURI__.core.invoke('import_vault', {path: p, passwordSlot: 't2'})", export)
        check(r == {"added": 0, "updated": 0, "deleted": 0, "unchanged": 3}, f"re-import of own export changes nothing: {r}")
        try:
            page.evaluate(fill_slot, ["t3", "nope"])
            page.evaluate("(p) => window.__TAURI__.core.invoke('import_vault', {path: p, passwordSlot: 't3'})", export); check(False, "wrong export password rejected")
        except Exception as e: check("wrong password" in str(e), "wrong export password rejected")

        # Lock, wrong password, right password
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        check(SECRET not in page.inner_text("body"), "nothing left on screen after locking")
        page.wait_for_selector("#kfRow:not(.hidden)")
        check(page.get_attribute("#kfText", "title") == KEYFILE, "the remembered key file is found at unlock")
        try:
            page.evaluate("window.__TAURI__.core.invoke('list_items')"); check(False, "commands refuse while locked")
        except Exception as e: check("locked" in str(e), "commands refuse while locked")
        type_secret(page, "#pw1", "wrong password here"); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('wrong password')", timeout=30000)
        check(True, "wrong master password rejected")
        # Right password, wrong key file
        other = os.path.join(USB, "other.ldkey")
        open(other, "wb").write(b"lockDown key file\n" + os.urandom(32))
        page.evaluate("(p) => { keyFilePath = p; showKeyFile(); }", other)
        type_secret(page, "#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('wrong password or key file')", timeout=30000)
        check(True, "the right password with a different key file is refused")
        # Key file missing (USB stick unplugged): asked for, then found again with "Look again"
        page.evaluate("showLock()"); page.wait_for_selector("#kfRow:not(.hidden)")
        os.rename(KEYFILE, KEYFILE + ".away")
        page.evaluate("showLock()"); page.wait_for_selector("#kfRow.missing")
        type_secret(page, "#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('Insert the USB stick')")
        check(True, "without the key file, unlocking asks for it")
        os.rename(KEYFILE + ".away", KEYFILE)
        page.click("#kfAgain"); page.wait_for_selector("#kfRow:not(.missing)")
        check(page.get_attribute("#kfText", "title") == KEYFILE, "Look again finds the key file once it's back")
        type_secret(page, "#pw1", MASTER); t = time.time(); page.click("#lockBtn")
        page.wait_for_selector(".list li:has-text('Example Bank')", timeout=30000)
        print(f"unlock took {time.time()-t:.1f}s")
        check(True, "right master password and key file unlock with items intact")

        # Delete
        page.once("dialog", lambda d: d.accept())
        page.click(".list li:has-text('Wifi')")
        page.evaluate("window.__TAURI__.core.invoke('list_items').then(l => window.__TAURI__.core.invoke('delete_item', {id: l.find(i => i.title === 'Wifi').id}))")
        check(len(page.evaluate("window.__TAURI__.core.invoke('list_items')")) == 2, "delete works")

        # Decoy password: a second, empty vault in the same file, opened by its own password with the same key file
        size_before = os.path.getsize(os.path.join(DATA, "vault.lockdown"))
        # Through the real dialogs, typed key by key: the memory scan below must not find a password the test put in.
        page.click("#tpDecoy"); page.wait_for_selector("#modalTitle:has-text('Decoy password')")
        page.click("#modalBody button:has-text('Set a decoy password')")
        page.wait_for_selector("#modalTitle:has-text('Current master password')")
        type_secret(page, "#askA", MASTER); page.click("#modalBody button:has-text('OK')")
        page.wait_for_selector("#askB")  # the second password dialog asks twice
        type_secret(page, "#askA", DECOY); type_secret(page, "#askB", DECOY); page.click("#modalBody button:has-text('OK')")
        page.wait_for_selector("#toastText:has-text('Decoy password set')", timeout=30000)
        check(os.path.getsize(os.path.join(DATA, "vault.lockdown")) == size_before, "a decoy doesn't change the file's size")
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        type_secret(page, "#pw1", DECOY); page.click("#lockBtn")
        page.wait_for_selector("#vaultScreen:not(.hidden)", timeout=30000)
        check(page.evaluate("window.__TAURI__.core.invoke('list_items')") == [], "the decoy password opens an empty decoy vault")
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        type_secret(page, "#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector(".list li:has-text('Example Bank')", timeout=30000)
        check(len(page.evaluate("window.__TAURI__.core.invoke('list_items')")) == 2, "the master password still opens the real vault")

        # Screenshot protection: on by default; allowing screenshots takes it off and is remembered (inside the vault)
        check(window_affinity(proc.pid) == [0x11], "the window is hidden from screenshots by default")
        page.evaluate("window.__TAURI__.core.invoke('set_allow_screenshots', {allow: true})")
        check(window_affinity(proc.pid) == [0] and page.evaluate("window.__TAURI__.core.invoke('get_settings')")["allowScreenshots"],
              "allowing screenshots shows the window to them, and is saved")
        page.evaluate("window.__TAURI__.core.invoke('set_allow_screenshots', {allow: false})")
        check(window_affinity(proc.pid) == [0x11], "blocking screenshots again hides it")

        # Rollback: put back the older vault file read above (before the delete) and try to unlock it
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        open(os.path.join(DATA, "vault.lockdown"), "wb").write(raw)
        type_secret(page, "#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('older than the one last opened')", timeout=30000)
        check(True, "an old copy of the vault file is refused on unlock")
        # The whole vault folder put back (old vault and its old vault.seen): the other records still catch it
        open(os.path.join(DATA, "vault.seen"), "wb").write(raw_seen)
        page.evaluate("showLock()"); page.wait_for_selector("#kfRow:not(.hidden)")
        type_secret(page, "#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('older than the one last opened')", timeout=30000)
        check(True, "putting back the whole vault folder is refused too")

        # Memory: after a whole session (create, typing, Show, copy, edit, unlock, lock), search every process of
        # the app for the master password and the item password, in UTF-8 and UTF-16.
        time.sleep(1)
        for pid, name in process_tree(proc.pid):
            c = scan_memory(pid, [MASTER, SECRET])
            if c is None:
                check(pid != proc.pid, "the memory scan can read the app (LOCKDOWN_TEST_READABLE)")
                continue
            label = "the app (Rust)" if pid == proc.pid else f"the page's {name} ({pid})"
            print(f"     memory of {label}: master password x{c[MASTER]}, item password x{c[SECRET]}")
            check(c[MASTER] == 0 and c[SECRET] == 0, f"no password in the memory of {label}")
        page.screenshot(path=os.path.join(SCR, "ld_3_list.png"))

        # Starting over (password forgotten or key file lost): the old vault is set aside, a new one can be made
        old = open(os.path.join(DATA, "vault.lockdown"), "rb").read()
        page.click("#forgot"); page.wait_for_selector("#modalTitle:has-text('Start over')")
        page.fill(".resetWord", "delete"); page.click("#modalBody button:has-text('Delete and start over')")
        page.wait_for_selector(".resetErr:has-text('DELETE')")
        check(os.path.exists(os.path.join(DATA, "vault.lockdown")), "starting over needs DELETE typed exactly")
        page.fill(".resetWord", "DELETE"); page.click("#modalBody button:has-text('Delete and start over')")
        page.wait_for_selector("#lockBtn:has-text('Create vault')")
        aside = os.path.join(DATA, "old vaults")
        kept = [f for f in os.listdir(aside) if f.endswith(".lockdown")]
        check(not os.path.exists(os.path.join(DATA, "vault.lockdown")) and len(kept) == 1
              and open(os.path.join(aside, kept[0]), "rb").read() == old, "starting over keeps the old vault aside, unchanged")
        check(page.is_hidden("#forgot"), "no start-over link on the create screen")
        type_secret(page, "#pw1", MASTER + " new"); type_secret(page, "#pw2", MASTER + " new"); page.click("#lockBtn")
        page.wait_for_selector("#modalTitle:has-text('Your key file')"); page.click("#modalBody button:has-text('Continue')")
        page.wait_for_selector("#modalTitle:has-text('A second copy')", timeout=30000); page.click("#modalBody button:has-text('Not now')")
        page.wait_for_selector("#modalTitle:has-text('Recovery words')"); page.click("#modalBody button:has-text('Later')")
        check(page.evaluate("window.__TAURI__.core.invoke('list_items')") == [], "after starting over, the new vault is empty")
except Exception:
    # Keep a picture of the window for whoever reads the failure.
    try: page.screenshot(path=os.path.join(SCR, "failure.png")); print("screenshot of the failure:", os.path.join(SCR, "failure.png"))
    except Exception: pass
    raise
finally:
    kill_tree(proc.pid)

# ---------------------------------------------------------------------------------------------- upgrading a v0.1 vault
# The app can't write the old format, so a test-only helper in lockdown-core writes one (KdfParams::TEST settings).
DATA2, USB2 = os.path.join(SCR, "ldtest-v1"), os.path.join(SCR, "usb-v1")
os.makedirs(DATA2); os.makedirs(USB2)
OLD_PW = "old vault password from v0.1"
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CARGO = shutil.which("cargo") or os.path.join(os.path.expanduser("~"), ".cargo", "bin", "cargo.exe")
r = subprocess.run([CARGO, "test", "--release", "-q", "-p", "lockdown-core", "write_v1_fixture", "--", "--ignored"], cwd=root,
                   env=dict(os.environ, LOCKDOWN_V1_FIXTURE=os.path.join(DATA2, "vault.lockdown"), LOCKDOWN_V1_PASSWORD=OLD_PW),
                   capture_output=True, text=True)
check(r.returncode == 0 and open(os.path.join(DATA2, "vault.lockdown"), "rb").read()[8] == 1, "made a v0.1 vault to upgrade")
env2 = dict(os.environ, LOCKDOWN_TEST_DIR=DATA2, LOCKDOWN_TEST_KEYDIR=USB2, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9334")
proc = subprocess.Popen([EXE], env=env2)
try:
    with sync_playwright() as p:
        for _ in range(40):
            try: b = p.chromium.connect_over_cdp("http://127.0.0.1:9334"); break
            except Exception: time.sleep(0.5)
        page = b.contexts[0].pages[0]
        page.wait_for_selector("#lockBtn:has-text('Upgrade and unlock')")
        # Hardening (harden.rs), on in this run: the window works, and other programs can't read or inject into it
        check(not can_open(proc.pid, 0x0010) and not can_open(proc.pid, 0x0020) and not can_open(proc.pid, 0x0002),
              "other programs can't read, write or inject into the app's memory")
        check(can_open(proc.pid, 0x1000), "other programs can still see that the app is running")
        check(window_affinity(proc.pid) == [0x11], "the window is hidden from screenshots and screen sharing")
        check(page.is_hidden("#pw2") and page.is_hidden("#kfRow"), "an old vault asks only for its password")
        type_secret(page, "#pw1", "wrong"); page.click("#lockBtn")
        page.wait_for_selector("#modalTitle:has-text('Your key file')"); page.click("#modalBody button:has-text('Continue')")
        page.wait_for_selector("#lockErr:has-text('wrong password')", timeout=30000)
        check(not os.listdir(USB2), "a wrong password stops the upgrade before any key file is written")
        type_secret(page, "#pw1", OLD_PW); page.click("#lockBtn")
        page.wait_for_selector("#modalTitle:has-text('Your key file')"); page.click("#modalBody button:has-text('Continue')")
        page.wait_for_selector(".list li:has-text('Old Bank')", timeout=30000)
        check(True, "the upgrade keeps the old items")
        page.wait_for_selector("#modalTitle:has-text('A second copy')"); page.click("#modalBody button:has-text('Not now')")
        page.wait_for_selector("#modalTitle:has-text('Recovery words')"); page.click("#modalBody button:has-text('Later')")
        v = open(os.path.join(DATA2, "vault.lockdown"), "rb").read(); bak = open(os.path.join(DATA2, "vault.lockdown.bak"), "rb").read()
        check(v[8] == 4 and bak[8] == 4, "the vault and its backup are both Paranoid now: no copy opens without the key file")
        check(len([f for f in os.listdir(USB2) if f.endswith(".ldkey")]) == 1, "the upgrade saved a key file")
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        type_secret(page, "#pw1", OLD_PW); page.click("#lockBtn")
        page.wait_for_selector(".list li:has-text('Old Bank')", timeout=30000)
        check(True, "after the upgrade, password plus key file unlock it")
except Exception:
    # Keep a picture of the window for whoever reads the failure.
    try: page.screenshot(path=os.path.join(SCR, "failure.png")); print("screenshot of the failure:", os.path.join(SCR, "failure.png"))
    except Exception: pass
    raise
finally:
    kill_tree(proc.pid)
print("ALL PASS" if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
