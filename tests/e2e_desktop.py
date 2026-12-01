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
env = dict(os.environ, LOCKDOWN_TEST_DIR=DATA, LOCKDOWN_TEST_KEYDIR=USB, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9333")
proc = subprocess.Popen([EXE], env=env)
print("pid", proc.pid)
MASTER = "example test passphrase not a real one"
SECRET = "example-test-secret-not-real"
ok = True
def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg); ok &= bool(cond)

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
        page.fill("#pw1", MASTER); page.press("#pw1", "Enter")
        check(page.evaluate("document.activeElement.id") == "pw2", "Enter in the first box moves to the confirm box")
        page.click("#lockBtn"); page.wait_for_selector("#lockErr:has-text('second box to confirm')")
        check(True, "submitting without the confirmation is refused")
        page.fill("#pw2", MASTER + "x"); page.click("#lockBtn"); page.wait_for_selector("#lockErr:has-text(\"don't match\")")
        check(True, "a confirmation that doesn't match is refused")
        page.fill("#pw1", MASTER); page.fill("#pw2", MASTER)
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
        page.fill(".efield input[placeholder=Password]", SECRET)
        page.fill(".efield input[placeholder=Website]", "https://bank.example")
        check(page.locator(".efield input.nm").count() == 0, "field names are fixed labels, not editable")
        page.click(".edit .addEmail")
        check(page.evaluate("[...document.querySelectorAll('.efield .nm')].map(e => e.textContent).slice(0, 2).join()") == "Username,Email",
              "the + under Username adds an Email field right below it")
        check(page.locator(".edit .addEmail").count() == 0, "the + goes away once there's an Email field")
        page.fill(".efield input[placeholder=Email]", "sam.mail@example.com")
        page.click(".edit button:has-text('Add a field')")
        check(page.locator(".efield input.nm").count() == 1, "a field added with 'Add a field' can be named")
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
        page.wait_for_selector(f".detail .val:has-text('{SECRET}')")
        check(True, "reveal shows the password")
        page.click(".detail .field:has-text('Password') button[title=Copy]")
        time.sleep(0.5)
        clip = subprocess.run(["powershell", "-NoProfile", "-Command", "Get-Clipboard"], capture_output=True, text=True).stdout.strip()
        check(clip == SECRET, "copy puts the password on the clipboard")
        # Editing: the form never receives the password, and saving without typing one keeps it
        page.click(".detail button:has-text('Edit')")
        page.wait_for_selector(".efield input[placeholder^='Unchanged']")
        got = page.evaluate("window.__TAURI__.core.invoke('list_items').then(l => window.__TAURI__.core.invoke('get_item', {id: l.find(i => i.title === 'Example Bank').id}))")
        check(SECRET not in str(got), "the edit form's data doesn't carry the password")
        page.click(".edit button:has-text('Save')")
        page.wait_for_selector(".detail .field:has-text('Password')")
        page.click(".detail .field:has-text('Password') button[title=Show]")
        page.wait_for_selector(f".detail .val:has-text('{SECRET}')")
        check(True, "saving the form without typing a password keeps it")
        page.screenshot(path=os.path.join(SCR, "ld_2_item.png"))

        # The file on disk shows nothing
        raw = open(os.path.join(DATA, "vault.lockdown"), "rb").read()
        raw_seen = open(os.path.join(DATA, "vault.seen"), "rb").read()
        check(os.path.exists(DATA + ".local") and os.path.exists(KEYFILE[:-len("ldkey")] + "ldseen"),
              "the newest save is also recorded in the local folder and next to the key file")
        check(all(s.encode() not in raw for s in [SECRET, "Example Bank", "sam@example.com", "fridge", "Sam Test"]), f"vault file ({len(raw)} bytes) reveals nothing")
        check(raw[:9] == b"LOCKDOWN\x03" and b'"mode":"paranoid"' in raw[:400], "the vault is format 3, Paranoid")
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
        b64 = page.evaluate("window.__TAURI__.core.invoke('export_vault', {password: 'transfer password 1'})")
        r = page.evaluate("(d) => window.__TAURI__.core.invoke('import_vault', {data: d, password: 'transfer password 1'})", b64)
        check(r == {"added": 0, "updated": 0, "deleted": 0, "unchanged": 3}, f"re-import of own export changes nothing: {r}")
        try:
            page.evaluate("(d) => window.__TAURI__.core.invoke('import_vault', {data: d, password: 'nope'})", b64); check(False, "wrong export password rejected")
        except Exception as e: check("wrong password" in str(e), "wrong export password rejected")

        # Lock, wrong password, right password
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        check(SECRET not in page.inner_text("body"), "nothing left on screen after locking")
        page.wait_for_selector("#kfRow:not(.hidden)")
        check(page.get_attribute("#kfText", "title") == KEYFILE, "the remembered key file is found at unlock")
        try:
            page.evaluate("window.__TAURI__.core.invoke('list_items')"); check(False, "commands refuse while locked")
        except Exception as e: check("locked" in str(e), "commands refuse while locked")
        page.fill("#pw1", "wrong password here"); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('wrong password')", timeout=30000)
        check(True, "wrong master password rejected")
        # Right password, wrong key file
        other = os.path.join(USB, "other.ldkey")
        open(other, "wb").write(b"lockDown key file\n" + os.urandom(32))
        page.evaluate("(p) => { keyFilePath = p; showKeyFile(); }", other)
        page.fill("#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('wrong password or key file')", timeout=30000)
        check(True, "the right password with a different key file is refused")
        # Key file missing (USB stick unplugged): asked for, then found again with "Look again"
        page.evaluate("showLock()"); page.wait_for_selector("#kfRow:not(.hidden)")
        os.rename(KEYFILE, KEYFILE + ".away")
        page.evaluate("showLock()"); page.wait_for_selector("#kfRow.missing")
        page.fill("#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('Insert the USB stick')")
        check(True, "without the key file, unlocking asks for it")
        os.rename(KEYFILE + ".away", KEYFILE)
        page.click("#kfAgain"); page.wait_for_selector("#kfRow:not(.missing)")
        check(page.get_attribute("#kfText", "title") == KEYFILE, "Look again finds the key file once it's back")
        page.fill("#pw1", MASTER); t = time.time(); page.click("#lockBtn")
        page.wait_for_selector(".list li:has-text('Example Bank')", timeout=30000)
        print(f"unlock took {time.time()-t:.1f}s")
        check(True, "right master password and key file unlock with items intact")

        # Delete
        page.once("dialog", lambda d: d.accept())
        page.click(".list li:has-text('Wifi')")
        page.evaluate("window.__TAURI__.core.invoke('list_items').then(l => window.__TAURI__.core.invoke('delete_item', {id: l.find(i => i.title === 'Wifi').id}))")
        check(len(page.evaluate("window.__TAURI__.core.invoke('list_items')")) == 2, "delete works")

        # Rollback: put back the older vault file read above (before the delete) and try to unlock it
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        open(os.path.join(DATA, "vault.lockdown"), "wb").write(raw)
        page.fill("#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('older than the one last opened')", timeout=30000)
        check(True, "an old copy of the vault file is refused on unlock")
        # The whole vault folder put back (old vault and its old vault.seen): the other records still catch it
        open(os.path.join(DATA, "vault.seen"), "wb").write(raw_seen)
        page.evaluate("showLock()"); page.wait_for_selector("#kfRow:not(.hidden)")
        page.fill("#pw1", MASTER); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('older than the one last opened')", timeout=30000)
        check(True, "putting back the whole vault folder is refused too")
        page.screenshot(path=os.path.join(SCR, "ld_3_list.png"))
finally:
    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)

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
        check(page.is_hidden("#pw2") and page.is_hidden("#kfRow"), "an old vault asks only for its password")
        page.fill("#pw1", "wrong"); page.click("#lockBtn")
        page.wait_for_selector("#modalTitle:has-text('Your key file')"); page.click("#modalBody button:has-text('Continue')")
        page.wait_for_selector("#lockErr:has-text('wrong password')", timeout=30000)
        check(not os.listdir(USB2), "a wrong password stops the upgrade before any key file is written")
        page.fill("#pw1", OLD_PW); page.click("#lockBtn")
        page.wait_for_selector("#modalTitle:has-text('Your key file')"); page.click("#modalBody button:has-text('Continue')")
        page.wait_for_selector(".list li:has-text('Old Bank')", timeout=30000)
        check(True, "the upgrade keeps the old items")
        page.wait_for_selector("#modalTitle:has-text('A second copy')"); page.click("#modalBody button:has-text('Not now')")
        v = open(os.path.join(DATA2, "vault.lockdown"), "rb").read(); bak = open(os.path.join(DATA2, "vault.lockdown.bak"), "rb").read()
        check(v[8] == 3 and bak[8] == 3, "the vault and its backup are both Paranoid now: no copy opens without the key file")
        check(len([f for f in os.listdir(USB2) if f.endswith(".ldkey")]) == 1, "the upgrade saved a key file")
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:has-text('Unlock')")
        page.fill("#pw1", OLD_PW); page.click("#lockBtn")
        page.wait_for_selector(".list li:has-text('Old Bank')", timeout=30000)
        check(True, "after the upgrade, password plus key file unlock it")
finally:
    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
print("ALL PASS" if ok else "SOME FAILED")
