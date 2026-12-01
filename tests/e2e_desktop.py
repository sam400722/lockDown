"""End-to-end test of the desktop app: build with `cargo build` first, then `python tests/e2e_desktop.py`. Uses a throwaway folder (LOCKDOWN_TEST_DIR, honoured by debug builds only) and drives the window through WebView2's DevTools port."""
import os, shutil, subprocess, sys, time
from playwright.sync_api import sync_playwright

import tempfile
SCR = tempfile.mkdtemp(prefix="lockdown-e2e-")
DATA = os.path.join(SCR, "ldtest")
EXE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "debug", "lockdown.exe")
shutil.rmtree(DATA, ignore_errors=True); os.makedirs(DATA)
env = dict(os.environ, LOCKDOWN_TEST_DIR=DATA, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9333")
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
        t = time.time(); page.click("#lockBtn")
        page.wait_for_selector("#vaultScreen:not(.hidden)", timeout=30000)
        print(f"create took {time.time()-t:.1f}s")

        # New login
        page.click("#newBtn"); page.click("#modalBody button:has-text('Login')")
        page.fill(".edit input[placeholder=Title]", "Example Bank")
        page.fill(".efield input[placeholder=Username]", "sam@example.com")
        page.fill(".efield input[placeholder=Password]", SECRET)
        page.fill(".efield input[placeholder=Website]", "https://bank.example")
        page.click(".edit button:has-text('Save')")
        page.wait_for_selector(".list li:has-text('Example Bank')")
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
        page.screenshot(path=os.path.join(SCR, "ld_2_item.png"))

        # The file on disk shows nothing
        raw = open(os.path.join(DATA, "vault.lockdown"), "rb").read()
        check(all(s.encode() not in raw for s in [SECRET, "Example Bank", "sam@example.com", "fridge", "Sam Test"]), f"vault file ({len(raw)} bytes) reveals nothing")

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
        try:
            page.evaluate("window.__TAURI__.core.invoke('list_items')"); check(False, "commands refuse while locked")
        except Exception as e: check("locked" in str(e), "commands refuse while locked")
        page.fill("#pw1", "wrong password here"); page.click("#lockBtn")
        page.wait_for_selector("#lockErr:has-text('wrong password')", timeout=30000)
        check(True, "wrong master password rejected")
        page.fill("#pw1", MASTER); t = time.time(); page.click("#lockBtn")
        page.wait_for_selector(".list li:has-text('Example Bank')", timeout=30000)
        print(f"unlock took {time.time()-t:.1f}s")
        check(True, "right master password unlocks with items intact")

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
        page.screenshot(path=os.path.join(SCR, "ld_3_list.png"))
finally:
    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
print("ALL PASS" if ok else "SOME FAILED")
