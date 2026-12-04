"""Screenshots of lockDown for the README (docs/screenshots), from a throwaway demo vault in a temporary folder.
Build with `cargo build -p lockdown` first, then `python tests/screenshots.py`. Debug builds only (LOCKDOWN_TEST_DIR).
The pictures come from DevTools capturing the page itself: nothing reads your screen, and Windows' screenshot
blocking doesn't apply. The window does open while it runs."""
import os, shutil, subprocess, sys, tempfile, time
from playwright.sync_api import sync_playwright

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OUT = os.path.join(REPO, "docs", "screenshots")
os.makedirs(OUT, exist_ok=True)
SCR = tempfile.mkdtemp(prefix="lockdown-shots-")
DATA, USB = os.path.join(SCR, "data"), os.path.join(SCR, "usb")
os.makedirs(DATA); os.makedirs(USB)
EXE = os.path.join(REPO, "target", "debug", "lockdown.exe")
env = dict(os.environ, LOCKDOWN_TEST_DIR=DATA, LOCKDOWN_TEST_KEYDIR=USB, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9340")
proc = subprocess.Popen([EXE], env=env)
MASTER = "demo passphrase for screenshots only"
NAMES = {"01-create": "create", "02-key-file": "key-file", "03-vault": "vault", "04-password-shown": "password-shown",
         "05-edit": "edit", "06-generator": "generator", "07-unlock": "unlock", "08-recovery-words": "recovery-words"}

def shot(page, name):
    page.evaluate("document.getElementById('toast') && document.getElementById('toast').classList.add('hidden')")
    page.wait_for_timeout(400)
    page.screenshot(path=os.path.join(OUT, NAMES[name] + ".png"))
    print("shot", name)

def type_secret(page, sel, text):
    page.click(sel); page.keyboard.press("Control+a"); page.keyboard.press("Backspace"); page.keyboard.type(text)
    page.wait_for_function("(a) => document.querySelector(a[0]).value.length === a[1]", arg=[sel, len(text)])

def modal_state(page):
    return page.evaluate("(() => { const t = document.getElementById('modalTitle'); const m = t && t.closest('.hidden') == null ? t.textContent : null;"
                         " return [m, [...document.querySelectorAll('#modalBody button')].map(b => b.textContent)]; })()")

def click_modal(page, text):
    page.click(f"#modalBody button:has-text('{text}')")

def new_item(page, kind, fill, password=None):
    page.click("#newBtn"); click_modal(page, kind)
    for sel, val in fill:
        page.fill(sel, val)
    if password:
        type_secret(page, ".efield input[placeholder=Password]", password)
    page.click(".edit button:has-text('Save')")
    page.wait_for_timeout(300)

try:
    with sync_playwright() as p:
        for _ in range(60):
            try: b = p.chromium.connect_over_cdp("http://127.0.0.1:9340"); break
            except Exception: time.sleep(0.5)
        page = b.contexts[0].pages[0]
        page.wait_for_selector("#lockBtn:has-text('Create vault')")
        shot(page, "01-create")
        type_secret(page, "#pw1", MASTER); type_secret(page, "#pw2", MASTER)
        page.click("#lockBtn")
        page.wait_for_selector("#modalTitle:has-text('Your key file')")
        shot(page, "02-key-file")
        click_modal(page, "Continue")
        page.wait_for_selector("#vaultScreen:not(.hidden)", timeout=60000)
        # Whatever is offered after creating (second copy, recovery words): say no for now.
        for _ in range(6):
            page.wait_for_timeout(600)
            title, buttons = modal_state(page)
            print("modal:", title, buttons)
            if not title: break
            if "Recovery words" in title and "Show them" in buttons:
                click_modal(page, "Show them"); page.wait_for_selector(".wordGrid canvas"); shot(page, "08-recovery-words"); click_modal(page, "Done"); continue
            for no in ["Not now", "Later", "OK", "Close", "Done"]:
                if no in buttons: click_modal(page, no); break
            else: break

        new_item(page, "Login", [(".edit input[placeholder=Title]", "GitHub"), (".efield input[placeholder=Username]", "octo-demo"),
                                 (".efield input[placeholder=Website]", "https://github.com")], "correct-horse-battery-staple-42")
        new_item(page, "Login", [(".edit input[placeholder=Title]", "Example Bank"), (".efield input[placeholder=Username]", "demo.user@example.com"),
                                 (".efield input[placeholder=Website]", "https://bank.example")], "Tr0ub4dor&3-not-real")
        new_item(page, "Login", [(".edit input[placeholder=Title]", "Mail"), (".efield input[placeholder=Username]", "demo@example.org"),
                                 (".efield input[placeholder=Website]", "https://mail.example.org")], "vK9#qL2!mP7$wX4")
        new_item(page, "Note", [(".edit input[placeholder=Title]", "Wi-Fi at home"), (".efield textarea", "Network: demo-net\nThe password is on the router label.")])
        new_item(page, "Identity", [(".edit input[placeholder=Title]", "Passport"), (".efield input[placeholder='Full name']", "Alex Demo"),
                                    (".efield input[placeholder='ID / passport number']", "X0000000")])
        page.click(".list li:has-text('GitHub')")
        shot(page, "03-vault")
        page.click(".detail button[title=Show]"); page.wait_for_selector(".detail canvas")
        shot(page, "04-password-shown")
        page.click(".detail button:has-text('Edit')")
        shot(page, "05-edit")
        page.click(".efield button[title*=enerat]"); page.wait_for_selector("#modalTitle:has-text('Generate')")
        shot(page, "06-generator")
        page.keyboard.press("Escape"); page.wait_for_timeout(300)
        page.click(".edit button:has-text('Cancel')")
        page.click("#lockNow"); page.wait_for_selector("#lockBtn:visible")
        shot(page, "07-unlock")
finally:
    time.sleep(1)
    proc.kill()
    shutil.rmtree(SCR, ignore_errors=True)
