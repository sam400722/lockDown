// lockDown's page. No password ever becomes a JavaScript string here (JS strings can't be wiped): password boxes
// send each keystroke to Rust and only know how many characters they hold (secureBox); commands take the box's
// slot name; a password the user asks to see arrives as pixels for a canvas (secretCanvas); copying goes Rust ->
// clipboard. All text is put on the page with textContent (never innerHTML), so an item's contents can't inject
// script. (Icons come from fixed markup in icons.js.) The look: a 2001 desktop, start-up screen, welcome screen and all.
"use strict";
const T = window.__TAURI__;
const invoke = T.core.invoke;
const $ = (id) => document.getElementById(id);

const AUTO_LOCK_MS = 5 * 60 * 1000;   // lock after 5 minutes without input
const HIDDEN_LOCK_MS = 60 * 1000;     // ...or 1 minute after the app goes to the background

const KINDS = {
  login: { icon: "key", label: "Login", fields: [["Username", false], ["Password", true], ["Website", false], ["Notes", false]] },
  note: { icon: "note", label: "Note", fields: [["Note", false]] },
  identity: { icon: "identity", label: "Identity", fields: [["Full name", false], ["Email", false], ["Phone", false], ["Address", false],
    ["Date of birth", false], ["ID / passport number", false], ["Notes", false]] },
};
const TAB_NAMES = { all: "All items", login: "Logins", note: "Notes", identity: "Identities", fav: "Favourites" };
const MULTILINE = new Set(["Note", "Notes", "Address"]);
// Only password fields are secret (hidden until revealed, never sent to the list); every other field is shown as is.
const isSecretName = (name) => /password/i.test(name);
// Email fields get the alias button.
const isEmailName = (name) => /^e-?mail( address)?$/i.test(name.trim());

let st = { exists: false, mobile: false };
let items = [], tab = "all", selected = null;

// ------------------------------------------------------------------ tiny DOM helper
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "text") el.textContent = v;
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
/** Fills every <span data-icon="name" data-size="n"> under `root` with its icon. */
function paintIcons(root = document) {
  for (const el of root.querySelectorAll("[data-icon]:empty")) el.append(icon(el.dataset.icon, +(el.dataset.size || 16)));
}
/** A small button with an icon and a tooltip. */
function iconBtn(name, title, onclick, cls = "small") {
  return h("button", { class: cls, type: "button", title, "aria-label": title, onclick }, icon(name, 16));
}

/** A notification balloon in the corner. */
function toast(msg, ms = 2600) {
  $("toastText").textContent = msg; $("toast").classList.remove("hidden");
  clearTimeout(toast.t); toast.t = setTimeout(() => $("toast").classList.add("hidden"), ms);
}
$("toast").addEventListener("click", () => $("toast").classList.add("hidden"));

/** A dialog window. `modal.onClose` runs when it is closed with the title-bar button or Escape. */
function modal(title, ...kids) {
  $("modalTitle").textContent = title;
  $("modalBody").replaceChildren(...kids.flat().filter(Boolean));
  $("modal").classList.remove("hidden");
  modal.onClose = null;
  const first = $("modalBody").querySelector("input, button.default, button");
  if (first) first.focus();
}
function closeModal() {
  if ($("modal").classList.contains("hidden")) return;
  $("modal").classList.add("hidden"); $("modalBody").replaceChildren();
  const f = modal.onClose; modal.onClose = null; if (f) f();
}
$("modalClose").addEventListener("click", closeModal);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

/** A yes/no question in a dialog window. Resolves true for yes. */
function ask(text, { title = "lockDown", yes = "Yes", no = "No", kind = "warning" } = {}) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (done) return; done = true; closeModal(); resolve(v); };
    modal(title,
      h("div", { class: "ask" }, icon(kind, 32), h("p", { text })),
      h("div", { class: "buttons" },
        h("button", { class: "default", text: yes, onclick: () => finish(true) }),
        h("button", { text: no, onclick: () => finish(false) })));
    modal.onClose = () => { if (!done) { done = true; resolve(false); } };
  });
}

function setTitle(t) { $("winTitle").textContent = t ? `lockDown - ${t}` : "lockDown"; }

// ------------------------------------------------------------------ password boxes: the characters stay in Rust
let slotSeq = 0;
/**
 * Turns an <input type=password> into a box whose characters never reach JavaScript as a string. Every edit is
 * stopped before the browser applies it and sent to Rust instead (typed character, backspace, clear; paste is read
 * from the clipboard by Rust); the box then shows as many dots as Rust says there are. Commands take `slot`.
 */
function secureBox(input, slot = `box${++slotSeq}`, onChange = null) {
  let n = 0, pending = 0, queue = Promise.resolve();
  input.dataset.slot = slot;
  input.setAttribute("autocomplete", "off"); input.setAttribute("spellcheck", "false");
  input.value = "";
  const paint = () => {
    input.value = "\u2022".repeat(n); // filler: the real characters are in Rust
    if (document.activeElement === input) input.setSelectionRange(n, n);
  };
  // Rust's answer is the truth, but only the answer to the latest edit: earlier ones are already out of date.
  const show = (st) => {
    if (pending === 0) { n = st.len; paint(); if (onChange) onChange(st); }
    return st;
  };
  // Each edit is shown at once (so the next keystroke sees the right box, however fast it comes), then sent.
  const send = (op, text) => {
    if (op === "clear") n = 0;
    else if (op === "back") n = Math.max(0, n - 1);
    else if (op === "insert") n += [...text].filter((c) => c >= " ").length;
    paint(); pending++;
    return (queue = queue.then(() => invoke("secure_input", { slot, op, text }))
      .then((st) => { pending--; return show(st); }, (e) => { pending--; toast(errText(e)); }));
  };
  const whole = () => n > 0 && input.selectionStart === 0 && input.selectionEnd === input.value.length;
  input.addEventListener("beforeinput", (e) => {
    e.preventDefault();
    const t = e.inputType;
    if (t === "insertText" || t === "insertReplacementText") { if (whole()) send("clear"); if (e.data) send("insert", e.data); }
    else if (t === "deleteContentBackward") send(whole() ? "clear" : "back");
    else if (t === "deleteWordBackward" || t === "deleteSoftLineBackward" || t === "deleteHardLineBackward") send("clear");
    else if (t.startsWith("delete") && whole()) send("clear");
    else if (t === "insertFromPaste") { if (whole()) send("clear"); send("paste"); }
    // Anything else (drops, undo, IME composition) is ignored.
  });
  input.addEventListener("keydown", (e) => {
    const k = e.key.toLowerCase();
    // Paste is done by Rust, so the page never reads the clipboard; copy, cut, undo would only see dots anyway.
    if (((e.ctrlKey || e.metaKey) && k === "v") || (e.shiftKey && k === "insert")) { e.preventDefault(); if (whole()) send("clear"); send("paste"); }
    else if ((e.ctrlKey || e.metaKey) && "xczy".includes(k)) e.preventDefault();
  });
  // Phone keyboards can put text in without an edit the page may stop (composition). Then take what got in, send
  // it to Rust and put the dots back: on those keyboards a character or word does pass through the page briefly.
  const absorb = () => {
    const v = [...input.value], dots = v.filter((c) => c === "•").length, extra = v.filter((c) => c !== "•").join("");
    if (!extra && dots === n) return;
    if (dots < n) for (let i = dots; i < n; i++) send("back");
    if (extra) send("insert", extra);
    paint();
  };
  input.addEventListener("input", (e) => { if (!e.isComposing) absorb(); });
  input.addEventListener("compositionend", absorb);
  for (const ev of ["contextmenu", "drop", "dragover"]) input.addEventListener(ev, (e) => e.preventDefault());
  const toEnd = () => { if (!whole()) input.setSelectionRange(n, n); };
  input.addEventListener("mouseup", toEnd); input.addEventListener("keyup", toEnd);
  input.addEventListener("focus", () => setTimeout(toEnd));
  return {
    slot, input,
    get len() { return n; },
    clear: () => send("clear"),
    /** Shows a state Rust returned after changing the slot itself (the password generator). */
    set: (st) => { n = st.len; paint(); if (onChange) onChange(st); return st; },
    /** Resolves once every keystroke so far has reached Rust. */
    settled: () => queue,
  };
}
const clearSlot = (slot) => invoke("secure_input", { slot, op: "clear" }).catch(() => {});

/**
 * A secret drawn by Rust (pixels, never text) on a canvas, in the text colour of `like`. `source` is
 * {id, field} for a saved item's field or {slot} for a password box.
 */
async function secretCanvas(source, like) {
  const dpr = window.devicePixelRatio || 1;
  const b = await invoke("render_secret", { source, px: Math.round(14 * dpr) });
  return bitmapCanvas(b, dpr, like, "Password, shown as a picture");
}
/** One of Rust's coverage bitmaps on a canvas, in the text colour of `like`. */
function bitmapCanvas(b, dpr, like, label) {
  const c = h("canvas", { class: "secretImg", width: b.width, height: b.height, role: "img", "aria-label": label });
  c.style.width = `${b.width / dpr}px`; c.style.height = `${b.height / dpr}px`;
  const [r, g, bl] = (getComputedStyle(like || document.body).color.match(/\d+/g) || [0, 0, 0]).map(Number);
  const ctx = c.getContext("2d"), img = ctx.createImageData(b.width, b.height), a = atob(b.alpha);
  for (let i = 0; i < a.length; i++) {
    img.data[i * 4] = r; img.data[i * 4 + 1] = g; img.data[i * 4 + 2] = bl; img.data[i * 4 + 3] = a.charCodeAt(i);
  }
  ctx.putImageData(img, 0, 0);
  return c;
}

// ------------------------------------------------------------------ password strength (estimated in Rust)
let lastBits = 0;
function showStrength(st) {
  const b = st ? st.bits : 0, box = $("strength");
  lastBits = b;
  const label = b < 50 ? "Weak, easy to guess" : b < 70 ? "OK" : b < 90 ? "Strong" : "Excellent";
  box.querySelector("progress").value = Math.min(100, b);
  box.querySelector("span").textContent = st && st.len ? `${label}, about ${b} bits. A 6-word passphrase is best` : "";
}

// ------------------------------------------------------------------ lock screen
function lockLabel(text) { $("lockBtnText").textContent = text; $("lockBtn").title = text; }
function unlockingView(on) {
  $("lockForm").classList.toggle("hidden", on);
  $("forgot").classList.toggle("hidden", on || mode === "create");
  $("unlocking").classList.toggle("hidden", !on);
}

// What the welcome screen is doing: "create" (no vault yet), "unlock", or "upgrade" (a lockDown v0.1 vault, which
// gets its key file and is re-encrypted as Paranoid on this unlock).
let mode = "create";
let keyFilePath = null; // where the key file is, for unlocking; only the path ever reaches the page
const pw1 = secureBox($("pw1"), "lock1", (st) => { if (mode === "create") showStrength(st); });
const pw2 = secureBox($("pw2"), "lock2");

async function showLock() {
  st = await invoke("status");
  document.body.classList.toggle("mobile", st.mobile);
  selected = null; items = [];
  closeModal();
  $("vaultScreen").classList.add("hidden"); $("lockScreen").classList.remove("hidden");
  unlockingView(false);
  mode = !st.exists ? "create" : st.version === 1 ? "upgrade" : "unlock";
  const creating = mode === "create";
  $("forgot").classList.toggle("hidden", creating);
  // Linux on X11: every program can read the keyboard, so say so where the master password is typed.
  $("x11Warn").classList.toggle("hidden", !st.x11 || localStorage.getItem("x11WarnHidden") === "1");
  // Code forced into lockDown at start: always shown, it can't be dismissed.
  $("injectWarn").classList.toggle("hidden", !st.injected);
  $("ptraceWarn").classList.toggle("hidden", !st.ptraceOpen || localStorage.getItem("ptraceWarnHidden") === "1");
  showReadersWarn();
  showBaitWarn();
  keyFilePath = st.keyFile || null;
  setTitle(creating ? "New vault" : mode === "upgrade" ? "Upgrade" : "Locked");
  $("pw2Row").classList.toggle("hidden", !creating);
  // The arrow sits beside the last box to fill in: the confirm box when creating, so the form reads as two steps.
  (creating ? $("pw2Line") : $("pw1").parentElement).append($("lockBtn"));
  $("strength").classList.toggle("hidden", !creating);
  $("tileName").textContent = creating ? "New vault" : "My vault";
  $("pw1Label").textContent = creating ? "Choose a master password" : "Type your master password";
  $("lockHint").textContent = {
    create: "To begin, choose a master password. Next you'll save a key file. You need both to open the vault: lose either and it's gone for good.",
    unlock: "To begin, type your master password. Your key file is needed too.",
    upgrade: "lockDown now protects vaults with Paranoid: four layers of encryption and a key file. Type your password, then save your new key file.",
  }[mode];
  lockLabel(creating ? "Create vault" : mode === "upgrade" ? "Upgrade and unlock" : "Unlock");
  showKeyFile();
  pw1.clear(); pw2.clear(); $("lockErr").textContent = "";
  showStrength(null);
  $("pw1").focus();
}

/** A long path as drive + file name ("E:\…\lockDown.ldkey"); short paths stay whole. */
function shortPath(p) {
  if (p.length <= 40) return p;
  const sep = p.includes("\\") ? "\\" : "/";
  const parts = p.split(/[\\/]/);
  return parts[0] + sep + "…" + sep + parts[parts.length - 1];
}

/** The key-file line under the password: where it was found, or how to supply it. */
function showKeyFile() {
  const row = $("kfRow");
  row.classList.toggle("hidden", mode !== "unlock");
  row.classList.toggle("missing", !keyFilePath);
  $("kfText").textContent = keyFilePath === "phone" ? "Key file: kept on this phone"
    : keyFilePath ? `Key file: ${st.mobile ? "picked" : shortPath(keyFilePath)}`
    : st.mobile ? "This phone doesn't have the key file yet. Pick it once (from Downloads, Drive or a USB stick); the phone then keeps a protected copy."
    : "Key file not found. Insert the USB stick with it, or browse to it.";
  $("kfText").title = keyFilePath && keyFilePath !== "phone" ? keyFilePath : "";
  $("kfBrowse").textContent = keyFilePath === "phone" ? "Use another" : st.mobile ? "Pick it" : "Browse";
  // Phones have no USB drives to search again.
  $("kfAgain").classList.toggle("hidden", !!keyFilePath || st.mobile);
  $("kfWords").classList.toggle("hidden", !!keyFilePath);
}
$("kfWords").addEventListener("click", (e) => { e.preventDefault(); recoverWithWords(); });
$("kfBrowse").addEventListener("click", async (e) => {
  e.preventDefault();
  const p = await T.dialog.open({ multiple: false, directory: false, filters: st.mobile ? undefined : [{ name: "lockDown key file", extensions: ["ldkey"] }] });
  if (p) { keyFilePath = p; showKeyFile(); $("lockErr").textContent = ""; $("pw1").focus(); }
});
$("kfAgain").addEventListener("click", async (e) => {
  e.preventDefault();
  st = await invoke("status"); keyFilePath = st.keyFile || null; showKeyFile();
  if (!keyFilePath) $("lockErr").textContent = "Still not found. Check the USB stick is plugged in, or browse to the file.";
  else $("lockErr").textContent = "";
});
// Starting over: with the password forgotten or every key file lost, nothing can open the vault, so the way on is
// a new one. Rust moves the old vault into "old vaults" (still encrypted) rather than destroying it.
// The X11 warning can be dismissed for good (kept in the page's own storage on this computer).
$("x11Hide").addEventListener("click", (e) => {
  e.preventDefault();
  localStorage.setItem("x11WarnHidden", "1");
  $("x11Warn").classList.add("hidden");
});
// Android before 14: apps with an accessibility service on can read the screen and every key typed, and nothing
// can keep them out of lockDown's window (Android 14+ does, so no warning there). Dismissed for this list of apps
// only: if another one turns up, the warning comes back.
let readersSeen = "";
async function showReadersWarn() {
  $("readersWarn").classList.add("hidden");
  if (!st.mobile) return;
  let r;
  try { r = await invoke("screen_readers"); } catch { return; }
  if (r.shielded || !r.apps.length) return;
  readersSeen = r.apps.slice().sort().join(", ");
  if (localStorage.getItem("readersWarnHidden") === readersSeen) return;
  $("readersApps").textContent = r.apps.join(", ");
  $("readersWarn").classList.remove("hidden");
}
$("readersHide").addEventListener("click", (e) => {
  e.preventDefault();
  localStorage.setItem("readersWarnHidden", readersSeen);
  $("readersWarn").classList.add("hidden");
});
$("ptraceHide").addEventListener("click", (e) => {
  e.preventDefault();
  localStorage.setItem("ptraceWarnHidden", "1");
  $("ptraceWarn").classList.add("hidden");
});
$("forgot").addEventListener("click", (e) => {
  e.preventDefault();
  const word = h("input", { type: "text", class: "resetWord", autocomplete: "off", spellcheck: "false", "aria-label": "Type DELETE to confirm" });
  const msg = h("p", { class: "resetErr", role: "alert" });
  const go = h("button", { text: "Delete and start over" });
  const cancel = h("button", { class: "default", text: "Cancel", onclick: closeModal });
  const run = async () => {
    msg.textContent = "";
    if (word.value.trim() !== "DELETE") { msg.textContent = "Type DELETE in capitals to confirm."; word.focus(); return; }
    go.disabled = true;
    try {
      const folder = await invoke("reset_vault", { confirm: word.value });
      closeModal();
      await showLock();
      toast(`The old vault was moved to ${shortPath(folder)}. If you remember the password or find the key file, it can still be opened.`, 12000);
    } catch (err) { msg.textContent = errText(err); go.disabled = false; }
  };
  go.addEventListener("click", run);
  word.addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); run(); } });
  modal("Start over",
    h("div", { class: "ask" }, icon("warning", 32), h("div", {},
      h("p", { text: "Without both your master password and your key file, nobody can open this vault, not even lockDown. " +
        "There is no reset and no back door: that is what keeps it safe." }),
      h("p", { text: "You can set this vault aside and create a new, empty one. Everything in the old vault stays locked away. " +
        "It is kept, still encrypted, in case you remember the password or find the key file later." }),
      h("p", {}, "Lost only the key file, and wrote down its recovery words? ",
        h("a", { href: "#", text: "Rebuild the key file from them", onclick: (ev) => { ev.preventDefault(); closeModal(); recoverWithWords(); } }),
        " instead."),
      h("p", { text: "To go ahead, type DELETE below." }),
      word, msg)),
    h("div", { class: "buttons" }, go, cancel));
  word.focus();
});

// A key file dropped onto the window.
T.event.listen("tauri://drag-drop", (ev) => {
  const p = ((ev.payload && ev.payload.paths) || [])[0];
  if (!p || mode !== "unlock" || $("lockScreen").classList.contains("hidden")) return;
  if (!/\.ldkey$/i.test(p)) { $("lockErr").textContent = "That isn't a key file. Key files end in .ldkey."; return; }
  keyFilePath = p; showKeyFile(); $("lockErr").textContent = ""; $("pw1").focus();
});

/** Asks where to save a new key file. Debug builds under test use a test folder instead of the dialog. */
async function pickNewKeyFilePath(name = "lockDown.ldkey") {
  if (st.testKeyDir) return `${st.testKeyDir}${st.testKeyDir.includes("\\") ? "\\" : "/"}${Date.now()}-${name}`;
  return T.dialog.save({ defaultPath: name, filters: st.mobile ? undefined : [{ name: "lockDown key file", extensions: ["ldkey"] }] });
}

/** Explains the key file, then asks where to save it. Resolves to the path, or null if the user backed out. */
async function keyFileStep() {
  const go = await ask(st.mobile
    ? "Next, lockDown makes your key file. Save it somewhere off this phone: Google Drive, your computer, a USB stick. " +
      "This phone keeps its own protected copy, so unlocking here only needs your password, but your other devices " +
      "need the file, and so does this vault if you lose the phone. If you lose every copy, the vault can't be opened."
    : "Next, lockDown makes your key file. Save it somewhere that isn't this computer's lockDown folder, ideally a " +
    "USB stick. Every unlock needs your password and this file. If you lose every copy, the vault can't be opened.",
    { title: "Your key file", yes: "Continue", no: "Cancel", kind: "info" });
  return go ? pickNewKeyFilePath() : null;
}

/** After creating or upgrading: offer to save a second copy of the key file. */
async function offerKeyFileCopy() {
  if (!(await ask("Save a second copy of the key file somewhere else? If the first copy is lost, this one still opens the vault.",
    { title: "A second copy", yes: "Save a copy", no: "Not now", kind: "info" }))) return;
  await saveKeyFileCopy(true);
}
/**
 * Asks for the master password again before the key file is handed out (a copy, or its recovery words), and has
 * Rust check it. Rust then allows that for a minute. Resolves false if the user backs out.
 */
async function confirmPassword(why) {
  let hint = why;
  for (;;) {
    const slot = await askPassword("Master password", hint, false);
    if (slot == null) return false;
    toast("Checking the password…", 15000);
    try { await invoke("confirm_master_password", { passwordSlot: slot }); $("toast").classList.add("hidden"); return true; }
    catch (e) { $("toast").classList.add("hidden"); hint = `${errText(e)} ${why}`; }
  }
}
/** `confirmed`: the password was just typed (right after creating the vault), so Rust doesn't need it again. */
async function saveKeyFileCopy(confirmed = false) {
  if (!confirmed && !(await confirmPassword("Type your master password to save a copy of the key file."))) return;
  for (;;) {
    const p = await pickNewKeyFilePath("lockDown copy.ldkey");
    if (!p) return;
    try { await invoke("save_key_file_copy", { path: p }); toast("Key file copy saved."); return; }
    catch (e) { if (!(await ask(errText(e) + " Try another place?", { title: "Key file copy" }))) return; }
  }
}

// ------------------------------------------------------------------ recovery words: the key file written out
/** Recovery words drawn by Rust, one picture a word, numbered, into `grid`: typed into `slot`, or the vault's own. */
async function drawWords(grid, slot = null) {
  const dpr = window.devicePixelRatio || 1;
  const pics = await invoke("draw_words", { slot, px: Math.round(14 * dpr) });
  grid.replaceChildren(...pics.map((b) => bitmapCanvas(b, dpr, grid, "A recovery word, shown as a picture")));
}

/** Shows the vault's 24 recovery words, to copy onto paper. `confirmed` as for saveKeyFileCopy. */
async function showRecoveryWords(confirmed = false) {
  if (!confirmed && !(await confirmPassword("Type your master password to see your recovery words."))) return;
  const grid = h("div", { class: "wordGrid" });
  modal("Recovery words",
    h("div", { class: "ask" }, icon("info", 32), h("div", {},
      h("p", { text: "These 24 words are your key file, written out. Copy them onto paper, in order, and keep it somewhere " +
        "safe away from the key file. If every copy of the key file is lost, the words rebuild it, and with your master password " +
        "they open the vault again." }))),
    grid,
    h("p", { class: "note", text: "The words alone can't open the vault, but don't photograph them, store them on a computer or " +
      "type them anywhere except lockDown: anyone with them and your password has everything." }),
    h("div", { class: "buttons" }, h("button", { class: "default", text: "Done", onclick: closeModal })));
  try { await drawWords(grid); } catch (e) { closeModal(); toast(errText(e)); }
}

/** After creating: offer to write down the recovery words. */
async function offerRecoveryWords() {
  if (!(await ask("Write down your recovery words? They're your key file as 24 words on paper: if every copy of the key file is lost, " +
    "they rebuild it. You can also see them later under Tools, after typing your master password.", { title: "Recovery words", yes: "Show them", no: "Later", kind: "info" }))) return;
  await showRecoveryWords(true);
}

/** Lost key file: type the recovery words into a password box (they stay in Rust), and Rust rebuilds the file. */
function recoverWithWords() {
  const input = h("input", { type: "password", class: "wordsBox", "aria-label": "Your 24 recovery words" });
  const status = h("p", { class: "wordsStatus", role: "status",
    text: "Type or paste the 24 words in order, with spaces between them. The first four letters of each are enough." });
  const grid = h("div", { class: "wordGrid hidden" });
  const showBtn = h("button", { text: "Show words" });
  const go = h("button", { class: "default", text: "Rebuild key file", disabled: true });
  let shown = false;
  const box = secureBox(input, undefined, async () => {
    const c = await invoke("check_recovery_words", { slot: box.slot }).catch(() => null);
    if (!c) return;
    go.disabled = !c.complete;
    status.textContent = c.unknown ? `Word ${c.unknown} isn't one of the recovery words. Check its spelling.`
      : c.complete ? "All 24 words check out."
      : c.count > 24 ? `That's ${c.count} words; there should be 24.`
      : c.count === 24 ? "All 24 words are there, but they don't check out: one is probably mistyped, or two are swapped."
      : `${c.count} of 24 words.`;
    if (shown) drawWords(grid, box.slot).catch(() => {});
  });
  showBtn.addEventListener("click", async () => {
    shown = !shown; showBtn.textContent = shown ? "Hide words" : "Show words";
    grid.classList.toggle("hidden", !shown);
    if (shown) await drawWords(grid, box.slot).catch(() => {}); else grid.replaceChildren();
    input.focus();
  });
  go.addEventListener("click", async () => {
    await box.settled();
    const p = await pickNewKeyFilePath();
    if (!p) return;
    go.disabled = true;
    try {
      await invoke("restore_key_file", { wordsSlot: box.slot, keyFilePath: p });
      closeModal();
      keyFilePath = p; showKeyFile(); $("lockErr").textContent = ""; $("pw1").focus();
      toast("Key file rebuilt and saved. Type your master password to unlock.", 9000);
    } catch (e) { status.textContent = errText(e); go.disabled = false; }
  });
  modal("Rebuild the key file",
    h("p", { text: "If you wrote down this vault's recovery words, they rebuild its key file. You'll still need your master password to unlock." }),
    input, status, grid,
    h("div", { class: "buttons" }, showBtn, go, h("button", { text: "Cancel", onclick: closeModal })));
  modal.onClose = () => clearSlot(box.slot);
  setTimeout(() => input.focus()); // after the click that opened it has finished moving focus
}

/** After too many wrong tries Rust refuses the next for a few seconds: count it down with the button off. */
function waitBeforeTrying(secs, msg) {
  const btn = $("lockBtn");
  clearInterval(waitBeforeTrying.t);
  waitBeforeTrying.left = secs; btn.disabled = true;
  const base = msg.replace(/\s*Too many wrong tries.*$/i, "");
  const tick = () => {
    const n = waitBeforeTrying.left;
    if (n <= 0) { clearInterval(waitBeforeTrying.t); btn.disabled = false; $("lockErr").textContent = base && base !== msg ? base : ""; return; }
    $("lockErr").textContent = `${base && base !== msg ? base + " " : ""}Too many wrong tries: wait ${n} second${n === 1 ? "" : "s"}.`;
    waitBeforeTrying.left--;
  };
  tick(); waitBeforeTrying.t = setInterval(tick, 1000);
}

// Creating: Enter in the first box moves on to the confirm box instead of submitting half a form.
$("pw1").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && mode === "create" && !pw2.len) { e.preventDefault(); $("pw2").focus(); }
});
$("lockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("lockBtn");
  await pw1.settled(); await pw2.settled();
  $("lockErr").textContent = "";
  if (!pw1.len) return ($("lockErr").textContent = "Type your master password first.");
  if (mode === "create") {
    if (pw1.len < 10) return ($("lockErr").textContent = "Use at least 10 characters.");
    if (!pw2.len) { $("pw2").focus(); return ($("lockErr").textContent = "Type the password again in the second box to confirm it."); }
    if (!(await invoke("secure_equal", { a: pw1.slot, b: pw2.slot }))) {
      pw2.clear(); $("pw2").focus();
      return ($("lockErr").textContent = "The two passwords don't match. Type the second one again.");
    }
    if (lastBits < 50 && !(await ask("This password is weak and could be guessed. Use it anyway?", { title: "Weak password" }))) return;
  }
  if (mode === "unlock" && !keyFilePath) return ($("lockErr").textContent = st.mobile
    ? "Pick your key file first. After this once, the phone keeps a protected copy." : "Insert the USB stick with your key file, or browse to it.");
  let kfPath = keyFilePath;
  if (mode !== "unlock") {
    kfPath = await keyFileStep();
    if (!kfPath) return;
  }
  btn.disabled = true;
  $("unlocking").textContent = mode === "create" ? "setting up" : "welcome";
  unlockingView(true);
  try {
    const cmd = { create: "create_vault", unlock: "unlock", upgrade: "upgrade_vault" }[mode];
    // Rust takes (and empties) the password box; the page never had the password.
    const notice = await invoke(cmd, { passwordSlot: pw1.slot, keyFilePath: kfPath });
    pw1.clear(); pw2.clear();
    const fresh = mode !== "unlock";
    await showVault();
    const sameDrive = !st.mobile && (await invoke("key_file_same_drive"));
    if (notice) toast(notice, 9000);
    else if (sameDrive) toast("Your key file is on the same drive as the vault, so anyone who copies this drive gets both. Move it to a USB stick (lockDown will find it there).", 10000);
    if (fresh) { await offerKeyFileCopy(); await offerRecoveryWords(); }
  } catch (err) {
    unlockingView(false);
    $("lockErr").textContent = errText(err);
    pw1.clear(); $("pw1").focus(); // the attempt used up what was typed: type it again
    const wait = /wait (\d+) seconds/.exec(String(err));
    if (wait) return waitBeforeTrying(Number(wait[1]), errText(err));
  } finally { if (!waitBeforeTrying.left) btn.disabled = false; }
});

/** Error text for people: the vault's messages start lower-case, a balloon reads better with a capital. */
function errText(e) { const t = String(e); return t.charAt(0).toUpperCase() + t.slice(1) + (/[.?]$/.test(t) ? "" : "."); }

// ------------------------------------------------------------------ vault: list
async function showVault() {
  // The screenshot setting lives in the vault, so it's only known once it's open.
  invoke("get_settings").then((s) => { allowShots = s.allowScreenshots; showShots(); }).catch(() => {});
  $("lockScreen").classList.add("hidden"); $("vaultScreen").classList.remove("hidden");
  emptyDetail("Pick an item on the left, or make a new one.");
  await refresh();
  bumpIdle();
}
function emptyDetail(text) { $("detail").replaceChildren(h("p", { class: "empty", text })); }
async function refresh() {
  try { items = await invoke("list_items"); } catch (e) { return showLock(); }
  renderList();
}
function subtitle(it) {
  const f = (n) => (it.fields.find((x) => x.name === n) || {}).value;
  return it.kind === "login" ? f("Username") || f("Website") || ""
    : it.kind === "identity" ? f("Email") || f("Full name") || ""
    : (f("Note") || "").split("\n")[0].slice(0, 60);
}
function renderList() {
  const q = $("search").value.trim().toLowerCase();
  const shown = items.filter((it) =>
    (tab === "all" || (tab === "fav" ? it.favorite : it.kind === tab)) &&
    (!q || it.title.toLowerCase().includes(q) || it.fields.some((f) => !f.secret && f.value.toLowerCase().includes(q))));
  const ul = $("list");
  ul.replaceChildren(...shown.map((it) => h("li", { class: it.id === selected ? "sel" : "", onclick: () => openItem(it.id) },
    icon((KINDS[it.kind] || KINDS.note).icon, 32),
    h("div", { class: "txt" },
      h("div", { class: "t" }, it.title || "(untitled)", it.favorite ? h("span", { class: "fav", title: "Favourite", text: "★" }) : null),
      h("div", { class: "s", text: subtitle(it) })))));
  if (!shown.length) ul.append(h("li", { class: "empty", text: items.length ? "Nothing matches." : "Your vault is empty. Use New to add a login, note or identity." }));
  setTitle(TAB_NAMES[tab]);
  $("stCount").textContent = `${shown.length} ${shown.length === 1 ? "item" : "items"}` + (shown.length !== items.length ? ` of ${items.length}` : "");
}
$("search").addEventListener("input", renderList);
$("tabs").addEventListener("click", (e) => {
  const b = e.target.closest("a"); if (!b) return;
  e.preventDefault();
  tab = b.dataset.tab;
  for (const x of $("tabs").children) x.classList.toggle("on", x === b);
  renderList();
});

// ------------------------------------------------------------------ vault: one item
function backBtn() {
  return h("button", { class: "back", type: "button", onclick: () => { $("detail").parentElement.classList.remove("showDetail"); selected = null; renderList(); } },
    icon("back", 16), "Back");
}
function showPane() { $("detail").parentElement.classList.add("showDetail"); }

/** Dots standing in for a hidden saved password: a new random count (8 to 20) each time, unrelated to the real
 * length (which the page never learns), so someone watching can't count characters. */
function maskDots() {
  const r = new Uint32Array(1);
  crypto.getRandomValues(r);
  return "•".repeat(8 + (r[0] % 13));
}

function openItem(id) {
  selected = id; renderList();
  const it = items.find((x) => x.id === id); if (!it) return;
  const kind = KINDS[it.kind] || KINDS.note;
  const fields = it.fields.map((f, i) => {
    if (f.secret ? !f.filled : !f.value) return null; // empty fields, passwords included, aren't shown
    const val = h("div", { class: "val" + (f.secret ? " secret" : ""), text: f.secret ? maskDots() : f.value });
    let shown = false;
    const tools = [];
    if (f.secret) tools.push(iconBtn("eye", "Show", async () => {
      shown = !shown;
      if (shown) val.replaceChildren(await secretCanvas({ id, field: i }, val)); else val.textContent = maskDots();
    }));
    tools.push(iconBtn("copy", "Copy", async () => {
      await invoke("copy_field", { id, field: i }); toast("Copied. The clipboard clears in 30 seconds.");
    }));
    return h("div", { class: "field" }, h("div", { class: "name", text: f.name }), h("div", { class: "row" }, val, ...tools));
  });
  $("detail").replaceChildren(
    backBtn(),
    h("div", { class: "dHead" }, icon(kind.icon, 48),
      h("div", {}, h("h2", { text: it.title || "(untitled)" }),
        h("div", { class: "meta", text: `${kind.label}${it.favorite ? ", favourite" : ""}. Changed ${new Date(it.modified).toLocaleString()}` }))),
    ...fields.filter(Boolean),
    h("div", { class: "actions" },
      h("button", { text: "Edit", onclick: () => editItem(id) }),
      h("button", { text: it.favorite ? "Remove from favourites" : "Add to favourites", onclick: async () => {
        const full = await invoke("get_item", { id }); full.favorite = !full.favorite;
        await invoke("save_item", { item: full }); await refresh(); openItem(id);
      } }),
      h("button", { text: "Delete", onclick: async () => {
        if (!(await ask(`Delete "${it.title}"? This can't be undone.`, { title: "Delete item" }))) return;
        await invoke("delete_item", { id }); selected = null; await refresh();
        emptyDetail("Deleted.");
        $("detail").parentElement.classList.remove("showDetail");
      } })));
  showPane();
}

async function editItem(id, kindName) {
  const it = id ? await invoke("get_item", { id })
    : { id: "", kind: kindName, title: "", favorite: false, fields: KINDS[kindName].fields.map(([name, secret]) => ({ name, value: "", secret })) };
  const title = h("input", { type: "text", value: it.title, placeholder: "Title", id: "editTitle" });
  const box = h("div");
  // The vault's alias domain (empty until set): an Email field holding an address on it starts with its alias switch on.
  let aliasDomain = await invoke("get_alias_domain");
  // A field's name is fixed once it exists; only a field added with "Other field" gets a name box, so it can be
  // named before saving.
  // `saved` is the field's index in the saved item, so "show" can draw the saved password when nothing new is typed.
  const row = (f, custom = false, saved = null) => {
    const name = custom ? h("input", { type: "text", class: "nm", value: f.name, placeholder: "Field name", title: "Field name" })
      : h("div", { class: "nm label", text: f.name });
    const readName = () => (custom ? name.value : f.name).trim();
    const el = h("div", { class: "efield" });
    const grip = h("span", { class: "grip", role: "button", tabindex: "0", title: "Drag to move (or Alt+Up / Alt+Down)",
      "aria-label": "Move this field: Alt+Up or Alt+Down" });
    draggableRow(el, grip, box, syncAdd);
    let val, sbox = null, secretRow = false, aliasRow = false;
    let readValue = () => val.value; // the field's value as saved (an alias field shows only part of it)
    const build = () => {
      const nm = readName() || f.name, multi = MULTILINE.has(nm);
      secretRow = isSecretName(nm) && !multi;
      aliasRow = !secretRow && !multi && isEmailName(nm);
      const tools = h("div", { class: "tools" });
      let cell;
      if (secretRow) {
        // A saved item's passwords never come to the page: the box starts empty, and left empty it keeps the password.
        const keep = saved != null && !!it.id;
        val = h("input", { type: "password", placeholder: keep ? "Unchanged (type to replace)" : nm, "aria-label": nm });
        sbox = secureBox(val);
        const peek = h("div", { class: "peek hidden", title: "Click to hide" });
        const hidePeek = () => { peek.classList.add("hidden"); val.classList.remove("hidden"); peek.replaceChildren(); };
        const showPeek = async () => {
          await sbox.settled();
          const src = sbox.len ? { slot: sbox.slot } : keep ? { id: it.id, field: saved } : null;
          if (!src) return;
          peek.replaceChildren(await secretCanvas(src, val));
          val.classList.add("hidden"); peek.classList.remove("hidden");
        };
        peek.addEventListener("click", () => { hidePeek(); val.focus(); });
        val.addEventListener("focus", hidePeek);
        cell = h("div", { class: "secretCell" }, val, peek);
        tools.append(iconBtn("eye", "Show or hide", () => (peek.classList.contains("hidden") ? showPeek() : hidePeek())));
        tools.append(iconBtn("dice", "Generate a password", () => genInto(sbox, showPeek)));
      } else {
        val = multi ? h("textarea", { placeholder: nm }) : h("input", { type: "text", placeholder: nm, "aria-label": nm, spellcheck: "false", autocomplete: "off" });
        val.value = f.value; cell = val; sbox = null; readValue = () => val.value;
        if (aliasRow) {
          const a = aliasField(val, f.value);
          cell = a.cell; readValue = a.value;
          tools.append(a.toggle);
        }
      }
      tools.append(iconBtn("remove", "Remove this field", () => { if (sbox) sbox.clear(); el.remove(); syncAdd(); }));
      el.replaceChildren(grip, name, cell, tools);
    };
    build();
    // A field named after it was added: if the name makes it a password field, its box becomes a password box.
    // ...and one named "Email" gets the alias button. A typed value carries over unless it becomes a password field.
    if (custom) name.addEventListener("change", () => {
      const nm = readName(), multi = MULTILINE.has(nm);
      const nowSecret = isSecretName(nm) && !multi, nowAlias = !nowSecret && !multi && isEmailName(nm);
      if (nowSecret === secretRow && nowAlias === aliasRow) return syncAdd();
      const had = !secretRow && readValue();
      f = { ...f, value: nowSecret || secretRow ? "" : readValue() }; build();
      if (had && nowSecret) toast("This is a password field now: type the password again.");
      syncAdd();
    });
    el.fieldName = readName;
    el.read = () => ({ name: readName(), value: secretRow ? "" : readValue(), secret: secretRow });
    el.secretSlot = () => (sbox && sbox.len ? sbox.slot : null);
    // An unchanged saved password: which field of the saved item it was, so moving fields never mixes passwords up.
    el.keptFrom = () => (secretRow && saved != null && it.id && !(sbox && sbox.len) ? saved : null);
    el.settled = () => (sbox ? sbox.settled() : Promise.resolve());
    return el;
  };
  /** An Email field's alias switch. On: the box holds only the part before the @, and the domain is shown after it,
   * fixed, so the alias can be renamed but never pointed somewhere else. Off: the whole address is plain text. */
  function aliasField(input, value) {
    const suffix = h("span", { class: "aliasSuffix" });
    const toggle = iconBtn("at", "", () => (on ? turnOff() : turnOn()), "small toggle");
    const box = h("div", { class: "aliasCell" }, input, suffix);
    // Shown under a freshly made alias until the form closes or the switch goes off: what to do with it.
    const hint = h("div", { class: "aliasHint hidden", text: "New address for this site. Sign up with it: the site's first email switches it on and arrives in your inbox." });
    const cell = h("div", { class: "aliasWrap" }, box, hint);
    let on = false, domain = "";
    const render = () => {
      box.classList.toggle("on", on);
      if (!on) hint.classList.add("hidden");
      suffix.textContent = on ? `@${domain}` : "";
      toggle.setAttribute("aria-pressed", String(on));
      const t = on ? "Email alias: on (click to edit the whole address)" : "Email alias: off (click to make one)";
      toggle.title = t; toggle.setAttribute("aria-label", t);
      input.placeholder = on ? "alias name" : "Email";
      cell.title = on ? `${input.value}@${domain}` : "";
    };
    const ownAlias = (v, d) => !!d && v.toLowerCase().endsWith(`@${d}`) && v.length > d.length + 1;
    async function turnOn() {
      if (!aliasDomain && !(aliasDomain = await aliasSetup())) return;
      const cur = input.value.trim();
      if (ownAlias(cur, aliasDomain)) {
        input.value = cur.slice(0, -(aliasDomain.length + 1));
      } else {
        if (cur && !(await ask(`Replace "${cur}" with a new email alias?`, { title: "Email alias", yes: "Replace", no: "Cancel", kind: "info" }))) return;
        try { input.value = (await invoke("make_alias")).split("@")[0]; }
        catch (e) { return toast(errText(e)); }
        hint.classList.remove("hidden");
      }
      domain = aliasDomain; on = true; render(); input.focus();
    }
    function turnOff() { input.value = fullAddress(); on = false; render(); input.focus(); }
    // While on, only what an address can hold before the @: lowercase letters, digits, dot, dash, underscore.
    input.addEventListener("input", () => {
      if (!on) return;
      const clean = input.value.toLowerCase().replace(/[^a-z0-9._-]/g, "").replace(/\.{2,}/g, ".").slice(0, 64);
      if (clean !== input.value) input.value = clean;
      cell.title = `${input.value}@${domain}`;
    });
    input.addEventListener("blur", () => { if (on) input.value = input.value.replace(/^\.+|\.+$/g, ""); });
    const fullAddress = () => { const local = input.value.trim().replace(/^\.+|\.+$/g, ""); return local ? `${local}@${domain}` : ""; };
    if (ownAlias(value, aliasDomain)) { domain = aliasDomain; on = true; input.value = value.slice(0, -(aliasDomain.length + 1)); }
    render();
    return { cell, toggle, value: () => (on ? fullAddress() : input.value) };
  }
  // Under the fields: a button for each standard field of this kind that isn't there (so a removed one can come
  // back; logins also offer Email), then "Other field" for one with its own name.
  const addBar = h("div", { class: "addBar" });
  const has = (n) => [...box.children].some((e) => e.fieldName && e.fieldName().toLowerCase() === n.toLowerCase());
  const addRow = (r, focus) => { box.append(r); syncAdd(); r.querySelector(focus).focus(); };
  function syncAdd() {
    const standard = KINDS[it.kind].fields.map(([n]) => n);
    if (it.kind === "login" && !standard.includes("Email")) standard.splice(1, 0, "Email");
    addBar.replaceChildren(h("span", { class: "lbl", text: "Add:" }),
      ...standard.filter((n) => !has(n)).map((n) => h("button", { type: "button", class: "small", text: n,
        onclick: () => addRow(row({ name: n, value: "", secret: isSecretName(n) }), "input, textarea") })),
      h("button", { type: "button", class: "small", text: "Other field", title: "A field with a name of your choice",
        onclick: () => addRow(row({ name: "", value: "", secret: false }, true), ".nm") }));
  }
  it.fields.forEach((f, i) => box.append(row(f, false, i)));
  syncAdd();
  $("detail").replaceChildren(
    backBtn(),
    h("div", { class: "edit" },
      h("h2", { text: (id ? "Edit " : "New ") + KINDS[it.kind].label.toLowerCase() }),
      h("div", { class: "titleRow" }, h("label", { for: "editTitle", text: "Title" }), title),
      h("fieldset", {}, h("legend", { text: "Fields" }), box, addBar),
      h("div", { class: "actions" },
        h("button", { class: "default", text: "Save", onclick: async () => {
          it.title = title.value.trim() || "(untitled)";
          const rows = [...box.children].filter((e) => e.read);
          await Promise.all(rows.map((e) => e.settled()));
          // Password fields go empty; `secretSlots` says which password box holds each one's new value.
          const fields = [], secretSlots = {}, keptSecrets = {};
          for (const e of rows) {
            const f = e.read(), slot = e.secretSlot(), kept = e.keptFrom();
            if (!f.name && !f.value && !slot && kept == null) continue;
            if (slot) secretSlots[fields.length] = slot;
            else if (kept != null) keptSecrets[fields.length] = kept;
            fields.push(f);
          }
          it.fields = fields;
          const newId = await invoke("save_item", { item: it, secretSlots, keptSecrets });
          await refresh(); openItem(newId); toast("Saved.");
        } }),
        h("button", { text: "Cancel", onclick: () => {
          for (const e of box.children) if (e.secretSlot && e.secretSlot()) clearSlot(e.secretSlot());
          id ? openItem(id) : emptyDetail("Pick an item on the left, or make a new one.");
        } }))));
  showPane(); title.focus();
}

/** Lets a field row be dragged by its grip to a new place among the rows of `box` (mouse, pen or touch), or moved
 * with Alt+Up / Alt+Down on the grip. `done` runs after each move. Only the order on screen changes until Save. */
function draggableRow(el, grip, box, done) {
  const rows = () => [...box.children].filter((r) => r.read);
  grip.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    el.classList.add("dragging");
    // Listened for on the document, not captured on the grip: moving the row in the page drops pointer capture.
    const move = (ev) => {
      if (ev.pointerId !== e.pointerId) return;
      const others = rows().filter((r) => r !== el);
      const before = others.find((r) => { const b = r.getBoundingClientRect(); return ev.clientY < b.top + b.height / 2; });
      if (before) { if (el.nextElementSibling !== before) box.insertBefore(el, before); }
      else if (box.lastElementChild !== el) box.append(el);
    };
    const end = (ev) => {
      if (ev.pointerId !== e.pointerId) return;
      document.removeEventListener("pointermove", move);
      document.removeEventListener("pointerup", end);
      document.removeEventListener("pointercancel", end);
      el.classList.remove("dragging");
      done();
    };
    document.addEventListener("pointermove", move);
    document.addEventListener("pointerup", end);
    document.addEventListener("pointercancel", end);
  });
  grip.addEventListener("keydown", (e) => {
    if (!e.altKey || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
    e.preventDefault();
    const list = rows(), i = list.indexOf(el);
    if (e.key === "ArrowUp" && i > 0) box.insertBefore(el, list[i - 1]);
    else if (e.key === "ArrowDown" && i < list.length - 1) list[i + 1].after(el);
    else return;
    done(); grip.focus();
  });
}

// ------------------------------------------------------------------ email aliases (offline: no account access, no network)
/** How to use aliases once the domain is set: shown in the Email aliases dialog and after the domain is first saved. */
function aliasHowTo(domain) {
  const addy = /(^|\.)anonaddy\.(com|me)$/.test(domain);
  return [
    h("p", { text: `Your aliases end in @${domain}.` }),
    h("ol", { class: "aliasHelp" },
      h("li", { text: "Signing up somewhere? Make a login here first, add an Email field and switch on its @ button. lockDown fills in a new address just for that site." }),
      h("li", { text: "Sign up on the site with that address. You can rename the part before the @ if you like; the part after it stays fixed." }),
      h("li", { text: "The site's emails, starting with its confirmation email, arrive in your normal inbox. The first one switches the alias on." }),
      h("li", { text: addy ? "If an address starts getting spam, search for it here to see which site leaked it, then switch it off on addy.io's Aliases page."
        : "If an address starts getting spam, search for it here to see which site leaked it, then filter or block it in your email service." })),
    addy ? h("p", { class: "note", text: "addy.io's free plan forwards about 140 emails a month and can't reply from an alias. Turn off newsletters on sites to save it." }) : null,
  ];
}

/** "How to use your aliases" on its own, after the domain is first saved. Resolves when closed. */
function aliasHowToModal(domain) {
  return new Promise((resolve) => {
    modal("How to use your aliases", ...aliasHowTo(domain),
      h("div", { class: "buttons" }, h("button", { class: "default", text: "Got it", onclick: () => closeModal() })));
    modal.onClose = () => resolve();
  });
}

/** Sets the alias domain. Resolves to the domain saved, or null if cancelled or cleared. Before one is set it
 * explains the one-time setup; after, how to use aliases (and the domain can still be changed). */
async function aliasSetup() {
  const current = await invoke("get_alias_domain");
  return new Promise((resolve) => {
    const inp = h("input", { type: "text", id: "aliasDomain", value: current, placeholder: "yourname.anonaddy.me", spellcheck: "false", autocomplete: "off" });
    const e = h("p", { class: "err" });
    let done = false;
    const go = async () => {
      try {
        const d = await invoke("set_alias_domain", { domain: inp.value });
        done = true; closeModal();
        if (d && d !== current) { if (!current) await aliasHowToModal(d); else toast(`New aliases will end in @${d}.`); }
        else if (!d && current) toast("Alias domain cleared.");
        resolve(d || null);
      } catch (err) { e.textContent = errText(err); }
    };
    const intro = current ? aliasHowTo(current) : [
      h("p", { text: "Give each site its own email address, so your real one stays private and you can see who leaks it. " +
        "An alias service forwards the mail to your inbox. lockDown only writes the addresses: it never contacts the service and needs no API key." }),
      h("p", { text: "Set up once, free:" }),
      h("ol", { class: "aliasHelp" },
        h("li", { text: "Make a free account at addy.io. Add your real inbox there (a Tuta address works) and confirm it." }),
        h("li", { text: "On addy.io's Usernames page, check that Catch-All is on for your username." }),
        h("li", { text: "Below, enter your username followed by .anonaddy.me. If your username is alex, enter alex.anonaddy.me." })),
      h("p", { class: "note", text: "Not an alias like abc123@anonaddy.me: those are made one at a time on addy.io's website and can't be used here." }),
    ];
    modal("Email aliases", ...intro,
      h("form", { class: "stack", onsubmit: (ev) => { ev.preventDefault(); go(); } },
        h("label", { for: "aliasDomain", text: current ? "Alias domain (change it here)" : "Your alias domain" }), inp, e,
        h("div", { class: "buttons" },
          h("button", { class: "default", type: "submit", text: "Save" }),
          h("button", { type: "button", text: current ? "Close" : "Cancel", onclick: () => closeModal() }))));
    modal.onClose = () => { if (!done) { done = true; resolve(current || null); } };
    inp.focus();
  });
}
$("tpAliases").addEventListener("click", (e) => { e.preventDefault(); aliasSetup(); });

/** The password generator: made in Rust into its own slot, previewed as a picture, then moved into `target`. */
function genInto(target, onUse) {
  const slot = `gen${++slotSeq}`;
  const len = h("input", { type: "range", min: "12", max: "64", value: "24", id: "genLen" });
  const sym = h("input", { type: "checkbox", id: "genSym" }); sym.checked = true;
  const out = h("div", { class: "genOut" });
  const lbl = h("label", { for: "genLen" });
  const roll = async () => {
    await invoke("secure_generate", { slot, length: +len.value, symbols: sym.checked });
    out.replaceChildren(await secretCanvas({ slot }, out));
    lbl.textContent = `Length: ${len.value} characters`;
  };
  len.oninput = roll; sym.onchange = roll;
  modal("Generate a password", out,
    h("div", { class: "stack" }, lbl, len, h("div", { class: "field-row" }, sym, h("label", { for: "genSym", text: "Include symbols" }))),
    h("div", { class: "buttons" },
      h("button", { text: "New one", onclick: roll }),
      h("button", { class: "default", text: "Use it", onclick: async () => {
        target.set(await invoke("secure_move", { from: slot, to: target.slot })); closeModal(); if (onUse) onUse();
      } }),
      h("button", { text: "Cancel", onclick: closeModal })));
  modal.onClose = () => clearSlot(slot);
  roll();
}

$("newBtn").addEventListener("click", () => modal("New item",
  h("p", { text: "What do you want to keep?" }),
  h("div", { class: "menu" }, ...Object.entries(KINDS).map(([k, v]) =>
    h("button", { onclick: () => { closeModal(); editItem(null, k); } }, icon(v.icon, 32), v.label)))));
for (const a of document.querySelectorAll("[data-new]")) a.addEventListener("click", (e) => { e.preventDefault(); editItem(null, a.dataset.new); });

// ------------------------------------------------------------------ settings: export, import, password
/** Asks for a password in a dialog. Resolves to the slot holding it (in Rust), or null if cancelled. */
function askPassword(titleText, hint, twice) {
  return new Promise((resolve) => {
    const a = h("input", { type: "password", id: "askA" });
    const b = h("input", { type: "password", id: "askB" });
    const A = secureBox(a), B = secureBox(b);
    const e = h("p", { class: "err" });
    let done = false;
    const go = async () => {
      await A.settled(); await B.settled();
      if (!A.len) return (e.textContent = "Type the password first.");
      if (twice && A.len < 10) return (e.textContent = "Use at least 10 characters.");
      if (twice && !(await invoke("secure_equal", { a: A.slot, b: B.slot }))) { B.clear(); b.focus(); return (e.textContent = "The passwords don't match."); }
      done = true; B.clear(); closeModal(); resolve(A.slot);
    };
    modal(titleText, hint ? h("p", { text: hint }) : null,
      h("form", { class: "stack", onsubmit: (ev) => { ev.preventDefault(); go(); } },
        h("label", { for: "askA", text: "Password" }), a,
        twice ? h("label", { for: "askB", text: "Type it again" }) : null, twice ? b : null, e,
        h("div", { class: "buttons" }, h("button", { class: "default", type: "submit", text: "OK" }),
          h("button", { type: "button", text: "Cancel", onclick: () => closeModal() }))));
    modal.onClose = () => { if (!done) { A.clear(); B.clear(); resolve(null); } };
    a.focus();
  });
}

async function doExport() {
  const pw = await askPassword("Export password",
    "The export is sealed exactly like your vault, key file included. The other device needs this file, the password you choose now, and a copy of your key file.", true);
  if (!pw) return;
  const name = `lockdown-${new Date().toISOString().slice(0, 10)}.lockdown`;
  const path = await T.dialog.save({ defaultPath: name, filters: st.mobile ? undefined : [{ name: "lockDown export", extensions: ["lockdown"] }] });
  if (!path) return clearSlot(pw);
  toast("Encrypting…", 10000);
  try {
    await invoke("export_vault", { passwordSlot: pw, path });
    toast("Exported. Import it with lockDown on your other device.", 4000);
  } catch (e) { toast("Export failed: " + e, 5000); }
}

async function doImport() {
  const path = await T.dialog.open({ multiple: false, directory: false, filters: st.mobile ? undefined : [{ name: "lockDown export", extensions: ["lockdown"] }] });
  if (!path) return;
  const pw = await askPassword("Password for this file", "The password chosen when the file was exported. A Paranoid export also needs your key file, which this vault already has.", false);
  if (!pw) return;
  toast("Decrypting…", 10000);
  try {
    const r = await invoke("import_vault", { path, passwordSlot: pw });
    await refresh();
    toast(`Imported: ${r.added} new, ${r.updated} updated, ${r.deleted} deleted, ${r.unchanged} already up to date.`, 5000);
  } catch (e) { toast("Import failed: " + e, 5000); }
}

async function doChangePassword() {
  const cur = await askPassword("Current master password", "", false); if (cur == null) return;
  const nw = await askPassword("New master password", "It can't be recovered if forgotten. A 6-word passphrase is best.", true);
  if (!nw) return clearSlot(cur);
  toast("Re-encrypting…", 10000);
  try { await invoke("change_password", { currentSlot: cur, newSlot: nw }); toast("Master password changed"); }
  catch (e) { toast(String(e), 5000); }
}

// A decoy password opens a second vault in the same file (PARANOID.md 7.6). Every vault shows this, the decoy too:
// nothing on screen may differ between the two.
async function doDecoyPassword() {
  if (!(await ask("A decoy password opens a second vault in the same file. If someone forces you to unlock lockDown, " +
    "give them the decoy password: they see only the decoy vault, and nothing in the file shows there's another one. " +
    "It replaces whatever is in the file's second space: a decoy set before, or, from inside a decoy, the vault it hides. " +
    "Afterwards, lock lockDown, unlock with the decoy password and add a few believable logins.",
    { title: "Decoy password", yes: "Set a decoy password", no: "Cancel" }))) return;
  const cur = await askPassword("Current master password", "The password you unlocked with.", false); if (cur == null) return;
  const decoy = await askPassword("Decoy password", "Different from your master password. You need the same key file with it.", true);
  if (!decoy) return clearSlot(cur);
  toast("Encrypting…", 10000);
  try { await invoke("set_decoy_password", { currentSlot: cur, decoySlot: decoy }); toast("Decoy password set. Lock, unlock with it, and add a few believable logins.", 6000); }
  catch (e) { toast(String(e), 5000); }
}

$("tpExport").addEventListener("click", (e) => { e.preventDefault(); doExport(); });
$("tpImport").addEventListener("click", (e) => { e.preventDefault(); doImport(); });
$("tpPassword").addEventListener("click", (e) => { e.preventDefault(); doChangePassword(); });
$("tpDecoy").addEventListener("click", (e) => { e.preventDefault(); doDecoyPassword(); });
$("tpLock").addEventListener("click", (e) => { e.preventDefault(); lockNow(); });
$("tpKeyCopy").addEventListener("click", (e) => { e.preventDefault(); saveKeyFileCopy(); });
$("tpWords").addEventListener("click", (e) => { e.preventDefault(); showRecoveryWords(); });
// Screenshot protection (on unless allowed here): screenshots, recording and screen sharing see a black window.
let allowShots = false;
function showShots() {
  $("tpShotsText").textContent = allowShots ? "Block screenshots" : "Allow screenshots";
  $("tpShots").title = allowShots
    ? "Screenshots and screen sharing can see lockDown now. Click to hide it from them again."
    : "lockDown is hidden from screenshots, screen recording and screen sharing (they see a black window).";
}
invoke("get_settings").then((s) => { allowShots = s.allowScreenshots; showShots(); });
// Android always blocks screenshots of lockDown (FLAG_SECURE), so there's nothing to switch on a phone; Linux has
// no way to hide a window from capture, so there's nothing to switch there either.
invoke("status").then((s) => $("tpShots").classList.toggle("hidden", s.mobile || !s.captureGuard));
$("tpShots").addEventListener("click", async (e) => {
  e.preventDefault();
  const allow = !allowShots;
  if (allow && !(await ask("Let screenshots, screen recording and screen sharing see lockDown? A password you show could then be captured. You can block them again here.",
    { title: "Allow screenshots", yes: "Allow", no: "Cancel" }))) return;
  try { await invoke("set_allow_screenshots", { allow }); allowShots = allow; showShots(); toast(allow ? "Screenshots can see lockDown." : "lockDown is hidden from screenshots again."); }
  catch (err) { toast(errText(err)); }
});
$("settingsBtn").addEventListener("click", () => modal("Tools",
  h("div", { class: "menu" },
    h("button", { onclick: () => { closeModal(); doExport(); } }, icon("export", 32), "Export to a file, for another device"),
    h("button", { onclick: () => { closeModal(); doImport(); } }, icon("import", 32), "Import a file"),
    h("button", { onclick: () => { closeModal(); doChangePassword(); } }, icon("key", 32), "Change master password"),
    h("button", { onclick: () => { closeModal(); doDecoyPassword(); } }, icon("lock", 32), "Set a decoy password, for when you're forced to unlock"),
    st.mobile ? null : h("button", { onclick: () => { closeModal(); doBait(); } }, icon("warning", 32), "Bait files, to catch password stealers"),
    h("button", { onclick: () => { closeModal(); saveKeyFileCopy(); } }, icon("keyfile", 32), "Save a copy of the key file"),
    h("button", { onclick: () => { closeModal(); showRecoveryWords(); } }, icon("note", 32), "Show recovery words (the key file on paper)")),
  h("p", { class: "note", text:
    "How your data is protected (Paranoid): your master password goes through Argon2id and scrypt, mixed with your key file, " +
    "and every key is made twice, from SHA-2 and from SHA-3. Everything is then sealed in four layers of unrelated design, " +
    "AES-256 (from a separate C library), XChaCha20, Serpent and Threefish-1024, each with its own key, plus a tamper check " +
    "over the whole file. All symmetric, so quantum attacks on RSA and elliptic curves don't apply. Names, notes and sizes are hidden too." })));

// ------------------------------------------------------------------ bait files (bait.rs)
// Fake password files where password stealers look. If another program opens one, Rust locks the vault and the
// lock screen says so, with the program and what it's connected to when that could be seen.
const BAIT_WHAT = { opened: "opened", read: "read", changed: "written to", missing: "deleted or moved" };
function when(secs) { return new Date(secs * 1000).toLocaleString(); }
function baseName(p) { return p.split(/[\\/]/).pop(); }

/** One program, as lockDown saw it: where it lives, whether it's still running, what it's connected to. */
function baitProgram(p) {
  const conns = p.connections || [];
  const out = conns.filter((c) => c.outside), local = conns.filter((c) => !c.outside);
  return h("li", {},
    h("code", { text: p.path }), ` (process ${p.pid}, ${p.running ? "still running" : "no longer running"})`, h("br"),
    p.protected ? "In a protected folder: only an administrator can put programs there."
      : "In a folder any program can write to, where malware usually runs from.",
    out.length ? [h("br"), h("span", { class: "outside", text: `Connected to the internet: ${out.map((c) => c.address).join(", ")}` })] : null,
    !out.length && local.length ? [h("br"), `Connected only to this computer or the local network (${local.map((c) => c.address).join(", ")}).`] : null,
    !conns.length && p.running ? [h("br"), "No open connections when lockDown looked."] : null);
}

/** What happened to one bait file, in full. */
function baitDetails(a) {
  const kids = [h("p", {}, h("b", { text: baseName(a.file) }), ` was ${BAIT_WHAT[a.what]} at ${when(a.at)}.`),
    h("p", { class: "note", text: a.file })];
  if (a.program) {
    kids.push(h("p", { text: a.known ? `By ${a.known}:` : "By this program:" }), h("ul", {}, baitProgram(a.program)));
  } else if (a.suspects.length) {
    kids.push(h("p", { text: "lockDown couldn't see which program it was (it was too quick). These started in the 90 seconds before, so one of them probably did it:" }),
      h("ul", {}, a.suspects.map(baitProgram)));
  } else if (a.what !== "missing") {
    kids.push(h("p", { text: a.by.length === 1 && a.by[0] === "timestamp"
      ? "lockDown wasn't watching at that moment, so it can't say which program it was."
      : "lockDown couldn't see which program it was." }));
  }
  return kids;
}

const BAIT_ADVICE = "Until you know this computer is clean, don't type your master password on it. Run a full virus scan " +
  "(on Windows: Microsoft Defender's offline scan). From another device you trust, change the passwords of your email " +
  "and other important accounts and sign out their other sessions. Treat anything saved in this computer's browsers as stolen.";

async function showBaitWarn() {
  const box = $("baitWarn");
  let w = [];
  try { w = await invoke("bait_warnings"); } catch { /* not on this system */ }
  box.classList.toggle("hidden", !w.length);
  if (!w.length) { box.replaceChildren(); return; }
  const a = w[0], p = a.program;
  const out = p ? p.connections.filter((c) => c.outside) : [];
  const who = p ? ` by ${baseName(p.path)}${out.length ? `, which is connected to ${out[0].address}` : ""}`
    : a.suspects.length ? ` (lockDown has a list of suspects)` : "";
  box.replaceChildren(
    h("b", { text: "A program opened one of your bait files. This computer might be compromised." }), h("br"),
    `${baseName(a.file)} was ${BAIT_WHAT[a.what]} at ${when(a.at)}${who}.`,
    w.length > 1 ? ` And ${w.length - 1} more.` : "",
    " Don't type your master password here until you know it's clean.",
    h("span", { class: "baitLinks" },
      h("a", { href: "#", text: "Details", onclick: (e) => { e.preventDefault(); baitWarnings(); } }),
      h("a", { href: "#", text: w.length > 1 ? "These were me" : "This was me", onclick: async (e) => { e.preventDefault(); await invoke("bait_dismiss", { id: null, trust: false }); showBaitWarn(); } })));
}

/** Every warning, with what to do, and a way to dismiss each (or trust the program). */
async function baitWarnings() {
  const w = await invoke("bait_warnings").catch(() => []);
  if (!w.length) { closeModal(); showBaitWarn(); return; }
  const done = async (id, trust) => { await invoke("bait_dismiss", { id, trust }); showBaitWarn(); baitWarnings(); };
  modal("Bait files were opened",
    h("div", { class: "bait" },
      h("div", { class: "ask" }, icon("warning", 32), h("p", { text: BAIT_ADVICE })),
      h("div", { class: "history" }, w.map((a) => h("div", { class: "baitAlert danger" }, baitDetails(a),
        h("div", { class: "row" },
          h("button", { text: "This was me", onclick: () => done(a.id, false) }),
          a.program ? h("button", { text: "Trust this program", title: "Don't warn about this program again", onclick: () => done(a.id, true) }) : null)))),
      h("div", { class: "buttons" },
        w.length > 1 ? h("button", { text: "Dismiss all", onclick: () => done(null, false) }) : null,
        h("button", { class: "default", text: "Close", onclick: closeModal }))));
}

T.event.listen("bait-alert", () => {
  if (!$("lockScreen").classList.contains("hidden")) showBaitWarn();
});

/** The bait-files window: make or remove them, the Windows audit setup, what's happened, trusted programs. */
async function doBait() {
  let v;
  try { v = await invoke("bait_status"); } catch (err) { toast(errText(err)); return; }
  if (!v.supported) { modal("Bait files", h("p", { text: "Bait files work on Windows and Linux computers. A phone app can't see other apps' files, so there's nothing to bait there." })); return; }
  const busy = (b) => { b.disabled = true; b.textContent = "Working…"; };
  const intro = h("p", { text: "Bait files are fake password files, left where password stealers look. lockDown never opens them. " +
    "If another program does, lockDown locks and warns you on its lock screen, with the program and what it's connected to when it can see that. " +
    "The logins in them are made up." });
  const kids = [intro];
  if (!v.files.length) {
    const make = h("button", { class: "default", text: "Make bait files" });
    make.addEventListener("click", async () => {
      busy(make);
      try { const n = await invoke("bait_create"); toast(n ? `${n} bait files made.` : "Nothing made: files with those names are already there."); doBait(); }
      catch (err) { toast(errText(err)); doBait(); }
    });
    kids.push(h("p", { text: "These files will be made (nothing of yours is overwritten):" }),
      h("ul", {}, v.planned.map((p) => h("li", {}, h("code", { text: p })))),
      h("p", { class: "note", text: "Leave them where they are, and don't open them yourself: that sets off the warning too. " +
        "For two minutes after they're made, search indexing and virus scans can look at them without a warning." }),
      h("div", { class: "buttons" }, make, h("button", { text: "Cancel", onclick: closeModal })));
  } else {
    kids.push(h("p", { text: "Watching:" }),
      h("ul", {}, v.files.map((f) => h("li", {}, h("code", { text: f.path }), f.present ? "" : " (missing)"))));
    if (v.accessUpdates === false) {
      kids.push(h("p", { class: "note", text: "This computer doesn't record when a file was last read, so a read is only noticed while lockDown is running." }));
    }
    if (v.auditAvailable) {
      if (!v.audit) {
        const setup = h("button", { text: "Set up (asks for administrator permission)" });
        setup.addEventListener("click", async () => {
          busy(setup);
          try { await invoke("bait_audit"); toast("Done. Sign out of Windows and back in once, so lockDown can read the log.", 9000); }
          catch (err) { toast(errText(err), 6000); }
          doBait();
        });
        kids.push(h("p", {}, h("b", { text: "Name the program every time, even when lockDown is closed. " }),
          "Without this, lockDown can say a file was opened, but it can only name the program if it was watching at that moment, and often not even then. " +
          "The setup turns on Windows' own file-access log for these files only, and lets your account read that log, so lockDown never needs administrator rights afterwards."),
          h("div", { class: "buttons" }, setup));
      } else if (v.auditReadable === false) {
        kids.push(h("p", { text: "Windows' file-access log is on. Sign out of Windows and back in once, so lockDown can read it." }));
      } else {
        kids.push(h("p", { text: "Windows' file-access log is on: it records which program opens a bait file, while lockDown is closed too." }));
      }
    }
    if (v.alerts.length) {
      kids.push(h("p", {}, h("b", { text: "What happened" })),
        h("div", { class: "history" }, v.alerts.map((a) => h("div", { class: "baitAlert" + (a.danger && !a.dismissed ? " danger" : "") },
          baitDetails(a), a.dismissed ? h("p", { class: "note", text: "Dismissed." }) : null))));
    }
    if (v.trusted.length) {
      kids.push(h("p", {}, h("b", { text: "Programs you trust with them" })),
        h("ul", {}, v.trusted.map((t) => h("li", {}, h("code", { text: t }), " ",
          h("a", { href: "#", text: "Stop trusting", onclick: async (e) => { e.preventDefault(); await invoke("bait_untrust", { path: t }); doBait(); } })))));
    }
    const remove = h("button", { text: "Remove bait files" });
    remove.addEventListener("click", async () => {
      if (!(await ask("Delete the bait files and stop watching?", { title: "Bait files", yes: "Remove", no: "Cancel" }))) { doBait(); return; }
      try { await invoke("bait_remove"); toast("Bait files removed."); } catch (err) { toast(errText(err)); }
      doBait();
    });
    kids.push(h("div", { class: "buttons" }, remove, h("button", { class: "default", text: "Close", onclick: closeModal })));
  }
  modal("Bait files", h("div", { class: "bait" }, kids));
}
$("tpBait").addEventListener("click", (e) => { e.preventDefault(); doBait(); });
invoke("status").then((s) => $("tpBait").classList.toggle("hidden", s.mobile));

// ------------------------------------------------------------------ auto-lock
async function lockNow() {
  if (lockNow.busy) return;
  lockNow.busy = true;
  try { clearTimeout(bumpIdle.t); clearTimeout(lockNow.hidden); lockNow.hiddenAt = 0; await invoke("lock"); closeModal(); await showLock(); }
  finally { lockNow.busy = false; }
}
$("lockNow").addEventListener("click", lockNow);
function bumpIdle() {
  clearTimeout(bumpIdle.t); bumpIdle.at = Date.now() + AUTO_LOCK_MS; bumpIdle.t = setTimeout(lockNow, AUTO_LOCK_MS); showCountdown();
  stillHere(false);
}
// Rust keeps its own, slightly later deadline and locks by itself if this page's timers stop (a background phone
// app, a hung page). The page tells it the user is still there, at most every 10 s, and when the app is hidden.
function stillHere(hidden) {
  const now = Date.now();
  if (!hidden && now - (stillHere.last || 0) < 10000) return;
  stillHere.last = hidden ? 0 : now;
  invoke("still_here", { hidden }).catch(() => {});
}
T.event.listen("vault-locked", async () => {
  if ($("vaultScreen").classList.contains("hidden")) return;
  clearTimeout(bumpIdle.t); clearTimeout(lockNow.hidden); lockNow.hiddenAt = 0; closeModal(); await showLock();
});
// The status bar counts down to the auto-lock.
function showCountdown() {
  if ($("vaultScreen").classList.contains("hidden")) return;
  const s = Math.max(0, Math.ceil((bumpIdle.at - Date.now()) / 1000));
  $("stLock").textContent = `Locks in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
// Timers stop while the computer sleeps, so the deadlines are also checked against the clock every second: a vault
// left open when the lid closed locks as soon as the computer wakes, if its time ran out meanwhile.
setInterval(() => {
  showCountdown();
  if ($("vaultScreen").classList.contains("hidden")) return;
  const now = Date.now();
  if ((bumpIdle.at && now >= bumpIdle.at) || (lockNow.hiddenAt && now >= lockNow.hiddenAt)) lockNow();
}, 1000);
for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) document.addEventListener(ev, () => { if (!$("vaultScreen").classList.contains("hidden")) bumpIdle(); }, { passive: true });
document.addEventListener("visibilitychange", () => {
  clearTimeout(lockNow.hidden); lockNow.hiddenAt = 0;
  if ($("vaultScreen").classList.contains("hidden")) return;
  if (document.hidden) {
    lockNow.hiddenAt = Date.now() + HIDDEN_LOCK_MS;
    lockNow.hidden = setTimeout(lockNow, HIDDEN_LOCK_MS);
    stillHere(true);
  } else {
    stillHere.last = 0; stillHere(false);
  }
});

// ------------------------------------------------------------------ the window frame
const win = T.window.getCurrentWindow();
$("winMin").addEventListener("click", () => win.minimize());
$("winMax").addEventListener("click", () => win.toggleMaximize());
$("winClose").addEventListener("click", () => win.close());
$("turnOff").addEventListener("click", () => invoke("quit"));

// ------------------------------------------------------------------ start-up: the boot screen, then the welcome screen
paintIcons();
(async function start() {
  const boot = $("boot");
  let skip;
  const skipped = new Promise((r) => { skip = r; });
  boot.addEventListener("pointerdown", () => skip()); document.addEventListener("keydown", () => skip(), { once: true });
  await Promise.race([new Promise((r) => setTimeout(r, 2400)), skipped]);
  boot.classList.add("out");
  await new Promise((r) => setTimeout(r, 400));
  boot.classList.add("hidden");
  await showLock();
})();
