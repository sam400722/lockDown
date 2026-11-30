// lockDown's page. Secrets stay in Rust: the list never receives secret values, copying goes Rust -> clipboard,
// and the page only sees a secret when the user reveals it or opens the edit form. All text is put on the page
// with textContent (never innerHTML), so an item's contents can't inject script.
"use strict";
const T = window.__TAURI__;
const invoke = T.core.invoke;
const $ = (id) => document.getElementById(id);

const AUTO_LOCK_MS = 5 * 60 * 1000;   // lock after 5 minutes without input
const HIDDEN_LOCK_MS = 60 * 1000;     // ...or 1 minute after the app goes to the background

const KINDS = {
  login: { icon: "🔑", label: "Login", fields: [["Username", false], ["Password", true], ["Website", false], ["Notes", false]] },
  note: { icon: "📝", label: "Note", fields: [["Note", false]] },
  identity: { icon: "🪪", label: "Identity", fields: [["Full name", false], ["Email", false], ["Phone", false], ["Address", false],
    ["Date of birth", false], ["ID / passport number", false], ["Notes", false]] },
};
const MULTILINE = new Set(["Note", "Notes", "Address"]);
// Only password fields are secret (hidden until revealed, never sent to the list); every other field is shown as is.
const isSecretName = (name) => /password/i.test(name);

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
function toast(msg, ms = 2200) {
  const t = $("toast"); t.textContent = msg; t.classList.remove("hidden");
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.add("hidden"), ms);
}
function modal(...kids) { const b = $("modalBody"); b.replaceChildren(...kids); $("modal").classList.remove("hidden"); }
function closeModal() { $("modal").classList.add("hidden"); $("modalBody").replaceChildren(); }
$("modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });

// ------------------------------------------------------------------ password strength (rough entropy estimate)
function strength(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26; if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10; if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(pool || 1);
  if (/(.)\1{2,}/.test(pw) || /^(password|1234|qwerty|letmein)/i.test(pw)) bits *= 0.5;
  const words = pw.trim().split(/[\s\-_.]+/).filter((w) => w.length >= 3).length;
  if (words >= 4) bits = Math.max(bits, words * 12.9);   // a passphrase of random words
  return Math.round(bits);
}
function showStrength(pw) {
  const b = strength(pw), box = $("strength");
  const [label, color] = b < 50 ? ["Weak: easy to guess", "#ff6b6b"] : b < 70 ? ["OK", "#f5c451"] : b < 90 ? ["Strong", "#2ee6b4"] : ["Excellent", "#2ee6b4"];
  box.querySelector("i").style.width = Math.min(100, b) + "%";
  box.querySelector("i").style.background = color;
  box.querySelector("span").textContent = pw ? `${label} (≈${b} bits). A 6-word passphrase is best.` : "";
}

// ------------------------------------------------------------------ lock screen
async function showLock() {
  st = await invoke("status");
  selected = null; items = [];
  $("vaultScreen").classList.add("hidden"); $("lockScreen").classList.remove("hidden");
  const creating = !st.exists;
  $("pw2").classList.toggle("hidden", !creating);
  $("strength").classList.toggle("hidden", !creating);
  $("lockHint").textContent = creating
    ? "Choose a master password. It can't be recovered: if you forget it, the vault is gone for good."
    : "Enter your master password.";
  $("lockBtn").textContent = creating ? "Create vault" : "Unlock";
  $("pw1").value = $("pw2").value = ""; $("lockErr").textContent = "";
  $("pw1").focus();
}
$("pw1").addEventListener("input", () => { if (!st.exists) showStrength($("pw1").value); });
$("lockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("pw1").value, btn = $("lockBtn");
  $("lockErr").textContent = "";
  if (!st.exists) {
    if (pw.length < 10) return ($("lockErr").textContent = "Use at least 10 characters.");
    if (pw !== $("pw2").value) return ($("lockErr").textContent = "The two passwords don't match.");
    if (strength(pw) < 50 && !(await T.dialog.ask("This password is weak and could be guessed. Use it anyway?", { title: "lockDown", kind: "warning" }))) return;
  }
  btn.disabled = true; btn.textContent = st.exists ? "Unlocking…" : "Creating…";
  try {
    await invoke(st.exists ? "unlock" : "create_vault", { password: pw });
    $("pw1").value = $("pw2").value = "";
    await showVault();
  } catch (err) {
    $("lockErr").textContent = String(err);
    btn.textContent = st.exists ? "Unlock" : "Create vault";
  } finally { btn.disabled = false; }
});

// ------------------------------------------------------------------ vault: list
async function showVault() {
  $("lockScreen").classList.add("hidden"); $("vaultScreen").classList.remove("hidden");
  await refresh();
  bumpIdle();
}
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
    h("div", { class: "ico", text: (KINDS[it.kind] || KINDS.note).icon }),
    h("div", { class: "txt" }, h("div", { class: "t", text: (it.favorite ? "★ " : "") + (it.title || "(untitled)") }),
      h("div", { class: "s", text: subtitle(it) })))));
  if (!shown.length) ul.append(h("li", { class: "empty", text: items.length ? "Nothing matches." : "Your vault is empty. Tap ＋ New." }));
}
$("search").addEventListener("input", renderList);
$("tabs").addEventListener("click", (e) => {
  const b = e.target.closest("button"); if (!b) return;
  tab = b.dataset.tab;
  for (const x of $("tabs").children) x.classList.toggle("on", x === b);
  renderList();
});

// ------------------------------------------------------------------ vault: one item
function backBtn() { return h("button", { class: "back", text: "← Back", onclick: () => { $("detail").parentElement.classList.remove("showDetail"); selected = null; renderList(); } }); }
function showPane() { $("detail").parentElement.classList.add("showDetail"); }

function openItem(id) {
  selected = id; renderList();
  const it = items.find((x) => x.id === id); if (!it) return;
  const kind = KINDS[it.kind] || KINDS.note;
  const fields = it.fields.map((f, i) => {
    if (!f.secret && !f.value) return null;
    const val = h("div", { class: "val" + (f.secret ? "" : " plain"), text: f.secret ? "••••••••••" : f.value });
    let shown = false;
    const tools = [];
    if (f.secret) tools.push(h("button", { class: "icon", title: "Show", text: "👁", onclick: async () => {
      shown = !shown; val.textContent = shown ? await invoke("reveal", { id, field: i }) : "••••••••••";
    } }));
    tools.push(h("button", { class: "icon", title: "Copy", text: "📋", onclick: async () => {
      await invoke("copy_field", { id, field: i }); toast("Copied: clears in 30 s");
    } }));
    return h("div", { class: "field" }, h("div", { class: "name", text: f.name }), h("div", { class: "row" }, val, ...tools));
  });
  $("detail").replaceChildren(
    backBtn(),
    h("h2", {}, h("span", { text: kind.icon }), h("span", { text: it.title || "(untitled)" }), h("span", { class: "badge", text: kind.label })),
    h("div", { class: "muted tiny", text: "Changed " + new Date(it.modified).toLocaleString() }),
    ...fields.filter(Boolean),
    h("div", { class: "actions" },
      h("button", { class: "primary", text: "Edit", onclick: () => editItem(id) }),
      h("button", { text: it.favorite ? "☆ Unfavourite" : "★ Favourite", onclick: async () => {
        const full = await invoke("get_item", { id }); full.favorite = !full.favorite;
        await invoke("save_item", { item: full }); await refresh(); openItem(id);
      } }),
      h("button", { class: "danger", text: "Delete", onclick: async () => {
        if (!(await T.dialog.ask(`Delete “${it.title}”? This can't be undone.`, { title: "lockDown", kind: "warning" }))) return;
        await invoke("delete_item", { id }); selected = null; await refresh();
        $("detail").replaceChildren(h("p", { class: "muted center", text: "Deleted." }));
        $("detail").parentElement.classList.remove("showDetail");
      } })));
  showPane();
}

async function editItem(id, kindName) {
  const it = id ? await invoke("get_item", { id })
    : { id: "", kind: kindName, title: "", favorite: false, fields: KINDS[kindName].fields.map(([name, secret]) => ({ name, value: "", secret })) };
  const title = h("input", { value: it.title, placeholder: "Title" });
  const box = h("div");
  const row = (f) => {
    const multi = MULTILINE.has(f.name);
    const val = multi ? h("textarea", { placeholder: f.name }) : h("input", { type: isSecretName(f.name) ? "password" : "text", placeholder: f.name, spellcheck: "false", autocomplete: "off" });
    val.value = f.value;
    const name = h("input", { value: f.name, placeholder: "Field name" });
    const tools = h("div", { class: "tools" });
    if (!multi) {
      tools.append(h("button", { class: "icon", type: "button", title: "Show / hide", text: "👁", onclick: () => { val.type = val.type === "password" ? "text" : "password"; } }));
      if (isSecretName(f.name)) tools.append(h("button", { class: "icon", type: "button", title: "Generate", text: "🎲", onclick: () => genInto(val) }));
    }
    const el = h("div", { class: "efield" },
      h("div", { class: "nm" }, name,
        h("button", { class: "icon", type: "button", title: "Remove field", text: "✕", onclick: () => el.remove() })),
      val, tools);
    el.read = () => ({ name: name.value.trim(), value: val.value, secret: isSecretName(name.value) });
    return el;
  };
  for (const f of it.fields) box.append(row(f));
  $("detail").replaceChildren(
    backBtn(),
    h("div", { class: "edit" },
      h("h2", { text: (id ? "Edit " : "New ") + KINDS[it.kind].label.toLowerCase() }),
      h("label", { text: "Title" }), title,
      box,
      h("button", { type: "button", text: "＋ Add field", onclick: () => box.append(row({ name: "", value: "", secret: false })) }),
      h("div", { class: "actions" },
        h("button", { class: "primary", text: "Save", onclick: async () => {
          it.title = title.value.trim() || "(untitled)";
          it.fields = [...box.children].map((e) => e.read()).filter((f) => f.name || f.value);
          const newId = await invoke("save_item", { item: it });
          await refresh(); openItem(newId); toast("Saved");
        } }),
        h("button", { text: "Cancel", onclick: () => (id ? openItem(id) : $("detail").replaceChildren(h("p", { class: "muted center", text: "Pick an item." }))) }))));
  showPane(); title.focus();
}

function genInto(input) {
  const len = h("input", { type: "range", min: "12", max: "64", value: "24" });
  const sym = h("input", { type: "checkbox" }); sym.checked = true;
  const out = h("div", { class: "field" }, h("div", { class: "val" }));
  const roll = async () => { out.firstChild.textContent = await invoke("generate", { length: +len.value, symbols: sym.checked }); lbl.textContent = len.value + " characters"; };
  const lbl = h("span", { class: "muted" });
  len.oninput = roll; sym.onchange = roll;
  modal(h("h3", { text: "Generate a password" }), out,
    h("div", { class: "stack" }, h("div", {}, lbl, len), h("label", { class: "check" }, sym, "symbols"),
      h("div", { class: "actions" },
        h("button", { text: "🎲 Again", onclick: roll }),
        h("button", { class: "primary", text: "Use it", onclick: () => { input.value = out.firstChild.textContent; input.type = "text"; closeModal(); } }))));
  roll();
}

$("newBtn").addEventListener("click", () => modal(
  h("h3", { text: "New item" }),
  h("div", { class: "menu" }, ...Object.entries(KINDS).map(([k, v]) =>
    h("button", { text: `${v.icon}  ${v.label}`, onclick: () => { closeModal(); editItem(null, k); } })))));

// ------------------------------------------------------------------ settings: export, import, password
function askPassword(titleText, hint, twice) {
  return new Promise((resolve) => {
    const a = h("input", { type: "password", placeholder: "Password", autocomplete: "off" });
    const b = h("input", { type: "password", placeholder: "Repeat password", autocomplete: "off" });
    const e = h("p", { class: "err" });
    const go = () => {
      if (twice && a.value.length < 10) return (e.textContent = "Use at least 10 characters.");
      if (twice && a.value !== b.value) return (e.textContent = "The passwords don't match.");
      closeModal(); resolve(a.value);
    };
    modal(h("h3", { text: titleText }), h("p", { class: "muted", text: hint }),
      h("form", { class: "stack", onsubmit: (ev) => { ev.preventDefault(); go(); } }, a, twice ? b : null, e,
        h("div", { class: "actions" }, h("button", { class: "primary", type: "submit", text: "OK" }),
          h("button", { type: "button", text: "Cancel", onclick: () => { closeModal(); resolve(null); } }))));
    a.focus();
  });
}

async function doExport() {
  const pw = await askPassword("Export password",
    "The export file is encrypted exactly like your vault. Choose the password you'll type on the other device (it can be your master password).", true);
  if (!pw) return;
  const name = `lockdown-${new Date().toISOString().slice(0, 10)}.lockdown`;
  const path = await T.dialog.save({ defaultPath: name, filters: st.mobile ? undefined : [{ name: "lockDown export", extensions: ["lockdown"] }] });
  if (!path) return;
  toast("Encrypting…", 10000);
  try {
    const b64 = await invoke("export_vault", { password: pw });
    await T.fs.writeFile(path, Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
    toast("Exported. Open it with lockDown on your other device.", 4000);
  } catch (e) { toast("Export failed: " + e, 5000); }
}

async function doImport() {
  const path = await T.dialog.open({ multiple: false, directory: false, filters: st.mobile ? undefined : [{ name: "lockDown export", extensions: ["lockdown"] }] });
  if (!path) return;
  const pw = await askPassword("Password for this file", "The password that was chosen when the file was exported.", false);
  if (!pw) return;
  toast("Decrypting…", 10000);
  try {
    const bytes = await T.fs.readFile(path);
    let bin = ""; for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    const r = await invoke("import_vault", { data: btoa(bin), password: pw });
    await refresh();
    toast(`Imported: ${r.added} new, ${r.updated} updated, ${r.deleted} deleted, ${r.unchanged} already up to date.`, 5000);
  } catch (e) { toast("Import failed: " + e, 5000); }
}

async function doChangePassword() {
  const cur = await askPassword("Current master password", "", false); if (cur == null) return;
  const nw = await askPassword("New master password", "It can't be recovered if forgotten. A 6-word passphrase is best.", true); if (!nw) return;
  toast("Re-encrypting…", 10000);
  try { await invoke("change_password", { current: cur, new: nw }); toast("Master password changed"); }
  catch (e) { toast(String(e), 5000); }
}

$("settingsBtn").addEventListener("click", () => modal(
  h("h3", { text: "Settings" }),
  h("div", { class: "menu" },
    h("button", { text: "⬆️  Export to a file (for another device)", onclick: () => { closeModal(); doExport(); } }),
    h("button", { text: "⬇️  Import a file", onclick: () => { closeModal(); doImport(); } }),
    h("button", { text: "🔑  Change master password", onclick: () => { closeModal(); doChangePassword(); } })),
  h("p", { class: "tiny muted", text:
    "How your data is protected: your master password goes through Argon2id (1 GiB of memory on desktop, 256 MiB on phones), " +
    "then everything is sealed twice, by XChaCha20-Poly1305 and AES-256-GCM-SIV, with separate keys. All symmetric, so " +
    "quantum attacks on RSA and elliptic curves don't apply. Names, notes and sizes are hidden too." })));

// ------------------------------------------------------------------ auto-lock
async function lockNow() { await invoke("lock"); closeModal(); await showLock(); }
$("lockNow").addEventListener("click", lockNow);
function bumpIdle() { clearTimeout(bumpIdle.t); bumpIdle.t = setTimeout(lockNow, AUTO_LOCK_MS); }
for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) document.addEventListener(ev, () => { if (!$("vaultScreen").classList.contains("hidden")) bumpIdle(); }, { passive: true });
document.addEventListener("visibilitychange", () => {
  clearTimeout(lockNow.hidden);
  if (document.hidden && !$("vaultScreen").classList.contains("hidden")) lockNow.hidden = setTimeout(lockNow, HIDDEN_LOCK_MS);
});

showLock();
