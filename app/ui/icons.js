// lockDown's icons, drawn for this app in the shaded style of early-2000s desktop icons. Fixed markup only:
// icon() builds them from these constants, never from vault data.
"use strict";
const ICONS = {
  // the padlock mark: the app's logo
  lock: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gLk" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffe9a1"/><stop offset=".55" stop-color="#f2b632"/><stop offset="1" stop-color="#c2800f"/></linearGradient><linearGradient id="gSh" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#8e99a8"/><stop offset=".5" stop-color="#eef1f5"/><stop offset="1" stop-color="#7d8796"/></linearGradient></defs>
    <path d="M9 15v-4a7 7 0 0 1 14 0v4" fill="none" stroke="#4d5664" stroke-width="5"/><path d="M9 15v-4a7 7 0 0 1 14 0v4" fill="none" stroke="url(#gSh)" stroke-width="3"/>
    <rect x="5" y="14" width="22" height="16" rx="3" fill="url(#gLk)" stroke="#8a5a06"/><rect x="7" y="16" width="18" height="2" rx="1" fill="#fff6d6" opacity=".7"/>
    <path d="M16 20a2 2 0 0 1 1 3.7V26h-2v-2.3A2 2 0 0 1 16 20z" fill="#5b3b04"/></svg>`,
  // the key file: a sheet with a key on it
  keyfile: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gKf" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fff0b0"/><stop offset="1" stop-color="#c99318"/></linearGradient></defs>
    <path d="M5 2h14l7 7v21H5z" fill="#fff" stroke="#6b7486"/><path d="M19 2v7h7" fill="#e6e9ef" stroke="#6b7486" stroke-linejoin="round"/>
    <circle cx="12" cy="17" r="4" fill="url(#gKf)" stroke="#7d5708"/><circle cx="11.2" cy="16.2" r="1.2" fill="#fff"/>
    <path d="M15 19.5l6 6-1.5 1.5-1-1-1 1-1-1 .8-1-3.8-3.8z" fill="url(#gKf)" stroke="#7d5708" stroke-linejoin="round"/></svg>`,
  key: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gKy" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fff0b0"/><stop offset=".5" stop-color="#e8b73a"/><stop offset="1" stop-color="#b07d12"/></linearGradient></defs>
    <circle cx="10" cy="11" r="7" fill="url(#gKy)" stroke="#7d5708"/><circle cx="8.5" cy="9.5" r="2.2" fill="#fff" stroke="#7d5708"/>
    <path d="M14.5 15.5l12 12-2.5 2.5-2-2-2 2-2-2 1.5-2-7.5-7.5z" fill="url(#gKy)" stroke="#7d5708" stroke-linejoin="round"/></svg>`,
  note: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gNt" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fffef4"/><stop offset="1" stop-color="#f1e9b6"/></linearGradient></defs>
    <path d="M6 3h15l6 6v20H6z" fill="url(#gNt)" stroke="#8c8253"/><path d="M21 3v6h6" fill="#e2d48a" stroke="#8c8253" stroke-linejoin="round"/>
    <path d="M10 14h13M10 18h13M10 22h13M10 26h8" stroke="#6f93d1" stroke-width="1.4"/></svg>`,
  identity: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gId" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#eaf2ff"/><stop offset="1" stop-color="#b9cdef"/></linearGradient></defs>
    <rect x="2" y="6" width="28" height="20" rx="2.5" fill="url(#gId)" stroke="#47689f"/><rect x="2.5" y="6.5" width="27" height="4" fill="#4f7bd0"/>
    <circle cx="10" cy="16" r="3" fill="#c98f63" stroke="#7a5233"/><path d="M5.5 23.5c.6-3 2.4-4.4 4.5-4.4s3.9 1.4 4.5 4.4z" fill="#3e6db8"/>
    <path d="M17 15h9M17 18.5h9M17 22h6" stroke="#47689f" stroke-width="1.4"/></svg>`,
  star: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gSt" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff7a8"/><stop offset="1" stop-color="#f0a818"/></linearGradient></defs>
    <path d="M16 3l3.9 8.3 9.1 1.1-6.7 6.2 1.8 9L16 23.1l-8.1 4.5 1.8-9L3 12.4l9.1-1.1z" fill="url(#gSt)" stroke="#a96d06" stroke-linejoin="round"/></svg>`,
  all: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gFd" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff2bf"/><stop offset="1" stop-color="#eec25b"/></linearGradient></defs>
    <path d="M3 8h9l2 2.5h15V27H3z" fill="#d9a63a" stroke="#97701c"/><path d="M3 12.5h26V27H3z" fill="url(#gFd)" stroke="#97701c"/></svg>`,
  export: `<svg viewBox="0 0 32 32"><path d="M4 20v7h24v-7" fill="none" stroke="#5c6878" stroke-width="2.5"/><path d="M16 3l8 8h-5v10h-6V11H8z" fill="#43a632" stroke="#25701a" stroke-linejoin="round"/></svg>`,
  import: `<svg viewBox="0 0 32 32"><path d="M4 20v7h24v-7" fill="none" stroke="#5c6878" stroke-width="2.5"/><path d="M16 23l8-8h-5V3h-6v12H8z" fill="#3b78d8" stroke="#1d4f9e" stroke-linejoin="round"/></svg>`,
  power: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gPw" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f7a07c"/><stop offset=".5" stop-color="#e2502a"/><stop offset="1" stop-color="#b0300f"/></linearGradient></defs>
    <rect x="1" y="1" width="30" height="30" rx="5" fill="url(#gPw)" stroke="#fff" stroke-width="2"/><path d="M11.5 10.5a8 8 0 1 0 9 0" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/><path d="M16 7v9" stroke="#fff" stroke-width="3" stroke-linecap="round"/></svg>`,
  go: `<svg viewBox="0 0 32 32"><defs><linearGradient id="gGo" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#9ee08b"/><stop offset=".5" stop-color="#3fa52a"/><stop offset="1" stop-color="#26791a"/></linearGradient></defs>
    <rect x="1" y="1" width="30" height="30" rx="5" fill="url(#gGo)" stroke="#fff" stroke-width="2"/><path d="M8 16h13M16 9.5l6.5 6.5-6.5 6.5" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
  info: `<svg viewBox="0 0 32 32"><circle cx="16" cy="16" r="14" fill="#2a6ee0" stroke="#fff" stroke-width="2"/><circle cx="16" cy="9.5" r="2.2" fill="#fff"/><path d="M16 14v10" stroke="#fff" stroke-width="3.6" stroke-linecap="round"/></svg>`,
  warning: `<svg viewBox="0 0 32 32"><path d="M16 2.5l14 25H2z" fill="#f5c519" stroke="#8a6a00" stroke-linejoin="round"/><path d="M16 11v8" stroke="#222" stroke-width="3.2" stroke-linecap="round"/><circle cx="16" cy="23" r="1.9" fill="#222"/></svg>`,
  // small toolbar and field icons (drawn on the same 32 grid, shown at 16 px)
  eye: `<svg viewBox="0 0 32 32"><path d="M2 16s5-9 14-9 14 9 14 9-5 9-14 9S2 16 2 16z" fill="#fff" stroke="#3a4a63" stroke-width="2.2"/><circle cx="16" cy="16" r="5" fill="#3b78d8" stroke="#1d3f7a" stroke-width="2"/></svg>`,
  copy: `<svg viewBox="0 0 32 32"><rect x="4" y="3" width="16" height="20" fill="#fff" stroke="#3a4a63" stroke-width="2.2"/><rect x="12" y="9" width="16" height="20" fill="#eaf1ff" stroke="#3a4a63" stroke-width="2.2"/></svg>`,
  dice: `<svg viewBox="0 0 32 32"><rect x="3" y="3" width="26" height="26" rx="5" fill="#fff" stroke="#3a4a63" stroke-width="2.2"/><g fill="#c0301c"><circle cx="10" cy="10" r="2.6"/><circle cx="16" cy="16" r="2.6"/><circle cx="22" cy="22" r="2.6"/></g></svg>`,
  plus: `<svg viewBox="0 0 32 32"><circle cx="16" cy="16" r="13" fill="#43a632" stroke="#25701a" stroke-width="2"/><path d="M16 9v14M9 16h14" stroke="#fff" stroke-width="3.6" stroke-linecap="round"/></svg>`,
  search: `<svg viewBox="0 0 32 32"><circle cx="13" cy="13" r="8.5" fill="#dff0ff" stroke="#3a4a63" stroke-width="3"/><path d="M19.5 19.5l8.5 8.5" stroke="#8a5a2b" stroke-width="5" stroke-linecap="round"/></svg>`,
  tools: `<svg viewBox="0 0 32 32"><circle cx="16" cy="16" r="8" fill="none" stroke="#5c6878" stroke-width="6" stroke-dasharray="4.2 2.1"/><circle cx="16" cy="16" r="6.5" fill="#c9d3e0" stroke="#3a4a63" stroke-width="2"/><circle cx="16" cy="16" r="2.6" fill="#fff" stroke="#3a4a63" stroke-width="1.6"/></svg>`,
  at: `<svg viewBox="0 0 32 32"><circle cx="16" cy="16" r="5" fill="#dff0ff" stroke="#3a4a63" stroke-width="2.6"/><path d="M21 11v7.5a3 3 0 0 0 6 0V16a11 11 0 1 0-4.5 8.9" fill="none" stroke="#3a4a63" stroke-width="2.6" stroke-linecap="round"/></svg>`,
  remove: `<svg viewBox="0 0 32 32"><path d="M8 8l16 16M24 8L8 24" stroke="#c0301c" stroke-width="4.2" stroke-linecap="round"/></svg>`,
  back: `<svg viewBox="0 0 32 32"><circle cx="16" cy="16" r="13" fill="#43a632" stroke="#25701a" stroke-width="2"/><path d="M23 16H10M15.5 10L9.5 16l6 6" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
};

// The page's only markup from a string: the icons above, by name. Under Trusted Types (the content security policy
// requires them where the web view supports them: WebView2, Android) this policy is the one way to set HTML, and it
// only ever builds an icon from this file, so no string from anywhere else can become markup.
const iconMarkup = (() => {
  // Each copy gets its own gradient ids: a copy inside a hidden screen would otherwise blank out the rest.
  const build = (name, n) => (ICONS[name] || ICONS.note).replace(/(id="|url\(#)(g[A-Za-z]+)/g, `$1$2_${Number(n)}`);
  return window.trustedTypes && window.trustedTypes.createPolicy
    ? window.trustedTypes.createPolicy("lockdown-icons", { createHTML: build })
    : { createHTML: build };
})();

/** An icon element. `size` in px; the class lets CSS line it up. */
function icon(name, size = 16) {
  const t = document.createElement("template");
  const n = (icon.n = (icon.n || 0) + 1);
  t.innerHTML = iconMarkup.createHTML(name, n); // constant markup, never item data
  const svg = t.content.firstElementChild;
  svg.setAttribute("width", size); svg.setAttribute("height", size);
  svg.setAttribute("aria-hidden", "true"); svg.classList.add("ic");
  return svg;
}
