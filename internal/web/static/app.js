// RyProx dashboard. No frameworks, no build step.
// Safety rule: text from the server is only ever set with textContent (via h()),
// never inserted as HTML, so a hostile hostname or header value can't run script.
"use strict";

// ---------- tiny DOM helper ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $app = () => document.getElementById("app");
function mount(...nodes) { $app().replaceChildren(...nodes); }
// Element.replaceChildren turns null into the text "null"; drop empty slots first.
for (const proto of [Element.prototype, DocumentFragment.prototype]) {
  const orig = proto.replaceChildren;
  proto.replaceChildren = function (...nodes) { return orig.apply(this, nodes.filter((n) => n != null && n !== false)); };
}

const brandMark = () => {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 32 32");
  svg.setAttribute("aria-hidden", "true");
  for (const [tag, a] of [
    ["rect", { width: 32, height: 32, rx: 7, fill: "currentColor", opacity: ".14" }],
    ["circle", { cx: 9, cy: 16, r: 3.5, fill: "currentColor" }],
    ["path", { d: "M12.5 16h7", stroke: "#2fb39b", "stroke-width": 3, "stroke-linecap": "round" }],
    ["rect", { x: 19.5, y: 10, width: 6, height: 12, rx: 2, fill: "currentColor" }],
  ]) {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(a)) e.setAttribute(k, v);
    svg.append(e);
  }
  return svg;
};

// ---------- API ----------
class ApiError extends Error {
  constructor(status, body) {
    super((body && body.error) || `Request failed (${status})`);
    this.status = status;
    this.field = body && body.field;
  }
}
async function api(method, path, body) {
  const opts = { method, headers: { "X-RyProx": "1" }, credentials: "same-origin" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch {
    throw new ApiError(0, { error: "Can't reach RyProx. Check it's running." });
  }
  const data = res.headers.get("Content-Type")?.includes("json") ? await res.json() : null;
  if (res.status === 401 && !path.startsWith("/api/login") && !path.startsWith("/api/setup")) {
    state.user = null;
    go("#/login");
    throw new ApiError(401, data);
  }
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}

// ---------- toasts & confirm ----------
function toast(msg, kind) {
  const t = h("div", { class: "toast" + (kind === "error" ? " error" : "") }, msg);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), kind === "error" ? 7000 : 3500);
}
function confirmDialog(title, text, okLabel) {
  return new Promise((resolve) => {
    const d = h("dialog", { "aria-labelledby": "dlg-title" },
      h("h2", { id: "dlg-title" }, title),
      h("p", { class: "muted" }, text),
      h("div", { class: "actions" },
        h("span", { class: "spacer" }),
        h("button", { class: "btn", type: "button", onclick: () => d.close("no") }, "Cancel"),
        h("button", { class: "btn primary", type: "button", onclick: () => d.close("yes") }, okLabel)));
    d.addEventListener("close", () => { resolve(d.returnValue === "yes"); d.remove(); });
    document.body.append(d);
    d.showModal();
  });
}

// ---------- form helpers ----------
function field(label, input, hint) {
  const id = input.id || "f" + Math.random().toString(36).slice(2);
  input.id = id;
  const err = h("span", { class: "err", id: id + "-err", hidden: true });
  input.setAttribute("aria-describedby", id + "-err");
  return h("label", { class: "field", for: id }, h("span", {}, label), input, hint ? h("span", { class: "hint" }, hint) : null, err);
}
// Clear a field's error message as soon as the user edits it.
document.addEventListener("input", (ev) => {
  const el = ev.target;
  if (!(el instanceof HTMLElement) || !el.hasAttribute("aria-invalid")) return;
  el.removeAttribute("aria-invalid");
  const msg = el.id && document.getElementById(el.id + "-err");
  if (msg) { msg.hidden = true; msg.textContent = ""; }
});
function clearErrors(root) {
  root.querySelectorAll(".err").forEach((e) => { e.hidden = true; e.textContent = ""; });
  root.querySelectorAll("[aria-invalid]").forEach((e) => e.removeAttribute("aria-invalid"));
  root.querySelector(".banner.error")?.remove();
}
// showError puts the server's message next to the field it names.
function showError(root, err, fieldMap) {
  const name = err.field && (fieldMap?.[err.field] ?? err.field);
  const input = name && root.querySelector(`[data-field="${CSS.escape(name)}"]`);
  if (input) {
    input.setAttribute("aria-invalid", "true");
    const msg = document.getElementById(input.id + "-err");
    if (msg) { msg.textContent = capitalise(err.message); msg.hidden = false; }
    else toast(capitalise(err.message), "error");
    input.focus();
  } else {
    const b = h("div", { class: "banner error", role: "alert" }, capitalise(err.message));
    root.prepend(b);
    b.scrollIntoView({ block: "nearest" });
  }
}
const capitalise = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
function busy(btn, on, label) {
  btn.disabled = on;
  if (on) { btn.dataset.label = btn.textContent; btn.textContent = label || "Working…"; }
  else if (btn.dataset.label) btn.textContent = btn.dataset.label;
}
function toggle(label, desc, checked, attrs) {
  return h("label", { class: "switch" },
    h("input", { type: "checkbox", role: "switch", checked, ...(attrs || {}) }),
    h("span", {}, h("b", {}, label), desc ? h("small", {}, desc) : null));
}
const fmtTime = (s) => {
  const d = new Date(s);
  return isNaN(d) || d.getFullYear() < 2000 ? "—" : d.toLocaleString();
};
const ago = (s) => {
  const d = new Date(s);
  if (isNaN(d) || d.getFullYear() < 2000) return "never";
  const sec = Math.round((Date.now() - d) / 1000);
  if (sec < 60) return "just now";
  if (sec < 3600) return `${Math.round(sec / 60)} min ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)} h ago`;
  return d.toLocaleDateString();
};

// ---------- state & router ----------
const state = { user: null, setupRequired: false, insecure: false, version: "" };
let pollTimer = null;

function go(hash) {
  if (location.hash === hash) render();
  else location.hash = hash;
}
window.addEventListener("hashchange", render);

async function boot() {
  try {
    const s = await api("GET", "/api/state");
    state.setupRequired = s.setupRequired;
    state.user = s.user || null;
    state.insecure = s.insecure;
    state.follower = s.follower || null;
    state.version = s.version;
    state.update = null;
    if (s.user) api("GET", "/api/update").then((u) => { state.update = u; if (u.available) route(); }).catch(() => {});
  } catch (e) {
    mount(h("main", {}, h("div", { class: "banner error" }, e.message)));
    return;
  }
  render();
}

function render() {
  clearInterval(pollTimer);
  const path = location.hash.replace(/^#/, "") || "/";
  if (state.setupRequired) return setupPage();
  if (!state.user) return path === "/login" ? loginPage() : go("#/login");
  if (path === "/login") return go("#/");
  const m = path.match(/^\/routes\/(new|\d+)$/);
  if (m) return routeEditor(m[1] === "new" ? null : Number(m[1]));
  if (path === "/certificates") return certificatesPage();
  if (path === "/people") return peoplePage();
  if (path === "/settings") return settingsPage(false);
  if (path === "/account") return settingsPage(true);
  if (path === "/activity") return activityPage();
  if (path === "/import") return importPage();
  if (path === "/sites") return sitesPage();
  if (path === "/traffic") return trafficPage();
  if (path === "/check") return checkPage();
  return routesPage();
}

function shell(current, ...content) {
  const link = (href, label, key) => h("a", { href, "aria-current": current === key ? "page" : null }, label);
  const main = h("main", { id: "main" },
    state.insecure ? h("div", { class: "banner", role: "note" },
      "You're using the dashboard over an unencrypted connection from another computer. " +
      "Use an SSH tunnel, or set an admin domain under Settings so your password is protected.") : null,
    state.follower ? h("div", { class: "banner", role: "note" },
      h("b", {}, "This server mirrors "), h("span", { class: "mono" }, state.follower.primary), ". Changes are made there and copied here every few seconds.",
      state.follower.error ? h("div", { class: "err" }, "Last sync failed: " + state.follower.error) : null) : null,
    ...content);
  mount(h("div", { class: "shell" },
    h("aside", { class: "side" },
      h("div", { class: "brand" }, brandMark(), "RyProx"),
      h("nav", { class: "nav", "aria-label": "Main" },
        link("#/", "Routes", "routes"),
        link("#/people", "People", "people"),
        link("#/sites", "Sites", "sites"),
        link("#/certificates", "Certificates", "certs"),
        link("#/traffic", "Traffic", "traffic"),
        link("#/activity", "Activity", "activity"),
        link("#/settings", "Settings", "settings"),
        link("#/account", "My account", "account")),
      h("div", { class: "side-foot" },
        state.update?.available ? h("a", { class: "update-note", href: "https://github.com/RylanQ/ryprox/releases/latest", target: "_blank", rel: "noopener noreferrer",
          title: "Update by running the installer again" }, `${state.update.latest} is available`) : null,
        h("div", {}, state.user?.username),
        h("button", { type: "button", onclick: logout }, "Sign out"))),
    main));
  document.title = "RyProx";
  return main;
}

async function logout() {
  try { await api("POST", "/api/logout"); } catch { /* signed out anyway */ }
  state.user = null;
  go("#/login");
}

// ---------- auth screens ----------
function authLayout(...content) {
  mount(h("div", { class: "auth" },
    h("div", { class: "auth-art", "aria-hidden": "true" },
      h("div", { class: "brand" }, brandMark(), "RyProx"),
      h("div", { class: "art" },
        h("div", { class: "wire", "data-state": "up" }),
        h("div", { class: "wire", "data-state": "up" }),
        h("div", { class: "wire", "data-state": "off" })),
      h("blockquote", {}, "Your domains, wired to your services. Everything set from here.")),
    h("div", { class: "auth-main" }, h("div", { class: "auth-card" }, ...content))));
}

function loginPage() {
  const user = h("input", { type: "text", autocomplete: "username", required: true, "data-field": "username" });
  const pass = h("input", { type: "password", autocomplete: "current-password", required: true, "data-field": "password" });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Sign in");
  const form = h("form", { novalidate: true },
    field("Username", user), field("Password", pass),
    h("div", { class: "actions" }, btn));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    busy(btn, true, "Checking…");
    try {
      const r = await api("POST", "/api/login", { username: user.value, password: pass.value });
      codeStep(r.loginToken);
    } catch (e) {
      busy(btn, false);
      showError(form, e);
    }
  });
  const pkBtn = window.RyPasskey?.supported() ? h("button", { class: "btn", type: "button" }, "Sign in with a passkey") : null;
  pkBtn?.addEventListener("click", async () => {
    clearErrors(form);
    busy(pkBtn, true, "Waiting for your device…");
    try {
      const b = await api("POST", "/api/login/passkey/begin", {});
      const cred = await window.RyPasskey.get(b.options);
      await api("POST", `/api/login/passkey/finish?id=${encodeURIComponent(b.id)}`, cred);
      const st = await api("GET", "/api/state");
      state.user = st.user;
      go("#/");
    } catch (e) {
      busy(pkBtn, false);
      showError(form, e instanceof ApiError ? e : { message: window.RyPasskey.message(e) });
    }
  });
  authLayout(h("h1", {}, "Sign in"), h("p", { class: "lede" }, "Manage your routes and certificates."), form,
    pkBtn ? h("div", { class: "or" }, h("span", {}, "or")) : null, pkBtn);
  user.focus();
}

function codeStep(token) {
  const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", "data-field": "code", maxlength: 20 });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Verify");
  const form = h("form", { novalidate: true },
    field("Authenticator code", code, "The 6-digit code from your authenticator app, or one of your recovery codes."),
    h("div", { class: "actions" }, btn, h("button", { class: "linkish", type: "button", onclick: () => loginPage() }, "Start over")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    busy(btn, true, "Verifying…");
    try {
      const r = await api("POST", "/api/login/verify", { loginToken: token, code: code.value });
      const s = await api("GET", "/api/state");
      state.user = s.user;
      if (r.recoveryCodesLeft != null) toast(`Recovery code used. ${r.recoveryCodesLeft} left; make new ones in Settings.`);
      go("#/");
    } catch (e) {
      busy(btn, false);
      if (e.status === 401 && !e.field) { toast(e.message, "error"); return loginPage(); }
      showError(form, e);
      code.select();
    }
  });
  authLayout(h("h1", {}, "Two-step check"), h("p", { class: "lede" }, "Open your authenticator app."), form);
  code.focus();
}

// Setup: 1 account, 2 authenticator, 3 recovery codes.
function setupPage() {
  const data = {};
  const steps = (n) => h("ol", { class: "steps", "aria-label": `Step ${n} of 3` },
    [1, 2, 3].map((i) => h("li", { class: i <= n ? "done" : "" })));

  const stepAccount = () => {
    const sc = h("input", { type: "text", autocomplete: "off", "data-field": "setupCode", spellcheck: "false", class: "mono" });
    const user = h("input", { type: "text", autocomplete: "username", "data-field": "username", value: "admin" });
    const pass = h("input", { type: "password", autocomplete: "new-password", "data-field": "password", minlength: 12 });
    const btn = h("button", { class: "btn primary", type: "submit" }, "Continue");
    const form = h("form", { novalidate: true },
      field("Setup code", sc, h("span", {}, "Printed in the RyProx logs when it started, like ", h("span", { class: "nowrap mono" }, "ABCD-EFGH-JKMN"), ".")),
      field("Admin username", user),
      field("Password", pass, "At least 12 characters. A short sentence works well."),
      h("div", { class: "actions" }, btn));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      if (pass.value.length < 12) return showError(form, { field: "password", message: "password must be at least 12 characters" });
      busy(btn, true);
      try {
        const r = await api("POST", "/api/setup/begin", { setupCode: sc.value, username: user.value });
        Object.assign(data, { setupCode: sc.value, username: user.value, password: pass.value }, r);
        stepTOTP();
      } catch (e) { busy(btn, false); showError(form, e); }
    });
    authLayout(steps(1), h("h1", {}, "Welcome to RyProx"),
      h("p", { class: "lede" }, "Create the admin account. Signing in will need your password and a code from an authenticator app."), form);
    sc.focus();
  };

  const stepTOTP = () => {
    const code = h("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", "data-field": "totpCode", maxlength: 6 });
    const btn = h("button", { class: "btn primary", type: "submit" }, "Create account");
    const form = h("form", { novalidate: true },
      h("div", { class: "qr" },
        h("img", { src: data.qr, alt: "QR code for your authenticator app" }),
        h("div", {}, h("p", { class: "muted" }, "Can't scan? Enter this key instead:"), h("div", { class: "secret" }, data.totpSecret))),
      field("Code from the app", code),
      h("div", { class: "actions" }, btn, h("button", { class: "linkish", type: "button", onclick: stepAccount }, "Back")));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(btn, true, "Creating…");
      try {
        const r = await api("POST", "/api/setup/finish", {
          setupCode: data.setupCode, username: data.username, password: data.password,
          totpSecret: data.totpSecret, totpCode: code.value,
        });
        data.password = null;
        stepCodes(r.recoveryCodes);
      } catch (e) {
        busy(btn, false);
        showError(form, e, { password: "totpCode", username: "totpCode" });
      }
    });
    authLayout(steps(2), h("h1", {}, "Add your authenticator"),
      h("p", { class: "lede" }, "Scan this with Google Authenticator, 1Password, Aegis or any authenticator app, then enter the code it shows."), form);
    code.focus();
  };

  const stepCodes = (codes) => {
    const text = "RyProx recovery codes\nEach code works once if you lose your authenticator.\n\n" + codes.join("\n") + "\n";
    const saved = h("input", { type: "checkbox" });
    const btn = h("button", { class: "btn primary", type: "button", disabled: true, onclick: async () => {
      const s = await api("GET", "/api/state");
      Object.assign(state, { setupRequired: false, user: s.user });
      go("#/settings");
      toast("Account created. Next, turn on automatic HTTPS.");
    } }, "Go to dashboard");
    saved.addEventListener("change", () => { btn.disabled = !saved.checked; });
    authLayout(steps(3), h("h1", {}, "Save your recovery codes"),
      h("p", { class: "lede" }, "If you lose your phone, each code lets you sign in once. They won't be shown again."),
      h("div", { class: "codes" }, codes.map((c) => h("span", {}, c))),
      h("div", { class: "row" },
        h("button", { class: "btn", type: "button", onclick: () => download("ryprox-recovery-codes.txt", text) }, "Download"),
        h("button", { class: "btn", type: "button", onclick: () => copy(codes.join("\n")) }, "Copy")),
      h("label", { class: "switch mt-l" }, saved, h("span", {}, h("b", {}, "I've saved these somewhere safe"))),
      h("div", { class: "actions" }, btn));
  };

  stepAccount();
}

function download(name, text) {
  const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied"); }
  catch { toast("Couldn't copy. Select the text and copy it instead.", "error"); }
}

// ---------- routes (the switchboard) ----------
function wireState(route) {
  if (!route.enabled) return "off";
  const hs = route.health || [];
  const down = hs.filter((x) => x.state === "down").length;
  const up = hs.filter((x) => x.state === "up").length;
  if (down && down === hs.length) return "down";
  if (down) return "partial";
  if (up) return "up";
  return "unknown";
}
const isPort = (r) => r.config.kind === "tcp" || r.config.kind === "udp";
const routeName = (r) => (isPort(r) ? `${r.config.kind.toUpperCase()} port ${r.config.forward.port}` : r.hostname);
function certPill(c, httpsOn) {
  if (c.state === "missing") {
    return h("a", { class: "pill bad", href: "#/certificates", title: "A wildcard domain needs a certificate from the Certificates page" }, "Needs a certificate");
  }
  if (!httpsOn && !c.stored) return h("span", { class: "pill" }, "HTTP");
  const map = {
    valid: ["ok", c.staging ? "Test certificate" : "HTTPS"],
    pending: ["wait", "Getting certificate"],
    error: ["bad", "Certificate failed"],
    expired: ["bad", "Certificate expired"],
  };
  const [cls, label] = map[c.state] || ["", c.state];
  return h("span", { class: "pill " + cls, title: c.error || "" }, label);
}

function accessPill(a) {
  if (a && a.mode === "public") return h("span", { class: "pill wait", title: "Anyone on the internet can open this site" }, "Public");
  const n = (a && a.users ? a.users.length : 0);
  return h("span", { class: "pill ok", title: "Only chosen people, after signing in" }, n === 1 ? "Private · 1 person" : `Private · ${n} people`);
}

function portPill(r) {
  if (r.portError) return h("span", { class: "pill bad", title: r.portError }, "Port not open");
  return h("span", { class: "pill wait", title: "No sign-in: anyone who can reach this server can connect, unless address rules say otherwise" }, "Open port");
}
function rulesPill(rules) {
  if (!rules || !rules.mode) return null;
  const n = (rules.addresses || []).length + (rules.countries || []).length;
  return h("span", { class: "pill", title: rules.mode === "allow" ? "Only listed addresses and countries can connect" : "Listed addresses and countries are blocked" },
    rules.mode === "allow" ? `Allow list · ${n}` : `Block list · ${n}`);
}

async function routesPage() {
  const board = h("div", { class: "board", "aria-busy": "true" });
  const main = shell("routes",
    h("div", { class: "page-head" },
      h("div", {}, h("h1", {}, "Routes"), h("p", { class: "lede" }, "Each route connects a domain to the services behind it. Changes go live as soon as you save.")),
      h("div", { class: "row" }, h("a", { class: "btn", href: "#/check" }, "Check setup"), h("a", { class: "btn", href: "#/import" }, "Import"), h("a", { class: "btn primary", href: "#/routes/new" }, "Add route"))),
    board);

  const load = async () => {
    let data;
    try { data = await api("GET", "/api/routes"); } catch (e) { if (e.status !== 401) board.replaceChildren(h("div", { class: "banner error" }, e.message)); return; }
    board.removeAttribute("aria-busy");
    if (!data.routes.length) {
      board.replaceChildren(h("div", { class: "empty" },
        h("div", { class: "wire", "data-state": "off" }),
        h("h2", {}, "No routes yet"),
        h("p", {}, "Add a route to send a domain like app.example.com to a service on your network, like http://192.168.1.10:8080."),
        h("a", { class: "btn primary", href: "#/routes/new" }, "Add your first route")));
      return;
    }
    if (!data.httpsEnabled && !main.querySelector(".banner.https")) {
      main.insertBefore(h("div", { class: "banner https" }, "HTTPS is off, so these routes are served over plain HTTP. ",
        h("a", { href: "#/settings" }, "Turn on automatic HTTPS")), board);
    }
    board.replaceChildren(...data.routes.map((r) => routeRow(r, data.httpsEnabled, load)));
  };
  await load();
  pollTimer = setInterval(load, 10000);
}

function routeRow(r, httpsOn, reload) {
  const ws = wireState(r);
  const scheme = httpsOn ? "https" : "http";
  const health = Object.fromEntries((r.health || []).map((x) => [x.url, x]));
  const sw = h("input", { type: "checkbox", role: "switch", checked: r.enabled, "aria-label": `Route ${routeName(r)} on` });
  sw.addEventListener("change", async () => {
    sw.disabled = true;
    try {
      await api("POST", `/api/routes/${r.id}/enabled`, { enabled: sw.checked });
      toast(sw.checked ? `${routeName(r)} is on` : `${routeName(r)} is off`);
      reload();
    } catch (e) { sw.checked = !sw.checked; toast(e.message, "error"); }
    finally { sw.disabled = false; }
  });
  const stateLabel = { up: "All services healthy", partial: "Some services down", down: "All services down", unknown: "No health check", off: "Route is off" }[ws];
  return h("div", { class: "wire-row" + (r.enabled ? "" : " off") },
    h("label", { class: "switch m0" }, sw),
    h("div", { class: "host" },
      isPort(r) || r.hostname.startsWith("*") ? h("span", {}, routeName(r))
        : h("a", { href: `${r.cert.stored ? "https" : scheme}://${r.hostname}`, target: "_blank", rel: "noopener noreferrer" }, r.hostname),
      h("div", { class: "meta" }, isPort(r) ? portPill(r) : [certPill(r.cert, httpsOn), " ", accessPill(r.config.access)], " ", rulesPill(r.config.rules), " ",
        r.config.expiresAt ? h("span", { class: "pill " + (new Date(r.config.expiresAt) < new Date() ? "bad" : "wait"), title: fmtTime(r.config.expiresAt) },
          new Date(r.config.expiresAt) < new Date() ? "Expired" : "Until " + new Date(r.config.expiresAt).toLocaleString([], { dateStyle: "short", timeStyle: "short" })) : null, " ",
        r.config.targets.length > 1 ? (r.config.loadBalancing === "failover" ? "Failover" : "Load balanced") : "")),
    h("div", { class: "wire", "data-state": ws, role: "img", "aria-label": stateLabel, title: stateLabel }),
    isPort(r) ? h("ul", { class: "targets", "aria-label": "Service" }, h("li", {}, "→ ", r.config.forward.address))
      : ["ssh", "rdp", "vnc"].includes(r.config.kind)
      ? h("ul", { class: "targets", "aria-label": "Machine" }, h("li", {}, { ssh: "Terminal", rdp: "Windows desktop", vnc: "Desktop" }[r.config.kind], " · ", r.config.console.address))
      : r.config.kind === "redirect"
      ? h("ul", { class: "targets", "aria-label": "Redirect" }, h("li", {}, "→ ", r.config.redirect.to, r.config.redirect.keepPath ? "/…" : ""))
      : h("ul", { class: "targets", "aria-label": "Services" },
        [...r.config.targets.map((t) => ["", t]), ...(r.config.paths || []).flatMap((p) => p.targets.map((t) => [p.prefix + " → ", t]))].map(([prefix, t]) => {
          const st = health[t.url];
          const cls = st?.state === "up" ? "up" : st?.state === "down" ? "down" : "";
          const tip = st?.state === "down" ? `Down: ${st.lastError || "not responding"}` : st?.state === "up" ? `Up, ${st.latencyMs} ms` : "Not checked";
          const up = st && st.uptime >= 0 ? h("span", { class: "uptime", title: "Uptime over the last 24 hours" }, `${(st.uptime * 100).toFixed(st.uptime === 1 ? 0 : 1)}%`) : null;
          return h("li", { title: tip }, h("span", { class: "dot " + cls, "aria-label": tip }), prefix, t.url, up);
        })),
    h("div", { class: "tools" },
      r.config.kind === "proxy" && r.config.access.mode !== "public" && !r.hostname.startsWith("*") && !state.follower
        ? h("button", { class: "btn small", type: "button", onclick: () => shareDialog(r) }, "Share") : null,
      h("a", { class: "btn small", href: `#/routes/${r.id}` }, "Edit")));
}

// ---------- route editor ----------
function defaultRoute() {
  return {
    hostname: "", enabled: true,
    config: {
      kind: "proxy", targets: [{ url: "" }], paths: [], landingPath: "",
      redirect: { to: "", code: 301, keepPath: true }, rateLimit: { requestsPerMinute: 0 },
      console: { address: "", username: "", auth: "", hostKey: "", domain: "", security: "any", ignoreCert: false },
      loadBalancing: "round_robin", tlsSkipVerify: false, websockets: true,
      httpsRedirect: true, preserveHost: false, requestHeaders: [], responseHeaders: [],
      healthCheck: { enabled: false, path: "/", intervalSeconds: 15 },
      access: { mode: "private", users: [] },
      rules: { mode: "", addresses: [], countries: [] },
      forward: { port: 0, address: "", site: 0 },
    },
  };
}

async function routeEditor(id) {
  let route = defaultRoute();
  let people, settings, geo;
  let sites = [];
  try {
    [people, settings, { sites }, geo] = await Promise.all([api("GET", "/api/people"), api("GET", "/api/settings"), api("GET", "/api/sites"), api("GET", "/api/geo")]);
  } catch { return; }
  const siteSelect = (value, label) => h("select", { "aria-label": label || "Reached" },
    h("option", { value: "0" }, "Directly"),
    sites.map((x) => h("option", { value: String(x.id), selected: x.id === value }, `Through ${x.name}`)));
  if (id == null) route.config.access.users = [people.me]; // you, to start with
  if (id != null) {
    try {
      const data = await api("GET", "/api/routes");
      const found = data.routes.find((r) => r.id === id);
      if (!found) { toast("That route doesn't exist any more.", "error"); return go("#/"); }
      route = { hostname: found.hostname, enabled: found.enabled, config: structuredClone(found.config) };
      route.config.requestHeaders ||= [];
      route.config.responseHeaders ||= [];
      route.config.access ||= { mode: "private", users: [] };
      route.config.access.users ||= [];
      route.config.kind ||= "proxy";
      route.config.paths ||= [];
      route.config.redirect = route.config.redirect?.to ? route.config.redirect : { to: "", code: 301, keepPath: true };
      route.config.rateLimit ||= { requestsPerMinute: 0 };
      route.config.console ||= { address: "", username: "", auth: "" };
      route.config.rules ||= { mode: "", addresses: [], countries: [] };
      route.config.forward ||= { port: 0, address: "", site: 0 };
      if (!route.config.targets?.length) route.config.targets = [{ url: "" }];
    } catch { return; }
  }
  const c = route.config;
  const form = h("form", { novalidate: true });

  // Basics
  const host = h("input", { type: "text", "data-field": "hostname", value: isPort(route) ? "" : route.hostname, placeholder: "app.example.com", spellcheck: "false", class: "mono", autocapitalize: "off" });
  const enabled = toggle("Route is on", "Turn off to stop serving this domain without deleting the route.", route.enabled);

  // Access: private by default (zero trust); public is an explicit choice.
  const accessPrivate = h("input", { type: "radio", name: "access", value: "private", checked: c.access.mode !== "public", "data-field": "access.mode" });
  const accessPublic = h("input", { type: "radio", name: "access", value: "public", checked: c.access.mode === "public" });
  const chosen = new Set(c.access.users);
  const peopleList = h("div", { class: "people-pick", "data-field": "access.users", tabindex: "-1" },
    people.people.map((p) => h("label", { class: "pick" },
      h("input", { type: "checkbox", value: String(p.id), checked: chosen.has(p.id) }),
      h("span", {}, p.username, p.id === people.me ? " (you)" : "", p.disabled ? " · disabled" : ""),
      h("span", { class: "muted" }, p.role === "admin" ? "Admin" : "Member"))));
  const noOne = h("div", { class: "warn-inline flush", hidden: true }, "Nobody is chosen, so nobody can open this site.");
  const syncPeople = () => {
    const priv = accessPrivate.checked;
    peopleList.hidden = !priv;
    if (httpsNote) httpsNote.hidden = !priv;
    publicWarn.hidden = priv;
    noOne.hidden = !priv || peopleList.querySelector("input:checked") != null;
  };
  const publicWarn = h("div", { class: "warn-inline flush", hidden: true },
    "Anyone on the internet can open this site, without signing in. Only choose this for things meant to be public, and make sure the app has its own login.");
  peopleList.addEventListener("change", syncPeople);
  const invitePeople = h("p", { class: "muted mt" }, "Need someone else? ", h("a", { href: "#/people" }, "Invite them on the People page"), ".");
  const signInReady = settings.tlsMode === "acme" && (settings.authHostname || settings.adminHostname);
  const httpsNote = signInReady ? null : h("div", { class: "warn-inline flush" },
    "Nobody can sign in to private sites yet: they need automatic HTTPS and a sign-in domain. ",
    h("a", { href: "#/settings" }, "Set them up in Settings"), ".");

  // Targets
  const tlist = h("div", { class: "target-list" });
  const addTarget = (url, site) => {
    const input = h("input", { type: "text", value: url, placeholder: "http://192.168.1.10:8080", spellcheck: "false", autocapitalize: "off", "aria-label": "Service address" });
    const via = sites.length ? siteSelect(site || 0, "How RyProx reaches this service") : null;
    const result = h("div", { class: "test-result", hidden: true });
    const testBtn = h("button", { class: "btn small", type: "button" }, "Test");
    testBtn.addEventListener("click", async () => {
      busy(testBtn, true, "Testing…");
      result.hidden = false;
      result.replaceChildren(h("span", { class: "muted" }, "Connecting…"));
      try {
        const st = await api("POST", "/api/test-target", { url: input.value, tlsSkipVerify: skip.querySelector("input").checked, site: via ? Number(via.value) : 0 });
        result.replaceChildren(st.state === "up"
          ? h("span", {}, h("span", { class: "dot up" }), ` Reachable in ${st.latencyMs} ms`)
          : h("span", { class: "err" }, h("span", { class: "dot down" }), ` Not reachable: ${st.lastError}`));
      } catch (e) {
        result.replaceChildren(h("span", { class: "err" }, capitalise(e.message)));
      } finally { busy(testBtn, false); }
    });
    const rm = h("button", { class: "btn small", type: "button", "aria-label": "Remove service" }, "Remove");
    const item = h("div", { class: "target-item" + (via ? " with-site" : "") }, input, via, testBtn, rm, result);
    rm.addEventListener("click", () => { if (tlist.children.length > 1) { item.remove(); renumber(); } });
    tlist.append(item);
    renumber();
  };
  const lbWrap = h("div", {});
  const lb = h("select", { "data-field": "loadBalancing" },
    h("option", { value: "round_robin" }, "Spread requests across all services"),
    h("option", { value: "failover" }, "Use the first service; switch only if it's down"));
  lb.value = c.loadBalancing || "round_robin";
  lbWrap.append(field("When there's more than one service", lb));
  const renumber = () => {
    [...tlist.children].forEach((item, i) => {
      const input = item.querySelector("input");
      input.dataset.field = `targets.${i}`;
      input.id = `target-${i}`;
      let err = item.querySelector(".err");
      if (!err) { err = h("span", { class: "err", hidden: true }); item.insertBefore(err, item.querySelector(".test-result")); }
      err.id = `target-${i}-err`;
      input.setAttribute("aria-describedby", err.id);
    });
    lbWrap.hidden = tlist.children.length < 2;
  };
  c.targets.forEach((t) => addTarget(t.url, t.site));

  // Options
  const redirect = toggle("Redirect HTTP to HTTPS", "Visitors who type http:// are sent to the secure address.", c.httpsRedirect);
  const ws = toggle("Allow WebSockets", "Needed by many apps for live updates (Home Assistant, chat apps, dashboards).", c.websockets);
  const preserve = toggle("Pass the original domain to the service", "Turn on if the app needs to know which domain it was opened on.", c.preserveHost);
  const skip = toggle("Accept the service's self-signed certificate", "Only for https:// services on your own network.", c.tlsSkipVerify);
  const skipWarn = h("div", { class: "warn-inline", hidden: !c.tlsSkipVerify }, "RyProx won't check the service's certificate, so only use this inside a network you trust.");
  skip.querySelector("input").addEventListener("change", (e) => { skipWarn.hidden = !e.target.checked; });

  // Health check
  const hc = toggle("Check that services are up", "RyProx regularly requests a page and stops sending visitors to services that fail.", c.healthCheck.enabled);
  const hcPath = h("input", { type: "text", "data-field": "healthCheck.path", value: c.healthCheck.path || "/", class: "mono" });
  const hcInt = h("input", { type: "number", min: 5, max: 3600, "data-field": "healthCheck.intervalSeconds", value: c.healthCheck.intervalSeconds || 15 });
  const hcFields = h("div", { class: "two", hidden: !c.healthCheck.enabled }, field("Page to check", hcPath, "For example / or /health"), field("Every (seconds)", hcInt));
  hc.querySelector("input").addEventListener("change", (e) => { hcFields.hidden = !e.target.checked; });

  // Header rules
  const rulesEditor = (rules, prefix, nameHint) => {
    const list = h("div", { class: "rules" });
    const addRule = (rule) => {
      const action = h("select", { "aria-label": "Action" }, h("option", { value: "set" }, "Set"), h("option", { value: "remove" }, "Remove"));
      action.value = rule.action || "set";
      const name = h("input", { type: "text", value: rule.name || "", placeholder: nameHint, "aria-label": "Header name", spellcheck: "false" });
      const value = h("input", { type: "text", value: rule.value || "", placeholder: "Value", "aria-label": "Header value", spellcheck: "false" });
      const rm = h("button", { class: "btn small", type: "button", "aria-label": "Remove rule" }, "Remove");
      const row = h("div", { class: "rule" }, action, name, value, rm);
      const sync = () => { value.disabled = action.value === "remove"; };
      action.addEventListener("change", sync); sync();
      rm.addEventListener("click", () => { row.remove(); renum(); });
      list.append(row);
      renum();
    };
    const renum = () => [...list.children].forEach((row, i) => { row.querySelector("input").dataset.field = `${prefix}.${i}`; });
    rules.forEach(addRule);
    const read = () => [...list.children].map((row) => {
      const [a, n, v] = row.querySelectorAll("select, input");
      return { action: a.value, name: n.value.trim(), value: a.value === "set" ? v.value : "" };
    });
    return { el: h("div", {}, list, h("button", { class: "btn small", type: "button", onclick: () => addRule({}) }, "Add header rule")), read };
  };
  const reqRules = rulesEditor(c.requestHeaders, "requestHeaders", "X-Example");
  const resRules = rulesEditor(c.responseHeaders, "responseHeaders", "X-Frame-Options");

  // What the route does: proxy to services, or redirect elsewhere.
  const kindProxy = h("input", { type: "radio", name: "kind", value: "proxy", checked: c.kind !== "redirect", "data-field": "kind" });
  const kindRedirect = h("input", { type: "radio", name: "kind", value: "redirect", checked: c.kind === "redirect" });
  const kindSSH = h("input", { type: "radio", name: "kind", value: "ssh", checked: c.kind === "ssh" });
  const kindRDP = h("input", { type: "radio", name: "kind", value: "rdp", checked: c.kind === "rdp" });
  const kindVNC = h("input", { type: "radio", name: "kind", value: "vnc", checked: c.kind === "vnc" });
  const kindTCP = h("input", { type: "radio", name: "kind", value: "tcp", checked: c.kind === "tcp" });
  const kindUDP = h("input", { type: "radio", name: "kind", value: "udp", checked: c.kind === "udp" });
  const kinds = [kindProxy, kindRedirect, kindSSH, kindRDP, kindVNC, kindTCP, kindUDP];
  const kindOf = () => kinds.find((x) => x.checked)?.value || "proxy";

  // Forwarded port (TCP / UDP)
  const fPort = h("input", { type: "number", min: 1, max: 65535, "data-field": "forward.port", value: c.forward.port || "" });
  const fAddr = h("input", { type: "text", "data-field": "forward.address", value: c.forward.address || "", placeholder: "192.168.1.20:25565", spellcheck: "false", autocapitalize: "off", class: "mono" });
  const fSite = sites.length ? siteSelect(c.forward.site || 0, "How RyProx reaches this service") : null;
  if (fSite) fSite.dataset.field = "forward.site";
  const fSiteWrap = fSite ? field("Reached", fSite, "Directly, or through a site connector for a service on another network.") : null;
  const forwardSection = h("section", { class: "section" },
    h("header", {}, h("h2", {}, "Port"), h("p", {}, "RyProx listens on a port and passes every connection to your service unchanged. For things that aren't websites, like game servers, databases or mail.")),
    h("div", { class: "two even" }, field("Port on this server", fPort, "With the Docker install, open it by running the installer again with --publish and this port."),
      field("Service address", fAddr, "Its address and port on your network.")),
    fSiteWrap,
    h("div", { class: "warn-inline flush0" }, "A forwarded port has no sign-in: anyone who can reach this server can connect. Limit it under Addresses and countries below."));

  // Address and country rules
  const ru = c.rules;
  const ruMode = h("select", { "data-field": "rules.mode" },
    h("option", { value: "" }, "Everyone (no rules)"),
    h("option", { value: "allow" }, "Only the addresses and countries listed"),
    h("option", { value: "block" }, "Everyone except those listed"));
  ruMode.value = ru.mode || "";
  const ruAddr = h("textarea", { rows: 3, "data-field": "rules.addresses", class: "mono", spellcheck: "false", placeholder: "203.0.113.7\n10.0.0.0/8" });
  ruAddr.value = (ru.addresses || []).join("\n");
  const ruCountries = h("input", { type: "text", "data-field": "rules.countries", value: (ru.countries || []).join(", "), placeholder: "DE, FR, NL", spellcheck: "false", class: "mono" });
  const ruFields = h("div", { hidden: !ru.mode },
    field("Addresses", ruAddr, "One per line: single addresses, or ranges like 10.0.0.0/8."),
    field("Countries", ruCountries, "Two-letter codes separated by commas."),
    geo.status.loaded ? null : h("div", { class: "warn-inline flush" }, "Country rules need the country database, which isn't set up yet. ",
      h("a", { href: "#/settings" }, "Set it up in Settings"), "."));
  ruMode.addEventListener("change", () => { ruFields.hidden = !ruMode.value; });

  // Console (SSH / RDP / VNC)
  const k = c.console;
  const cAddr = h("input", { type: "text", "data-field": "console.address", value: k.address || "", placeholder: "192.168.1.20", spellcheck: "false", autocapitalize: "off", class: "mono" });
  const cUser = h("input", { type: "text", "data-field": "console.username", value: k.username || "", placeholder: "Leave empty to ask each time", spellcheck: "false", autocapitalize: "off" });
  const cAuth = h("select", { "data-field": "console.auth" });
  const cPass = h("input", { type: "password", "data-field": "console.password", autocomplete: "new-password", placeholder: k.hasPassword ? "Saved (leave empty to keep)" : "" });
  const cHostKey = h("input", { type: "text", "data-field": "console.hostKey", value: k.hostKey || "", placeholder: "Learned on first connect", spellcheck: "false", class: "mono" });
  const cDomain = h("input", { type: "text", "data-field": "console.domain", value: k.domain || "", spellcheck: "false" });
  const cSec = h("select", { "data-field": "console.security" }, h("option", { value: "any" }, "Automatic"), h("option", { value: "nla" }, "NLA"),
    h("option", { value: "tls" }, "TLS"), h("option", { value: "rdp" }, "Standard RDP"));
  cSec.value = k.security || "any";
  const cIgnore = toggle("Accept the PC's self-signed certificate", "Windows uses one by default. Only turn this off if the PC has a trusted certificate.", k.ignoreCert ?? true);
  const keyNote = h("div", { class: "hint mt" });
  const passWrap = h("div", {}, field("Password to save", cPass, "Encrypted on this server. Anyone you give access to this route can use it."));
  const sshOnly = h("div", {}, field("Server key fingerprint", cHostKey, "RyProx refuses to connect if the server's key changes. Leave empty to learn it the first time."),
    id != null ? h("button", { class: "btn small", type: "button", onclick: async () => {
      try { await api("DELETE", `/api/routes/${id}/host-key`); toast("The server's key will be learned again on the next connect."); } catch (e) { toast(e.message, "error"); }
    } }, "Forget learned key") : null, keyNote);
  const rdpOnly = h("div", {}, h("div", { class: "two" }, field("Windows domain", cDomain, "Usually empty."), field("Security", cSec)), cIgnore);
  const cSite = sites.length ? siteSelect(k.site || 0, "How RyProx reaches this machine") : null;
  if (cSite) cSite.dataset.field = "console.site";
  const consoleSection = h("section", { class: "section" },
    h("header", {}, h("h2", {}, "Machine"), h("p", {}, "The computer to open. People get a sign-in page, then the terminal or desktop, all in the browser.")),
    field("Address", cAddr, "Its address on your network, optionally with a port (default 22 for SSH, 3389 for RDP, 5900 for VNC)."),
    cSite ? field("Reached", cSite, "Directly, or through a site connector for machines on another network.") : null,
    field("Username", cUser), field("Sign-in", cAuth), passWrap, sshOnly, rdpOnly);
  const syncConsole = () => {
    const kind = kindOf();
    const opts = kind === "ssh" ? [["key", "RyProx's SSH key (recommended)"], ["ask", "Ask for the password each time"]]
      : [["ask", "Ask for the password each time"], ["stored", "Save the password here"]];
    const cur = cAuth.value || k.auth;
    cAuth.replaceChildren(...opts.map(([v, l]) => h("option", { value: v }, l)));
    cAuth.value = opts.some(([v]) => v === cur) ? cur : opts[0][0];
    passWrap.hidden = kind === "ssh" || cAuth.value !== "stored";
    sshOnly.hidden = kind !== "ssh";
    rdpOnly.hidden = kind !== "rdp";
    cUser.parentElement.querySelector("span").textContent = kind === "vnc" ? "Account name (optional, for macOS)" : "Username";
    if (kind === "ssh" && cAuth.value === "key" && !keyNote.dataset.loaded) {
      keyNote.dataset.loaded = "1";
      api("GET", "/api/console").then((r) => keyNote.replaceChildren("Add this line to ~/.ssh/authorized_keys on the server:",
        h("div", { class: "secret mt" }, r.publicKey), h("button", { class: "btn small mt", type: "button", onclick: () => copy(r.publicKey) }, "Copy"))).catch(() => {});
    }
    keyNote.hidden = !(kind === "ssh" && cAuth.value === "key");
  };
  cAuth.addEventListener("change", syncConsole);
  const rdTo = h("input", { type: "text", "data-field": "redirect.to", value: c.redirect.to, placeholder: "https://example.com", spellcheck: "false", autocapitalize: "off", class: "mono" });
  const rdCode = h("select", { "data-field": "redirect.code" },
    h("option", { value: "301" }, "Permanent (301)"), h("option", { value: "302" }, "Temporary (302)"),
    h("option", { value: "308" }, "Permanent, keep method (308)"), h("option", { value: "307" }, "Temporary, keep method (307)"));
  rdCode.value = String(c.redirect.code || 301);
  const rdKeep = toggle("Keep the rest of the address", "www.example.com/a?b=1 goes to example.com/a?b=1, not just example.com.", c.redirect.keepPath);
  const redirectSection = h("section", { class: "section" },
    h("header", {}, h("h2", {}, "Redirect"), h("p", {}, "Visitors to this domain are sent straight to another address.")),
    field("Send visitors to", rdTo, "The full address, starting with https://"),
    field("Kind of redirect", rdCode, "Use permanent for things like www to the bare domain."),
    rdKeep);

  // Start page and path rules
  const landing = h("input", { type: "text", "data-field": "landingPath", value: c.landingPath || "", placeholder: "/page1", spellcheck: "false", autocapitalize: "off", class: "mono" });
  const plist = h("div", { class: "rules" });
  const addPath = (rule) => {
    const prefix = h("input", { type: "text", value: rule.prefix || "", placeholder: "/api", "aria-label": "Path", spellcheck: "false", autocapitalize: "off", class: "mono" });
    const target = h("input", { type: "text", value: (rule.targets || []).map((t) => t.url).join(", "), placeholder: "http://192.168.1.11:9000", "aria-label": "Service for this path", spellcheck: "false", autocapitalize: "off", class: "mono" });
    const strip = h("label", { class: "pick", title: "Remove the path before sending, so /api/users reaches the service as /users" },
      h("input", { type: "checkbox", checked: !!rule.stripPrefix }), h("span", {}, "Strip"));
    const rm = h("button", { class: "btn small", type: "button", "aria-label": "Remove path rule" }, "Remove");
    const via = sites.length ? siteSelect(rule.targets?.[0]?.site || 0, "How RyProx reaches this path's service") : null;
    const row = h("div", { class: "rule path-rule" + (via ? " with-site" : "") }, prefix, target, via, strip, rm);
    rm.addEventListener("click", () => { row.remove(); renumPaths(); });
    plist.append(row);
    renumPaths();
  };
  const renumPaths = () => [...plist.children].forEach((row, i) => {
    const [p, t] = row.querySelectorAll("input[type=text]");
    p.dataset.field = `paths.${i}.prefix`;
    t.dataset.field = `paths.${i}.targets.0`;
  });
  c.paths.forEach(addPath);
  const readPaths = () => [...plist.children].map((row) => {
    const [p, t] = row.querySelectorAll("input[type=text]");
    const site = Number(row.querySelector("select")?.value || 0);
    return { prefix: p.value.trim(), targets: t.value.split(",").map((u) => u.trim()).filter(Boolean).map((url) => ({ url, site })),
      stripPrefix: row.querySelector("input[type=checkbox]").checked };
  });

  // Limits and expiry
  const rate = h("input", { type: "number", min: 0, max: 1000000, "data-field": "rateLimit.requestsPerMinute", value: c.rateLimit.requestsPerMinute || 0 });
  const toLocal = (iso) => { const d = new Date(iso); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };
  const temp = toggle("Temporary route", "Stops working at the time you choose. Handy for sharing something for a day.", !!c.expiresAt);
  const expires = h("input", { type: "datetime-local", "data-field": "expiresAt", value: c.expiresAt ? toLocal(c.expiresAt) : toLocal(Date.now() + 86400000) });
  const expiresWrap = h("div", { hidden: !c.expiresAt }, field("Stops working at", expires, "Your local time."));
  temp.querySelector("input").addEventListener("change", (e) => { expiresWrap.hidden = !e.target.checked; });

  const saveBtn = h("button", { class: "btn primary", type: "submit" }, id == null ? "Add route" : "Save changes");
  const delBtn = id == null ? null : h("button", { class: "btn danger", type: "button" }, "Delete route");

  form.append(
    h("section", { class: "section" },
      h("header", {}, h("h2", { id: "route-head" }, "Domain")),
      h("div", { class: "web-only" }, field("Domain name", host, "Point this domain's DNS at this server first. *.example.com covers every name directly under example.com.")),
      enabled),
    h("section", { class: "section" },
      h("header", {}, h("h2", {}, "What it does")),
      h("label", { class: "switch" }, kindProxy, h("span", {}, h("b", {}, "Send to services on my network"), h("small", {}, "A normal reverse proxy route."))),
      h("label", { class: "switch" }, kindRedirect, h("span", {}, h("b", {}, "Redirect to another address"), h("small", {}, "For example www.example.com to example.com."))),
      h("label", { class: "switch" }, kindSSH, h("span", {}, h("b", {}, "Terminal (SSH)"), h("small", {}, "A command line on a server, in the browser."))),
      h("label", { class: "switch" }, kindRDP, h("span", {}, h("b", {}, "Windows desktop (RDP)"), h("small", {}, "Needs guacd; see Settings."))),
      h("label", { class: "switch" }, kindVNC, h("span", {}, h("b", {}, "Mac or Linux desktop (VNC)"), h("small", {}, "macOS Screen Sharing or any VNC server. Needs guacd."))),
      h("label", { class: "switch" }, kindTCP, h("span", {}, h("b", {}, "Forward a TCP port"), h("small", {}, "Not a website: a database, a game server, mail. No domain and no sign-in."))),
      h("label", { class: "switch" }, kindUDP, h("span", {}, h("b", {}, "Forward a UDP port"), h("small", {}, "For games, VoIP and VPNs that use UDP.")))),
    redirectSection, consoleSection, forwardSection,
    h("section", { class: "section web-only" },
      h("header", {}, h("h2", {}, "Who can open this site?"), h("p", {}, "RyProx checks every request. People must sign in with their password and authenticator code.")),
      h("label", { class: "switch" }, accessPrivate, h("span", {}, h("b", {}, "Only people I choose"), h("small", {}, "Recommended. Everyone else gets a sign-in page."))),
      peopleList, noOne, httpsNote, invitePeople,
      h("label", { class: "switch mt" }, accessPublic, h("span", {}, h("b", {}, "Anyone on the internet"), h("small", {}, "No sign-in. For public websites."))),
      publicWarn),
    h("section", { class: "section proxy-only" },
      h("header", {}, h("h2", {}, "Services"), h("p", {}, "Where visitors are sent. Use the address you'd type on your own network.")),
      tlist,
      h("button", { class: "btn small", type: "button", onclick: () => addTarget("", 0) }, "Add another service"),
      h("div", { class: "mt" }, lbWrap),
      h("p", { class: "muted mt" }, "If the app lives under a sub-path on its server, include it: http://192.168.1.10:8080/app.")),
    h("section", { class: "section proxy-only" },
      h("header", {}, h("h2", {}, "Pages and paths"), h("p", {}, "Optional. Open a specific page by default, or send parts of the site to other services.")),
      field("Start page", landing, "Visitors who open the bare domain land here, for example /page1. Leave empty for the home page."),
      h("h3", { class: "mt-l" }, "Path rules"),
      h("p", { class: "muted" }, "Requests starting with the path go to its service. The longest matching path wins."),
      plist,
      h("button", { class: "btn small", type: "button", onclick: () => addPath({}) }, "Add path rule")),
    h("section", { class: "section proxy-only" },
      h("header", {}, h("h2", {}, "Options")),
      redirect, ws, preserve, skip, skipWarn),
    h("section", { class: "section" },
      h("header", {}, h("h2", {}, "Addresses and countries"), h("p", {}, "Optional. Checked before anything else, including sign-in.")),
      field("Who can connect", ruMode), ruFields),
    h("section", { class: "section" },
      h("header", {}, h("h2", {}, "Limits")),
      field("Requests per minute from one address", rate, "0 means no limit. Visitors over the limit are asked to wait."),
      temp, expiresWrap),
    h("section", { class: "section proxy-only" },
      h("header", {}, h("h2", {}, "Health check")),
      hc, hcFields),
    h("details", { class: "section proxy-only" },
      h("summary", {}, h("b", {}, "Header rules"), h("span", { class: "muted" }, " (advanced)")),
      h("div", { class: "mt" },
        h("h3", {}, "Sent to the service"), h("p", { class: "muted" }, "Add or remove headers on requests going to your service."), reqRules.el,
        h("h3", { class: "mt-l" }, "Sent to visitors"), h("p", { class: "muted" }, "Add or remove headers on responses going back to visitors."), resRules.el)),
    h("div", { class: "actions" }, saveBtn, h("a", { class: "btn", href: "#/" }, "Cancel"), h("span", { class: "spacer" }), delBtn));

  if (route.config.requestHeaders.length || route.config.responseHeaders.length) form.querySelector("details").open = true;

  accessPrivate.addEventListener("change", syncPeople);
  accessPublic.addEventListener("change", syncPeople);
  syncPeople();
  // Private sites always use HTTPS, whatever the option says.
  const redirectInput = redirect.querySelector("input");
  let redirectChoice = redirectInput.checked;
  redirectInput.addEventListener("change", () => { redirectChoice = redirectInput.checked; });
  const syncRedirect = () => {
    redirectInput.disabled = accessPrivate.checked;
    redirectInput.checked = accessPrivate.checked || redirectChoice;
    redirect.title = accessPrivate.checked ? "Always on for private sites" : "";
  };
  accessPrivate.addEventListener("change", syncRedirect);
  accessPublic.addEventListener("change", syncRedirect);
  syncRedirect();
  const syncKind = () => {
    const kind = kindOf();
    redirectSection.hidden = kind !== "redirect";
    consoleSection.hidden = !["ssh", "rdp", "vnc"].includes(kind);
    form.querySelectorAll(".proxy-only").forEach((el) => { el.hidden = kind !== "proxy"; });
    const port = kind === "tcp" || kind === "udp";
    forwardSection.hidden = !port;
    form.querySelector("#route-head").textContent = port ? "Route" : "Domain";
    form.querySelectorAll(".web-only").forEach((el) => { el.hidden = port; });
    if (fSiteWrap) fSiteWrap.hidden = kind !== "tcp";
    rate.closest(".field").querySelector("span").textContent = port ? "New connections per minute from one address" : "Requests per minute from one address";
    const isConsole = !consoleSection.hidden;
    accessPublic.disabled = isConsole;
    if (isConsole && accessPublic.checked) { accessPrivate.checked = true; syncPeople(); syncRedirect(); }
    if (isConsole) syncConsole();
  };
  kinds.forEach((x) => x.addEventListener("change", syncKind));
  syncKind();

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    const body = {
      hostname: host.value,
      enabled: enabled.querySelector("input").checked,
      config: {
        kind: kindOf(),
        console: { site: cSite ? Number(cSite.value) : 0, address: cAddr.value, username: cUser.value, auth: cAuth.value, password: cPass.value, hostKey: cHostKey.value,
          domain: cDomain.value, security: cSec.value, ignoreCert: cIgnore.querySelector("input").checked },
        redirect: { to: rdTo.value, code: Number(rdCode.value), keepPath: rdKeep.querySelector("input").checked },
        landingPath: landing.value.trim(),
        paths: readPaths(),
        rateLimit: { requestsPerMinute: Number(rate.value) || 0 },
        expiresAt: temp.querySelector("input").checked && expires.value ? new Date(expires.value).toISOString() : null,
        targets: [...tlist.children].map((item) => ({ url: item.querySelector("input").value, site: Number(item.querySelector("select")?.value || 0) })),
        loadBalancing: lb.value,
        tlsSkipVerify: skip.querySelector("input").checked,
        websockets: ws.querySelector("input").checked,
        httpsRedirect: redirect.querySelector("input").checked,
        preserveHost: preserve.querySelector("input").checked,
        requestHeaders: reqRules.read(),
        responseHeaders: resRules.read(),
        healthCheck: { enabled: hc.querySelector("input").checked, path: hcPath.value, intervalSeconds: Number(hcInt.value) || 15 },
        access: {
          mode: accessPublic.checked ? "public" : "private",
          users: [...peopleList.querySelectorAll("input:checked")].map((i) => Number(i.value)),
        },
        rules: { mode: ruMode.value, addresses: ruAddr.value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean),
          countries: ruCountries.value.split(/[\s,]+/).filter(Boolean) },
        forward: { port: Number(fPort.value) || 0, address: fAddr.value.trim(), site: kindOf() === "tcp" && fSite ? Number(fSite.value) : 0 },
      },
    };
    const portKind = isPort(body);
    // A forwarded port can't show a sign-in page; saving one opens it.
    if (portKind) body.config.access = { mode: "public", users: [] };
    busy(saveBtn, true, "Saving…");
    try {
      await api(id == null ? "POST" : "PUT", id == null ? "/api/routes" : `/api/routes/${id}`, body);
      toast(id != null ? "Changes saved and live." : portKind ? `Port ${body.config.forward.port} is open.` : `Route added. ${body.hostname.trim().toLowerCase()} is live.`);
      go("#/");
    } catch (e) {
      busy(saveBtn, false);
      // Errors on header rules live inside a closed <details>.
      if (e.field && /Headers/.test(e.field)) form.querySelector("details").open = true;
      if (e.field && /^paths\.\d+\.targets\.\d+$/.test(e.field)) e.field = e.field.replace(/targets\.\d+$/, "targets.0");
      if (e.field && /^(requestHeaders|responseHeaders)\.\d+$/.test(e.field)) {
        const el = form.querySelector(`[data-field="${e.field}"]`);
        if (el) { el.setAttribute("aria-invalid", "true"); el.focus(); }
        toast(capitalise(e.message), "error");
        return;
      }
      showError(form, e);
    }
  });

  delBtn?.addEventListener("click", async () => {
    if (!(await confirmDialog("Delete this route?", `${routeName(route)} will stop working straight away.`, "Delete route"))) return;
    try {
      await api("DELETE", `/api/routes/${id}`);
      toast("Route deleted.");
      go("#/");
    } catch (e) { toast(e.message, "error"); }
  });

  shell("routes",
    h("div", { class: "page-head" }, h("div", {},
      h("h1", {}, id == null ? "Add route" : routeName(route)),
      h("p", { class: "lede" }, id == null ? "Send a domain to a service on your network." : "Edit where this domain goes and how."))),
    form);
  (id == null ? host : saveBtn).focus();
}

// ---------- certificates ----------
async function certificatesPage() {
  const body = h("div", { "aria-busy": "true" });
  shell("certs",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Certificates"),
      h("p", { class: "lede" }, "RyProx gets a free certificate from Let's Encrypt for each domain and renews it automatically. Wildcard domains, and certificates you bring yourself, are added further down."))),
    body,
    h("section", { class: "section mt-l" }, h("header", {}, h("h2", {}, "Your certificates"),
      h("p", {}, "Used before automatic ones for every domain they cover. A wildcard route such as *.example.com needs one of these.")), ownCertsBox()));
  const load = async () => {
    let d;
    try { d = await api("GET", "/api/certificates"); } catch { return; }
    body.removeAttribute("aria-busy");
    const parts = [];
    if (!d.httpsEnabled) parts.push(h("div", { class: "banner" }, "Automatic HTTPS is off. ", h("a", { href: "#/settings" }, "Turn it on in Settings")));
    else if (d.staging) parts.push(h("div", { class: "banner" }, "You're using test certificates. Browsers will show a warning until you switch to real certificates in Settings."));
    if (!d.certificates.length) {
      parts.push(h("div", { class: "empty" }, h("h2", {}, "No domains yet"), h("p", {}, "Certificates appear here when you add a route.")));
    } else {
      parts.push(h("div", { class: "table-wrap" }, h("table", { class: "table" },
        h("thead", {}, h("tr", {}, ["Domain", "Used for", "Status", "Expires", ""].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, d.certificates.map((c) => h("tr", {},
          h("td", { class: "mono" }, c.host),
          h("td", {}, c.purpose),
          h("td", {}, certPill(c, d.httpsEnabled), c.error ? h("div", { class: "err cert-err" }, c.error) : null),
          h("td", {}, c.notAfter ? fmtTime(c.notAfter) : "—"),
          h("td", {}, d.httpsEnabled && c.state !== "valid"
            ? h("button", { class: "btn small", type: "button", onclick: async (ev) => {
                busy(ev.target, true, "Requesting…");
                try { await api("POST", `/api/certificates/${encodeURIComponent(c.host)}/retry`); toast("Requested. This can take a minute."); }
                catch (e) { toast(e.message, "error"); }
                setTimeout(load, 4000);
              } }, "Try again") : null)))))));
      parts.push(h("p", { class: "muted mt narrow" },
        "If a certificate fails: check the domain's DNS points at this server, and that ports 80 and 443 reach RyProx from the internet."));
    }
    body.replaceChildren(...parts);
  };
  await load();
  pollTimer = setInterval(load, 10000);
}

// ---------- settings ----------
async function settingsPage(account) {
  let s;
  try { s = await api("GET", "/api/settings"); } catch { return; }

  // HTTPS
  const httpsForm = h("form", { novalidate: true });
  const modeAuto = h("input", { type: "radio", name: "mode", value: "acme", checked: s.tlsMode === "acme" });
  const modeOff = h("input", { type: "radio", name: "mode", value: "off", checked: s.tlsMode !== "acme", "data-field": "tlsMode" });
  const email = h("input", { type: "email", "data-field": "acmeEmail", value: s.acmeEmail, autocomplete: "email" });
  const staging = toggle("Use test certificates", "Recommended while you try things out. Browsers show a warning, but you won't hit Let's Encrypt's limits.", s.acmeStaging);
  const admin = h("input", { type: "text", "data-field": "adminHostname", value: s.adminHostname, placeholder: "ryprox.example.com", class: "mono", spellcheck: "false", autocapitalize: "off" });
  const signin = h("input", { type: "text", "data-field": "authHostname", value: s.authHostname || "", placeholder: "login.example.com", class: "mono", spellcheck: "false", autocapitalize: "off" });
  const acmeBits = h("div", { hidden: s.tlsMode !== "acme" },
    field("Email for Let's Encrypt", email, "Used only for certificate expiry warnings."),
    staging,
    field("Sign-in domain", signin, "Where people sign in to open private sites, e.g. login.example.com. Needs its own DNS record."),
    field("Dashboard domain (optional)", admin, "Open this dashboard at its own domain. Leave empty to only use it from this server. If no sign-in domain is set, people sign in here."));
  const sync = () => { acmeBits.hidden = !modeAuto.checked; };
  modeAuto.addEventListener("change", sync); modeOff.addEventListener("change", sync);
  const saveHttps = h("button", { class: "btn primary", type: "submit" }, "Save HTTPS settings");
  httpsForm.append(
    h("fieldset", { class: "bare" },
      h("legend", { class: "sr" }, "HTTPS mode"),
      h("label", { class: "switch" }, modeAuto, h("span", {}, h("b", {}, "Automatic HTTPS"), h("small", {}, "Free certificates from Let's Encrypt. Needs ports 80 and 443 open to the internet."))),
      h("label", { class: "switch" }, modeOff, h("span", {}, h("b", {}, "HTTP only"), h("small", {}, "For testing, or when another proxy in front of RyProx handles HTTPS.")))),
    acmeBits, h("div", { class: "actions" }, saveHttps));
  httpsForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(httpsForm);
    busy(saveHttps, true, "Saving…");
    try {
      await api("PUT", "/api/settings", {
        tlsMode: modeAuto.checked ? "acme" : "off", acmeEmail: email.value,
        acmeStaging: staging.querySelector("input").checked, adminHostname: admin.value, authHostname: signin.value,
      });
      toast(modeAuto.checked ? "Saved. Certificates are being requested." : "Saved.");
    } catch (e) { showError(httpsForm, e); }
    finally { busy(saveHttps, false); }
  });

  // Password
  const pwForm = h("form", { novalidate: true });
  const cur = h("input", { type: "password", autocomplete: "current-password", "data-field": "current" });
  const nw = h("input", { type: "password", autocomplete: "new-password", "data-field": "new" });
  const pwBtn = h("button", { class: "btn", type: "submit" }, "Change password");
  pwForm.append(field("Current password", cur), field("New password", nw, "At least 12 characters. Other devices will be signed out."), h("div", { class: "actions" }, pwBtn));
  pwForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(pwForm);
    busy(pwBtn, true, "Saving…");
    try {
      await api("POST", "/api/account/password", { current: cur.value, new: nw.value });
      cur.value = nw.value = "";
      toast("Password changed. Other devices were signed out.");
      loadSessions();
    } catch (e) { showError(pwForm, e); }
    finally { busy(pwBtn, false); }
  });

  // Recovery codes
  const rcForm = h("form", { novalidate: true });
  const rcPw = h("input", { type: "password", autocomplete: "current-password", "data-field": "password" });
  const rcBtn = h("button", { class: "btn", type: "submit" }, "Make new recovery codes");
  const rcOut = h("div", {});
  rcForm.append(field("Confirm your password", rcPw, "Your old recovery codes will stop working."), h("div", { class: "actions" }, rcBtn), rcOut);
  rcForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(rcForm);
    busy(rcBtn, true);
    try {
      const r = await api("POST", "/api/account/recovery-codes", { password: rcPw.value });
      rcPw.value = "";
      const text = "RyProx recovery codes\n\n" + r.recoveryCodes.join("\n") + "\n";
      rcOut.replaceChildren(
        h("div", { class: "codes mt" }, r.recoveryCodes.map((c) => h("span", {}, c))),
        h("div", { class: "row" },
          h("button", { class: "btn small", type: "button", onclick: () => download("ryprox-recovery-codes.txt", text) }, "Download"),
          h("button", { class: "btn small", type: "button", onclick: () => copy(r.recoveryCodes.join("\n")) }, "Copy")));
    } catch (e) { showError(rcForm, e); }
    finally { busy(rcBtn, false); }
  });

  // Sessions
  const sessBox = h("div", {});
  const loadSessions = async () => {
    let list;
    try { list = await api("GET", "/api/account/sessions"); } catch { return; }
    sessBox.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", {}, h("tr", {}, ["Device", "Address", "Last active", ""].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", {}, list.map((x) => h("tr", {},
        h("td", {}, describeUA(x.userAgent), x.current ? h("div", { class: "muted" }, "This device") : null),
        h("td", { class: "mono" }, x.ip),
        h("td", {}, ago(x.lastSeen)),
        h("td", {}, x.current ? null : h("button", { class: "btn small", type: "button", onclick: async () => {
          try { await api("DELETE", `/api/account/sessions/${x.id}`); toast("Signed out that device."); loadSessions(); }
          catch (e) { toast(e.message, "error"); }
        } }, "Sign out"))))))),
      list.length > 1 ? h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: async () => {
        try { await api("POST", "/api/account/sessions/revoke-others"); toast("Other devices signed out."); loadSessions(); }
        catch (e) { toast(e.message, "error"); }
      } }, "Sign out all other devices")) : null);
  };

  const csBox = crowdsecEditor();
  const nodesBox = nodesEditor();
  const rdBox = remoteEditor();
  const pkBox = passkeysBox("/api/account/passkeys");
  const tokBox = tokensBox("/api/account/tokens", true);
  const ssoBox = ssoEditor();

  if (account) {
    shell("account",
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "My account"), h("p", { class: "lede" }, `How ${state.user.username} signs in to this dashboard.`))),
      h("section", { class: "section" }, h("header", {}, h("h2", {}, "Password")), pwForm),
      h("section", { class: "section" }, h("header", {}, h("h2", {}, "Recovery codes"), h("p", {}, "Use one to sign in if you lose your authenticator app.")), rcForm),
      h("section", { class: "section" }, h("header", {}, h("h2", {}, "Passkeys"),
        h("p", {}, "Sign in with your fingerprint, face or device PIN instead of a password and code. A passkey only works on the address it was added on.")), pkBox),
      h("section", { class: "section" }, h("header", {}, h("h2", {}, "Access tokens"),
        h("p", {}, "For scripts and apps. A sites token opens your private sites without a browser (send it as Authorization: Bearer <token>). An admin token uses this dashboard's API.")), tokBox),
      h("section", { class: "section" }, h("header", {}, h("h2", {}, "Signed-in devices")), sessBox));
    loadSessions();
    return;
  }
  shell("settings",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Settings"), h("p", { class: "lede" }, "How this RyProx server works. Your own password and passkeys are under My account."))),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "HTTPS")), httpsForm),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Servers"),
      h("p", {}, "Run RyProx on more than one server. Followers copy this server's configuration and certificates and keep serving if it goes down.")), nodesBox),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Terminals and remote desktops"),
      h("p", {}, "SSH works out of the box. Windows (RDP) and Mac/VNC desktops go through guacd, Apache Guacamole's connection service, which runs next to RyProx.")), rdBox),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "CrowdSec"),
      h("p", {}, "Block addresses that CrowdSec has banned, on every site and the sign-in page.")), csBox),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Behind Cloudflare or another proxy"),
      h("p", {}, "If visitors reach RyProx through a proxy, RyProx sees the proxy's address instead of theirs, and address rules, country rules, limits and bans stop working. List the proxy here and RyProx takes the visitor's address from it.")), proxiesEditor()),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Alerts"),
      h("p", {}, "Get told when something needs attention, by email or in a chat app.")), alertsEditor()),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Updates")), updatesEditor()),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Email"),
      h("p", {}, "Lets you email invite and reset links from the People page. RyProx sends nothing else.")), mailEditor()),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Country database"),
      h("p", {}, "Needed for country rules on routes. Each server downloads its own copy and refreshes it weekly.")), geoEditor()),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Backup"),
      h("p", {}, "One encrypted file with the database, the secret key and the certificates.")), backupBox()),
    h("section", { class: "section" }, h("header", {}, h("h2", {}, "Single sign-on"),
      h("p", {}, "Let people sign in to private sites with Google, Microsoft, Authentik or another OpenID Connect provider. Only people whose email you've set on the People page can sign in this way.")), ssoBox),
    h("p", { class: "muted" }, `RyProx ${state.version}`));
}

// ---------- passkeys & tokens (also used on the sign-in page) ----------
function passkeysBox(base) {
  const box = h("div", {});
  const load = async () => {
    let r;
    try { r = await api("GET", base); } catch { return; }
    const pw = h("input", { type: "password", autocomplete: "current-password", "data-field": "password" });
    const name = h("input", { type: "text", "data-field": "name", placeholder: "My laptop", maxlength: 60 });
    const add = h("button", { class: "btn", type: "submit" }, "Add a passkey");
    const form = h("form", { novalidate: true, class: "mt" },
      h("div", { class: "two" }, field("Name", name), field("Confirm your password", pw)),
      h("div", { class: "actions" }, add));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      if (!window.RyPasskey?.supported()) return showError(form, { message: "This browser doesn't support passkeys." });
      busy(add, true, "Waiting for your device…");
      try {
        const opts = await api("POST", base + "/begin", { password: pw.value });
        const cred = await window.RyPasskey.create(opts);
        await api("POST", `${base}/finish?name=${encodeURIComponent(name.value || "Passkey")}`, cred);
        toast("Passkey added.");
        load();
      } catch (e) {
        busy(add, false);
        showError(form, e instanceof ApiError ? e : { message: window.RyPasskey.message(e) });
      }
    });
    box.replaceChildren(
      r.passkeys.length ? h("ul", { class: "plain-list" }, r.passkeys.map((k) => h("li", {},
        h("span", {}, h("b", {}, k.name), h("span", { class: "muted" }, " · added ", ago(k.createdAt), k.lastUsedAt && !k.lastUsedAt.startsWith("0001") ? ", last used " + ago(k.lastUsedAt) : "")),
        h("button", { class: "btn small", type: "button", onclick: async () => {
          if (!(await confirmDialog("Remove this passkey?", `${k.name} won't be able to sign in any more.`, "Remove"))) return;
          try { await api("DELETE", `${base}/${k.id}`); toast("Passkey removed."); load(); } catch (e) { toast(e.message, "error"); }
        } }, "Remove")))) : h("p", { class: "muted" }, "No passkeys yet."),
      form);
  };
  load();
  return box;
}

function tokensBox(base, allowAdmin) {
  const box = h("div", {});
  const out = h("div", {});
  const load = async () => {
    let r;
    try { r = await api("GET", base); } catch { return; }
    const name = h("input", { type: "text", "data-field": "name", placeholder: "Backup script", maxlength: 60 });
    const scope = h("select", { "data-field": "scope" }, h("option", { value: "sites" }, "Open my private sites"),
      allowAdmin ? h("option", { value: "admin" }, "Manage RyProx (admin API)") : null);
    const exp = h("select", { "data-field": "expiresDays" }, h("option", { value: "30" }, "30 days"), h("option", { value: "90" }, "90 days"),
      h("option", { value: "365" }, "1 year"), h("option", { value: "0" }, "Never"));
    const add = h("button", { class: "btn", type: "submit" }, "Create token");
    const form = h("form", { novalidate: true, class: "mt" }, h("div", { class: "three" }, field("Name", name), field("Can", scope), field("Expires after", exp)),
      h("div", { class: "actions" }, add));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(add, true);
      try {
        const t = await api("POST", base, { name: name.value, scope: scope.value, expiresDays: Number(exp.value) });
        out.replaceChildren(h("div", { class: "banner" }, h("p", {}, h("b", {}, "Copy this token now. "), "It won't be shown again."),
          h("div", { class: "secret mono" }, t.token),
          h("div", { class: "row" }, h("button", { class: "btn small", type: "button", onclick: () => copy(t.token) }, "Copy"))));
        load();
      } catch (e) { busy(add, false); showError(form, e); }
    });
    const scopeName = { sites: "Opens private sites", admin: "Admin API" };
    box.replaceChildren(out,
      r.tokens.length ? h("ul", { class: "plain-list" }, r.tokens.map((t) => h("li", {},
        h("span", {}, h("b", {}, t.name), h("span", { class: "muted" }, ` · ${scopeName[t.scope] || t.scope}`,
          t.expiresAt && !t.expiresAt.startsWith("0001") ? ` · expires ${new Date(t.expiresAt).toLocaleDateString()}` : " · never expires",
          t.lastUsedAt && !t.lastUsedAt.startsWith("0001") ? ` · used ${ago(t.lastUsedAt)}` : " · never used")),
        h("button", { class: "btn small", type: "button", onclick: async () => {
          if (!(await confirmDialog("Delete this token?", `Anything using "${t.name}" will stop working.`, "Delete"))) return;
          try { await api("DELETE", `${base}/${t.id}`); toast("Token deleted."); out.replaceChildren(); load(); } catch (e) { toast(e.message, "error"); }
        } }, "Delete")))) : h("p", { class: "muted" }, "No tokens yet."),
      form);
  };
  load();
  return box;
}

function nodesEditor() {
  const box = h("div", {});
  const out = h("div", {});
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/nodes"); } catch { return; }
    if (r.follower) {
      box.replaceChildren(h("p", {}, "This server is a follower of ", h("span", { class: "mono" }, r.follower.primary), ". ",
        r.follower.lastSync && !r.follower.lastSync.startsWith("0001") ? `Last copied ${ago(r.follower.lastSync)}.` : ""),
        h("p", { class: "muted" }, "To make it the primary, restart it without RYPROX_FOLLOW."));
      return;
    }
    const name = h("input", { type: "text", "data-field": "name", placeholder: "backup", maxlength: 60 });
    const add = h("button", { class: "btn", type: "submit" }, "Add server");
    const form = h("form", { novalidate: true, class: "mt" }, field("Name", name), h("div", { class: "actions" }, add));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(add, true);
      try {
        const n = await api("POST", "/api/nodes", { name: name.value });
        const primary = n.primary || "https://<your sign-in domain>";
        const cmd = `curl -fsSL https://raw.githubusercontent.com/RylanQ/ryprox/main/install.sh | sudo bash -s -- --follow ${primary} --follow-token ${n.token}`;
        out.replaceChildren(h("div", { class: "banner" },
          h("p", {}, h("b", {}, "Copy this now. "), "The token won't be shown again. It gives the new server a full copy of this one, so keep it safe."),
          h("p", {}, "On the new server, run:"), h("pre", { class: "secret" }, cmd),
          h("div", { class: "row" }, h("button", { class: "btn small", type: "button", onclick: () => copy(cmd) }, "Copy")),
          h("p", { class: "muted mt" }, "Then point your DNS at both servers (with health checks), or use a floating IP. For site connectors, list every server in RYPROX_SERVER.")));
        name.value = "";
        load();
      } catch (e) { showError(form, e); }
      finally { busy(add, false); }
    });
    box.replaceChildren(out,
      r.nodes.length ? h("ul", { class: "plain-list" }, r.nodes.map((n) => h("li", {},
        h("span", {}, h("b", {}, n.name), h("span", { class: "muted" },
          n.lastSeenAt && !n.lastSeenAt.startsWith("0001") ? ` · last copied ${ago(n.lastSeenAt)} from ${n.lastIp}` : " · not connected yet")),
        h("button", { class: "btn small", type: "button", onclick: async () => {
          if (!(await confirmDialog(`Remove ${n.name}?`, "It stops receiving changes. It keeps serving its last copy until you turn it off.", "Remove"))) return;
          try { await api("DELETE", `/api/nodes/${n.id}`); load(); } catch (e) { toast(e.message, "error"); }
        } }, "Remove")))) : h("p", { class: "muted" }, "Only this server so far."),
      form);
  };
  load();
  return box;
}

function remoteEditor() {
  const box = h("div", {});
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/console"); } catch { return; }
    const addr = h("input", { type: "text", "data-field": "guacd", value: r.guacd, class: "mono", spellcheck: "false" });
    const save = h("button", { class: "btn", type: "submit" }, "Save and test");
    const form = h("form", { novalidate: true },
      field("guacd address", addr, "127.0.0.1:4822 when installed on this server, guacd:4822 with the Docker install."),
      h("p", { class: r.guacdOk ? "muted" : "warn-inline" }, r.guacdOk ? "guacd is running." : `guacd isn't reachable${r.guacdError ? ": " + r.guacdError : ""}. Remote desktops won't work until it is.`),
      h("div", { class: "actions" }, save),
      h("h3", { class: "mt-l" }, "RyProx's SSH key"),
      h("p", { class: "muted" }, "Terminal routes can sign in with this key. Add it to ~/.ssh/authorized_keys on each server."),
      h("div", { class: "secret" }, r.publicKey),
      h("div", { class: "row mt" }, h("button", { class: "btn small", type: "button", onclick: () => copy(r.publicKey) }, "Copy")));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(save, true, "Testing…");
      try { await api("PUT", "/api/console", { guacd: addr.value.trim() }); load(); }
      catch (e) { busy(save, false); showError(form, e); }
    });
    box.replaceChildren(form);
  };
  load();
  return box;
}

function crowdsecEditor() {
  const box = h("div", {});
  let timer = null;
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/crowdsec"); } catch { return; }
    const on = toggle("Use CrowdSec", "RyProx asks your CrowdSec Local API for bans every 10 seconds and keeps a copy, so lookups are instant.", r.enabled);
    const url = h("input", { type: "text", "data-field": "url", value: r.url || "http://127.0.0.1:8080", class: "mono", spellcheck: "false" });
    const key = h("input", { type: "password", "data-field": "apiKey", autocomplete: "off", placeholder: r.hasKey ? "Saved (leave empty to keep)" : "" });
    const fields = h("div", { hidden: !r.enabled },
      field("Local API address", url, "Where CrowdSec's Local API listens."),
      field("Bouncer API key", key, h("span", {}, "Create one on the CrowdSec server with ", h("code", {}, "cscli bouncers add ryprox"), ".")));
    on.querySelector("input").addEventListener("change", (e) => { fields.hidden = !e.target.checked; });
    const st = r.status || {};
    const status = r.enabled ? h("p", { class: st.connected ? "muted" : "warn-inline" },
      st.connected ? `Connected. ${st.decisions} active ban${st.decisions === 1 ? "" : "s"}, ${st.blocked} request${st.blocked === 1 ? "" : "s"} blocked since start. Last sync ${ago(st.lastSync)}.`
        : `Not connected${st.lastError ? ": " + st.lastError : " yet"}.`) : null;
    const save = h("button", { class: "btn primary", type: "submit" }, "Save");
    const form = h("form", { novalidate: true }, on, fields, status, h("div", { class: "actions" }, save));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(save, true, "Saving…");
      try {
        await api("PUT", "/api/crowdsec", { enabled: on.querySelector("input").checked, url: url.value.trim(), apiKey: key.value.trim() });
        toast("CrowdSec settings saved.");
        clearTimeout(timer);
        timer = setTimeout(load, 1500);
        load();
      } catch (e) { busy(save, false); showError(form, e); }
    });
    box.replaceChildren(form);
  };
  load();
  return box;
}

// ---------- sites (tunnels) ----------
function connectorHelp(server, token) {
  const docker = `docker run -d --name ryprox-connect --restart unless-stopped --network host \\\n  -e RYPROX_SERVER=${server} -e RYPROX_TOKEN=${token} \\\n  ghcr.io/rylanq/ryprox connect`;
  const bin = `RYPROX_SERVER=${server} RYPROX_TOKEN=${token} ryprox connect`;
  return h("div", { class: "banner" },
    h("p", {}, h("b", {}, "Copy this now. "), "The token won't be shown again. Run the connector on any computer in that network, then use this site on your routes."),
    h("h3", {}, "With Docker"), h("pre", { class: "secret" }, docker),
    h("div", { class: "row" }, h("button", { class: "btn small", type: "button", onclick: () => copy(docker.replace(/\\\n\s*/g, "")) }, "Copy")),
    h("h3", { class: "mt" }, "With the ryprox program"), h("pre", { class: "secret" }, bin),
    h("div", { class: "row" }, h("button", { class: "btn small", type: "button", onclick: () => copy(bin) }, "Copy")),
    h("p", { class: "muted mt" }, "Run it on two machines for redundancy: RyProx uses whichever is online. Add RYPROX_ALLOW=192.168.1.0/24 to limit what RyProx can reach there."));
}

async function sitesPage() {
  const list = h("div", { "aria-busy": "true" });
  const out = h("div", {});
  const name = h("input", { type: "text", "data-field": "name", placeholder: "Home", maxlength: 60 });
  const add = h("button", { class: "btn primary", type: "submit" }, "Add site");
  const form = h("form", { novalidate: true, class: "section" },
    h("header", {}, h("h2", {}, "Add a site")),
    h("div", { class: "two" }, field("Name", name, "The network, e.g. Home or Office."), h("div", { class: "actions end" }, add)));
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/sites"); } catch { return; }
    list.removeAttribute("aria-busy");
    if (!r.server) out.replaceChildren(h("div", { class: "warn-inline" }, "Set a sign-in domain in Settings first: connectors connect there."));
    list.replaceChildren(r.sites.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", {}, h("tr", {}, ["Site", "Connectors", "Last connected", ""].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", {}, r.sites.map((x) => h("tr", {},
        h("td", {}, h("b", {}, x.name)),
        h("td", {}, x.online ? h("span", {}, h("span", { class: "dot up" }), ` ${x.agents.length} online`, h("div", { class: "muted mono" }, x.agents.map((a) => a.remote).join(", ")))
          : h("span", {}, h("span", { class: "dot down" }), " Offline")),
        h("td", {}, x.lastSeenAt && !x.lastSeenAt.startsWith("0001") ? ago(x.lastSeenAt) : "Never"),
        h("td", {}, h("div", { class: "row" },
          h("button", { class: "btn small", type: "button", onclick: async () => {
            if (!(await confirmDialog("Make a new token?", `Connectors for ${x.name} are disconnected until they use the new token.`, "New token"))) return;
            try { const t = await api("POST", `/api/sites/${x.id}/token`, {}); out.replaceChildren(connectorHelp(t.server, t.token)); load(); } catch (e) { toast(e.message, "error"); }
          } }, "New token"),
          h("button", { class: "btn small danger", type: "button", onclick: async () => {
            if (!(await confirmDialog(`Delete ${x.name}?`, "Its connectors are disconnected.", "Delete"))) return;
            try { await api("DELETE", `/api/sites/${x.id}`); toast("Site deleted."); load(); } catch (e) { toast(e.message, "error"); }
          } }, "Delete")))))))) : h("div", { class: "empty" }, h("h2", {}, "No sites yet"),
        h("p", {}, "Add a site for each network RyProx can't reach directly, such as a home behind CGNAT. A small connector there dials out to RyProx, so nothing needs to be opened on that network's router.")));
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    busy(add, true);
    try {
      const r = await api("POST", "/api/sites", { name: name.value });
      name.value = "";
      out.replaceChildren(connectorHelp(r.server || "https://<your sign-in domain>", r.token));
      load();
    } catch (e) { showError(form, e); }
    finally { busy(add, false); }
  });
  shell("sites",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Sites"),
      h("p", { class: "lede" }, "Networks RyProx reaches through a connector, for services that aren't directly reachable."))),
    out, form, list);
  await load();
  pollTimer = setInterval(load, 10000);
}

// ---------- import ----------
async function importPage() {
  const file = h("input", { type: "file", accept: ".sqlite,.db,application/octet-stream", "aria-label": "Nginx Proxy Manager database" });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Read file");
  const out = h("div", {});
  const form = h("form", { novalidate: true },
    h("p", {}, "Upload ", h("code", {}, "database.sqlite"), " from Nginx Proxy Manager's ", h("code", {}, "data"), " folder. Nothing changes until you choose what to import."),
    field("Database file", file), h("div", { class: "actions" }, btn));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    if (!file.files[0]) return showError(form, { message: "Choose a file first." });
    busy(btn, true, "Reading…");
    let data;
    try {
      const res = await fetch("/api/import/npm", { method: "POST", headers: { "X-RyProx": "1", "Content-Type": "application/octet-stream" }, body: file.files[0], credentials: "same-origin" });
      data = await res.json();
      if (!res.ok) throw new ApiError(res.status, data);
    } catch (e) { busy(btn, false); return showError(form, e instanceof ApiError ? e : { message: "Couldn't upload the file." }); }
    busy(btn, false);
    if (!data.items.length) { out.replaceChildren(h("p", { class: "muted" }, "No hosts found in that file.")); return; }
    const rows = data.items.map((it) => {
      const r = it.route;
      const cb = h("input", { type: "checkbox", checked: !it.problem, disabled: !!it.problem });
      const where = r.config.kind === "redirect" ? `→ ${r.config.redirect.to}` : r.config.targets.map((t) => t.url).join(", ") +
        (r.config.paths?.length ? ` (+${r.config.paths.length} path rule${r.config.paths.length > 1 ? "s" : ""})` : "");
      const tr = h("tr", {},
        h("td", {}, cb), h("td", { class: "mono" }, r.hostname),
        h("td", { class: "mono wrap-any" }, where),
        h("td", {}, r.config.access.mode === "public" ? "Public" : "Private (you)"),
        h("td", {}, it.problem ? h("span", { class: "err" }, capitalise(it.problem)) : (it.notes || []).map((n) => h("div", { class: "muted" }, capitalise(n)))));
      tr.item = it; tr.cb = cb;
      return tr;
    });
    const go2 = h("button", { class: "btn primary", type: "button" }, "Import selected");
    go2.addEventListener("click", async () => {
      busy(go2, true, "Importing…");
      let ok = 0;
      for (const tr of rows) {
        if (!tr.cb.checked) continue;
        const r = tr.item.route;
        try {
          await api("POST", "/api/routes", { hostname: r.hostname, enabled: r.enabled, config: r.config });
          ok++; tr.cb.checked = false; tr.cb.disabled = true;
          tr.lastChild.replaceChildren(h("span", {}, "Imported"));
        } catch (e) { tr.lastChild.replaceChildren(h("span", { class: "err" }, capitalise(e.message))); }
      }
      busy(go2, false);
      toast(`${ok} route${ok === 1 ? "" : "s"} imported.`);
    });
    out.replaceChildren(
      h("h2", { class: "mt-l" }, "Found"),
      h("p", { class: "muted" }, "Imported sites are private to you at first. Review each one afterwards to choose who can open it."),
      h("div", { class: "table-wrap" }, h("table", { class: "table" },
        h("thead", {}, h("tr", {}, ["", "Domain", "Goes to", "Access", "Notes"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, rows))),
      h("div", { class: "actions" }, go2, h("a", { class: "btn", href: "#/" }, "Done")));
  });
  shell("routes",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Import from Nginx Proxy Manager"),
      h("p", { class: "lede" }, "Bring your proxy hosts and redirects across."))),
    h("section", { class: "section" }, form), out);
}

function ssoEditor() {
  const box = h("div", {});
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/sso"); } catch { return; }
    const list = h("div", {});
    const presets = {
      google: { id: "google", name: "Google", issuer: "https://accounts.google.com" },
      microsoft: { id: "microsoft", name: "Microsoft", issuer: "https://login.microsoftonline.com/<tenant-id>/v2.0" },
      authentik: { id: "authentik", name: "Authentik", issuer: "https://authentik.example.com/application/o/ryprox" },
    };
    const addRow = (p) => {
      const i = list.children.length;
      const f = (k, label, input, hint) => { input.dataset.field = `providers.${i}.${k}`; return field(label, input, hint); };
      const id = h("input", { type: "text", value: p.id || "", class: "mono", spellcheck: "false" });
      const name = h("input", { type: "text", value: p.name || "" });
      const issuer = h("input", { type: "text", value: p.issuer || "", class: "mono", spellcheck: "false", placeholder: "https://accounts.google.com" });
      const cid = h("input", { type: "text", value: p.clientId || "", class: "mono", spellcheck: "false" });
      const secret = h("input", { type: "password", autocomplete: "off", placeholder: p.hasSecret ? "Saved (leave empty to keep)" : "" });
      const trust = toggle("Trust email addresses from this provider", "Only for a provider you control, like your company's Microsoft tenant. Otherwise RyProx needs the provider to confirm the address is verified.", !!p.trustEmail);
      const rm = h("button", { class: "btn small", type: "button" }, "Remove");
      const row = h("div", { class: "sso-row" },
        h("div", { class: "two" }, f("name", "Button label", name), f("id", "ID", id, "Short, lowercase, used in links")),
        f("issuer", "Issuer address", issuer), h("div", { class: "two" }, f("clientId", "Client ID", cid), f("clientSecret", "Client secret", secret)),
        trust, h("div", { class: "actions" }, rm));
      row.read = () => ({ id: id.value, name: name.value, issuer: issuer.value, clientId: cid.value, clientSecret: secret.value, trustEmail: trust.querySelector("input").checked });
      rm.addEventListener("click", () => row.remove());
      list.append(row);
    };
    r.providers.forEach(addRow);
    const save = h("button", { class: "btn primary", type: "submit" }, "Save sign-on providers");
    const form = h("form", { novalidate: true }, list,
      h("div", { class: "row" }, Object.entries(presets).map(([k, p]) => h("button", { class: "btn small", type: "button", onclick: () => addRow(p) }, "Add " + p.name)),
        h("button", { class: "btn small", type: "button", onclick: () => addRow({}) }, "Add other")),
      r.callbackUrl ? h("p", { class: "muted mt" }, "In the provider, set the redirect URI to ", h("code", {}, r.callbackUrl), ".")
        : h("p", { class: "warn-inline" }, "Set a sign-in domain above first; providers send people back there."),
      h("div", { class: "actions" }, save));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(save, true, "Saving…");
      try {
        await api("PUT", "/api/sso", { providers: [...list.children].map((row) => row.read()) });
        toast("Sign-on providers saved.");
        load();
      } catch (e) { busy(save, false); showError(form, e); }
    });
    box.replaceChildren(form);
  };
  load();
  return box;
}

function describeUA(ua) {
  if (!ua) return "Unknown device";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Android/.test(ua) ? "Android" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

// ---------- people ----------
// Set by the People page: whether links can be emailed.
let mailSetup = null;
// emailLinkRow offers to email a freshly created invite or reset link.
function emailLinkRow(link, reset, to) {
  if (!link || !mailSetup?.config?.host || !mailSetup.canLink) return null;
  const input = h("input", { type: "email", value: to, placeholder: "name@example.com", "aria-label": "Email address", autocomplete: "off" });
  const btn = h("button", { class: "btn", type: "button" }, "Email it");
  btn.addEventListener("click", async () => {
    busy(btn, true, "Sending…");
    try {
      await api("POST", "/api/mail/link", { to: input.value.trim(), url: link, reset });
      toast(`Sent to ${input.value.trim()}.`);
      busy(btn, false, "Send again");
    } catch (e) { busy(btn, false); toast(capitalise(e.message), "error"); }
  });
  return h("div", { class: "row mt" }, input, btn);
}

async function peoplePage() {
  const body = h("div", { "aria-busy": "true" });
  shell("people",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "People"),
      h("p", { class: "lede" }, "Everyone who can sign in. Members can only open the private sites you give them; admins can also manage RyProx."))),
    body);

  const load = async () => {
    let data, routes;
    try { [data, routes, mailSetup] = await Promise.all([api("GET", "/api/people"), api("GET", "/api/routes"), api("GET", "/api/mail")]); } catch { return; }
    body.removeAttribute("aria-busy");
    const privateRoutes = routes.routes.filter((r) => !r.config.access || r.config.access.mode !== "public");

    // Invite form
    const name = h("input", { type: "text", "data-field": "username", autocomplete: "off", spellcheck: "false", autocapitalize: "off" });
    const role = h("select", { "data-field": "role" }, h("option", { value: "member" }, "Member"), h("option", { value: "admin" }, "Admin"));
    const sites = h("div", { class: "people-pick inset", "data-field": "routes", tabindex: "-1" },
      privateRoutes.length ? privateRoutes.map((r) => h("label", { class: "pick" },
        h("input", { type: "checkbox", value: String(r.id) }), h("span", { class: "mono" }, r.hostname)))
        : h("p", { class: "muted" }, "No private sites yet. You can give access later from each route."));
    const sendBtn = h("button", { class: "btn primary", type: "submit" }, "Create invite link");
    const result = h("div", {});
    const form = h("form", { novalidate: true },
      h("div", { class: "two" }, field("Username", name, "Letters, numbers, dots, dashes and underscores."),
        field("Role", role, "Admins can also manage RyProx.")),
      h("div", { class: "field" }, h("span", {}, "Sites they can open"), sites),
      h("div", { class: "actions" }, sendBtn), result);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(sendBtn, true, "Creating…");
      try {
        const r = await api("POST", "/api/invites", {
          username: name.value, role: role.value,
          routes: [...sites.querySelectorAll("input:checked")].map((i) => Number(i.value)),
        });
        const link = r.url || (location.origin + r.path);
        result.replaceChildren(h("div", { class: "invite-link" },
          h("p", {}, h("b", {}, `Send this link to ${r.invite.username}.`), " It works once and expires in 7 days. It won't be shown again."),
          h("div", { class: "row" }, h("input", { type: "text", readonly: true, value: link, class: "mono", "aria-label": "Invite link", onfocus: (e) => e.target.select() }),
            h("button", { class: "btn", type: "button", onclick: () => copy(link) }, "Copy")),
          emailLinkRow(link, false, ""),
          r.https ? null : h("p", { class: "warn-inline flush0" },
            "This link only works from this computer, because there's no sign-in domain yet. Turn on automatic HTTPS and set a sign-in domain in Settings, then create a new invite.")));
        name.value = "";
        sites.querySelectorAll("input").forEach((i) => { i.checked = false; });
        loadLists();
      } catch (e) { showError(form, e); }
      finally { busy(sendBtn, false); }
    });

    const lists = h("div", {});
    const loadLists = async () => {
      let d;
      try { d = await api("GET", "/api/people"); } catch { return; }
      lists.replaceChildren(
        h("div", { class: "table-wrap" }, h("table", { class: "table" },
          h("thead", {}, h("tr", {}, ["Person", "Role", "Private sites", "Last signed in", ""].map((x) => h("th", { scope: "col" }, x)))),
          h("tbody", {}, d.people.map((p) => personRow(p, d.me, loadLists))))),
        d.invites.length ? h("section", { class: "section mt" },
          h("header", {}, h("h2", {}, "Links not used yet")),
          h("div", { class: "table-wrap" }, h("table", { class: "table" },
            h("thead", {}, h("tr", {}, ["Username", "For", "Created by", "Expires", ""].map((x) => h("th", { scope: "col" }, x)))),
            h("tbody", {}, d.invites.map((i) => h("tr", {},
              h("td", {}, i.username), h("td", {}, i.reset ? "Reset link" : i.role === "admin" ? "Admin" : "Member"), h("td", {}, i.createdBy),
              h("td", {}, fmtTime(i.expiresAt)),
              h("td", {}, h("button", { class: "btn small", type: "button", onclick: async () => {
                try { await api("DELETE", `/api/invites/${i.id}`); toast("Link cancelled."); loadLists(); }
                catch (e) { toast(e.message, "error"); }
              } }, "Cancel link")))))))) : null);
    };

    body.replaceChildren(
      h("section", { class: "section" }, h("header", {}, h("h2", {}, "Invite someone"),
        h("p", {}, "They choose their own password and set up an authenticator app. You never see either.")), form),
      lists);
    loadLists();
  };
  await load();
}

function personRow(p, me, reload) {
  const self = p.id === me;
  const role = h("select", { "aria-label": `Role for ${p.username}`, disabled: self },
    h("option", { value: "member" }, "Member"), h("option", { value: "admin" }, "Admin"));
  role.value = p.role;
  const save = async (changes, msg) => {
    try {
      await api("PUT", `/api/people/${p.id}`, { role: p.role, disabled: p.disabled, ...changes });
      toast(msg);
    } catch (e) { toast(e.message, "error"); }
    reload();
  };
  role.addEventListener("change", () => save({ role: role.value }, `${p.username} is now ${role.value === "admin" ? "an admin" : "a member"}.`));
  return h("tr", { class: p.disabled ? "row-off" : "" },
    h("td", {}, h("b", {}, p.username), self ? h("div", { class: "muted" }, "You") : null, p.disabled ? h("div", { class: "err" }, "Disabled") : null,
      h("div", {}, h("button", { class: "linkish small", type: "button", title: "Used to match their single sign-on account", onclick: () => editEmail(p, reload) },
        p.email || "Add email for sign-on"))),
    h("td", {}, role),
    h("td", {}, p.sites.length ? h("div", { class: "mono small-list" }, p.sites.map((x) => h("div", {}, x))) : h("span", { class: "muted" }, "None")),
    h("td", {}, ago(p.lastLoginAt)),
    h("td", {}, self ? null : h("div", { class: "row" },
      h("button", { class: "btn small", type: "button", title: "For a forgotten password or lost authenticator", onclick: async () => {
        if (!(await confirmDialog(`Reset ${p.username}'s sign-in?`,
          "You get a one-time link, valid for 24 hours, where they choose a new password and set up their authenticator again. When they use it they're signed out everywhere and their passkeys are removed. Until then their current sign-in keeps working.", "Create reset link"))) return;
        try {
          const r = await api("POST", `/api/people/${p.id}/reset`, {});
          await linkDialog(`Send this link to ${p.username}`, r.url || (location.origin + r.path),
            r.https ? "It works once and expires in 24 hours. It won't be shown again. Send it somewhere only they can read." :
              "This link only works from this computer, because there's no sign-in domain yet.", emailLinkRow(r.url, true, p.email || ""));
        } catch (e) { toast(e.message, "error"); }
        reload();
      } }, "Reset sign-in"),
      h("button", { class: "btn small", type: "button", onclick: () =>
        save({ disabled: !p.disabled }, p.disabled ? `${p.username} can sign in again.` : `${p.username} is disabled and signed out everywhere.`) },
        p.disabled ? "Enable" : "Disable"),
      h("button", { class: "btn small danger", type: "button", onclick: async () => {
        if (!(await confirmDialog(`Remove ${p.username}?`, "They're signed out everywhere and taken off every site. This can't be undone.", "Remove"))) return;
        try { await api("DELETE", `/api/people/${p.id}`); toast(`${p.username} removed.`); }
        catch (e) { toast(e.message, "error"); }
        reload();
      } }, "Remove"))));
}

// linkDialog shows a one-time link to copy.
function linkDialog(title, link, note, extra) {
  return new Promise((resolve) => {
    const input = h("input", { type: "text", readonly: true, value: link, class: "mono", "aria-label": title, onfocus: (e) => e.target.select() });
    const dlg = h("dialog", { class: "dialog" },
      h("h2", {}, title), h("p", { class: "muted" }, note),
      h("div", { class: "row" }, input, h("button", { class: "btn", type: "button", onclick: () => copy(link) }, "Copy")),
      extra,
      h("div", { class: "actions" }, h("button", { class: "btn primary", type: "button", onclick: () => dlg.close() }, "Done")));
    dlg.addEventListener("close", () => { dlg.remove(); resolve(); });
    document.body.append(dlg);
    dlg.showModal();
    input.focus();
  });
}

async function editEmail(p, reload) {
  const input = h("input", { type: "email", value: p.email || "", "data-field": "email", placeholder: "name@example.com", autocomplete: "off" });
  const ok = h("button", { class: "btn primary", type: "submit" }, "Save");
  const form = h("form", { novalidate: true, method: "dialog" },
    h("h2", {}, `Sign-on email for ${p.username}`),
    h("p", { class: "muted" }, "When they sign in with Google, Microsoft or another provider, RyProx matches this address. Leave empty to turn single sign-on off for them."),
    field("Email", input),
    h("div", { class: "actions" }, ok, h("button", { class: "btn", type: "button", onclick: () => dlg.close() }, "Cancel")));
  const dlg = h("dialog", { class: "dialog" }, form);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    busy(ok, true);
    try {
      await api("PUT", `/api/people/${p.id}/email`, { email: input.value.trim() });
      dlg.close();
      toast("Email saved.");
      reload();
    } catch (e) { busy(ok, false); showError(form, e); }
  });
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  input.focus();
}

// ---------- activity ----------
const actionText = {
  "setup.complete": "Created the admin account", login: "Signed in", logout: "Signed out",
  "route.create": "Added route", "route.update": "Changed route", "route.delete": "Deleted route",
  "route.enable": "Turned on route", "route.disable": "Turned off route",
  "settings.update": "Changed HTTPS settings", "certificate.retry": "Requested certificate",
  "account.password": "Changed password", "account.recovery_codes": "Made new recovery codes",
  "session.revoke": "Signed out a device", "session.revoke_others": "Signed out other devices",
  "admin.reset": "Reset the admin account",
  "user.reset": "Created a reset link", "user.reset_done": "Reset their sign-in",
  "user.invite": "Invited someone", "user.invite_cancel": "Cancelled an invite", "user.joined": "Joined",
  "user.update": "Changed someone's access", "user.delete": "Removed someone", "access.denied": "Was refused access",
};
async function activityPage() {
  const body = h("div", { "aria-busy": "true" });
  shell("activity",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Activity"), h("p", { class: "lede" }, "Every change and sign-in, newest first.")),
      h("div", { class: "row" }, h("a", { class: "btn", href: "/api/activity/export?format=csv", download: "" }, "Export CSV"),
        h("a", { class: "btn", href: "/api/activity/export?format=json", download: "" }, "Export JSON"))),
    body);
  let list;
  try { list = await api("GET", "/api/activity"); } catch { return; }
  body.removeAttribute("aria-busy");
  body.replaceChildren(list.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
    h("thead", {}, h("tr", {}, ["When", "Who", "What", "Address"].map((x) => h("th", { scope: "col" }, x)))),
    h("tbody", {}, list.map((e) => h("tr", {},
      h("td", { class: "nowrap" }, fmtTime(e.at)),
      h("td", {}, e.actor),
      h("td", {}, actionText[e.action] || e.action, e.detail ? h("div", { class: "muted mono wrap-any" }, e.detail) : null),
      h("td", { class: "mono" }, e.ip || "—")))))) : h("div", { class: "empty" }, h("p", {}, "Nothing yet.")));
}

boot();


// ---------- your certificates (uploaded, or issued with a DNS challenge) ----------
function pemField(label, name, hint) {
  const area = h("textarea", { rows: 4, "data-field": name, class: "mono", spellcheck: "false", placeholder: "-----BEGIN …-----" });
  const file = h("input", { type: "file", "aria-label": `${label} file`, accept: ".pem,.crt,.cer,.key,.txt" });
  file.addEventListener("change", async () => { if (file.files[0]) area.value = await file.files[0].text(); });
  return { area, el: h("div", {}, field(label, area, hint), h("div", { class: "row file-row" }, h("span", { class: "muted" }, "or choose a file:"), file)) };
}

function ownCertsBox() {
  const list = h("div", { "aria-busy": "true" });
  const box = h("div", {}, list);
  const providers = { cloudflare: "Cloudflare", duckdns: "DuckDNS", acmedns: "acme-dns" };
  const load = async () => {
    if (!document.contains(box)) return;
    let d;
    try { d = await api("GET", "/api/owncerts"); } catch { return; }
    list.removeAttribute("aria-busy");
    if (!d.certificates.length) { list.replaceChildren(h("p", { class: "muted" }, "None yet.")); return; }
    const pill = (c) => {
      const [cls, label] = { valid: ["ok", "Valid"], expired: ["bad", "Expired"], pending: ["wait", "Getting certificate"], error: ["bad", "Failed"] }[c.state] || ["", c.state];
      return h("span", { class: "pill " + cls }, c.busy && c.state !== "pending" ? "Renewing" : label);
    };
    list.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "table" },
      h("thead", {}, h("tr", {}, ["Domains", "From", "Status", "Expires", ""].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", {}, d.certificates.map((c) => h("tr", {},
        h("td", {}, h("div", { class: "mono small-list" }, c.domains.map((x) => h("div", {}, x)))),
        h("td", {}, c.source === "dns" ? `DNS challenge · ${providers[c.provider] || c.provider}` : "Uploaded", c.issuer ? h("div", { class: "muted" }, c.issuer) : null),
        h("td", {}, pill(c), c.lastError ? h("div", { class: "err cert-err" }, c.lastError) : null),
        h("td", {}, c.notAfter ? fmtTime(c.notAfter) : "—"),
        h("td", {}, h("div", { class: "row" },
          c.source === "dns" && !c.busy ? h("button", { class: "btn small", type: "button", onclick: async () => {
            try { await api("POST", `/api/owncerts/${c.id}/renew`, {}); toast("Requested. This can take a few minutes."); } catch (e) { toast(e.message, "error"); }
            load();
          } }, c.state === "valid" ? "Renew now" : "Try again") : null,
          h("button", { class: "btn small danger", type: "button", onclick: async () => {
            if (!(await confirmDialog("Remove this certificate?", `${c.domains.join(", ")} will fall back to automatic certificates, where possible.`, "Remove"))) return;
            try { await api("DELETE", `/api/owncerts/${c.id}`); toast("Certificate removed."); } catch (e) { toast(e.message, "error"); }
            load();
          } }, "Remove")))))))));
  };

  // Get one with a DNS challenge.
  const domains = h("input", { type: "text", "data-field": "domains", placeholder: "example.com, *.example.com", spellcheck: "false", autocapitalize: "off", class: "mono" });
  const provider = h("select", { "data-field": "dns" }, Object.entries(providers).map(([v, l]) => h("option", { value: v }, l)));
  const token = h("input", { type: "password", autocomplete: "off", "aria-label": "API token" });
  const server = h("input", { type: "text", placeholder: "https://auth.acme-dns.io", spellcheck: "false", class: "mono" });
  const user = h("input", { type: "text", spellcheck: "false", autocomplete: "off" });
  const pass = h("input", { type: "password", autocomplete: "off" });
  const sub = h("input", { type: "text", spellcheck: "false", class: "mono" });
  const tokenWrap = h("div", {});
  const acmeWrap = h("div", { hidden: true },
    field("acme-dns server", server), h("div", { class: "two even" }, field("Username", user), field("Password", pass)),
    field("Subdomain", sub, "From your acme-dns registration. Point a CNAME from _acme-challenge.<your domain> at its full name first."));
  const syncProvider = () => {
    acmeWrap.hidden = provider.value !== "acmedns";
    tokenWrap.hidden = !acmeWrap.hidden;
    tokenWrap.replaceChildren(field("API token", token, provider.value === "cloudflare"
      ? "Create one in Cloudflare with the permission Zone → DNS → Edit for this domain."
      : "The token shown at the top of your DuckDNS page."));
  };
  provider.addEventListener("change", syncProvider);
  syncProvider();
  const getBtn = h("button", { class: "btn primary", type: "submit" }, "Get certificate");
  const dnsForm = h("form", { novalidate: true },
    field("Domains", domains, "Separate with commas. A wildcard covers one level: *.example.com covers app.example.com but not example.com itself."),
    field("DNS provider", provider, "RyProx proves the domain is yours by briefly adding a DNS record, then renews the certificate a month before it expires."),
    tokenWrap, acmeWrap, h("div", { class: "actions" }, getBtn));
  dnsForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(dnsForm);
    busy(getBtn, true, "Requesting…");
    try {
      await api("POST", "/api/owncerts/dns", { domains: domains.value.split(/[\s,]+/).filter(Boolean),
        dns: { provider: provider.value, token: token.value.trim(), server: server.value.trim(), username: user.value.trim(), password: pass.value, subdomain: sub.value.trim() } });
      toast("Requested. This usually takes a minute or two.");
      domains.value = ""; token.value = ""; pass.value = "";
      load();
    } catch (e) { showError(dnsForm, e); }
    busy(getBtn, false);
  });

  // Upload one.
  const cert = pemField("Certificate", "cert", "The certificate followed by any intermediate certificates (often called the full chain).");
  const key = pemField("Private key", "key", "Stored encrypted on this server and never shown again.");
  const upBtn = h("button", { class: "btn primary", type: "submit" }, "Add certificate");
  const upForm = h("form", { novalidate: true }, cert.el, key.el, h("div", { class: "actions" }, upBtn));
  upForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(upForm);
    busy(upBtn, true, "Checking…");
    try {
      const c = await api("POST", "/api/owncerts", { cert: cert.area.value.trim() + "\n", key: key.area.value.trim() + "\n" });
      toast(`Certificate for ${c.domains.join(", ")} added.`);
      cert.area.value = ""; key.area.value = "";
      upForm.querySelectorAll("input[type=file]").forEach((f) => { f.value = ""; });
      load();
    } catch (e) { showError(upForm, e); }
    busy(upBtn, false);
  });

  box.append(
    h("details", { class: "mt" }, h("summary", {}, h("b", {}, "Get a certificate with a DNS challenge"), h("span", { class: "muted" }, " (for wildcards)")), h("div", { class: "mt" }, dnsForm)),
    h("details", { class: "mt" }, h("summary", {}, h("b", {}, "Upload a certificate")), h("div", { class: "mt" }, upForm)));
  load();
  const timer = setInterval(() => { if (document.contains(box)) load(); else clearInterval(timer); }, 8000);
  return box;
}

// ---------- traffic ----------
const fmtBytes = (n) => {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${units[i]}`;
};
async function trafficPage() {
  const body = h("div", { "aria-busy": "true" });
  const filter = h("input", { type: "text", placeholder: "Filter by domain, path, address or person", "aria-label": "Filter requests", spellcheck: "false" });
  shell("traffic",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Traffic"),
      h("p", { class: "lede" }, "What this server has handled. Kept in memory only: counts cover the last 24 hours and start again when RyProx restarts."))),
    body);
  let last = null;
  const draw = () => {
    if (!last) return;
    const d = last;
    const tile = (label, t) => h("div", { class: "tile" }, h("div", { class: "muted" }, label),
      h("div", { class: "big" }, t.requests.toLocaleString()), h("div", { class: "muted" }, `${t.refused.toLocaleString()} refused · ${t.errors.toLocaleString()} errors · ${fmtBytes(t.bytes)}`));
    const q = filter.value.trim().toLowerCase();
    const recent = d.recent.filter((x) => !q || [x.host, x.path, x.ip, x.user, String(x.status), x.method].some((v) => (v || "").toLowerCase().includes(q)));
    const name = (host) => { const m = /^(tcp|udp):(\d+)$/.exec(host); return m ? `${m[1].toUpperCase()} port ${m[2]}` : host; };
    const statusCls = (x) => (x.status >= 500 ? "bad" : x.status === 403 || x.status === 429 ? "wait" : "");
    const scroll = body.querySelector(".recent")?.scrollTop || 0;
    body.replaceChildren(
      h("div", { class: "tiles" }, tile("Requests, last hour", d.hour), tile("Requests, last 24 hours", d.day)),
      h("h2", { class: "mt-l" }, "By route"),
      d.routes.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" },
        h("thead", {}, h("tr", {}, ["Route", "Last hour", "24 hours", "Refused", "Errors", "Sent"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, d.routes.map((r) => h("tr", {},
          h("td", { class: "mono" }, name(r.host)), h("td", {}, r.hour.requests.toLocaleString()), h("td", {}, r.day.requests.toLocaleString()),
          h("td", {}, r.day.refused.toLocaleString()), h("td", {}, r.day.errors.toLocaleString()), h("td", {}, fmtBytes(r.day.bytes)))))))
        : h("p", { class: "muted" }, "Nothing yet."),
      h("h2", { class: "mt-l" }, "Recent requests"),
      h("p", { class: "muted" }, "The latest 300. Addresses of pages are shown without anything after a question mark."),
      filter,
      recent.length ? h("div", { class: "table-wrap recent mt" }, h("table", { class: "table compact" },
        h("thead", {}, h("tr", {}, ["Time", "Route", "Request", "Status", "Took", "Address", "Person"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, recent.map((x) => h("tr", {},
          h("td", { title: fmtTime(x.at) }, new Date(x.at).toLocaleTimeString()),
          h("td", { class: "mono" }, name(x.host)),
          h("td", { class: "mono path" }, x.path ? `${x.method} ${x.path}` : "connection"),
          h("td", {}, h("span", { class: "pill " + statusCls(x) }, x.path ? String(x.status) : { 200: "ok", 403: "refused", 502: "unreachable" }[x.status] || String(x.status))),
          h("td", {}, x.millis < 1000 ? `${x.millis} ms` : `${(x.millis / 1000).toFixed(1)} s`),
          h("td", { class: "mono" }, x.ip), h("td", {}, x.user || "—"))))))
        : h("p", { class: "muted mt" }, q ? "No requests match." : "Nothing yet."));
    const tbl = body.querySelector(".recent");
    if (tbl) tbl.scrollTop = scroll;
  };
  filter.addEventListener("input", () => { draw(); filter.focus(); });
  const load = async () => {
    try { last = await api("GET", "/api/traffic"); } catch { return; }
    body.removeAttribute("aria-busy");
    if (document.activeElement !== filter || !filter.value) draw();
  };
  await load();
  pollTimer = setInterval(load, 10000);
}

// ---------- settings: email, country database, backup ----------
function mailEditor() {
  const box = h("div", {});
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/mail"); } catch { return; }
    const c = r.config;
    const host = h("input", { type: "text", "data-field": "host", value: c.host || "", placeholder: "smtp.example.com", spellcheck: "false", autocapitalize: "off", class: "mono" });
    const port = h("input", { type: "number", min: 1, max: 65535, "data-field": "port", value: c.port || "", placeholder: "587" });
    const sec = h("select", { "data-field": "security" }, h("option", { value: "starttls" }, "STARTTLS (usually port 587)"),
      h("option", { value: "tls" }, "TLS (usually port 465)"), h("option", { value: "none" }, "None (only for a relay on this machine)"));
    sec.value = c.security || "starttls";
    const user = h("input", { type: "text", "data-field": "username", value: c.username || "", autocomplete: "off", spellcheck: "false" });
    const pass = h("input", { type: "password", "data-field": "password", autocomplete: "new-password", placeholder: r.hasPassword ? "Saved (leave empty to keep)" : "" });
    const from = h("input", { type: "text", "data-field": "from", value: c.from || "", placeholder: "RyProx <ryprox@example.com>", spellcheck: "false" });
    const save = h("button", { class: "btn primary", type: "submit" }, "Save");
    const form = h("form", { novalidate: true },
      h("div", { class: "two" }, field("Mail server", host, "Leave empty to turn email off."), field("Port", port)),
      field("Connection", sec),
      h("div", { class: "two even" }, field("Username", user), field("Password", pass, "Stored encrypted.")),
      field("Send from", from),
      h("div", { class: "actions" }, save));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(save, true, "Saving…");
      try {
        await api("PUT", "/api/mail", { host: host.value.trim(), port: Number(port.value) || 0, security: sec.value, username: user.value.trim(), password: pass.value, from: from.value.trim() });
        toast("Email settings saved.");
        load();
      } catch (e) { busy(save, false); showError(form, e); }
    });
    const to = h("input", { type: "email", "data-field": "to", placeholder: "you@example.com", "aria-label": "Send a test message to", autocomplete: "off" });
    const testBtn = h("button", { class: "btn", type: "submit" }, "Send test message");
    const test = h("form", { novalidate: true, class: "mt", hidden: !c.host }, h("div", { class: "row" }, to, testBtn));
    test.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      busy(testBtn, true, "Sending…");
      try { await api("POST", "/api/mail/test", { to: to.value.trim() }); toast("Sent. Check the inbox."); }
      catch (e) { toast(capitalise(e.message), "error"); }
      busy(testBtn, false);
    });
    box.replaceChildren(form, test,
      c.host && !r.canLink ? h("p", { class: "warn-inline" }, "Links can only be emailed once a sign-in domain is set under HTTPS above.") : null);
  };
  load();
  return box;
}

function geoEditor() {
  const box = h("div", {});
  const load = async (data) => {
    let r = data;
    if (!r) { try { r = await api("GET", "/api/geo"); } catch { return; } }
    const url = h("input", { type: "text", "data-field": "url", value: r.url || "", placeholder: "https://…/country.mmdb.gz", spellcheck: "false", autocapitalize: "off", class: "mono" });
    const st = r.status || {};
    const status = st.loaded
      ? h("p", { class: "muted" }, `Loaded: ${st.kind || "country database"}, built ${new Date(st.built).toLocaleDateString()}`, st.fetched ? `, downloaded ${ago(st.fetched)}.` : ".")
      : h("p", { class: "muted" }, "No database loaded. Country rules match nobody until one is.");
    const save = h("button", { class: "btn primary", type: "submit" }, "Save and download");
    const form = h("form", { novalidate: true },
      field("Download address", url, h("span", {}, "A country database in .mmdb format (plain, .gz, or MaxMind's .tar.gz). Leave empty to turn updates off. The free DB-IP database needs a credit: ",
        h("a", { href: "https://db-ip.com", target: "_blank", rel: "noopener noreferrer" }, "IP Geolocation by DB-IP"), ".")),
      status, st.error ? h("p", { class: "warn-inline" }, "Last download failed: " + st.error) : null,
      h("div", { class: "actions" }, save,
        h("button", { class: "btn", type: "button", onclick: () => { url.value = r.dbip; url.focus(); } }, "Use the free DB-IP database")));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(save, true, "Downloading…");
      try {
        const out = await api("PUT", "/api/geo", { url: url.value.trim() });
        toast(url.value.trim() ? "Country database downloaded." : "Updates turned off.");
        load(out);
      } catch (e) { busy(save, false); showError(form, e); }
    });
    box.replaceChildren(form);
  };
  load();
  return box;
}

function backupBox() {
  const pw = h("input", { type: "password", "data-field": "password", autocomplete: "current-password" });
  const phrase = h("input", { type: "password", "data-field": "passphrase", autocomplete: "new-password" });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Download backup");
  const form = h("form", { novalidate: true },
    h("div", { class: "two even" }, field("Your password", pw, "To confirm it's you."),
      field("Passphrase for the file", phrase, "At least 12 characters. The backup can't be opened without it, so keep it somewhere safe.")),
    h("div", { class: "actions" }, btn),
    h("p", { class: "muted mt" }, "To restore: copy the file to the server, stop RyProx, run ", h("code", {}, "ryprox restore <file>"), " and start it again."));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    busy(btn, true, "Preparing…");
    try {
      const res = await fetch("/api/backup", { method: "POST", credentials: "same-origin", headers: { "X-RyProx": "1", "Content-Type": "application/json" },
        body: JSON.stringify({ password: pw.value, passphrase: phrase.value }) });
      if (!res.ok) throw new ApiError(res.status, await res.json().catch(() => null));
      const a = h("a", { href: URL.createObjectURL(await res.blob()), download: `ryprox-${new Date().toISOString().slice(0, 10)}.rybackup` });
      document.body.append(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      pw.value = ""; phrase.value = "";
      toast("Backup downloaded.");
    } catch (e) { showError(form, e); }
    busy(btn, false);
  });
  return form;
}


// ---------- setup checker ----------
async function checkPage() {
  const body = h("div", { "aria-busy": "true" }, h("p", { class: "muted" }, "Checking each domain. This takes a few seconds…"));
  const again = h("button", { class: "btn", type: "button" }, "Check again");
  shell("routes",
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Check setup"),
      h("p", { class: "lede" }, "For each domain: does DNS point here, can it be reached, is the certificate fine, and is the service answering.")),
      h("div", { class: "row" }, again, h("a", { class: "btn", href: "#/routes" }, "Back to routes"))),
    body);
  const cell = (c) => {
    if (!c || c.level === "none") return h("td", { class: "muted" }, "—");
    const [cls, label] = { ok: ["ok", "OK"], warn: ["wait", "Check"], bad: ["bad", "Problem"] }[c.level];
    return h("td", {}, h("span", { class: "pill " + cls }, label), h("div", { class: "check-text" }, c.text));
  };
  const run = async () => {
    busy(again, true, "Checking…");
    let d;
    try { d = await api("GET", "/api/check"); } catch (e) { body.replaceChildren(h("div", { class: "banner error" }, e.message)); busy(again, false); return; }
    busy(again, false);
    body.removeAttribute("aria-busy");
    const problems = d.rows.filter((r) => [r.dns, r.reach, r.cert, r.service].some((c) => c.level === "bad")).length;
    body.replaceChildren(
      d.httpsOn ? null : h("div", { class: "banner" }, "Automatic HTTPS is off. ", h("a", { href: "#/settings" }, "Turn it on in Settings"), "."),
      d.signIn ? null : h("div", { class: "banner" }, "No sign-in domain is set, so private routes can't be opened yet. ", h("a", { href: "#/settings" }, "Set one in Settings"), "."),
      d.rows.length ? h("p", { class: problems ? "err" : "muted" }, problems ? `${problems} of ${d.rows.length} need attention.` : `All ${d.rows.length} look fine.`) : h("p", { class: "muted" }, "No domains to check yet. Add a route first."),
      d.rows.length ? h("div", { class: "table-wrap" }, h("table", { class: "table check" },
        h("thead", {}, h("tr", {}, ["Domain", "DNS", "Reachable", "Certificate", "Service"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, d.rows.map((r) => h("tr", {},
          h("td", {}, h("div", { class: "mono" }, r.host), h("div", { class: "muted" }, r.what)),
          cell(r.dns), cell(r.reach), cell(r.cert), cell(r.service)))))) : null,
      d.skipped ? h("p", { class: "muted mt" }, "Wildcard domains, forwarded ports and routes that are off aren't checked.") : null);
  };
  again.addEventListener("click", run);
  await run();
}

// ---------- share links ----------
async function shareDialog(r) {
  let mail = null;
  try { mail = await api("GET", "/api/mail"); } catch { /* optional */ }
  const list = h("div", {});
  const label = h("input", { type: "text", "data-field": "label", placeholder: "Who it's for, e.g. Alex (plumber)", maxlength: 60 });
  const hours = h("select", { "data-field": "hours" }, [[1, "1 hour"], [24, "1 day"], [72, "3 days"], [168, "7 days"], [720, "30 days"]].map(([v, l]) => h("option", { value: v }, l)));
  hours.value = "24";
  const pass = h("input", { type: "text", "data-field": "password", placeholder: "Optional", autocomplete: "off", spellcheck: "false" });
  const make = h("button", { class: "btn primary", type: "submit" }, "Create link");
  const result = h("div", {});
  const form = h("form", { novalidate: true },
    field("For", label), h("div", { class: "two even" }, field("Works for", hours), field("Password", pass, "Tell them separately.")),
    h("div", { class: "actions" }, make));
  const load = async () => {
    let d;
    try { d = await api("GET", `/api/routes/${r.id}/shares`); } catch { return; }
    list.replaceChildren(d.shares.length ? h("div", { class: "share-list" }, d.shares.map((sh) => h("div", { class: "share-item" },
      h("div", {}, h("b", {}, sh.label), sh.hasPassword ? h("span", { class: "muted" }, " · password") : null,
        h("div", { class: "muted" }, "until " + fmtTime(sh.expiresAt) + (sh.createdBy ? ` · made by ${sh.createdBy}` : ""))),
      h("button", { class: "btn small danger", type: "button", onclick: async () => {
        try { await api("DELETE", `/api/shares/${sh.id}`); toast("Link removed. Anyone using it loses access within seconds."); } catch (e) { toast(e.message, "error"); }
        load();
      } }, "Remove"))))
      : h("p", { class: "muted" }, "No active links."));
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearErrors(form);
    busy(make, true, "Creating…");
    try {
      const out = await api("POST", `/api/routes/${r.id}/shares`, { label: label.value.trim(), hours: Number(hours.value), password: pass.value });
      const input = h("input", { type: "text", readonly: true, value: out.url, class: "mono", "aria-label": "Share link", onfocus: (e) => e.target.select() });
      const to = h("input", { type: "email", placeholder: "name@example.com", "aria-label": "Email address", autocomplete: "off" });
      const send = h("button", { class: "btn", type: "button" }, "Email it");
      send.addEventListener("click", async () => {
        busy(send, true, "Sending…");
        try { await api("POST", "/api/mail/share", { to: to.value.trim(), url: out.url, share: out.share.id }); toast(`Sent to ${to.value.trim()}.`); }
        catch (e) { toast(capitalise(e.message), "error"); }
        busy(send, false);
      });
      result.replaceChildren(h("div", { class: "inset" }, h("b", {}, "Link created. Copy it now; it isn't shown again."),
        h("div", { class: "row mt" }, input, h("button", { class: "btn", type: "button", onclick: () => copy(out.url) }, "Copy")),
        mail?.config?.host ? h("div", { class: "row mt" }, to, send) : null));
      label.value = ""; pass.value = "";
      load();
    } catch (e) { showError(form, e); }
    busy(make, false);
  });
  const dlg = h("dialog", { class: "dialog wide" },
    h("h2", {}, `Share ${r.hostname}`),
    h("p", { class: "muted" }, "A link that lets someone without an account open this site for a limited time. They can't open anything else, and you can remove the link at any moment."),
    list, h("h3", { class: "mt-l" }, "New link"), form, result,
    h("div", { class: "actions" }, h("button", { class: "btn", type: "button", onclick: () => dlg.close() }, "Done")));
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  load();
}

// ---------- settings: proxies, alerts, updates ----------
function proxiesEditor() {
  const box = h("div", {});
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/proxies"); } catch { return; }
    const cf = h("input", { type: "checkbox", checked: r.config.cloudflare });
    const ranges = h("textarea", { rows: 3, "data-field": "ranges", class: "mono", spellcheck: "false", placeholder: "203.0.113.10\n10.0.0.0/24" });
    ranges.value = (r.config.ranges || []).join("\n");
    const save = h("button", { class: "btn primary", type: "submit" }, "Save");
    const form = h("form", { novalidate: true },
      h("label", { class: "switch" }, cf, h("span", {}, h("b", {}, "Cloudflare"), h("small", {}, "For domains with Cloudflare's proxy (the orange cloud) switched on. Set Cloudflare's SSL mode to Full (strict)."))),
      field("Other proxies", ranges, "One address or range per line. List only proxies you run or trust: they can tell RyProx any visitor address."),
      h("p", { class: "muted" }, "RyProx currently sees you as ", h("span", { class: "mono" }, r.yourAddress), ". Forwarded TCP and UDP ports always see the connecting address."),
      h("div", { class: "actions" }, save));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(save, true, "Saving…");
      try {
        await api("PUT", "/api/proxies", { cloudflare: cf.checked, ranges: ranges.value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean) });
        toast("Saved.");
        load();
      } catch (e) { busy(save, false); showError(form, e); }
    });
    box.replaceChildren(form);
  };
  load();
  return box;
}

function alertsEditor() {
  const box = h("div", {});
  const kinds = [["down", "A service goes down or comes back"], ["certs", "A certificate fails or is about to expire"], ["signin", "An admin signs in"],
    ["lockout", "Sign-in is paused after repeated failures"], ["update", "A new version of RyProx is out"]];
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/alerts"); } catch { return; }
    const c = r.config;
    const email = h("input", { type: "email", "data-field": "email", value: c.email || "", placeholder: "you@example.com", autocomplete: "off" });
    const hook = h("input", { type: "text", "data-field": "webhook", placeholder: r.hasWebhook ? "Saved (leave empty to keep)" : "https://…", spellcheck: "false", autocomplete: "off", class: "mono" });
    const format = h("select", {}, [["discord", "Discord"], ["slack", "Slack"], ["ntfy", "ntfy"], ["json", "Other (JSON)"]].map(([v, l]) => h("option", { value: v }, l)));
    format.value = c.format || "discord";
    hook.addEventListener("input", () => {
      const v = hook.value;
      if (v.includes("discord")) format.value = "discord"; else if (v.includes("slack.com")) format.value = "slack"; else if (v.includes("ntfy")) format.value = "ntfy";
    });
    const drop = h("input", { type: "checkbox" });
    const boxes = kinds.map(([k, label]) => [k, h("input", { type: "checkbox", checked: !!c.events[k] }), label]);
    const save = h("button", { class: "btn primary", type: "submit" }, "Save");
    const test = h("button", { class: "btn", type: "button" }, "Send a test alert");
    const form = h("form", { novalidate: true },
      field("Email alerts to", email, r.mailReady ? "Leave empty for none." : "Needs the mail server under Email below."),
      h("div", { class: "two" }, field("Webhook", hook, "From Discord, Slack, ntfy or anything that accepts a web request. Stored encrypted."), field("Kind", format)),
      r.hasWebhook ? h("label", { class: "pick" }, drop, h("span", {}, "Remove the saved webhook")) : null,
      h("div", { class: "field" }, h("span", {}, "Tell me when"), h("div", { class: "checks" }, boxes.map(([, el, label]) => h("label", { class: "pick" }, el, h("span", {}, label))))),
      h("div", { class: "actions" }, save, test));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors(form);
      busy(save, true, "Saving…");
      try {
        await api("PUT", "/api/alerts", { email: email.value.trim(), webhook: hook.value.trim(), keepWebhook: !drop.checked, format: format.value,
          events: Object.fromEntries(boxes.map(([k, el]) => [k, el.checked])) });
        toast("Alerts saved.");
        load();
      } catch (e) { busy(save, false); showError(form, e); }
    });
    test.addEventListener("click", async () => {
      busy(test, true, "Sending…");
      try { await api("POST", "/api/alerts/test", {}); toast("Test alert sent."); } catch (e) { toast(capitalise(e.message), "error"); }
      busy(test, false);
    });
    box.replaceChildren(form);
  };
  load();
  return box;
}

function updatesEditor() {
  const box = h("div", {});
  const load = async (data) => {
    let u = data;
    if (!u) { try { u = await api("GET", "/api/update"); } catch { return; } }
    const sw = h("input", { type: "checkbox", checked: !u.off });
    sw.addEventListener("change", async () => {
      try { load(await api("PUT", "/api/update", { off: !sw.checked })); toast(sw.checked ? "Update checks are on." : "Update checks are off."); }
      catch (e) { sw.checked = !sw.checked; toast(e.message, "error"); }
    });
    box.replaceChildren(
      h("label", { class: "switch" }, sw, h("span", {}, h("b", {}, "Check for new versions once a day"),
        h("small", {}, "Asks GitHub for the newest version number. Nothing about this server is sent."))),
      h("p", { class: "muted" }, `This server runs RyProx ${u.current}. `,
        u.available ? h("b", {}, `${u.latest} is available: run the installer again to update.`) : u.latest ? "That is the newest version." : u.off ? "" : "Not checked yet."));
  };
  load();
  return box;
}
