import { Terminal, FitAddon } from "@aurigax-ai/ghostty-web";
import { loadEngine, setPalette, inputBytes, bufferPage } from "./ghostty.js";
import "./app.css";
import { encodeBytes, fragmentCredential, launchOptions, outputChunk, paneTree, selection } from "./model.js";
import { divider, floatingLayer, programSummary, sessionTree } from "./workspace.js";
import { navigationCall, workspaceChoices } from "./navigation.js";
import { Keymap, keyEvent, keymapRequest, workspaceCommand } from "./keymap.js";
import { inputQueue } from "./input.js";
import { applyPalette, themeOptions } from "./themes.js";
import { showClipboard } from "./clipboard.js";
import { hostOpen, publishWorkspace } from "./native-workspace.js";
import { classifyLink, isLoopbackHost, viewType } from "./links.js";
import { askToPair, deviceName, newDeviceKey, ownerPairing, parsePairingLink } from "./pairing.js";

const $ = id => document.getElementById(id);
const el = (tag, className = "", text = "") => {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
};
const stored = {
  get(key) { try { return sessionStorage.getItem(`openrex.${key}`); } catch { return null; } },
  set(key, value) {
    try {
      if (value === null) sessionStorage.removeItem(`openrex.${key}`);
      else sessionStorage.setItem(`openrex.${key}`, value);
    } catch { /* Private webviews may disable storage. Keep the connection in memory. */ }
  }
};
// A paired browser keeps its device key, unlike a token, so it stays paired.
const deviceKey = {
  get() { try { return localStorage.getItem("openrex.device-key"); } catch { return null; } },
  set(value) {
    try {
      if (value === null) localStorage.removeItem("openrex.device-key");
      else localStorage.setItem("openrex.device-key", value);
    } catch { /* Without storage the pairing lasts as long as the tab. */ }
  }
};
let pairing = null;
// The server lists this connection as a client attached to the session it
// shows. A client ID that said goodbye is never reused: each connection, and
// each return from the back/forward cache, is a new client.
const newClientID = () => `client:${crypto.randomUUID()}`;
const clientInfo = JSON.stringify({kind: "app", platform: "web", name: "OpenRex", version: "development"});
function leaveServer(c) {
  if (!c) return;
  fetch(`/api/clients/${encodeURIComponent(c.clientID)}`, {
    method: "DELETE", keepalive: true, mode: "same-origin", credentials: "omit",
    cache: "no-store", headers: {Authorization: `Bearer ${c.token}`}
  }).catch(() => {});
}
addEventListener("pagehide", () => leaveServer(connection));
addEventListener("pageshow", e => { if (e.persisted && connection) connection.clientID = newClientID(); });
const linkToken = fragmentCredential(location.hash);
if (linkToken !== null) history.replaceState(history.state, "", location.pathname + location.search);
document.querySelectorAll(".host").forEach(node => { node.textContent = location.host; });

const small = matchMedia("(max-width:700px)");
const dark = matchMedia("(prefers-color-scheme:dark)");
const encoder = new TextEncoder();
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const panes = new Map();
let sessions = [];
let chosen = {};
try { chosen = JSON.parse(stored.get("selection")) || {}; } catch { /* Ignore old preferences. */ }
let connection = null;
let engine, readerPane, readerPage;
let colors;
let fontSize = Math.max(9, Math.min(28, Number(stored.get("font-size")) || 14));
// Zoom is server state (revision 31): the focused block of a window fills it
// until focus moves. Derived from the REST list's zoomed_block_id, shared
// with every other client of the session.
const zoomed = () => {
  const w = objects().window;
  return !!w?.zoomed_block_id && w.zoomed_block_id === chosen.block_id;
};
let ctrl = false;
let launchKind = "session";
let confirmClose;
const layerViews = new Map();
let railKey = "", tabsKey = "", layoutKey = "", pickerKey = "";

function status(text, online = false) {
  const label = $("connection");
  if (label.textContent !== text) label.textContent = text;
  $("account").dataset.online = String(online);
  publishWorkspace(online ? sessions : null, chosen.session_id);
}
// A notice after a close offers to undo it.
function notify(text, undo = false) {
  $("notice").firstElementChild.textContent = text;
  $("notice-undo").hidden = !undo;
  $("notice").hidden = !text;
}
$("notice").lastElementChild.onclick = () => notify("");
$("notice-undo").onclick = () => action("undo-close");
function setDrawer(open) {
  document.body.classList.toggle("drawer", open && small.matches);
  $("scrim").hidden = !open || !small.matches;
  $("sidebar").setAttribute("aria-expanded", String(open && small.matches));
  document.querySelector("main").inert = open && small.matches;
  if (open && small.matches) $("rail-close").focus();
  if (!open && connection?.deferred && !document.querySelector("dialog[open]")) refresh();
}
function setCtrl(enabled) {
  ctrl = enabled;
  document.querySelector('[data-key="ctrl"]').setAttribute("aria-pressed", String(ctrl));
}
function objects() {
  const session = sessions.find(s => s.session_id === chosen.session_id);
  const window = session?.windows.find(w => w.window_id === chosen.window_id);
  const block = window?.blocks.find(b => b.block_id === chosen.block_id);
  return { session, window, block };
}
function saveSelection() { stored.set("selection", JSON.stringify(chosen)); }
// showTerminalLink shows a link clicked in a terminal. The program's link
// and the one the server reports for the same click show once.
let shownLink = {url:"", at:0};
function showTerminalLink(url) {
  if (shownLink.url === url && Date.now() - shownLink.at < 2000 && $("link-view").open) return;
  shownLink = {url, at:Date.now()};
  $("terminal-link").value = url;
  popup("link-view");
  $("terminal-link").select();
}

function popup(id) {
  for (const d of document.querySelectorAll("dialog[open]")) if (d.id !== id) d.close();
  if (!$(id).open) $(id).showModal();
}
function activeFocus() {
  if (!document.querySelector("dialog[open]") && !document.body.classList.contains("drawer"))
    panes.get(chosen.block_id)?.term?.textarea?.focus();
}
const appearanceMode = $("appearance-mode");
appearanceMode.value = stored.get("theme") || "system";
for (const mode of ["light","dark"]) {
  const select = $(`${mode}-theme`);
  themeOptions(select, mode, stored.get(`${mode}-theme`));
  select.onchange = () => { stored.set(`${mode}-theme`,select.value); applyTheme(); };
}
appearanceMode.onchange = () => { stored.set("theme",appearanceMode.value); applyTheme(); };
function applyTheme() {
  const mode = appearanceMode.value === "system" ? (dark.matches ? "dark" : "light") : appearanceMode.value;
  colors = applyPalette(document.documentElement, mode, $(`${mode}-theme`).value);
  for (const p of panes.values()) if (p.term) p.applyTheme();
}
applyTheme();
dark.addEventListener("change", applyTheme);

function disposePanes() {
  for (const p of panes.values()) p.dispose();
  panes.clear();
  $("surface").replaceChildren();
  layoutKey = "";
}
function signOut(message = "", forget = true) {
  const previous = connection;
  connection = null;
  previous?.controller.abort();
  leaveServer(previous);
  if (previous) clearTimeout(previous.timer);
  disposePanes();
  sessions = [];
  if (forget) { stored.set("token", null); deviceKey.set(null); }
  pairing?.abort();
  pairing = null;
  $("pair-code").hidden = true;
  railKey = tabsKey = pickerKey = "";
  $("sessions").replaceChildren();
  $("windows").replaceChildren();
  $("pane-select").replaceChildren();
  $("panebar").hidden = $("empty").hidden = $("keys").hidden = true;
  $("title").textContent = "Terminal";
  setDrawer(false);
  setCtrl(false);
  notify("");
  status("Disconnected");
  $("auth-error").textContent = message;
  $("token").value = "";
  $("connect-form").querySelector("button").disabled = false;
  popup("connect");
}
$("connect").addEventListener("cancel", e => e.preventDefault());

async function api(path, { method = "GET", body, signal } = {}) {
  const c = connection;
  if (!c) throw new DOMException("Disconnected", "AbortError");
  const response = await fetch(`/api/${path}`, {
    method, mode: "same-origin", credentials: "omit", redirect: "error",
    cache: "no-store", referrerPolicy: "same-origin",
    headers: {
      Authorization: `Bearer ${c.token}`,
      "OpenRex-Client": c.clientID,
      "OpenRex-Client-Info": clientInfo,
      ...(chosen.session_id ? {"OpenRex-Session": chosen.session_id} : {}),
      ...(body === undefined ? {} : { "Content-Type": "application/json" })
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: signal ?? c.controller.signal
  });
  if (connection !== c) throw new DOMException("Disconnected", "AbortError");
  if (response.status === 401 || response.status === 403) {
    signOut("Access denied. Check the token for this server.");
    throw new DOMException("Access denied", "AbortError");
  }
  if (!response.ok) {
    const message = await response.json().catch(() => ({}));
    const err = new Error(message.error || `Server returned HTTP ${response.status}.`);
    err.status = response.status;
    throw err;
  }
  if (response.status !== 204) return response.json();
}

async function watchWorkspace(c) {
  let cursor = 0;
  while (connection === c) {
    try {
      const batch = await api(`events?after=${cursor}&wait=1`);
      cursor = batch.next;
      for (const e of batch.events) {
        if (e.kind === "config.keymap_changed") loadKeymap(c);
        if (e.kind === "client.request" && e.payload?.target === c.clientID) answer(c, e.payload);
        if (e.kind === "terminal.selection_copied" || e.kind === "terminal.url_clicked") panes.get(e.block_id)?.terminalEvent(e.kind, e.payload).catch(() => {});
      }
      if (batch.lost || batch.events.some(e =>
        /^(session|window|block|active_window)\./.test(e.kind) ||
        ["terminal.child_exited","terminal.title_changed","terminal.program_status_changed"].includes(e.kind))) {
        // A local action also takes a snapshot. Read again after it in case
        // the event arrived between that snapshot and its application.
        if (c.navigation) await c.navigation;
        if (connection === c) await refresh();
      }
    } catch (err) {
      if (connection !== c || err.name === "AbortError") return;
      await pause(2000); // Keep the independent periodic refresh as fallback.
    }
  }
}
async function refresh(preferred) {
  const c = connection;
  if (!c) return;
  if (c.navigation) {
    if (!preferred) return; // Navigation owns the next snapshot.
    await c.navigation;
    if (connection !== c) return;
  }
  const seq = ++c.seq;
  if (preferred) c.preferred = preferred;
  clearTimeout(c.timer);
  try {
    const result = await api("sessions");
    if (connection !== c || c.seq !== seq) return;
    const first = !c.ready;
    // The session is a local preference. Its active tab and pane are shared
    // server state, even on the first load of a previously visited workspace.
    const next = selection(result.sessions, c.preferred ?? {session_id:chosen.session_id});
    if (!first && !c.preferred && (document.querySelector("dialog[open]") || document.body.classList.contains("drawer"))) {
      c.deferred = true;
      return;
    }
    c.deferred = false;
    c.preferred = null;
    const typing = document.activeElement?.closest(".terminal-host");
    sessions = result.sessions;
    c.ready = true;
    stored.set("token", c.token);
    if ($("connect").open) $("connect").close();
    status("Connected", true);
    showSelection(next, (first && !small.matches) || !!typing);
    if (first) { watchWorkspace(c); loadKeymap(c); }
  } catch (e) {
    if (connection !== c || c.seq !== seq) return;
    status("Reconnecting");
    if (!c.ready) {
      $("connect-form").querySelector("button").disabled = false;
      $("auth-error").textContent = "Server unavailable. Check the address and network. Retrying…";
    } else {
      notify(`Session list unavailable: ${e.message} Retrying…`);
      c.listError = true;
    }
    return;
  } finally {
    if (connection === c && c.seq === seq) c.timer = setTimeout(() => refresh(), 6000);
  }
  if (c.listError) { notify(""); c.listError = false; }
}
function connect(token) {
  if (!token) { signOut(); return; }
  connection?.controller.abort();
  if (connection) clearTimeout(connection.timer);
  disposePanes();
  const c = { token, clientID: newClientID(), controller: new AbortController(), seq: 0, ready: false, heldInput: 0, keymap: new Keymap() };
  c.send = inputQueue((id, bytes) => {
    if (c !== connection) throw new DOMException("Disconnected", "AbortError");
    return api(`blocks/${encodeURIComponent(id)}/input`, { method:"POST", body:{data:encodeBytes(bytes)} });
  }, notify);
  connection = c;
  status("Connecting");
  $("auth-error").textContent = "Connecting…";
  $("connect-form").querySelector("button").disabled = true;
  popup("connect");
  refresh();
}
$("connect-form").onsubmit = e => {
  e.preventDefault();
  const text = $("token").value.trim();
  if (text.startsWith("rex:")) pair(text);
  else connect(text);
};

async function pair(text) {
  const button = $("connect-form").querySelector("button");
  let link;
  try { link = parsePairingLink(text); }
  catch (err) { $("auth-error").textContent = err.message; return; }
  pairing?.abort();
  const controller = pairing = new AbortController();
  const key = newDeviceKey();
  button.disabled = true;
  $("auth-error").textContent = `Asking ${link.name || location.host} to pair…`;
  try {
    await askToPair({ token: link.token, key, name: deviceName(), signal: controller.signal, onCode: code => {
      $("auth-error").textContent = "Allow this device on the server if it shows this code:";
      $("pair-code").textContent = code.replace(/(\d{3})(\d{3})/, "$1 $2");
      $("pair-code").hidden = false;
    }});
    if (pairing !== controller) return;
    pairing = null;
    deviceKey.set(key);
    $("pair-code").hidden = true;
    connect(key);
  } catch (err) {
    if (pairing !== controller) return;
    pairing = null;
    $("pair-code").hidden = true;
    button.disabled = false;
    $("auth-error").textContent = err.name === "AbortError" ? "" : err.message;
  }
}
const owner = ownerPairing({
  section: $("pairing"),
  status: async () => (await api("server/status")).pairing,
  call: (method, payload) => api("rpc", { method: "POST", body: { method, payload } }),
  notify
});
$("settings").addEventListener("close", () => owner.hide());

function showSelection(next, focus) {
  if (next.block_id !== chosen.block_id || next.window_id !== chosen.window_id) {
    setCtrl(false);
  }
  chosen = next;
  saveSelection();
  render();
  if (focus && document.activeElement !== panes.get(chosen.block_id)?.term?.textarea) activeFocus();
}
// An HTTP request has no persistent Rex connection to order it with the next
// one. Serialize focus writes, and apply only the last outstanding snapshot.
// Each promise still resolves its own destination for immediately typed input.
function navigate(call, sessionID, focus) {
  const c = connection, origin = document.activeElement;
  clearTimeout(c.timer);
  ++c.seq;
  c.preferred = null;
  const previous = c.navigation ?? Promise.resolve({target:chosen, session:objects().session});
  const pending = previous.then(async state => {
    if (connection !== c) return null;
    if (typeof call === "string") {
      if (!state || state.target.session_id !== sessionID) return null;
      call = navigationCall(call, state.session, state.target);
    }
    if (call) await api("rpc", {method:"POST", body:call});
    const {sessions:list} = await api("sessions");
    const next = selection(list, {session_id:sessionID});
    if (next.session_id !== sessionID) throw new Error("The selected session was closed.");
    if (c.navigation === pending) {
      if (document.querySelector("dialog[open]") || document.body.classList.contains("drawer")) {
        c.deferred = true;
      } else {
        sessions = list;
        showSelection(next, focus && origin === document.activeElement);
      }
    }
    return {target:next, session:list.find(s => s.session_id === sessionID)};
  }).catch(err => {
    if (connection === c && err.name !== "AbortError") {
      notify(`Navigation failed: ${err.message}`);
      c.deferred = true;
    }
    return null;
  }).finally(() => {
    if (connection === c && c.navigation === pending) {
      c.navigation = null;
      c.timer = setTimeout(() => refresh(), c.deferred ? 0 : 6000);
    }
  });
  c.navigation = pending;
}
function select(preferred, focus = true) {
  const {session_id, window_id, block_id} = preferred;
  const call = block_id ? {method:"session.focus_block", payload:{session_id, block_id}} :
    window_id ? {method:"session.focus_window", payload:{session_id, window_id}} : null;
  showSelection(selection(sessions, preferred), focus);
  navigate(call, session_id, focus);
}
function activate(id) {
  if (chosen.block_id !== id) select({...chosen, block_id:id}, false);
}
function button(caption, cls, handler) {
  const node = el("button", cls, caption);
  node.type = "button";
  node.onclick = handler;
  return node;
}
function render() {
  const { session, window, block } = objects();
  const blocks = window?.blocks ?? [];
  $("title").textContent = session?.label || "Terminal";
  const rail = JSON.stringify(sessions, ["session_id","label","windows","window_id","blocks","block_id","exit_code",
    "program_status","state","progress","kind","app","msg","title"]);
  if (rail !== railKey) {
    railKey = rail;
    $("sessions").replaceChildren(sessionTree(sessions, target => { setDrawer(false); select(target); }));
  }
  for (const b of $("sessions").querySelectorAll("button")) {
    const selected = b.dataset.block ? b.dataset.block === chosen.block_id :
      b.dataset.window ? b.dataset.window === chosen.window_id : b.dataset.session === chosen.session_id;
    b.setAttribute("aria-current", String(selected));
  }
  const windows = session?.windows ?? [];
  const tabs = JSON.stringify(windows.map(w => [w.window_id, w.label]));
  if (tabs !== tabsKey) {
    tabsKey = tabs;
    $("windows").replaceChildren(...windows.map(w => {
      const b = button(w.label, "tab", () => select({session_id:chosen.session_id,window_id:w.window_id}));
      b.dataset.id = w.window_id;
      b.title = w.label;
      return b;
    }));
  }
  for (const b of $("windows").children) b.setAttribute("aria-current", String(b.dataset.id === chosen.window_id));
  $("empty").hidden = !!block;
  $("surface").hidden = !block;
  $("keys").hidden = !block;
  if (!block) {
    $("empty-title").textContent = session ? "No terminal panes" : "No sessions yet";
    $("empty-note").textContent = session ? "Open a window in this session to start a shell." : "Create a session to start a shell on this server.";
    $("empty-action").textContent = session ? "New window" : "New session";
    $("empty-action").onclick = () => action(session ? "window" : "session");
  }
  const single = small.matches || zoomed();
  $("panebar").hidden = !(single && blocks.length > 1);
  const picker = JSON.stringify(blocks.map(b => [b.block_id,b.label]));
  if (picker !== pickerKey) {
    pickerKey = picker;
    $("pane-select").replaceChildren(...blocks.map((b,i) => new Option(`${i + 1}: ${b.label}`, b.block_id)));
  }
  $("pane-select").value = chosen.block_id ?? "";
  // Floating layers draw over the tiled panes, back to front. A minimized
  // layer keeps running and waits in the dock. A zoom shows one pane: the
  // focused one fills the window, a tiled zoom fills the tiled area only.
  const layers = (!single && window?.layers) || [];
  const shown = layers.filter(l => !l.minimized);
  const leaves = node => !node ? [] : "block_id" in node ? [node.block_id] : [...leaves(node.first), ...leaves(node.second)];
  const tree = single ? paneTree(block ? [block] : []) :
    window?.tiled_zoomed_block_id ? {block_id:window.tiled_zoomed_block_id} :
    window && "layout" in window ? window.layout : paneTree(blocks);
  const onScreen = new Set([...leaves(tree), ...shown.flatMap(l => leaves(l.layout))]);
  const visible = blocks.filter(b => onScreen.has(b.block_id));
  // Moving, resizing and raising a layer restyle its live node. Only a change
  // to what is drawn rebuilds it, or a drag in progress would lose its pointer.
  // Raising also reorders the session's blocks, so shown layers and blocks are keyed without their order.
  const byFirst = (a, b) => a[0] < b[0] ? -1 : 1;
  const drawn = [layers.filter(l => !l.minimized).map(l => [l.layer_id, l.layout]).sort(byFirst),
    layers.filter(l => l.minimized).map(l => [l.layer_id, l.layout])];
  const key = JSON.stringify([tree, drawn, visible.map(b => [b.block_id, b.label, b.stream_id]).sort(byFirst)]);
  if (key !== layoutKey) {
    layoutKey = key;
    layerViews.clear();
    for (const b of visible) {
      const p = panes.get(b.block_id);
      if (p && b.stream_id && p.streamId && b.stream_id !== p.streamId) {
        p.dispose(); panes.delete(b.block_id);
      }
    }
    const wanted = new Map(visible.map(b => [b.block_id,b]));
    for (const [id,p] of panes) {
      if (!wanted.has(id)) { p.dispose(); panes.delete(id); }
    }
    const mount = (tree, position) => {
      if ("block_id" in tree) {
        const id = tree.block_id;
        if (!panes.has(id)) panes.set(id, new Pane(id, wanted.get(id).stream_id));
        const leaf = panes.get(id).node;
        leaf.style.removeProperty("flex");
        return leaf;
      }
      const row = el("div", `branch ${tree.direction}`);
      const vertical = tree.direction === "right";
      const leafID = node => node.block_id ?? leafID(node.first);
      const session = chosen.session_id;
      const split = divider(vertical, (tree.ratio ?? 0.5) * 100, async percent => {
        try {
          await api("rpc", {method:"POST",body:{method:"session.resize_pane",payload:{
            session_id:session, direction:vertical ? "horizontal" : "vertical",
            before_block_id:leafID(tree.first), after_block_id:leafID(tree.second), ratio:percent / 100
          }}});
          await refresh();
        } catch (err) { if (err.name !== "AbortError") notify(err.message); }
      });
      row.append(mount(tree.first, position+"0"), split.bar, mount(tree.second, position+"1"));
      split.apply();
      return row;
    };
    const nodes = tree ? [mount(tree,"")] : [];
    const byID = new Map(blocks.map(b => [b.block_id, b]));
    const layerName = l => leaves(l.layout).map(id => byID.get(id)?.label ?? "").join(", ");
    if (shown.length) {
      const plane = el("div", "layer-plane");
      shown.forEach((l, depth) => {
        const f = floatingLayer({
          bounds:l.bounds, label:layerName(l), depth, front:layers.at(-1) === l,
          commit:bounds => layerCall("session.resize_layer", {layer_id:l.layer_id, bounds}),
          raise:() => layerCall("session.raise_layer", {layer_id:l.layer_id}),
          minimize:() => layerCall("session.set_layer_state", {layer_id:l.layer_id, state:"minimized"})
        });
        f.node.dataset.layer = l.layer_id;
        f.body.append(mount(l.layout, l.layer_id));
        layerViews.set(l.layer_id, f);
        plane.append(f.node);
      });
      nodes.push(plane);
    }
    const hidden = layers.filter(l => l.minimized);
    if (hidden.length) {
      const dock = el("div", "layer-dock");
      dock.setAttribute("aria-label", "Minimized floating layers");
      for (const l of hidden) {
        const b = button(layerName(l), "layer-restore", () =>
          layerCall("session.set_layer_state", {layer_id:l.layer_id, state:"normal", focus:true}));
        b.dataset.layer = l.layer_id;
        b.title = "Restore floating layer";
        dock.append(b);
      }
      nodes.push(dock);
    }
    $("surface").replaceChildren(...nodes);
    for (const p of panes.values()) p.open();
  }
  shown.forEach((l, depth) => layerViews.get(l.layer_id)?.update({bounds:l.bounds, depth, front:layers.at(-1) === l}));
  for (const b of visible) {
    const p = panes.get(b.block_id);
    if (p.name.textContent !== b.label) p.name.textContent = b.label;
    p.program.textContent = programSummary(b.program_status);
    p.program.title = [b.program_status?.app, b.program_status?.msg].filter(Boolean).join(": ");
    p.node.classList.toggle("active", b.block_id === chosen.block_id);
    p.node.setAttribute("aria-label", b.label);
  }
  for (const b of document.querySelectorAll("[data-act]")) {
    const act = b.dataset.act;
    if (["right","below","clipboard","close-block"].includes(act)) b.disabled = !block;
    if (act === "float") b.disabled = !block || (window?.layers ?? []).some(l => leaves(l.layout).includes(block.block_id));
    if (act === "maximize") b.disabled = small.matches || blocks.length < 2;
    if (["window","close-session"].includes(act)) b.disabled = !session;
    if (["close-window","next-window","previous-window"].includes(act)) b.disabled = !window;
    if (["next-pane","previous-pane"].includes(act)) b.disabled = blocks.length < 2;
    if (act === "maximize") b.setAttribute("aria-pressed", String(zoomed()));
  }
  if (connection?.ready && $("account").dataset.online === "true") publishWorkspace(sessions, chosen.session_id);
}

// Floating layers change through the session's RPCs. The next snapshot
// draws the result, whichever client made the change.
async function layerCall(method, payload) {
  const session_id = chosen.session_id;
  if (!session_id) return;
  try {
    await api("rpc", {method:"POST", body:{method, payload:{session_id, ...payload}}});
    await refresh();
  } catch (err) { if (err.name !== "AbortError") { notify(err.message); refresh(); } }
}

class Pane {
  constructor(id, streamId) {
    this.streamId = streamId;
    this.id = id;
    this.path = `blocks/${encodeURIComponent(id)}`;
    this.controller = new AbortController();
    this.signal = this.controller.signal;
    this.offset = 0;
    this.node = el("section","pane");
    const head = el("header","pane-head");
    this.name = button("", "pane-name", () => { activate(id); activeFocus(); });
    this.program = el("span","pane-program");
    this.badge = el("span","pane-state","Connecting");
    const close = button("×","icon",() => { activate(id); action("close-block"); });
    close.setAttribute("aria-label","Close pane");
    close.title = "Close pane";
    this.readerButton = button("Output", "pane-read", () => { activate(id); showReader(this); });
    this.readerButton.setAttribute("aria-label", "Read terminal output");
    this.readerButton.title = "Read terminal output (Ctrl+Shift+Space)";
    head.append(this.name,this.program,this.badge,this.readerButton,close);
    this.host = el("div","terminal-host");
    this.node.append(head,this.host);
    this.node.addEventListener("pointerdown", e => {
      // Header controls select in their click handlers. Re-rendering their
      // text during pointerdown can make WebKit drop the subsequent click.
      if (!e.target.closest("button")) select({...chosen, block_id:id}, false);
    });
    this.node.addEventListener("focusin", () => activate(id));
    this.observer = new ResizeObserver(() => this.scheduleFit());
  }
  mountTerminal() {
    // A replay reset must replace the input and selection handlers too: both
    // hold references to the core that was mounted with their canvas.
    const focused = this.host.contains(document.activeElement);
    const oldHost = this.host;
    if (this.term) {
      this.observer.unobserve(oldHost);
      this.term.dispose();
      this.host = el("div", "terminal-host");
      oldHost.replaceWith(this.host);
    }
    this.term = new Terminal({
      ghostty:engine.ghostty, renderer:"canvas", fontSize, scrollback:5000,
      cursorBlink:!matchMedia("(prefers-reduced-motion:reduce)").matches,
      linkHandler:{activate:(_event,url) => showTerminalLink(url)},
      fontFamily:'ui-monospace, "SFMono-Regular", Consolas, "Liberation Mono", monospace'
    });
    // The server's own Ghostty screen answers the program's queries, as
    // Rex's does, attached or not. Answering here too would double them.
    this.term.answerQueries = false;
    this.fit = new FitAddon();
    this.term.loadAddon(this.fit);
    this.term.attachCustomKeyEventHandler(event => {
      if (event.ctrlKey && event.shiftKey && !event.altKey && event.code === "Space") {
        showReader(this);
        return true;
      }
      return false;
    });
    // Let the browser paste from its clipboard rather than encoding these
    // shortcuts as PTY keys. Cmd+V is already handled by the binding.
    this.host.addEventListener("keydown", e => {
      if (!e.altKey && !e.metaKey && e.shiftKey &&
          ((e.ctrlKey && e.code === "KeyV") || (!e.ctrlKey && e.code === "Insert"))) e.stopPropagation();
    }, true);
    let inputEvent;
    for (const type of ["mousedown","mouseup","mousemove","wheel","keydown","paste","beforeinput","input","compositionend"]) {
      this.host.addEventListener(type, e => { inputEvent = e; }, true);
    }
    this.term.onData(data => {
      if (ctrl && this.id === chosen.block_id) {
        setCtrl(false);
        if (data.length === 1 && /^[a-z@\[\\\]^_?]$/i.test(data)) {
          data = String.fromCharCode(data === "?" ? 127 : data.toUpperCase().charCodeAt(0) & 31);
        }
      }
      const event = inputEvent?.eventPhase ? inputEvent : null;
      const bytes = inputBytes(data, event);
      const c = connection;
      if (c?.navigation && ["keydown","paste","beforeinput","input","compositionend"].includes(event?.type)) {
        // A terminal reply or a mouse report remains addressed to its own PTY.
        // Only actual typing follows an unacknowledged keyboard focus change.
        if (c.heldInput + bytes.length > 4 * 1024 * 1024) {
          notify("Input buffer full. This input was not sent.");
          return;
        }
        c.heldInput += bytes.length;
        c.navigation.then(state => {
          c.heldInput -= bytes.length;
          if (state?.target.block_id && connection === c) c.send(state.target.block_id, bytes);
        });
      } else this.send(bytes);
    });
    this.term.open(this.host);
    this.trackMouse();
    this.host.removeAttribute("contenteditable");
    this.host.removeAttribute("role");
    this.host.removeAttribute("aria-label");
    this.host.removeAttribute("aria-multiline");
    this.host.tabIndex = -1;
    this.term.textarea.setAttribute("aria-description", "Press Control Shift Space to read output or leave terminal input.");
    this.term.textarea.setAttribute("aria-keyshortcuts", "Control+Shift+Space");
    this.fitTerminal();
    this.applyTheme();
    this.observer.observe(this.host);
    if (focused) this.term.textarea.focus();
  }
  // As Rex.app does, the left button's press, drag and release go to the
  // server by cell, which selects text and reports a click on a program's
  // link: selection_copied and url_clicked come back as terminal events.
  // A program that reads the mouse gets it instead, unless shift is held.
  trackMouse() {
    const canvas = this.term.renderer?.getCanvas?.() ?? this.host.querySelector("canvas");
    if (!canvas) return;
    let held = false, last = "";
    const cell = e => {
      const r = canvas.getBoundingClientRect(), m = this.term.renderer.getMetrics();
      return {x:Math.max(0, Math.floor((e.clientX - r.left) / m.width)), y:Math.max(0, Math.floor((e.clientY - r.top) / m.height))};
    };
    const mods = e => [e.shiftKey && "shift", e.ctrlKey && "ctrl", e.altKey && "alt", e.metaKey && "super"].filter(Boolean).join("+");
    const send = (action, e, extra) => {
      const at = cell(e), key = `${action}:${at.x}:${at.y}`;
      if (action === "motion" && key === last) return;
      last = key;
      const payload = {action, ...extra, x:at.x, y:at.y, mods:mods(e), pixel:null};
      if (action === "release") this.mouseReleased = Date.now();
      this.mouseQueue = (this.mouseQueue ?? Promise.resolve()).then(() => api("rpc", {method:"POST", signal:this.signal, body:{method:"block.event",
        payload:{session_id:chosen.session_id, block_id:this.id, event:{type:"mouse", payload}}}})).catch(() => {});
    };
    canvas.addEventListener("mousedown", e => {
      if (e.button !== 0 || this.exited || this.term.hasMouseTracking() && !e.shiftKey) return;
      held = true;
      send("press", e, {button:"left", buttons:{left:true}});
    });
    const move = e => { if (held && e.buttons & 1) send("motion", e, {buttons:{left:true}}); };
    const up = e => {
      if (!held || e.button !== 0) return;
      held = false;
      send("release", e, {button:"left", buttons:null});
    };
    window.addEventListener("mousemove", move, {signal:this.signal});
    window.addEventListener("mouseup", up, {signal:this.signal});
  }
  // terminalEvent handles what the server reports after this page's mouse
  // gesture on the pane: a copied selection goes to the clipboard and a
  // clicked link is shown, as Rex.app does.
  async terminalEvent(kind, payload) {
    if (!(Date.now() - (this.mouseReleased ?? 0) < 3000)) return;
    if (kind === "terminal.url_clicked" && payload?.url) { showTerminalLink(payload.url); return; }
    if (kind !== "terminal.selection_copied") return;
    let text = payload?.text;
    if (text === undefined && payload?.id) {
      text = "";
      for (let offset = 0; ;) {
        const page = await api("rpc", {method:"POST", signal:this.signal, body:{method:"block.method",
          payload:{session_id:chosen.session_id, block_id:this.id, method:"blob_read", args:{id:payload.id, offset}}}});
        text += page.data;
        offset += encoder.encode(page.data).length;
        if (page.eof || !page.data) break;
      }
    }
    if (text) await navigator.clipboard?.writeText(text).catch(() => {});
  }
  applyTheme() {
    setPalette(engine, this.term.wasmTerm, colors.extendedAnsi);
    this.term.options.theme = colors;
  }
  open() {
    if (!this.started) {
      this.started = true;
      this.mountTerminal();
      this.readOutput();
    }
    this.scheduleFit();
  }
  fitTerminal() {
    const size = this.fit.proposeDimensions();
    if (size && (size.cols !== this.term.cols || size.rows !== this.term.rows)) this.term.resize(size.cols, size.rows);
  }
  scheduleFit() {
    if (this.frame || this.signal.aborted) return;
    this.frame = requestAnimationFrame(() => {
      this.frame = 0;
      if (!this.host.clientWidth || !this.host.clientHeight) return;
      this.fitTerminal();
      this.resize();
    });
  }
  async resize() {
    if (this.resizing || this.exited || this.signal.aborted) return;
    this.resizing = true;
    try {
      while (!this.signal.aborted) {
        const {cols,rows} = this.term;
        const size = `${cols}x${rows}`;
        if (this.sentSize === size) break;
        await api(`${this.path}/resize`, { method:"POST", body:{cols,rows}, signal:this.signal });
        this.sentSize = size;
      }
    } catch {
      if (!this.signal.aborted && !this.exited) {
        clearTimeout(this.retrySize);
        this.retrySize = setTimeout(() => this.resize(), 1800);
      }
    } finally { this.resizing = false; }
  }
  send(bytes) {
    if (!this.exited && !this.signal.aborted) connection?.send(this.id, bytes);
  }
  async readOutput() {
    let backoff = 300, lost = false;
    while (!this.signal.aborted) {
      try {
        // Reserve HTTP/1.1 connections for input, resize and navigation.
        const wait = panes.size <= 3;
        const raw = await api(`${this.path}/output?offset=${this.offset}&wait=${wait ? 1 : 0}`, {signal:this.signal});
        if (this.signal.aborted) return;
        const result = outputChunk(this.offset, raw, this.streamId);
        this.streamId = raw.stream_id ?? this.streamId;
        if (!result) {
          this.mountTerminal();
          this.offset = 0;
          this.sentSize = null;
          this.scheduleFit();
          lost = false;
          continue;
        }
        if (result.truncated) { this.mountTerminal(); this.scheduleFit(); lost = true; }
        if (result.bytes.length) {
          this.term.write(result.bytes);
          if (readerPane === this) $("reader-status").textContent = "New output available. Choose Latest output to read it.";
        }
        if (this.signal.aborted) return;
        this.offset = result.next;
        backoff = 300;
        if (result.exit !== null && !result.bytes.length) {
          this.badge.textContent = `Exited ${result.exit}`;
          this.term.options.disableStdin = true;
          this.exited = true;
          if (readerPane === this) {
            $("reader-line").disabled = $("reader-form").querySelector('[type="submit"]').disabled = true;
            $("reader-status").textContent = this.badge.textContent;
          }
          return;
        }
        this.badge.textContent = lost ? "Earlier history expired" : "";
        if (!result.bytes.length) await pause(wait ? 35 : 260);
      } catch (err) {
        if (this.signal.aborted) return;
        this.badge.textContent = "Reconnecting";
        this.badge.title = err.message;
        if (err.status === 404) { await refresh(); if (this.signal.aborted) return; }
        await pause(backoff);
        backoff = Math.min(5000, backoff * 2);
      }
    }
  }
  dispose() {
    this.controller.abort();
    clearTimeout(this.retrySize);
    cancelAnimationFrame(this.frame);
    this.observer.disconnect();
    if (readerPane === this) closeReader();
    this.term?.dispose();
    this.node.remove();
  }
}

function readPage(end) {
  readerPage = bufferPage(readerPane.term, end);
  $("reader-output").value = readerPage.text;
  $("reader-earlier").disabled = readerPage.start === 0;
  $("reader-later").disabled = readerPage.end === readerPane.term.buffer.active.length;
  $("reader-status").textContent = `Lines ${readerPage.start + 1} to ${readerPage.end}.`;
}
function showReader(pane) {
  readerPane = pane;
  $("reader-heading").textContent = "Terminal text: " + pane.name.textContent;
  $("reader-line").value = "";
  $("reader-line").disabled = $("reader-form").querySelector('[type="submit"]').disabled = !!pane.exited;
  readPage();
  pane.readerButton.focus(); // Native dialog focus restoration returns to workspace controls.
  popup("reader");
  $("reader-output").focus();
}
function closeReader() {
  readerPane = null;
  $("reader").close();
}
$("reader").addEventListener("close", () => {
  if ($("reader").open) return; // A close event can arrive after the reader reopened.
  readerPane = null;
  $("reader-output").value = $("reader-line").value = "";
});
$("reader-earlier").onclick = () => readPage(readerPage.start);
$("reader-later").onclick = () => readPage(readerPage.end + Math.max(30, readerPane.term.rows));
$("reader-latest").onclick = () => readPage();
$("reader-form").onsubmit = e => {
  e.preventDefault();
  if (!readerPane || readerPane.exited) return;
  const line = $("reader-line");
  if (line.value) readerPane.term.paste(line.value);
  readerPane.send(Uint8Array.of(13));
  line.value = "";
  $("reader-status").textContent = "Line sent.";
  line.focus();
};

let choices = [];
function filterChoices() {
  choices = workspaceChoices(sessions, $("choose-query").value);
  const results = $("choose-results");
  results.replaceChildren(...choices.map(({label}, index) => new Option(label, index)));
  results.selectedIndex = choices.length ? 0 : -1;
  $("choose-go").disabled = !choices.length;
  $("choose-empty").hidden = !!choices.length;
}
$("choose-query").oninput = filterChoices;
$("choose-query").onkeydown = e => {
  if (e.isComposing || e.altKey || e.metaKey || e.ctrlKey || e.shiftKey || !choices.length) return;
  const delta = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
  if (delta) {
    e.preventDefault();
    const list = $("choose-results");
    list.selectedIndex = Math.min(choices.length - 1, Math.max(0, list.selectedIndex + delta));
  }
};
$("choose-results").ondblclick = () => $("choose-form").requestSubmit();
$("choose-form").onsubmit = e => {
  e.preventDefault();
  const choice = choices[$("choose-results").selectedIndex];
  if (!choice) return;
  $("choose").close();
  select(choice.target);
};
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && document.body.classList.contains("drawer")) {
    setDrawer(false); $("sidebar").focus(); return;
  }
  if (!connection?.ready || document.querySelector("dialog[open]") || document.body.classList.contains("drawer")) return;
  if (!e.target.closest?.(".terminal-host") && e.target.closest?.("input,textarea,select,[contenteditable]:not([contenteditable=false])")) return;
  const hit = connection.keymap.match(e);
  if (!hit) return;
  e.preventDefault(); e.stopImmediatePropagation();
  // A key bound to a Lua function goes to client.key, which runs the
  // function and passes the key on to the block if it declines.
  if (hit.binding?.action === "client.key.forward") forwardKey(keyEvent(e), hit.prefix);
  else if (hit.binding && (!e.repeat || hit.binding.repeats)) perform(hit.binding.action, hit.binding.args, "key");
}, true);
$("sidebar").onclick = () => setDrawer(!document.body.classList.contains("drawer"));
$("scrim").onclick = () => setDrawer(false);
$("rail-close").onclick = () => { setDrawer(false); $("sidebar").focus(); };
function keyboardViewport() {
  const view = window.visualViewport;
  $("shell").style.height = small.matches && view?.scale === 1 ? `${view.height}px` : "";
}
window.visualViewport?.addEventListener("resize", keyboardViewport);
keyboardViewport();
$("pane-select").onchange = () => select({...chosen,block_id:$("pane-select").value});
small.addEventListener("change", () => { setDrawer(false); if (connection?.ready) render(); });
window.addEventListener("online", () => { if (connection) refresh(); });
document.addEventListener("visibilitychange", () => { if (!document.hidden && connection) refresh(); });
document.addEventListener("close", () => {
  if (connection?.deferred && !document.querySelector("dialog[open]")) refresh();
}, true);

document.addEventListener("click", e => {
  const b = e.target.closest("button");
  if (!b) return;
  if (b.hasAttribute("data-dismiss")) { b.closest("dialog")?.close(); return; }
  if (b.dataset.act) action(b.dataset.act, e);
  if (b.dataset.key) {
    const p = panes.get(chosen.block_id);
    if (!p || p.exited) return;
    const key = b.dataset.key;
    if (key === "ctrl") setCtrl(!ctrl);
    else {
      const arrows = {up:"A",down:"B",right:"C",left:"D"};
      const value = key === "esc" ? "\x1b" : key === "tab" ? "\t" :
        "\x1b" + (p.term.modes.applicationCursorKeysMode ? "O" : "[") + arrows[key];
      setCtrl(false);
      p.send(encoder.encode(value));
    }
    activeFocus();
  }
});

function action(kind, event) {
  if (!connection?.ready) { popup("connect"); return; }
  if ($("commands").open) $("commands").close();
  const {session,block} = objects();
  if (kind === "menu") { popup("commands"); return; }
  if (kind === "choose") {
    $("choose-query").value = "";
    filterChoices();
    popup("choose");
    $("choose-query").focus();
    return;
  }
  if (/^(focus-|next-|previous-|tab-|split-|move-|new-tab$)/.test(kind)) {
    if (session) navigate(kind, session.session_id, true);
    return;
  }
  if (kind === "close-window") {
    const c = connection;
    const ask = state => {
      if (connection !== c || !state || c.navigation || document.querySelector("dialog[open]")) return;
      const {session_id, window_id} = state.target;
      const win = state.session?.windows.find(w => w.window_id === window_id);
      if (!win) return;
      confirmClose = () => closeUndoable("session.close_window", {session_id, window_id}, `Closed tab “${win.label}”.`);
      $("confirm-title").textContent = "Close tab?";
      $("confirm-note").textContent = `All processes in “${win.label}” will be stopped. Undo Close (Shift Cmd T) reopens it within a minute.`;
      popup("confirm");
    };
    if (c.navigation) c.navigation.then(ask);
    else ask({target:chosen, session});
    return;
  }
  if (kind === "close") { action(block ? "close-block" : "close-window"); return; }
  if (kind === "undo-close") { undoClose(); return; }
  if (kind === "font-reset") {
    fontSize = 14;
    stored.set("font-size", null);
    for (const p of panes.values()) { p.term.options.fontSize = fontSize; p.scheduleFit(); }
    activeFocus(); return;
  }
  if (kind === "account") { setDrawer(false); popup("settings"); owner.show(); return; }
  if (kind === "disconnect") { signOut(); return; }
  if (kind === "theme") { popup("appearance"); return; }
  if (kind === "clipboard" && block) {
    const pane = panes.get(block.block_id);
    const target = {session_id:session.session_id, block_id:block.block_id};
    showClipboard(event, {
      signal:pane.signal, label:block.label,
      read:args => api("rpc", {method:"POST", signal:pane.signal, body:{method:"block.method",
        payload:{...target, method:"clipboard_read", args}}}),
      paste:text => {
        if (pane.exited || pane.signal.aborted) throw new Error("This terminal is no longer accepting input.");
        pane.term.paste(text.replace(/\r?\n/g, "\r"));
      }
    });
    return;
  }
  if (kind === "larger" || kind === "smaller") {
    fontSize = Math.max(9, Math.min(28, fontSize + (kind === "larger" ? 1 : -1)));
    stored.set("font-size", String(fontSize));
    for (const p of panes.values()) { p.term.options.fontSize = fontSize; p.scheduleFit(); }
    activeFocus(); return;
  }
  // A floated pane starts centered over the tiled panes.
  if (kind === "float" && block) {
    layerCall("session.float_block", {block_id:block.block_id, bounds:[0.2, 0.15, 0.6, 0.6]});
    return;
  }
  if (kind === "maximize" && block && !small.matches && objects().window.blocks.length > 1) {
    api("rpc", {method:"POST", body:{method:"session.zoom_block", payload:{session_id:session.session_id, block_id:block.block_id}}}).then(() => refresh()).catch(() => refresh());
    return;
  }
  if (kind === "close-session" || kind === "close-block") {
    const isSession = kind === "close-session";
    if (isSession ? !session : !block) return;
    const target = isSession ? session : block;
    confirmClose = isSession ?
      () => closeUndoable("session.destroy", {session_id:session.session_id}, `Closed session “${target.label}”.`) :
      () => closeUndoable("block.close", {session_id:session.session_id, block_id:block.block_id}, `Closed pane “${target.label}”.`);
    $("confirm-title").textContent = `Close ${isSession ? "session" : "pane"}?`;
    $("confirm-note").textContent = (isSession ?
      `All processes in “${target.label}” will be stopped.` : `The process in “${target.label}” will be stopped.`) +
      " Undo Close (Shift Cmd T) reopens it within a minute.";
    popup("confirm"); return;
  }
  if (kind === "session" || (kind === "window" && session) || (["right","below"].includes(kind) && block)) {
    launchKind = kind;
    $("launch-form").reset();
    $("launch-form").querySelector("details").open = false;
    $("launch-form").dataset.target = (kind === "window" ? session.session_id : block?.block_id) ?? "";
    $("launch-title").textContent = ({session:"New session",window:"New window",right:"Split pane right",below:"Split pane below"})[kind];
    $("launch-error").textContent = "";
    setDrawer(false);
    popup("launch");
    $("label").focus();
  }
}
$("launch-form").onsubmit = async e => {
  e.preventDefault();
  const form = $("launch-form"), submit = form.querySelector('[type="submit"]');
  if (submit.disabled) return;
  const kind = launchKind, target = form.dataset.target;
  submit.disabled = true;
  try {
    const body = launchOptions($("label").value, $("cwd").value, $("argv").value);
    if (kind === "window") body.session_id = target;
    if (kind === "right" || kind === "below") Object.assign(body, {block_id:target,direction:kind});
    const path = kind === "session" ? "sessions" : kind === "window" ? "windows" : "splits";
    const ids = await api(path,{method:"POST",body});
    $("launch").close();
    await refresh(ids);
    activeFocus();
  } catch (err) {
    if (err.name !== "AbortError") $("launch-error").textContent = err.message;
  } finally { submit.disabled = false; }
};
$("confirm-form").onsubmit = async e => {
  e.preventDefault();
  const submit = $("confirm-form").querySelector('[type="submit"]');
  if (submit.disabled) return;
  submit.disabled = true;
  try {
    await confirmClose();
    $("confirm").close();
    await refresh();
    activeFocus();
  } catch (err) {
    if (err.name !== "AbortError") { $("confirm").close(); notify(err.message); }
  } finally { submit.disabled = false; }
};

// Closes the workspace issues stay undoable for a minute: the server holds
// what they close for this client, and client.undo_close reopens it.
async function closeUndoable(method, payload, done) {
  await api("rpc", {method:"POST", body:{method, payload:{...payload, undoable:true}}});
  notify(done, true);
}
async function undoClose() {
  const c = connection;
  try {
    const ids = await api("rpc", {method:"POST", body:{method:"client.undo_close", payload:{}}});
    notify("");
    if (connection === c) await refresh({session_id:ids.session_id, window_id:ids.window_id, block_id:ids.block_id});
    activeFocus();
  } catch (err) {
    if (err.name !== "AbortError") notify(err.message);
  }
}

async function loadKeymap(c) {
  try {
    const km = await api("rpc", {method:"POST", body:{method:"client.keymap", payload:keymapRequest()}});
    if (connection !== c) return;
    c.keymap = new Keymap(km.bindings ?? [], {actions:km.actions ?? [], modes:km.modes ?? []});
  } catch (err) {
    if (connection === c && err.name !== "AbortError") notify(`Keyboard shortcuts unavailable: ${err.message}`);
  }
}

// perform runs an action by name: this client's own, or the server's, which
// may queue client actions for this client to perform after it.
async function perform(name, args, origin) {
  const c = connection;
  if (name === "client.mode.enter") { c.keymap.enter(args?.name); return; }
  if (name === "client.mode.exit") { c.keymap.exit(); return; }
  if (name === "client.mode.exit_all") { c.keymap.exitAll(); return; }
  const command = workspaceCommand(name, args ?? {});
  if (command) { action(command); return; }
  const {session, block} = objects();
  const payload = {action:name, origin};
  if (args && Object.keys(args).length) payload.args = args;
  if (session) payload.session_id = session.session_id;
  if (block && name.includes(".")) payload.block_id = block.block_id;
  try {
    const res = await api("rpc", {method:"POST", body:{method:"client.action", payload}});
    for (const q of res.client_actions ?? []) if (connection === c) await perform(q.action, q.args, origin);
  } catch (err) {
    if (connection === c && err.name !== "AbortError") notify(err.message);
  }
}

// confirmOpen shows what another client, such as rex open, asks this page
// to open, and opens it once the person agrees: a page may only open a new
// one when they click. open runs from that click.
function confirmOpen(title, note, label, open) {
  return new Promise(resolve => {
    const d = $("open-url");
    const done = ok => { d.onclose = null; d.close(); resolve(ok); };
    $("open-url-title").textContent = title;
    $("open-url-note").textContent = note;
    $("open-url-form").querySelector('[type="submit"]').textContent = label;
    $("open-url-form").onsubmit = e => { e.preventDefault(); open(); done(true); };
    $("open-url-cancel").onclick = () => done(false);
    d.onclose = () => resolve(false);
    popup("open-url");
  });
}

const refused = {code:"refused", message:"the link was not opened"};

// openLink answers client.url.open as Rex's apps do. A link to localhost
// names the server's computer: it opens as it is when this page runs there,
// and a browser elsewhere cannot forward the port. A file link names a file
// there: the page downloads it and opens the copy.
async function openLink(c, ev) {
  const url = String(ev.args?.url ?? "");
  const link = classifyLink(url);
  if (link.kind === "invalid") return {error:{code:"invalid_argument", message:link.message}};
  if (link.kind === "unsafe") return {error:{code:"not_supported", message:`OpenRex in a browser cannot open ${url}`}};
  if (link.kind === "file") return openFile(c, ev, link.path);
  if (link.kind === "local" && !isLoopbackHost(location.hostname))
    return {error:{code:"not_supported", message:`Couldn't forward link: ${link.url} is on the server's computer, and a browser can't forward a port. Run openrex forward open ${link.url} on this computer.`}};
  const native = hostOpen({url:link.url});
  if (native) {
    const r = await native;
    return r.ok ? {result:null} : {error:{code:"refused", message:r.message || refused.message}};
  }
  const title = link.kind === "app" ? `Open this ${link.scheme} link?` : "Open link?";
  const opened = await confirmOpen(title, link.url, "Open", () => window.open(link.url, "_blank", "noopener,noreferrer"));
  return opened ? {result:null} : {error:refused};
}

// openFile downloads a file from the terminal the request came from, with
// that terminal's download_begin, and opens the copy.
async function openFile(c, ev, path) {
  if (!ev.session_id || !ev.block_id)
    return {error:{code:"invalid_argument", message:"OpenRex can't tell which terminal to download the file from. Run the command in an OpenRex terminal."}};
  let begun, blob;
  try {
    begun = await api("rpc", {method:"POST", body:{method:"com.superlogical.terminal.download_begin",
      payload:{session_id:ev.session_id, block_id:ev.block_id, args:{ref:`download:${crypto.randomUUID()}`, path}}}});
    notify(`Downloading ${begun.name} to open`);
    const response = await fetch(`/api/data?ticket=${encodeURIComponent(begun.ticket)}`, {
      mode:"same-origin", credentials:"omit", redirect:"error", cache:"no-store", referrerPolicy:"same-origin",
      headers:{Authorization:`Bearer ${c.token}`, "OpenRex-Client":c.clientID}, signal:c.controller.signal,
    });
    if (!response.ok) throw Error(`Server returned HTTP ${response.status}.`);
    blob = await response.blob();
  } catch (err) {
    if (connection === c) notify("");
    return {error:{code:"failed", message:`Couldn't download ${path}: ${err.message}`}};
  }
  if (connection === c) notify("");
  const native = hostOpen({file:begun.name, data:await blobBase64(blob)});
  if (native) {
    const r = await native;
    return r.ok ? {result:null} : {error:{code:"refused", message:r.message || refused.message}};
  }
  const type = viewType(begun.name);
  const opened = await confirmOpen(`Open a copy of ${begun.name}?`, `${begun.path} on the server's computer, ${blob.size} bytes.`, type ? "Open" : "Download", () => {
    // A copy opens as a type that runs nothing, or else is saved.
    const href = URL.createObjectURL(type ? new Blob([blob], {type}) : blob);
    if (type) window.open(href, "_blank");
    else Object.assign(document.createElement("a"), {href, download:begun.name}).click();
    setTimeout(() => URL.revokeObjectURL(href), 60_000);
  });
  return opened ? {result:null} : {error:refused};
}

function blobBase64(blob) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).replace(/^[^,]*,/, ""));
    r.onerror = () => reject(r.error);
    r.readAsDataURL(blob);
  });
}

// answer replies to a request another client made of this one.
async function answer(c, request) {
  const ev = request.payload ?? {};
  let reply;
  if (request.type === "client_perform_requested" && ev.action === "client.url.open") {
    reply = {call_id:ev.call_id, ...await openLink(c, ev)};
  } else if (request.type === "client_perform_requested") {
    const command = workspaceCommand(ev.action, ev.args ?? {});
    if (command && connection === c) {
      action(command);
      reply = {call_id:ev.call_id, result:null};
    } else reply = {call_id:ev.call_id, error:{code:"not_supported", message:`OpenRex does not perform "${ev.action}"`}};
  } else if (request.type === "client_prompt_requested") {
    showPrompt(c, ev); return;
  } else if (request.type === "client_prompt_ended") {
    if (c.prompt?.call_id === ev.call_id) { c.prompt = null; $("prompt").close(); }
    return;
  } else if (request.type === "client_call_requested") {
    reply = {call_id:ev.call_id, error:{code:"not_supported", message:"this client is connected to no other server"}};
  } else return;
  try { await api("rpc", {method:"POST", body:{method:"client.reply", payload:reply}}); }
  catch { /* The request may have timed out. */ }
}

try {
  engine = await loadEngine();
  connect(linkToken ?? stored.get("token") ?? deviceKey.get());
} catch {
  signOut("The local Ghostty engine could not load. Reload this page in a browser with WebAssembly support.", false);
  $("connect-form").querySelector("button").disabled = true;
}

// A rex.ui question from an action in init.lua. The first app to answer
// ends it everywhere; the server tells the others to close theirs.
function showPrompt(c, ev) {
  const p = ev.prompt ?? {};
  c.prompt = ev;
  $("prompt-title").textContent = p.title ?? "";
  const items = $("prompt-items");
  items.replaceChildren();
  items.hidden = p.kind !== "pick";
  for (const it of p.kind === "pick" ? p.items ?? [] : []) {
    const label = el("label", "prompt-item");
    const input = document.createElement("input");
    input.type = p.multiple ? "checkbox" : "radio";
    input.name = "prompt-choice"; input.value = it.id; input.checked = !!it.selected;
    label.append(input, el("span", "", it.title ?? it.id));
    if (it.subtitle) label.append(el("small", "", it.subtitle));
    if (it.detail) label.append(el("small", "prompt-detail", it.detail));
    items.append(label);
  }
  const typed = p.kind === "input" || p.allow_other;
  $("prompt-text").hidden = $("prompt-text-label").hidden = !typed;
  $("prompt-text-label").textContent = p.kind === "input" ? "Answer" : "Other";
  $("prompt-text").value = p.value ?? "";
  $("prompt-text").placeholder = p.placeholder ?? "";
  $("prompt-confirm").textContent = p.confirm || "OK";
  popup("prompt");
  (typed && p.kind === "input" ? $("prompt-text") : items.querySelector("input") ?? $("prompt-confirm")).focus();
}
async function replyPrompt(result) {
  const c = connection, ev = c?.prompt;
  if (!ev) return;
  c.prompt = null;
  $("prompt").close();
  try { await api("rpc", {method:"POST", body:{method:"client.reply", payload:{call_id:ev.call_id, result}}}); }
  catch (err) { if (err.name !== "AbortError" && err.status !== 404) notify(err.message); }
}
$("prompt-form").onsubmit = e => {
  e.preventDefault();
  const p = connection?.prompt?.prompt;
  if (!p) return;
  if (p.kind === "input") { replyPrompt({text:$("prompt-text").value}); return; }
  const ids = [...$("prompt-items").querySelectorAll("input:checked")].map(i => i.value);
  if (ids.length) replyPrompt({ids});
  else if (p.allow_other && $("prompt-text").value) replyPrompt({text:$("prompt-text").value});
};
$("prompt-cancel").onclick = () => replyPrompt({cancelled:true});
$("prompt").addEventListener("cancel", e => { e.preventDefault(); replyPrompt({cancelled:true}); });

async function forwardKey(key, prefix) {
  const {session, block} = objects();
  if (!session) return;
  const payload = {session_id:session.session_id, key};
  if (block) payload.block_id = block.block_id;
  if (prefix.length) payload.prefix = prefix;
  try { await api("rpc", {method:"POST", body:{method:"client.key", payload}}); }
  catch (err) { if (err.name !== "AbortError") notify(err.message); }
}
