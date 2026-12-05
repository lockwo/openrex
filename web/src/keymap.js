// The workspace is a Rex client: it declares the actions it performs and its
// default shortcuts, asks the server for its keymap (client.keymap), and runs
// the first available binding for each key. Bindings from init.lua stack
// above these defaults, so a config file can rebind or unbind any of them.

// Actions this client performs, by Rex name. The workspace action each one
// maps to is in `run`, or computed from the arguments for those with args.
export const CLIENT_ACTIONS = [
  {name:"client.palette.toggle", title:"Command Palette…", category:"App"},
  {name:"client.settings", title:"Settings…", category:"App"},
  {name:"client.url.open", title:"Open URL", category:"App", description:"Opens a URL with the app this computer uses for it, such as the browser.", args:{type:"object", properties:{url:{type:"string", description:"The URL to open, with its scheme, such as https://example.com."}}, required:["url"], additionalProperties:false}},
  {name:"client.close", title:"Close", category:"Window", description:"Closes the focused pane, else the selected tab."},
  {name:"session.new", title:"New Session", category:"Session"},
  {name:"session.switch", title:"Change Session…", category:"Session"},
  {name:"session.close", title:"Close Session", category:"Session"},
  {name:"session.undo_close", title:"Undo Close", category:"Session", description:"Reopens the pane you closed most recently. Repeat to reopen the one before."},
  {name:"client.tab.new", title:"New Tab", category:"Tab"},
  {name:"client.tab.close", title:"Close Tab", category:"Tab"},
  {name:"client.tab.next", title:"Show Next Tab", category:"Tab"},
  {name:"client.tab.previous", title:"Show Previous Tab", category:"Tab"},
  {name:"client.tab.goto", title:"Go to Tab", category:"Tab", args:{type:"object", properties:{index:{type:"integer"}}, required:["index"], additionalProperties:false}},
  {name:"client.tab.move.backward", title:"Move Tab Backward", category:"Tab"},
  {name:"client.tab.move.forward", title:"Move Tab Forward", category:"Tab"},
  {name:"pane.split", title:"Split Pane", category:"Pane", args:{type:"object", properties:{direction:{type:"string", enum:["left","right","up","down"]}}, additionalProperties:false}},
  {name:"pane.split.left", title:"Split Pane Left", category:"Pane"},
  {name:"pane.split.right", title:"Split Pane Right", category:"Pane"},
  {name:"pane.split.up", title:"Split Pane Up", category:"Pane"},
  {name:"pane.split.down", title:"Split Pane Down", category:"Pane"},
  {name:"pane.focus", title:"Focus Pane", category:"Pane", args:{type:"object", properties:{direction:{type:"string", enum:["left","right","up","down"]}, wrap:{type:"boolean"}}, required:["direction"], additionalProperties:false}},
  {name:"pane.focus.left", title:"Focus Pane Left", category:"Pane"},
  {name:"pane.focus.right", title:"Focus Pane Right", category:"Pane"},
  {name:"pane.focus.up", title:"Focus Pane Up", category:"Pane"},
  {name:"pane.focus.down", title:"Focus Pane Down", category:"Pane"},
  {name:"pane.focus_next", title:"Focus Next Pane", category:"Pane"},
  {name:"pane.focus_previous", title:"Focus Previous Pane", category:"Pane"},
  {name:"pane.float", title:"Float Pane", category:"Pane"},
  {name:"pane.zoom", title:"Zoom Pane", category:"Pane"},
  {name:"pane.close", title:"Close Pane", category:"Pane"},
  {name:"pane.go_to", title:"Go to Anything…", category:"Pane"},
  {name:"client.font.increase", title:"Increase Font Size", category:"View"},
  {name:"client.font.decrease", title:"Decrease Font Size", category:"View"},
  {name:"client.font.reset", title:"Reset Font Size", category:"View"},
  {name:"client.theme.change", title:"Change Theme…", category:"View"},
  {name:"client.launch.window", title:"New Window…", category:"Tab", description:"Asks for a label, directory and command, then opens a window."},
  {name:"client.launch.split_right", title:"Split Right…", category:"Pane", description:"Asks for a label, directory and command, then splits to the right."},
  {name:"client.launch.split_down", title:"Split Below…", category:"Pane", description:"Asks for a label, directory and command, then splits below."},
].map(a => ({kind:"client", ...a}));

const known = new Set(CLIENT_ACTIONS.map(a => a.name));

// Rex for Mac's default shortcuts for the actions above, and this client's
// own Ctrl+Shift shortcuts for keyboards where the browser keeps Cmd.
export const DEFAULT_BINDINGS = [
  ["shift+cmd+p", "client.palette.toggle"], ["cmd+,", "client.settings"], ["cmd+w", "client.close"],
  ["cmd+n", "session.new"], ["cmd+k", "session.switch"], ["shift+cmd+t", "session.undo_close"],
  ["cmd+t", "client.tab.new"], ["alt+cmd+w", "client.tab.close"],
  ["ctrl+tab", "client.tab.next"], ["shift+cmd+]", "client.tab.next"],
  ["ctrl+shift+tab", "client.tab.previous"], ["shift+cmd+[", "client.tab.previous"],
  ...[1,2,3,4,5,6,7,8].map(n => [`cmd+[Digit${n}]`, "client.tab.goto", {index:n}]),
  ["cmd+[Digit9]", "client.tab.goto", {index:-1}],
  ["ctrl+shift+up", "client.tab.move.backward"], ["ctrl+shift+down", "client.tab.move.forward"],
  ["shift+cmd+left", "pane.split.left"], ["cmd+d", "pane.split.right"], ["shift+cmd+right", "pane.split.right"],
  ["shift+cmd+up", "pane.split.up"], ["shift+cmd+d", "pane.split.down"], ["shift+cmd+down", "pane.split.down"],
  ["alt+cmd+left", "pane.focus.left"], ["alt+cmd+right", "pane.focus.right"],
  ["alt+cmd+up", "pane.focus.up"], ["alt+cmd+down", "pane.focus.down"],
  ["cmd+]", "pane.focus_next"], ["cmd+[", "pane.focus_previous"],
  ["alt+cmd+enter", "pane.float"], ["shift+cmd+enter", "pane.zoom"], ["cmd+p", "pane.go_to"],
  ["shift+cmd+=", "client.font.increase"], ["cmd+=", "client.font.increase"], ["cmd+-", "client.font.decrease"],
  ["cmd+[Digit0]", "client.font.reset"],
  ["ctrl+shift+d", "client.launch.split_right"], ["ctrl+shift+e", "client.launch.split_down"],
  ["ctrl+shift+z", "pane.zoom"], ["ctrl+shift+t", "client.launch.window"],
].map(([key, action, args]) => ({keys:[key], action, ...(args ? {args} : {})}));

export function keymapRequest() {
  return {actions:CLIENT_ACTIONS, server_actions:"all", defaults:[{name:"default", bindings:DEFAULT_BINDINGS}]};
}

// Until the server answers, the defaults apply as they would from the server:
// later bindings sit above earlier ones on the same key.
export const fallbackBindings = () => [...DEFAULT_BINDINGS].reverse().map(b => ({...b, source:"default"}));

const named = {ArrowLeft:"left", ArrowRight:"right", ArrowUp:"up", ArrowDown:"down", Enter:"enter", Escape:"esc",
  Tab:"tab", " ":"space", Backspace:"backspace", Delete:"delete", Insert:"insert", Home:"home", End:"end",
  PageUp:"pageup", PageDown:"pagedown"};
// Bindings name keys without shift applied, so a shifted symbol maps back to
// the key that types it on a US layout.
const unshifted = {Digit0:"0", Digit1:"1", Digit2:"2", Digit3:"3", Digit4:"4", Digit5:"5", Digit6:"6", Digit7:"7",
  Digit8:"8", Digit9:"9", Minus:"-", Equal:"=", BracketLeft:"[", BracketRight:"]", Backslash:"\\", Semicolon:";",
  Quote:"'", Backquote:"`", Comma:",", Period:".", Slash:"/"};
// The same for an event without a code, by the character a US layout types.
const usShifted = {")":"0", "!":"1", "@":"2", "#":"3", "$":"4", "%":"5", "^":"6", "&":"7", "*":"8", "(":"9",
  "_":"-", "+":"=", "{":"[", "}":"]", "|":"\\", ":":";", "\"":"'", "~":"`", "<":",", ">":".", "?":"/"};
const physical = new Set([..."ABCDEFGHIJKLMNOPQRSTUVWXYZ"].map(c => "Key" + c)
  .concat([..."0123456789"].flatMap(d => ["Digit" + d, "Numpad" + d]),
    Array.from({length:25}, (_, i) => "F" + (i + 1)),
    ("Escape Tab Backspace Delete Insert Home End PageUp PageDown Space Enter CapsLock Pause ArrowLeft ArrowRight " +
     "ArrowUp ArrowDown Minus Equal BracketLeft BracketRight Backslash Semicolon Quote Backquote Comma Period Slash " +
     "IntlBackslash IntlYen IntlRo NumpadAdd NumpadSubtract NumpadMultiply NumpadDivide NumpadDecimal NumpadEqual " +
     "NumpadComma NumpadEnter").split(" ")));

// eventKeys spells a key press both ways a binding can name it: following
// the layout, such as cmd+d, and by position, such as cmd+[KeyD].
export function eventKeys(e) {
  if (e.defaultPrevented || e.isComposing || e.key === "Process" || e.key === "Dead" || e.getModifierState?.("AltGraph")) return [];
  if (["Shift","Control","Alt","Meta","CapsLock","OS"].includes(e.key)) return [];
  const mods = (e.ctrlKey ? "ctrl+" : "") + (e.altKey ? "alt+" : "") + (e.shiftKey ? "shift+" : "") + (e.metaKey ? "cmd+" : "");
  let key = named[e.key] ?? (/^F([1-9]|1\d|2[0-5])$/.test(e.key ?? "") ? e.key.toLowerCase() : null);
  if (!key && e.key?.length === 1) {
    const ch = e.key.toLowerCase();
    // Alt and shift change the character on a Mac; the key still names it.
    if ((e.shiftKey || e.altKey) && unshifted[e.code]) key = unshifted[e.code];
    else if (e.shiftKey && !e.code && usShifted[ch]) key = usShifted[ch];
    else if (e.altKey && /^Key[A-Z]$/.test(e.code ?? "")) key = e.code.slice(3).toLowerCase();
    else key = ch;
  }
  const out = [];
  if (key) out.push(mods + key);
  if (physical.has(e.code)) out.push(mods + `[${e.code}]`);
  return out;
}

// Keymap runs the server's resolved bindings: the first binding on a key
// whose action is available wins, a sequence waits for its next key, and a
// mode's bindings apply while it is active.
export class Keymap {
  constructor(bindings = fallbackBindings(), {actions = [], modes = []} = {}) {
    this.bindings = bindings;
    this.server = new Set(actions.map(a => a.name));
    this.modes = new Map(modes.map(m => [m.name, m]));
    this.active = [];
    this.prefix = [];
  }
  available(name) { return known.has(name) || this.server.has(name) || name === "client.key.forward" || name.startsWith("client.mode."); }
  // match returns {binding} to run, {pending:true} while a sequence waits,
  // {swallow:true} for a key a mode blocks, or null to pass the key on.
  match(e) {
    const spellings = eventKeys(e);
    if (!spellings.length) return null;
    if (this.prefix.length && spellings[0] === "esc") { this.prefix = []; return {swallow:true}; }
    const mode = this.active.at(-1);
    const step = this.prefix.length;
    const fits = b => b.keys.length > step && spellings.includes(b.keys[step]) && this.prefix.every((k, i) => b.keys[i] === k) && this.available(b.action);
    const pick = list => list.find(fits);
    let hit = mode ? pick(this.bindings.filter(b => b.mode === mode)) : null;
    if (!hit && mode) {
      const m = this.modes.get(mode);
      if (m?.exclusive) { this.prefix = []; return {swallow:true}; }
      if (step === 0 && m?.blocked?.some(k => k.length === 1 && spellings.includes(k[0]))) return {swallow:true};
    }
    hit ??= pick(this.bindings.filter(b => !b.mode));
    if (!hit) {
      const waiting = this.prefix.length > 0;
      this.prefix = [];
      return waiting ? {swallow:true} : null;
    }
    if (hit.keys.length > step + 1) {
      this.prefix.push(hit.keys[step]);
      return {pending:true};
    }
    const prefix = this.prefix;
    this.prefix = [];
    return {binding:hit, prefix};
  }
  enter(name) { if (this.modes.has(name) || this.bindings.some(b => b.mode === name)) this.active.push(name); }
  exit() { this.active.pop(); }
  exitAll() { this.active = []; }
}

// workspaceCommand maps a client action to the workspace's own command name,
// or null for an action this client does not perform.
export function workspaceCommand(action, args = {}) {
  const direct = {
    "client.palette.toggle":"menu", "client.settings":"account", "session.new":"session", "session.switch":"choose",
    "session.close":"close-session", "session.undo_close":"undo-close", "client.tab.new":"new-tab", "client.tab.close":"close-window",
    "client.tab.next":"next-window", "client.tab.previous":"previous-window", "client.tab.move.backward":"move-backward",
    "client.tab.move.forward":"move-forward", "pane.split.left":"split-left", "pane.split.right":"split-right",
    "pane.split.up":"split-up", "pane.split.down":"split-down", "pane.focus.left":"focus-left", "pane.focus.right":"focus-right",
    "pane.focus.up":"focus-up", "pane.focus.down":"focus-down", "pane.focus_next":"next-pane", "pane.focus_previous":"previous-pane",
    "pane.float":"float", "pane.zoom":"maximize", "pane.close":"close-block", "client.close":"close", "pane.go_to":"choose",
    "client.font.increase":"larger", "client.font.decrease":"smaller", "client.font.reset":"font-reset", "client.theme.change":"theme",
    "client.launch.window":"window", "client.launch.split_right":"right", "client.launch.split_down":"below",
  };
  if (direct[action]) return direct[action];
  const dir = args?.direction;
  if (action === "pane.split") return ["left","right","up","down"].includes(dir) ? `split-${dir}` : dir === undefined ? "split-right" : null;
  if (action === "pane.focus") return ["left","right","up","down"].includes(dir) ? `focus-${dir}` : null;
  if (action === "client.tab.goto" && Number.isInteger(args?.index) && args.index !== 0) return args.index < 0 ? "tab-last" : `tab-${args.index}`;
  return null;
}

// keyEvent describes a key press as client.key takes it, so Lua functions
// bound to the key can see it and the block can receive it.
export function keyEvent(e) {
  const mods = [e.shiftKey && "shift", e.ctrlKey && "ctrl", e.altKey && "alt", e.metaKey && "super"].filter(Boolean).join("+");
  const code = e.code || "Unidentified";
  const key = /^F\d+$/.test(code) ? code.toLowerCase() : code.replace(/([a-z0-9])([A-Z0-9])/g, "$1_$2").toLowerCase();
  const base = unshifted[e.code] ?? (/^Key[A-Z]$/.test(e.code ?? "") ? e.code.slice(3).toLowerCase() : e.key?.length === 1 ? e.key.toLowerCase() : "");
  return {key, mods, action:e.repeat ? "repeat" : "press", text:e.key?.length === 1 && !e.ctrlKey && !e.metaKey ? e.key : "",
    unshifted_codepoint:base ? base.codePointAt(0) : 0, composing:false};
}
