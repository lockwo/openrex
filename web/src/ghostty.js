import { Ghostty } from '@aurigax-ai/ghostty-web';

const paletteBytes = 256 * 3;

export async function loadEngine() {
  const response = await fetch(new URL('./ghostty-vt.wasm', import.meta.url), {
    mode: 'same-origin', credentials: 'omit', redirect: 'error'
  });
  if (!response.ok) throw new Error(`Terminal engine returned HTTP ${response.status}`);
  const ghostty = await Ghostty.fromBytes(await response.arrayBuffer());
  return {ghostty, defaultPalette: readPalette(ghostty)};
}

// Keep libghostty's own defaults, including entries that a previous theme changed.
export function readPalette(ghostty) {
  const core = ghostty.createTerminal(2, 1);
  const abi = ghostty.abi;
  try {
    return abi.with(paletteBytes, ptr => {
      abi.check('ghostty_terminal_get', core.rawHandle,
        abi.enumValue('GhosttyTerminalData', 'COLOR_PALETTE_DEFAULT'), ptr);
      return abi.bytes().slice(ptr, ptr + paletteBytes);
    });
  } finally { core.free(); }
}

// The binding's theme option configures only ANSI 0..15. Configure the full
// native default palette before it applies those 16 and refreshes the canvas.
// Unlike sending OSC 4 into the PTY stream this does not disturb a split VT
// sequence, and programs can override and reset indexed colors normally.
export function setPalette(engine, core, extendedAnsi = []) {
  const abi = engine.ghostty.abi;
  abi.with(paletteBytes, ptr => {
    const bytes = abi.bytes();
    bytes.set(engine.defaultPalette, ptr);
    for (const [i, hex] of extendedAnsi.entries()) {
      const rgb = parseInt(hex.slice(1), 16), at = ptr + (16 + i) * 3;
      bytes[at] = rgb >> 16;
      bytes[at + 1] = rgb >> 8;
      bytes[at + 2] = rgb;
    }
    core.setOption('COLOR_PALETTE', ptr);
  });
}

const utf8 = new TextEncoder();
const pointerInputs = new Set(['mousedown','mouseup','mousemove','wheel']);
export function inputBytes(text, event) {
  // The binding emits X10/VT200 coordinates as byte-valued characters on
  // onData. An identical string from the clipboard is ordinary Unicode.
  if (text.length === 6 && text.startsWith('\x1b[M') && pointerInputs.has(event?.type)) {
    return Uint8Array.from(text, c => c.charCodeAt(0));
  }
  if (event?.type === 'paste' || event?.inputType === 'insertFromPaste') text = text.replace(/\r?\n/g, '\r');
  return utf8.encode(text);
}

export function bufferPage(term, end = term.buffer.active.length) {
  const buffer = term.buffer.active;
  end = Math.min(end, buffer.length);
  const start = Math.max(0, end - Math.max(30, term.rows));
  const lines = [];
  for (let i = start; i < end; i++) lines.push(buffer.getLine(i)?.translateToString(true) ?? '');
  return {text:lines.join('\n').trimEnd(), start, end};
}
