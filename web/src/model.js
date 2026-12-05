export function fragmentCredential(hash) {
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  return params.has("token") ? params.get("token") : null;
}

export function selection(sessions, preferred = {}) {
  const session = sessions.find(s => s.session_id === preferred.session_id) ?? sessions[0];
  const window = session?.windows.find(w => w.window_id === preferred.window_id) ??
    session?.windows.find(w => w.window_id === session.active_window_id) ?? session?.windows[0];
  const block = window?.blocks.find(b => b.block_id === preferred.block_id) ??
    window?.blocks.find(b => b.block_id === window.focused_block_id) ?? window?.blocks[0];
  return {
    session_id: session?.session_id ?? null,
    window_id: window?.window_id ?? null,
    block_id: block?.block_id ?? null
  };
}

// Servers without a layout tree supply traversal order and split directions.
// Prefer the server's actual topology when present (see render).
export function paneTree(blocks) {
  if (!blocks.length) return null;
  let tree = { block_id: blocks.at(-1).block_id };
  for (let i = blocks.length - 2; i >= 0; i--) {
    tree = {
      direction: blocks[i + 1].direction === "below" ? "below" : "right",
      first: { block_id: blocks[i].block_id },
      second: tree
    };
  }
  return tree;
}

export function encodeBytes(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(text);
}

export function outputChunk(offset, message, streamId) {
  const { start, next, data, exit_code } = message;
  if (!Number.isSafeInteger(start) || start < 0 || !Number.isSafeInteger(next) ||
      next < start || typeof data !== "string" ||
      (exit_code !== null && !Number.isInteger(exit_code))) {
    throw new Error("Invalid terminal output offsets or exit status.");
  }
  if ((streamId && message.stream_id && streamId !== message.stream_id) ||
      (start < offset && start === next && data === "")) return null;
  if (start < offset) throw new Error("Overlapping terminal output.");
  const binary = atob(data);
  if (next - start !== binary.length) throw new Error("Incomplete terminal output.");
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  return { bytes, next, truncated: start > offset, exit: exit_code };
}

export function launchOptions(label, cwd, argv) {
  const options = {};
  if (label.trim()) options.label = label.trim();
  if (cwd.trim()) options.cwd = cwd.trim();
  if (argv.trim()) {
    let args;
    try { args = JSON.parse(argv); } catch { throw new Error("Enter arguments as a JSON array of strings."); }
    if (!Array.isArray(args) || !args.length || !args.every(a => typeof a === "string") ||
        !args[0].length) throw new Error("Provide an executable followed by optional string arguments.");
    options.argv = args;
  }
  return options;
}
