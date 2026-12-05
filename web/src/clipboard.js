// Program copies are server-side text, not the host's system clipboard.
// Only a real click on Copy may call the browser clipboard API. Pasting on
// this device uses the browser's normal paste gesture inside the preview.
const utf8 = new TextEncoder();

export async function readProgramCopy(read, signal) {
  let id = 0, offset = 0, total;
  const chunks = [];
  for (;;) {
    signal.throwIfAborted();
    const page = await read({id, offset});
    signal.throwIfAborted();
    if (!Number.isSafeInteger(page.id) || page.id < 1 || (id && id !== page.id) ||
        !Number.isSafeInteger(page.total) || page.total < 0 || page.total > 6 * 1024 * 1024 ||
        (total !== undefined && page.total !== total) || typeof page.data !== 'string') {
      throw new Error('Invalid program copy.');
    }
    id = page.id;
    total = page.total;
    const length = utf8.encode(page.data).length;
    offset += length;
    if (offset > total || page.eof !== (offset === total) || (!page.eof && !length)) {
      throw new Error('Incomplete program copy.');
    }
    chunks.push(page.data);
    if (page.eof) return chunks.join('');
  }
}

export function showClipboard(event, {signal, read, paste, label}) {
  if (event?.type !== 'click' || !event.isTrusted || signal.aborted) return;
  const dialog = document.createElement('dialog');
  dialog.id = 'clipboard-transfer';
  const reading = new AbortController();
  dialog.setAttribute('aria-label', 'Transfer clipboard text');
  const add = (tag, text) => {
    const node = document.createElement(tag);
    node.textContent = text;
    dialog.append(node);
    return node;
  };
  add('h2', 'Clipboard');
  add('p', `Terminal: ${label || 'selected pane'} on ${location.host}`);
  add('p', 'Load text a program copied in this pane, or paste from this device into the box. Review the text before sending it.');
  const text = add('textarea', '');
  text.setAttribute('aria-label', 'Text to transfer');
  text.rows = 6;
  text.spellcheck = false;
  const status = add('p', 'Plain text only. Program copies expire after about a minute.');
  status.setAttribute('role', 'status');
  const actions = add('div', '');
  actions.className = 'commands';
  const button = (name, handler) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = name;
    b.addEventListener('click', e => {
      if (e.isTrusted && dialog.open && !signal.aborted) handler();
    });
    actions.append(b);
    return b;
  };
  let version = 0, original;
  // A textarea normalizes CRLF to LF. Keep an unmodified program copy exact.
  const value = () => original ?? text.value;
  text.addEventListener('input', () => { version++; original = undefined; });
  const load = button('Load program copy', async () => {
    const start = version;
    load.disabled = true;
    try {
      const data = await readProgramCopy(read, reading.signal);
      if (!dialog.open || version !== start) return;
      text.value = data;
      original = data;
      status.textContent = 'Program copy loaded. Nothing has been copied to this device.';
    } catch (err) {
      if (dialog.open && !signal.aborted) status.textContent = err.status === 404 ? 'No recent program copy for this terminal.' : err.message;
    } finally { load.disabled = false; }
  });
  button('Copy to this device', async () => {
    try {
      if (!navigator.clipboard?.writeText || !window.isSecureContext) throw new Error();
      await navigator.clipboard.writeText(value());
      status.textContent = 'Copied to this device.';
    } catch {
      text.focus();
      text.select();
      status.textContent = 'Use the Copy command on this device to copy the selected text.';
    }
  });
  button('Paste into terminal', async () => {
    const data = value();
    if (!data) return;
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(data)) {
      status.textContent = 'This text contains hidden terminal controls. Remove them before pasting.';
      return;
    }
    try { await paste(data); if (dialog.open) dialog.close(); }
    catch (err) { status.textContent = err.message; }
  });
  button('Close', () => dialog.close());
  const close = () => { if (dialog.open) dialog.close(); };
  signal.addEventListener('abort', close, {once:true});
  dialog.addEventListener('close', () => {
    reading.abort();
    original = undefined;
    signal.removeEventListener('abort', close);
    text.value = '';
    dialog.remove();
  }, {once:true});
  document.body.append(dialog);
  dialog.showModal();
}
