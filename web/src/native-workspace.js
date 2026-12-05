// Native clients receive display data only. Keep credentials, terminal output and
// program-supplied messages inside the web view for the connected origin.
const channel = window === window.top && (window.webkit?.messageHandlers?.workspaceSummary || window.chrome?.webview);
let previous, previousSessions, previousSelected;

export function publishWorkspace(sessions, selected) {
  if (!channel || (sessions === previousSessions && selected === previousSelected)) return;
  previousSessions = sessions;
  previousSelected = selected;
  const rows = sessions?.slice(0, 512).map(s => {
    let live = 0, exited = 0, working = 0, blocked = 0;
    for (const w of s.windows) for (const b of w.blocks) {
      if (b.exit_code != null) { exited++; continue; }
      live++;
      if (b.program_status?.state === 'working') working++;
      if (b.program_status?.state === 'blocked') blocked++;
    }
    return {id:s.session_id, label:s.label.slice(0, 128), live, exited, working, blocked};
  }) ?? null;
  const message = JSON.stringify({kind:'openrex.workspace.v1', sessions:rows, total:sessions?.length ?? 0, selected:rows?.some(r => r.id === selected) ? selected : null});
  if (message !== previous) { channel.postMessage(message); previous = message; }
}

// Only the WebView2 host can send this event. A session button already owns the
// app's click/selection behavior. IDs are data, never selectors or script.
if (channel && channel === window.chrome?.webview) channel.addEventListener('message', ({data}) => {
  if (data?.kind !== 'openrex.select.v1' || typeof data.id !== 'string' || document.getElementById('account')?.dataset.online !== 'true') return;
  for (const button of document.querySelectorAll('#sessions button[data-session]')) {
    if (button.dataset.session === data.id) { button.click(); return; }
  }
});

// A native host opens links and downloaded files on its own computer, with
// the confirmation its platform's Rex app shows. hostOpen hands it one and
// resolves with {ok, message}, or returns null in a plain browser.
const opener = window === window.top && (window.webkit?.messageHandlers?.openLink || window.chrome?.webview);
const opening = new Map();
let openSeq = 0;

export function hostOpen(request) {
  if (!opener) return null;
  const id = String(++openSeq);
  const message = JSON.stringify({kind:'openrex.open.v1', id, ...request});
  if (opener !== window.chrome?.webview) {
    // WKScriptMessageHandlerWithReply answers the message itself.
    return opener.postMessage(message).then(reply => JSON.parse(reply), err => ({ok:false, message:String(err?.message ?? err)}));
  }
  return new Promise(resolve => { opening.set(id, resolve); opener.postMessage(message); });
}

if (opener && opener === window.chrome?.webview) opener.addEventListener('message', ({data}) => {
  if (data?.kind !== 'openrex.opened.v1' || typeof data.id !== 'string') return;
  const resolve = opening.get(data.id);
  opening.delete(data.id);
  resolve?.({ok:data.ok === true, message:typeof data.message === 'string' ? data.message : ''});
});
