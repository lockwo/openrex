export function navigationCall(action, session, target = {}) {
  if (!session) return null;
  const payload = {session_id:session.session_id};
  if (action === 'new-tab' || action.startsWith('split-')) {
    const layout = {block:{flavor:'com.superlogical.terminal.shell'}};
    if (action === 'new-tab') return {method:'session.new_window', payload:{...payload, focus:true, layout}};
    if (!target.block_id) return null;
    const side = action.slice(6);
    return {method:'session.new_split', payload:{...payload, anchor_id:target.block_id,
      direction:['left','right'].includes(side) ? 'horizontal' : 'vertical',
      side:['left','up'].includes(side) ? 'before' : 'after', focus:true, layout}};
  }
  if (!session.windows.length) return null;
  if (action === 'move-backward' || action === 'move-forward') {
    const i = session.windows.findIndex(w => w.window_id === target.window_id);
    if (i < 0 || (action === 'move-backward' ? i === 0 : i === session.windows.length - 1)) return null;
    const before = session.windows[action === 'move-backward' ? i - 1 : i + 2];
    return {method:'session.move_window', payload:{...payload, window_id:target.window_id,
      ...(before ? {before_window_id:before.window_id} : {})}};
  }
  if (action.startsWith('tab-')) {
    // client.tab.goto counts from 1; Rex binds Cmd 9 to index -1, the last tab.
    const window = action === 'tab-last' ? session.windows.at(-1) : session.windows[Number(action.slice(4)) - 1];
    return window ? {method:'session.focus_window', payload:{...payload, window_id:window.window_id}} : null;
  }
  if (action.startsWith('focus-')) return {method:'session.focus_direction', payload:{...payload, direction:action.slice(6), wrap:true}};
  const method = {'next-window':'focus_next_window', 'previous-window':'focus_previous_window',
    'next-pane':'focus_next_pane', 'previous-pane':'focus_previous_pane'}[action];
  return method ? {method:`session.${method}`, payload:{...payload, wrap:true}} : null;
}

export function workspaceChoices(sessions, query) {
  const terms = query.trim().toLowerCase().split(/\s+/);
  const rows = [];
  function add(label, target, extra = '') {
    const text = (label + ' ' + extra).toLowerCase();
    if (terms.every(term => text.includes(term))) rows.push({label, target});
  }
  for (const s of sessions) {
    const session = {session_id:s.session_id};
    add(`Session: ${s.label}`, session);
    for (const w of s.windows) {
      const window = {...session, window_id:w.window_id};
      add(`Tab: ${s.label} / ${w.label}`, window);
      for (const b of w.blocks) {
        const program = b.program_status?.app;
        const name = program && program !== b.label ? `${b.label} (${program})` : b.label;
        add(`Pane: ${s.label} / ${w.label} / ${name}`, {...window, block_id:b.block_id}, b.title);
      }
    }
  }
  return rows;
}
