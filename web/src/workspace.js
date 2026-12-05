function button(text, style, activate) {
  const node = document.createElement('button');
  node.type = 'button';
  node.textContent = text;
  node.title = text;
  node.className = style;
  node.onclick = activate;
  return node;
}

export function programSummary(record) {
  if (!record?.state) return '';
  return [record.kind || record.state, record.progress == null ? '' : `${record.progress}%`, record.title || record.msg].filter(Boolean).join(': ');
}

export function sessionTree(sessions, choose) {
  const list = document.createDocumentFragment();
  for (const s of sessions) {
    const sId = s.session_id;
    const group = document.createElement('section');
    const name = button(s.label, 'session', () => choose({session_id:sId}));
    name.dataset.session = sId;
    group.append(name);
    for (const w of s.windows) {
      const target = {session_id:sId, window_id:w.window_id};
      const win = button(w.label, 'rail-window', () => choose(target));
      win.dataset.window = w.window_id;
      group.append(win);
      for (const b of w.blocks) {
        const label = b.program_status?.app || b.label;
        const entry = button('', 'rail-pane', () => choose({...target, block_id:b.block_id}));
        entry.dataset.block = b.block_id;
        const text = document.createElement('span');
        text.className = 'caption';
        text.textContent = label;
        const detail = b.exit_code != null ? `Exited ${b.exit_code}` : programSummary(b.program_status);
        entry.title = [b.label, label === b.label ? '' : label, detail, b.program_status?.msg].filter(Boolean).join('\n');
        entry.append(text);
        if (detail) {
          const sub = document.createElement('small');
          sub.textContent = detail;
          text.append(sub);
        }
        group.append(entry);
      }
    }
    list.append(group);
  }
  return list;
}

// Preview continuously while dragging. Commit once on release, and once per
// keyboard action, so resizing does not write a snapshot for every pixel.
export function divider(vertical, initial, save) {
  const bar = document.createElement('div');
  bar.className = 'divider';
  bar.tabIndex = 0;
  bar.setAttribute('role','separator');
  bar.setAttribute('aria-label', vertical ? 'Resize pane widths' : 'Resize pane heights');
  bar.setAttribute('aria-orientation', vertical ? 'vertical' : 'horizontal');
  bar.setAttribute('aria-valuemin','10');
  bar.setAttribute('aria-valuemax','90');
  let percent = initial || 50;
  function set(value) {
    percent = Math.min(90, Math.max(10, Math.round(value)));
    const first = bar.previousElementSibling;
    if (first) first.style.flex = `0 0 calc(${percent}% - 3px)`;
    bar.setAttribute('aria-valuenow', String(percent));
  }
  bar.onkeydown = event => {
    const delta = vertical ? {ArrowLeft:-5,ArrowRight:5} : {ArrowUp:-5,ArrowDown:5};
    if (event.key in delta) { event.preventDefault(); set(percent + delta[event.key]); }
    else if (event.key === 'Home' || event.key === 'End') { event.preventDefault(); set(event.key === 'Home' ? 10 : 90); }
    else return;
    save(percent);
  };
  bar.onpointerdown = e => { if (e.button === 0) { e.preventDefault(); bar.focus(); bar.setPointerCapture(e.pointerId); } };
  bar.onpointermove = e => {
    if (!bar.hasPointerCapture(e.pointerId)) return;
    const rect = bar.parentElement.getBoundingClientRect();
    set(100 * (vertical ? (e.clientX - rect.left)/rect.width : (e.clientY - rect.top)/rect.height));
  };
  bar.onpointerup = e => { if (bar.hasPointerCapture(e.pointerId)) save(percent); };
  bar.ondblclick = () => { set(50); save(percent); };
  bar.setAttribute('aria-valuenow',String(percent));
  return {bar, apply: () => set(percent)};
}

// Bounds are [x, y, w, h] fractions of the window. Keep a layer inside it,
// at least 5% in each direction, on a 0.0001 grid.
export function fitBounds([x, y, w, h]) {
  const round = v => Math.round(v * 10000) / 10000;
  w = round(Math.min(1, Math.max(0.05, w)));
  h = round(Math.min(1, Math.max(0.05, h)));
  x = round(Math.min(1 - w, Math.max(0, x)));
  y = round(Math.min(1 - h, Math.max(0, y)));
  while (x + w > 1) x -= 1e-9;
  while (y + h > 1) y -= 1e-9;
  return [x, y, w, h];
}

// A floating layer drawn over the tiled panes at its bounds. Dragging its
// bar moves it and dragging its corner resizes it. On the focused bar, arrow
// keys move it and Shift+arrow keys resize it. Each gesture previews locally
// and commits once, as dividers do. The node outlives snapshots: update()
// moves and restacks it in place, because replacing it mid-gesture would
// drop the pointer capture and end the drag.
export function floatingLayer({bounds, label, depth, front, commit, raise, minimize}) {
  const node = document.createElement('section');
  node.className = 'layer';
  node.style.zIndex = String(depth + 1);
  node.setAttribute('aria-label', `Floating layer: ${label}`);
  let rect = fitBounds(bounds);
  let dragging = false;
  const place = () => {
    node.style.left = `${rect[0] * 100}%`; node.style.top = `${rect[1] * 100}%`;
    node.style.width = `${rect[2] * 100}%`; node.style.height = `${rect[3] * 100}%`;
  };
  place();
  const bar = document.createElement('div');
  bar.className = 'layer-bar';
  bar.tabIndex = 0;
  bar.setAttribute('role', 'group');
  bar.setAttribute('aria-label', `Move ${label}. Arrow keys move it, Shift and arrow keys resize it.`);
  bar.setAttribute('aria-keyshortcuts', 'ArrowLeft ArrowRight ArrowUp ArrowDown Shift+ArrowLeft Shift+ArrowRight Shift+ArrowUp Shift+ArrowDown');
  const title = document.createElement('span');
  title.className = 'layer-title';
  title.textContent = label;
  const hide = button('–', 'icon layer-minimize', () => minimize());
  hide.setAttribute('aria-label', `Minimize ${label}`);
  hide.title = 'Minimize floating layer';
  bar.append(title, hide);
  const grip = document.createElement('div');
  grip.className = 'layer-grip';
  grip.setAttribute('aria-hidden', 'true');
  const body = document.createElement('div');
  body.className = 'layer-body';
  node.append(bar, body, grip);
  const save = () => {
    const next = fitBounds(rect);
    rect = next;
    place();
    if (next.some((v, i) => v !== bounds[i])) commit(next);
  };
  bar.onkeydown = e => {
    const step = {ArrowLeft:[-1,0], ArrowRight:[1,0], ArrowUp:[0,-1], ArrowDown:[0,1]}[e.key];
    if (!step || e.altKey || e.metaKey || e.ctrlKey) return;
    e.preventDefault(); e.stopPropagation();
    const [dx, dy] = step.map(v => v * 0.02);
    rect = e.shiftKey ? fitBounds([rect[0], rect[1], rect[2] + dx, rect[3] + dy]) : fitBounds([rect[0] + dx, rect[1] + dy, rect[2], rect[3]]);
    save();
  };
  // drag follows a pointer from a start rectangle. resize changes size,
  // otherwise position.
  const drag = (handle, resize) => {
    let start;
    handle.onpointerdown = e => {
      if (e.button !== 0 || e.target.closest('button')) return;
      e.preventDefault();
      handle.setPointerCapture(e.pointerId);
      const plane = node.parentElement.getBoundingClientRect();
      start = {x:e.clientX, y:e.clientY, rect, w:plane.width, h:plane.height};
      dragging = true;
      if (resize) bar.focus();
      else handle.focus();
    };
    handle.onpointermove = e => {
      if (!start || !handle.hasPointerCapture(e.pointerId)) return;
      const dx = (e.clientX - start.x) / start.w, dy = (e.clientY - start.y) / start.h;
      const [x, y, w, h] = start.rect;
      rect = fitBounds(resize ? [x, y, Math.min(1 - x, w + dx), Math.min(1 - y, h + dy)] : [x + dx, y + dy, w, h]);
      place();
    };
    handle.onpointerup = e => {
      if (!start || !handle.hasPointerCapture(e.pointerId)) return;
      start = null; dragging = false;
      save();
    };
    handle.onpointercancel = () => { start = null; dragging = false; rect = fitBounds(bounds); place(); };
  };
  drag(bar, false);
  drag(grip, true);
  node.addEventListener('pointerdown', () => { if (!front) raise(); }, true);
  return {
    node, body, bar,
    update(next) {
      bounds = next.bounds; front = next.front;
      node.style.zIndex = String(next.depth + 1);
      if (dragging) return;
      rect = fitBounds(bounds);
      place();
    }
  };
}
