import palettes from './palettes.json' with { type: 'json' };

const ansiNames = ['black','red','green','yellow','blue','magenta','cyan','white',
  'brightBlack','brightRed','brightGreen','brightYellow','brightBlue','brightMagenta','brightCyan','brightWhite'];
const byID = new Map(palettes.map(p => [p.id,p]));

export function themeOptions(select, mode, saved) {
  select.replaceChildren(new Option('Default', ''));
  for (const p of palettes) if (p.appearance === mode) select.add(new Option(p.name, p.id));
  select.value = byID.get(saved)?.appearance === mode ? saved : '';
}

// UI colors and the VT palette are separate in the reference. In particular,
// a terminal's indexed colors 16..255 need not be the standard xterm cube.
export function applyPalette(root, mode, id) {
  const p = byID.get(id);
  root.dataset.mode = mode;
  for (const key of ['rail','bar','ink','muted','line','hover','active','accent','button','paper','cursor','term-ink']) {
    root.style.removeProperty('--' + key);
  }
  if (!p || p.appearance !== mode) {
    const css = getComputedStyle(root);
    const value = key => css.getPropertyValue(key).trim();
    return { background:value('--paper'), foreground:value('--term-ink'), cursor:value('--cursor'),
      cursorAccent:value('--paper'), selectionBackground:mode === 'dark' ? '#405546' : '#c5ddcb' };
  }
  for (const [key,value] of Object.entries(p.ui)) root.style.setProperty('--' + key,value);
  root.style.setProperty('--paper',p.terminal.background);
  root.style.setProperty('--term-ink',p.terminal.foreground);
  root.style.setProperty('--cursor',p.terminal.cursor);
  return {...p.terminal, ...Object.fromEntries(ansiNames.map((key,i) => [key,p.ansi[i]])), extendedAnsi:p.extendedAnsi};
}
