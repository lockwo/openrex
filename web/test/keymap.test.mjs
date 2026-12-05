import assert from 'node:assert/strict';
import test from 'node:test';
import { Keymap, eventKeys, keyEvent, keymapRequest, workspaceCommand, DEFAULT_BINDINGS } from '../src/keymap.js';

const cmd = {metaKey:true};
const press = (km, key, mods = {}) => km.match({key, ...mods});

test('key presses are spelled as Rex spells keys, by layout and by position', () => {
  assert.deepEqual(eventKeys({key:'D', code:'KeyD', shiftKey:true, metaKey:true}), ['shift+cmd+d', 'shift+cmd+[KeyD]']);
  assert.deepEqual(eventKeys({key:'}', code:'BracketRight', shiftKey:true, metaKey:true}), ['shift+cmd+]', 'shift+cmd+[BracketRight]']);
  assert.deepEqual(eventKeys({key:'ArrowLeft', code:'ArrowLeft', ctrlKey:true, altKey:true}), ['ctrl+alt+left', 'ctrl+alt+[ArrowLeft]']);
  assert.deepEqual(eventKeys({key:'Escape', code:'Escape'}), ['esc', '[Escape]']);
  assert.deepEqual(eventKeys({key:'Shift', code:'ShiftLeft', shiftKey:true}), []);
});

test('the request declares this client\'s actions and its defaults beneath the config file', () => {
  const req = keymapRequest();
  assert.equal(req.defaults[0].name, 'default');
  assert.ok(req.actions.some(a => a.name === 'session.undo_close' && a.kind === 'client'));
  assert.ok(DEFAULT_BINDINGS.some(b => b.keys[0] === 'shift+cmd+t' && b.action === 'session.undo_close'));
  // Every default names an action the client declares.
  const names = new Set(req.actions.map(a => a.name));
  for (const b of DEFAULT_BINDINGS) assert.ok(names.has(b.action), b.action);
});

test('the first available binding on a key wins, so a config binding replaces a default', () => {
  const km = new Keymap([
    {keys:['cmd+d'], action:'pane.split.down', source:'init.lua:1'},
    {keys:['cmd+e'], action:'no.such.action', source:'init.lua:2'},
    {keys:['cmd+e'], action:'pane.zoom', source:'default'},
    {keys:['cmd+d'], action:'pane.split.right', source:'default'},
  ]);
  assert.equal(press(km, 'd', cmd).binding.action, 'pane.split.down');
  assert.equal(press(km, 'e', cmd).binding.action, 'pane.zoom');
  // An unbound key reaches the terminal.
  assert.equal(press(km, 'j', cmd), null);
});

test('server actions run by name, and Lua functions keep their key for the terminal', () => {
  const km = new Keymap([{keys:['ctrl+g'], action:'dev_layout'}, {keys:['ctrl+h'], action:'client.key.forward'}],
    {actions:[{name:'dev_layout', kind:'lua'}]});
  assert.equal(press(km, 'g', {ctrlKey:true}).binding.action, 'dev_layout');
  assert.equal(press(km, 'h', {ctrlKey:true}).binding.action, 'client.key.forward');
});

test('a sequence waits for its next key, and Escape cancels it', () => {
  const km = new Keymap([{keys:['ctrl+b', 'c'], action:'client.tab.new'}, {keys:['ctrl+b', 'z'], action:'pane.zoom'}]);
  assert.deepEqual(press(km, 'b', {ctrlKey:true}), {pending:true});
  assert.equal(press(km, 'z').binding.action, 'pane.zoom');
  assert.deepEqual(press(km, 'b', {ctrlKey:true}), {pending:true});
  assert.deepEqual(press(km, 'Escape', {code:'Escape'}), {swallow:true});
  assert.equal(press(km, 'c'), null);
  // A key the sequence doesn't continue with ends it without typing.
  press(km, 'b', {ctrlKey:true});
  assert.deepEqual(press(km, 'q'), {swallow:true});
});

test('mode bindings apply while the mode is active, and an exclusive mode swallows other keys', () => {
  const km = new Keymap([
    {keys:['left'], action:'pane.focus.left', mode:'resize'},
    {keys:['cmd+d'], action:'pane.split.right'},
  ], {modes:[{name:'resize', exclusive:true}]});
  assert.equal(press(km, 'ArrowLeft', {code:'ArrowLeft'}), null);
  km.enter('resize');
  assert.equal(press(km, 'ArrowLeft', {code:'ArrowLeft'}).binding.action, 'pane.focus.left');
  assert.deepEqual(press(km, 'd', cmd), {swallow:true});
  km.exit();
  assert.equal(press(km, 'd', cmd).binding.action, 'pane.split.right');
});

test('client actions map to workspace commands, with arguments', () => {
  assert.equal(workspaceCommand('pane.split', {direction:'up'}), 'split-up');
  assert.equal(workspaceCommand('pane.split', {direction:'sideways'}), null);
  assert.equal(workspaceCommand('client.tab.goto', {index:-1}), 'tab-last');
  assert.equal(workspaceCommand('client.tab.goto', {index:3}), 'tab-3');
  assert.equal(workspaceCommand('session.undo_close'), 'undo-close');
  assert.equal(workspaceCommand('client.quick_look'), null);
});

test('a key bound to a Lua function is described as client.key takes it', () => {
  const km = new Keymap([{keys:['ctrl+x', 'ctrl+s'], action:'client.key.forward'}]);
  assert.deepEqual(km.match({key:'x', code:'KeyX', ctrlKey:true}), {pending:true});
  const hit = km.match({key:'s', code:'KeyS', ctrlKey:true});
  assert.deepEqual(hit.prefix, ['ctrl+x']);
  assert.deepEqual(keyEvent({key:'s', code:'KeyS', ctrlKey:true}),
    {key:'key_s', mods:'ctrl', action:'press', text:'', unshifted_codepoint:115, composing:false});
  assert.deepEqual(keyEvent({key:'{', code:'BracketLeft', shiftKey:true, metaKey:true}).unshifted_codepoint, 91);
  assert.equal(keyEvent({key:'ArrowLeft', code:'ArrowLeft'}).key, 'arrow_left');
  assert.equal(keyEvent({key:'1', code:'Digit1'}).key, 'digit_1');
  assert.equal(keyEvent({key:'F12', code:'F12'}).key, 'f12');
});
