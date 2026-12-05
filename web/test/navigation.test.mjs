import assert from 'node:assert/strict';
import test from 'node:test';
import { navigationCall, workspaceChoices } from '../src/navigation.js';
import { Keymap, workspaceCommand } from '../src/keymap.js';
import { selection } from '../src/model.js';

// The workspace's default keymap, before the server answers.
const key = (key, modifiers = {}) => {
  const hit = new Keymap().match({key, ...modifiers});
  return hit?.binding ? workspaceCommand(hit.binding.action, hit.binding.args) : null;
};
const cmd = {metaKey:true};
const state = [{session_id:'s', label:'Dev', active_window_id:'logs', windows:[
  {window_id:'edit', label:'Build', focused_block_id:'b', blocks:[{block_id:'a',label:'Editor'},{block_id:'b',label:'Tests'}]},
  {window_id:'logs', label:'Run', focused_block_id:'low', blocks:[{block_id:'wide',label:'Editor'},
    {block_id:'high',label:'Shell'}, {block_id:'low',label:'Deploy',program_status:{app:'Worker'}}],
    layout:{direction:'right',ratio:0.7,first:{block_id:'wide'},second:{direction:'below',ratio:0.2,
      first:{block_id:'high'},second:{block_id:'low'}}}}
]}];

test('adjacent-pane keys request server geometry and wrap, not list adjacency', () => {
  for (const direction of ['Left','Right','Up','Down']) {
    const act = key('Arrow' + direction, {...cmd, altKey:true});
    assert.deepEqual(navigationCall(act, state[0]), {method:'session.focus_direction',
      payload:{session_id:'s',direction:direction.toLowerCase(),wrap:true}});
  }
  // A wide pane can border both high and low. Honor the actual server result,
  // including when the focused pane is not the next leaf in traversal order.
  assert.deepEqual(selection(state, {session_id:'s'}), {session_id:'s',window_id:'logs',block_id:'low'});
  assert.equal(selection(state, {session_id:'s',window_id:'edit'}).block_id, 'b');
});

test('cycle shortcuts distinguish panes, tabs and shift, with wrapping at each edge', () => {
  for (const [chord, modifiers, method] of [
    ['[', cmd, 'focus_previous_pane'], [']', cmd, 'focus_next_pane'],
    ['{', {...cmd,shiftKey:true}, 'focus_previous_window'], ['}', {...cmd,shiftKey:true}, 'focus_next_window'],
    ['Tab', {ctrlKey:true}, 'focus_next_window'], ['Tab', {ctrlKey:true,shiftKey:true}, 'focus_previous_window']
  ]) assert.deepEqual(navigationCall(key(chord, modifiers), state[0]), {method:'session.' + method, payload:{session_id:'s',wrap:true}});
});

test('numbered tabs use physical digit keys rather than numeric text or the keypad', () => {
  assert.deepEqual(navigationCall(key('é',{...cmd,code:'Digit2'}), state[0]),
    {method:'session.focus_window', payload:{session_id:'s',window_id:'logs'}});
  assert.equal(navigationCall(key('8',{...cmd,code:'Digit8'}), state[0]), null);
  const many = {session_id:'s',windows:Array.from({length:12},(_,i) => ({window_id:`w${i+1}`}))};
  assert.equal(navigationCall(key('9',{...cmd,code:'Digit9'}), many).payload.window_id, 'w12');
  assert.equal(key('2', {...cmd,code:'Numpad2'}), null);
});

test('terminal editing, shell control sequences, IME, and unrelated modifier chords pass through', () => {
  for (const event of [ ['Tab'], ['Tab', {shiftKey:true}], ['[', {ctrlKey:true}], ['p', {ctrlKey:true}],
    ['ArrowLeft', {altKey:true}], ['ArrowRight', cmd], ['ArrowUp', {ctrlKey:true,altKey:true}],
    ['ArrowUp', {...cmd,altKey:true,shiftKey:true}], ['p', {...cmd,isComposing:true}],
    ['p', {...cmd,defaultPrevented:true}], ['p', {...cmd,getModifierState:name => name === 'AltGraph'}] ])
    assert.equal(key(...event), null);
  assert.equal(key('p', cmd), 'choose');
});

test('default split keys create a shell at the supplied focused block and select it', () => {
  const target = {session_id:'s',window_id:'logs',block_id:'low'};
  for (const [letter, modifiers, direction, side] of [
    ['d',cmd,'horizontal','after'], ['D',{...cmd,shiftKey:true},'vertical','after'],
    ['ArrowLeft',{...cmd,shiftKey:true},'horizontal','before'], ['ArrowUp',{...cmd,shiftKey:true},'vertical','before']
  ]) assert.deepEqual(navigationCall(key(letter, modifiers), state[0], target), {method:'session.new_split',
    payload:{session_id:'s',anchor_id:'low',direction,side,focus:true,layout:{block:{flavor:'com.superlogical.terminal.shell'}}}});
  assert.equal(navigationCall(key('t', cmd), {...state[0],windows:[]}, target).method, 'session.new_window');
  assert.equal(key('T', {...cmd,shiftKey:true,code:'KeyT'}), 'undo-close');
});

test('reordering tabs moves one position without wrapping or changing focus', () => {
  const session = {session_id:'s',windows:['a','b','c','d'].map(window_id => ({window_id}))};
  const move = (arrow, window_id) => navigationCall(key('Arrow' + arrow, {ctrlKey:true,shiftKey:true}),
    session, {window_id});
  assert.deepEqual(move('Up','c').payload, {session_id:'s',window_id:'c',before_window_id:'b'});
  assert.deepEqual(move('Down','b').payload, {session_id:'s',window_id:'b',before_window_id:'d'});
  assert.deepEqual(move('Down','c').payload, {session_id:'s',window_id:'c'});
  assert.equal(move('Down','d'), null);
  assert.equal(move('Up','a'), null);
  assert.equal(key('w',{...cmd,altKey:true}), 'close-window');
});

test('filtered destinations retain exact session, tab and pane IDs even with duplicate labels', () => {
  const results = workspaceChoices(state, 'editor');
  assert.deepEqual(results.map(r => r.target), [{session_id:'s',window_id:'edit',block_id:'a'},
    {session_id:'s',window_id:'logs',block_id:'wide'}]);
  assert.deepEqual(workspaceChoices(state,'wOrker dev')[0].target,{session_id:'s',window_id:'logs',block_id:'low'});
  assert.deepEqual(workspaceChoices(state,'tab build')[0].target,{session_id:'s',window_id:'edit'});
  assert.deepEqual(workspaceChoices(state,'unrelated'), []);
});
