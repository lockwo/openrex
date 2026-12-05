import assert from 'node:assert/strict';
import test from 'node:test';
import {readProgramCopy, showClipboard} from '../src/clipboard.js';

test('copy paging pins the generation and advances by UTF-8 bytes', async () => {
  const calls = [];
  const text = await readProgramCopy(async q => {
    calls.push(q);
    return {id:3, total:5, data:q.offset ? 'ok' : '猫', eof:!!q.offset};
  }, new AbortController().signal);
  assert.equal(text, '猫ok');
  assert.deepEqual(calls, [{id:0, offset:0}, {id:3, offset:3}]);
});

test('a switched or stalled copy never produces partial clipboard text', async () => {
  for (const bad of [{id:8, data:'b', eof:true}, {id:7, data:'', eof:false}]) {
    await assert.rejects(readProgramCopy(async q => ({total:2,
      ...(q.id ? bad : {id:7, data:'a', eof:false})}), new AbortController().signal));
  }
});

test('unsolicited clipboard notices and synthetic clicks cannot request clipboard access or paste', t => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const clipboard = {readText:t.mock.fn(), writeText:t.mock.fn()};
  Object.defineProperty(globalThis, 'navigator', {configurable:true, value:{clipboard}});
  t.after(() => {
    if (previous) Object.defineProperty(globalThis, 'navigator', previous);
    else delete globalThis.navigator;
  });
  const opts = {signal:new AbortController().signal, read:t.mock.fn(), paste:t.mock.fn()};
  for (const ev of [new Event('click'), {type:'clipboard_written', isTrusted:true}, undefined]) {
    showClipboard(ev, opts);
  }
  for (const operation of [clipboard.readText, clipboard.writeText, opts.read, opts.paste]) {
    assert.equal(operation.mock.callCount(), 0);
  }
});
