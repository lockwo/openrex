import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {build} from 'esbuild';

// The binding ships TypeScript. Use the production bundler rather than a
// second transpiler and run these checks against the shipped WASM bytes.
const {outputFiles} = await build({
  stdin:{contents:`export * from './src/ghostty.js';
    export {Ghostty,HeadlessTerminal} from '@aurigax-ai/ghostty-web';`,
    resolveDir:fileURLToPath(new URL('../',import.meta.url))},
  platform:'node', format:'esm', bundle:true, write:false
});
const {Ghostty,HeadlessTerminal,bufferPage,inputBytes,readPalette,setPalette} =
  await import(`data:text/javascript;base64,${Buffer.from(outputFiles[0].contents).toString('base64')}`);
const ghostty = await Ghostty.fromBytes(await readFile(new URL(import.meta.resolve('@aurigax-ai/ghostty-web/ghostty-vt.wasm'))));

test('the text reader follows native scrollback and reads split UTF-8 and combining characters', () => {
  const term = new HeadlessTerminal({ghostty, cols:12, rows:2, scrollback:200});
  try {
    term.write(Array.from({length:40}, (_,i) => `line ${i}\r\n`).join(''));
    const word = new TextEncoder().encode('猫e\u0301');
    term.write(word.subarray(0,1)); term.write(word.subarray(1));
    const page = bufferPage(term);
    assert.match(page.text, /line 39\n猫e\u0301$/);
    assert.match(bufferPage(term,page.start).text, /^line 0\nline 1\n/);
    term.write('\x1b[?1049h\x1b[Halternate');
    assert.equal(bufferPage(term).text, 'alternate');
    term.write('\x1b[?1049l');
    assert.equal(bufferPage(term).text, page.text);
  } finally { term.dispose(); }
});

test('changing extended defaults recolors indexed cells without rewriting text or RGB values', () => {
  const core = ghostty.createTerminal(4,1);
  const engine = {ghostty, defaultPalette:readPalette(ghostty)};
  const rgb = (cell) => [cell.fg_r, cell.fg_g, cell.fg_b];
  try {
    core.write('\x1b[38;5;16mA\x1b[38;2;4;5;6mB\x1b[');
    const default16 = rgb(core.getLine(0)[0]);
    setPalette(engine,core,['#dc0780']);
    core.configure({});
    core.write('38;5;16mC');
    const row = core.getLine(0);
    assert.deepEqual(row.slice(0,3).map(rgb), [[220,7,128],[4,5,6],[220,7,128]]);
    setPalette(engine,core);
    core.configure({});
    assert.deepEqual(rgb(core.getLine(0)[0]), default16);
  } finally { core.free(); }
});

test('8-bit legacy mouse reports and identical pasted text take distinct byte paths', () => {
  const report = '\x1b[M \u00f1!';
  assert.deepEqual([...inputBytes(report,{type:'mousedown'})], [27,91,77,32,241,33]);
  assert.deepEqual([...inputBytes(report,{type:'paste'})], [27,91,77,32,195,177,33]);
  assert.equal(new TextDecoder().decode(inputBytes('a\r\nb\nc',{type:'paste'})), 'a\rb\rc');
});
