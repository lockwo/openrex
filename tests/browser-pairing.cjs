// Run with Playwright available in NODE_PATH and installed Chromium or WebKit.
// The server runs with --browser-pairing (OpenRex only) and goes online to
// Superlogical's relays when the window opens. The owner's tab opens a
// pairing window from the connection settings, a second browser pairs with
// the link, in Rex's form, both show the same code, the owner allows it,
// and removing the device signs it out.
const {spawn, execFileSync} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const playwright = require('playwright');
const [binary, engine = 'chromium'] = process.argv.slice(2);
if (!binary || !['chromium', 'webkit'].includes(engine)) throw Error('usage: browser-pairing.cjs OPENREX [chromium|webkit]');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openrex-pair-'));
const env = {...process.env, HOME:dir, SHELL:'/bin/sh', XDG_STATE_HOME:path.join(dir,'state'), XDG_CONFIG_HOME:path.join(dir,'config')};
// Terminals start the account's login shell: keep it, and what it finds on
// PATH, inside the test (tests/isolate-shell.sh fails if it can't).
{
  const [zdotdir, isolatedPath] = execFileSync('sh', ['-c', '. "$1"; isolate_shell "$2"; printf "%s\\n%s" "$ZDOTDIR" "$PATH"', 'sh', path.join(__dirname, 'isolate-shell.sh'), dir], {env, encoding: 'utf8'}).split('\n');
  Object.assign(env, {ZDOTDIR: zdotdir, PATH: isolatedPath});
}
for (const key of Object.keys(env)) if (/^(OPENREX_|REX_)/.test(key)) delete env[key];
const cmd = path.resolve(binary);
const run = (...args) => execFileSync(cmd, args, {env, cwd:dir, encoding:'utf8', timeout:5000, stdio:['ignore','pipe','pipe']}).trim();
const srv = spawn(cmd, ['server','run','--listen','unix://'+path.join(dir,'ours.sock'),'--http-listen','127.0.0.1:0','--browser-pairing','--restore=false','--state-dir',path.join(dir,'server')], {env, cwd:dir, stdio:['ignore','pipe','pipe']});
const ended = once(srv, 'exit');
const timeout = ms => new Promise(resolve => setTimeout(resolve, ms));
(async () => {
  let browser;
  try {
    let log = ''; srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
    for (let i=0;i<100 && !env.OPENREX_URL;i++) { env.OPENREX_URL = / OpenRex web client .*url=(http:\/\/127\.0\.0\.1:\d+)/.exec(log)?.[1] || ''; if (!env.OPENREX_URL) await timeout(40); }
    assert.ok(env.OPENREX_URL, 'local fixture started');
    run('new','Work','--shell=none','--','/bin/cat');
    browser = await playwright[engine].launch();
    const errors = [];
    const owner = await (await browser.newContext()).newPage(); owner.setDefaultTimeout(5000);
    const device = await (await browser.newContext()).newPage(); device.setDefaultTimeout(5000);
    for (const page of [owner, device]) page.on('pageerror', err => errors.push(err.message));
    const online = page => page.waitForFunction(() => document.getElementById('account')?.dataset.online === 'true');

    await owner.goto(env.OPENREX_URL); await owner.getByLabel('Access token').fill(run('token')); await owner.locator('#connect-form button').click();
    await online(owner);
    await owner.locator('#account').click();
    await owner.getByRole('button', {name:'Pair a device'}).click();
    await owner.waitForFunction(() => document.getElementById('pair-link').value.startsWith('rex://pair?'));
    const link = await owner.inputValue('#pair-link');
    assert.ok(/^rex:\/\/pair\?a=rx[A-Za-z0-9_-]+&n=[^&]+&t=[A-Za-z0-9_-]{22}$/.test(link), link);

    await device.goto(env.OPENREX_URL); await device.getByLabel('Access token').fill(link); await device.locator('#connect-form button').click();
    await device.waitForFunction(() => !document.getElementById('pair-code').hidden);
    const code = (await device.textContent('#pair-code')).replace(/\s/g, '');
    assert.match(code, /^\d{6}$/);
    await owner.waitForFunction(c => document.querySelector('[data-pairing="request"]').textContent.replace(/\s/g, '').includes(c), code);
    await owner.getByRole('button', {name:'Allow'}).click();
    await online(device);
    await owner.waitForFunction(() => document.querySelector('[data-pairing="devices"] li')?.textContent.includes('Browser'));
    // The paired browser stays paired across a reload.
    // WebKit reports the event long poll that a reload cancels as a page
    // error, so only errors after the reload count.
    assert.deepEqual(errors, []);
    await device.reload(); errors.length = 0; await online(device);
    assert.ok(await device.evaluate(() => !!localStorage.getItem('openrex.device-key')));

    await owner.locator('[data-pairing="devices"] li button').click();
    await device.waitForFunction(() => document.getElementById('account')?.dataset.online !== 'true' && document.getElementById('connect').open, null, {timeout:15000});
    assert.equal(await device.evaluate(() => localStorage.getItem('openrex.device-key')), null);
    await owner.waitForFunction(() => document.querySelector('[data-pairing="none"]') && !document.querySelector('[data-pairing="none"]').hidden);
    assert.deepEqual(errors, []);
    console.log(`browser pairing passed on ${engine}`);
  } finally {
    await browser?.close();
    srv.kill(); await ended;
    fs.rmSync(dir, {recursive:true, force:true});
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
