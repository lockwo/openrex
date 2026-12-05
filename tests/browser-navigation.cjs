// Run with Playwright available in NODE_PATH and installed Chromium or WebKit.
// Starts a disposable server and PTYs. Does not load a user's browser profile.
const {spawn, execFileSync} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const playwright = require('playwright');
const [binary, engine = 'chromium', screenshot] = process.argv.slice(2);
if (!binary || !['chromium', 'webkit'].includes(engine)) throw Error('usage: browser-navigation.cjs OPENREX [chromium|webkit] [SCREENSHOT]');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'openrex-ui-'));
const env = {...process.env, HOME:dir, SHELL:'/bin/sh', XDG_STATE_HOME:path.join(dir,'state'), XDG_CONFIG_HOME:path.join(dir,'config')};
// Terminals start the account's login shell: keep it, and what it finds on
// PATH, inside the test (tests/isolate-shell.sh fails if it can't).
{
  const [zdotdir, isolatedPath] = execFileSync('sh', ['-c', '. "$1"; isolate_shell "$2"; printf "%s\\n%s" "$ZDOTDIR" "$PATH"', 'sh', path.join(__dirname, 'isolate-shell.sh'), dir], {env, encoding: 'utf8'}).split('\n');
  Object.assign(env, {ZDOTDIR: zdotdir, PATH: isolatedPath});
}
for (const key of Object.keys(env)) if (/^(OPENREX_|REX_)/.test(key)) delete env[key];
const cmd = path.resolve(binary);
function run(...args) { return execFileSync(cmd, args, {env, cwd:dir, encoding:'utf8', timeout:5000, stdio:['ignore','pipe','pipe']}).trim(); }
const srv = spawn(cmd,['server','run','--listen','unix://'+path.join(dir,'ours.sock'),'--http-listen','127.0.0.1:0','--restore=false'],{env, cwd:dir, stdio:['ignore','pipe','pipe']});
const ended = once(srv, 'exit');
const timeout = ms => new Promise(resolve => setTimeout(resolve,ms));
(async () => {
  let browser;
  try {
    let log = ''; srv.stdout.on('data', b => { log += b; }); srv.stderr.on('data', b => { log += b; });
    for (let i=0;i<100 && !env.OPENREX_URL;i++) { env.OPENREX_URL = / OpenRex web client .*url=(http:\/\/127\.0\.0\.1:\d+)/.exec(log)?.[1] || ''; if (!env.OPENREX_URL) await timeout(40); }
    assert.ok(env.OPENREX_URL,'local fixture started');
    run('new','Workspace','--shell=none','--','/bin/cat');
    const base = JSON.parse(run('window','ls','-s','Workspace','--json')).windows[0].focused_block_id;
    const right = run('run','-s','Workspace','--split=right','-b',base,'--label','Editor','--','/bin/cat');
    run('run','-s','Workspace','--split=below','-b',right,'--label','Checks','--','/bin/cat');
    run('window','new','Inspector','-s','Workspace','--','/bin/cat');
    run('block','focus',base);
    browser = await playwright[engine].launch();
    const page = await browser.newPage({viewport:{width:1024,height:620}}); page.setDefaultTimeout(5000);
    const errors = []; page.on('pageerror', err => errors.push(err.name));
    await page.goto(env.OPENREX_URL); await page.getByLabel('Access token').fill(run('token')); await page.locator('#connect-form button').click();
    const focused = id => page.waitForFunction(id => document.querySelector('#pane-select')?.value === id && !!document.querySelector('.pane.active canvas'), id, {timeout:5000});
    const currentTab = name => page.waitForFunction(n => document.querySelector('#windows [aria-current="true"]')?.textContent === n, name, {timeout:5000});
    await focused(base); await page.locator('.pane.active canvas').click();
    // The open workspace is a client attached to the session it shows, next
    // to the inspecting CLI itself.
    const attached = () => JSON.parse(run('session','inspect','Workspace','--json')).clients.map(c => c.info.kind).sort().join(',');
    assert.equal(attached(),'app,cli');
    await page.keyboard.press('Alt+Meta+ArrowRight'); await focused(right);
    await page.keyboard.press('Alt+Meta+ArrowDown'); await page.waitForFunction(() => document.querySelector('.pane.active')?.getAttribute('aria-label') === 'Checks');
    await page.keyboard.press('Meta+BracketRight'); await focused(base);
    await page.keyboard.press('Control+Tab'); await currentTab('Inspector');
    await page.keyboard.press('Meta+Digit1'); await focused(base);
    await page.locator('.pane[aria-label="Editor"] .pane-name').click(); await focused(right);
    let published = false;
    for (let i=0;i<30;i++) {
      const v=JSON.parse(run('window','ls','-s','Workspace','--json'));
      if (v.windows.find(w=>w.window_id===v.active_window_id)?.focused_block_id===right) { published=true; break; }
      await timeout(50);
    }
    assert.ok(published,'mouse selection was published to the CLI');
    run('window','focus','Inspector','-s','Workspace'); await currentTab('Inspector');
    await page.keyboard.type('ordinary terminal input'); await page.keyboard.press('Enter');
    let received = false; for(let i=0;i<40;i++) { if(run('capture','-s','Workspace','--raw').includes('ordinary terminal input')) { received=true; break; } await timeout(50); }
    assert.ok(received,'ordinary typing reached the active PTY after an external focus change');
    run('block','focus',right); await focused(right);
    // Hold a navigation write until input has already reached the page. It
    // belongs in the destination PTY, never the previously focused source.
    let release, observed;
    const gate = new Promise(done => { release=done; });
    const navigating = new Promise(done => { observed=done; });
    await page.route('**/api/rpc', async route => {
      if (route.request().postDataJSON()?.method === 'session.focus_next_pane') { observed(); await gate; }
      await route.continue();
    });
    await page.keyboard.press('Meta+BracketRight');
    try {
      await Promise.race([navigating, timeout(2000).then(()=>{ throw Error('navigation was not issued'); })]);
      await page.keyboard.type('queued-input'); await page.keyboard.press('Enter');
    } finally { release(); }
    await page.waitForFunction(() => document.querySelector('.pane.active')?.getAttribute('aria-label') === 'Checks');
    for (let i=0;i<40&&!run('capture','-s','Workspace','-b','Checks','--raw').includes('queued-input');i++) await timeout(50);
    assert.ok(run('capture','-s','Workspace','-b','Checks','--raw').includes('queued-input'));
    assert.ok(!run('capture','-s','Workspace','-b','Editor','--raw').includes('queued-input'));
    await page.unroute('**/api/rpc');
    await page.keyboard.press('Meta+p');
    const query = page.getByLabel('Search sessions, tabs, and panes');
    await query.fill('Editor');
    run('window','focus','Inspector','-s','Workspace');
    await query.press('Enter'); await focused(right);
    assert.equal(await page.locator('#choose').isVisible(),false);
    // A floating layer draws over the tiled panes at its bounds, in z-order,
    // and moves, resizes, minimizes and restores through the session RPCs.
    const sid = JSON.parse(run('api','call','session.list')).sessions.find(s => s.label === 'Workspace').session_id;
    const rpc = (method, payload) => JSON.parse(run('api','call',method,JSON.stringify({session_id:sid,...payload})) || '{}');
    const cat = label => ({block:{flavor:'com.superlogical.terminal.shell',label,options:{shell:'none',command:['/bin/cat']}}});
    const layerOf = id => rpc('session.view',{}).windows[0].layers.find(l => l.layer_id === id);
    const settle = async (id, test) => { for (let i=0;i<60;i++) { const l = layerOf(id); if (test(l)) return l; await timeout(50); } throw Error('layer did not change'); };
    const near = (a, b) => a.every((v,i) => Math.abs(v - b[i]) < 0.01);
    const floatA = rpc('session.new_layer',{bounds:[0.5,0.1,0.4,0.4],layout:cat('FloatA')});
    const floatB = rpc('session.new_layer',{bounds:[0.55,0.3,0.4,0.4],layout:cat('FloatB')});
    const layerA = page.locator(`.layer[data-layer="${floatA.layer_id}"]`), layerB = page.locator(`.layer[data-layer="${floatB.layer_id}"]`);
    await layerB.locator('.pane[aria-label="FloatB"] canvas').waitFor();
    await layerA.locator('.pane[aria-label="FloatA"] canvas').waitFor();
    const placed = async () => {
      const plane = await page.locator('.layer-plane').boundingBox(), box = await layerA.boundingBox();
      return [(box.x-plane.x)/plane.width, (box.y-plane.y)/plane.height, box.width/plane.width, box.height/plane.height];
    };
    assert.ok(near(await placed(), [0.5,0.1,0.4,0.4]), 'layer drawn at its normalized bounds');
    const depth = l => l.evaluate(n => Number(getComputedStyle(n).zIndex));
    assert.ok(await depth(layerB) > await depth(layerA), 'the newer layer is in front');
    // Dragging a back layer's bar raises it on pointerdown. The raise must not
    // redraw the layer under the pointer, or the drag ends and the layer stays put.
    {
      const pl = await page.locator('.layer-plane').boundingBox();
      const dragBar = async dx => {
        const b = await layerA.locator('.layer-bar').boundingBox();
        await page.mouse.move(b.x + 20, b.y + b.height/2); await page.mouse.down();
        await page.mouse.move(b.x + 20 + dx, b.y + b.height/2, {steps:4}); await page.mouse.up();
      };
      await dragBar(pl.width*0.1);
      let moved = await settle(floatA.layer_id, l => l.bounds[0] > 0.55);
      assert.ok(near(moved.bounds, [0.6,0.1,0.4,0.4]), 'a back layer dragged by its bar moves');
      assert.ok(await depth(layerA) > await depth(layerB), 'dragging a back layer raises it');
      await page.waitForFunction(x => Math.abs(parseFloat(document.querySelector(`.layer[data-layer="${x}"]`)?.style.left) - 60) < 1, floatA.layer_id);
      await dragBar(-pl.width*0.1);
      moved = await settle(floatA.layer_id, l => l.bounds[0] < 0.55);
      assert.ok(near(moved.bounds, [0.5,0.1,0.4,0.4]), 'layer dragged back');
      // Put the newer layer back in front so the raise check below still bites.
      rpc('session.raise_layer',{layer_id:floatB.layer_id});
      await page.waitForFunction(([a,b]) => Number(document.querySelector(`.layer[data-layer="${a}"]`)?.style.zIndex) > Number(document.querySelector(`.layer[data-layer="${b}"]`)?.style.zIndex), [floatB.layer_id, floatA.layer_id]);
    }
    // Selecting a pane in the back layer focuses it and raises the layer.
    await layerA.locator('.pane-name').click(); await focused(floatA.block_ids[0]);
    await page.waitForFunction(([a,b]) => Number(document.querySelector(`.layer[data-layer="${a}"]`)?.style.zIndex) > Number(document.querySelector(`.layer[data-layer="${b}"]`)?.style.zIndex), [floatA.layer_id, floatB.layer_id]);
    // Dragging the bar moves the layer; dragging the corner resizes it.
    const plane = await page.locator('.layer-plane').boundingBox();
    const bar = await layerA.locator('.layer-bar').boundingBox();
    await page.mouse.move(bar.x + 20, bar.y + bar.height/2); await page.mouse.down();
    await page.mouse.move(bar.x + 20 - plane.width*0.2, bar.y + bar.height/2 + plane.height*0.1, {steps:4}); await page.mouse.up();
    let l = await settle(floatA.layer_id, l => l.bounds[0] < 0.45);
    assert.ok(near(l.bounds, [0.3,0.2,0.4,0.4]), 'dragged bounds');
    await page.waitForFunction(x => Math.abs(parseFloat(document.querySelector(`.layer[data-layer="${x}"]`)?.style.left) - 30) < 1, floatA.layer_id);
    const grip = await layerA.locator('.layer-grip').boundingBox();
    await page.mouse.move(grip.x + grip.width/2, grip.y + grip.height/2); await page.mouse.down();
    await page.mouse.move(grip.x + grip.width/2 + plane.width*0.1, grip.y + grip.height/2 + plane.height*0.1, {steps:4}); await page.mouse.up();
    l = await settle(floatA.layer_id, l => l.bounds[2] > 0.45);
    assert.ok(near(l.bounds, [0.3,0.2,0.5,0.5]), 'resized bounds');
    // On the focused bar, arrows move the layer and Shift+arrows resize it.
    await page.waitForFunction(x => Math.abs(parseFloat(document.querySelector(`.layer[data-layer="${x}"]`)?.style.width) - 50) < 1, floatA.layer_id);
    await layerA.locator('.layer-bar').focus(); await page.keyboard.press('ArrowLeft');
    await settle(floatA.layer_id, l => l.bounds[0] < 0.29);
    await page.waitForFunction(x => Math.abs(parseFloat(document.querySelector(`.layer[data-layer="${x}"]`)?.style.left) - 28) < 0.5, floatA.layer_id);
    await layerA.locator('.layer-bar').focus(); await page.keyboard.press('Shift+ArrowUp');
    l = await settle(floatA.layer_id, l => l.bounds[3] < 0.49);
    assert.ok(near(l.bounds, [0.28,0.2,0.5,0.48]), 'keyboard bounds');
    // Minimizing docks the layer; restoring focuses it again.
    await layerA.locator('.layer-minimize').click();
    await page.locator(`.layer-dock [data-layer="${floatA.layer_id}"]`).waitFor();
    assert.equal(await layerA.count(), 0);
    assert.equal(layerOf(floatA.layer_id).state, 'minimized');
    await page.locator(`.layer-dock [data-layer="${floatA.layer_id}"]`).click();
    await layerA.locator('.pane[aria-label="FloatA"] canvas').waitFor(); await focused(floatA.block_ids[0]);
    assert.equal(layerOf(floatA.layer_id).state, undefined);
    if (screenshot) await page.screenshot({path:screenshot.replace(/(\.\w+)?$/, '-layers$1')});
    rpc('session.close_layer',{layer_id:floatA.layer_id}); rpc('session.close_layer',{layer_id:floatB.layer_id});
    await page.waitForFunction(() => !document.querySelector('.layer, .layer-dock'));
    run('block','focus',right); await focused(right);
    if (screenshot) await page.screenshot({path:screenshot});
    const paneCount = await page.locator('#surface .pane').count();
    await page.keyboard.press('Meta+d');
    await page.waitForFunction(n => document.querySelectorAll('#surface .pane').length === n+1, paneCount);
    await page.keyboard.press('Meta+Shift+d');
    await page.waitForFunction(n => document.querySelectorAll('#surface .pane').length === n+2, paneCount);
    await page.keyboard.press('Meta+t');
    await page.waitForFunction(() => document.querySelectorAll('#windows .tab').length === 3);
    const third = await page.locator('#windows .tab').nth(2).getAttribute('data-id');
    await page.keyboard.press('Control+Shift+ArrowUp');
    await page.waitForFunction(id => document.querySelectorAll('#windows .tab')[1]?.dataset.id === id, third);
    await page.keyboard.press('Meta+Digit9'); await currentTab('Inspector');
    await page.keyboard.press('Meta+Alt+w');
    await page.locator('#confirm[open]').waitFor(); await page.locator('#confirm [data-dismiss]').click();
    assert.equal(await page.locator('#windows .tab').count(),3);
    await page.keyboard.press('Meta+Alt+w');
    await page.locator('#confirm-form [type=submit]').click();
    await page.waitForFunction(() => document.querySelectorAll('#windows .tab').length === 2);
    // A pane whose program exits disappears; the rest of its window stays.
    const panesBefore = await page.locator('#surface .pane').count();
    run('run','-s','Workspace','--split=right','--label','Brief','--','/bin/sh','-c','read x');
    await page.waitForFunction(n => document.querySelectorAll('#surface .pane').length === n+1, panesBefore);
    run('send','-s','Workspace','-b','Brief','--enter','done');
    await page.waitForFunction(n => document.querySelectorAll('#surface .pane').length === n && !document.querySelector('.pane[aria-label="Brief"]'), panesBefore);
    // The last pane's exit empties its session, which stays usable.
    run('new','Solo','--','/bin/sh','-c','read x');
    await page.waitForFunction(() => [...document.querySelectorAll('#sessions [data-session]')].some(b => b.textContent.includes('Solo')));
    await page.keyboard.press('Meta+p'); await query.fill('Solo'); await query.press('Enter');
    await page.waitForFunction(() => document.querySelector('#title')?.textContent === 'Solo' && !!document.querySelector('.pane.active canvas'));
    run('send','-s','Solo','--enter','done');
    await page.waitForFunction(() => !document.querySelector('#empty').hidden && document.querySelector('#empty-title').textContent === 'No terminal panes' && !document.querySelector('#surface .pane'));
    await page.locator('#empty-action').click();
    await page.locator('#launch[open]').waitFor(); await page.locator('#launch-form [type=submit]').click();
    await page.waitForFunction(() => document.querySelector('#title')?.textContent === 'Solo' && !!document.querySelector('.pane.active canvas'));
    // Ending the shown session moves the workspace to another one.
    run('kill','Solo');
    await page.waitForFunction(() => document.querySelector('#title')?.textContent === 'Workspace' && !!document.querySelector('.pane.active canvas'));
    // Let the remounted panes finish connecting: a request still on its way
    // when the tab leaves would announce the client again.
    await page.waitForFunction(() => [...document.querySelectorAll('.pane-state')].every(b => b.textContent === ''));
    // A binding in init.lua takes effect once the server reloads the file,
    // above the workspace's own defaults: it adds a key and takes Cmd+D away.
    const panes = () => page.locator('#surface .pane').count();
    const morePanes = n => page.waitForFunction(n => document.querySelectorAll('#surface .pane').length === n, n);
    fs.mkdirSync(path.join(dir,'config','rex'),{recursive:true});
    fs.writeFileSync(path.join(dir,'config','rex','init.lua'), 'rex.bind("ctrl+shift+y", "pane.split.right")\nrex.unbind("cmd+d")\n');
    await page.locator('.pane.active canvas').click();
    let count = await panes();
    await page.keyboard.press('Control+Shift+KeyY'); await timeout(300);
    assert.equal(await panes(), count, 'the config binding waits for a reload');
    const refetched = page.waitForResponse(r => r.url().endsWith('/api/rpc') && r.request().postDataJSON()?.method === 'client.keymap');
    assert.match(run('config','reload'), /^generation: 2$/);
    await refetched;
    await page.keyboard.press('Control+Shift+KeyY'); await morePanes(count+1);
    await page.keyboard.press('Meta+d'); await timeout(300);
    assert.equal(await panes(), count+1, 'the config file unbound Cmd+D');
    // Another client's request for one of the workspace's actions.
    run('do','pane.split.down'); await morePanes(count+2);
    // A pane closed from the workspace can be reopened with Undo Close.
    const closing = await page.locator('.pane.active').getAttribute('aria-label');
    await page.keyboard.press('Meta+Shift+p'); await page.locator('#commands [data-act="close-block"]').click();
    await page.locator('#confirm[open]').waitFor(); await page.locator('#confirm-form [type=submit]').click();
    await morePanes(count+1);
    await page.locator('#notice-undo').waitFor();
    await page.keyboard.press('Meta+Shift+KeyT'); await morePanes(count+2);
    await page.waitForFunction(label => !!document.querySelector(`.pane[aria-label="${label}"]`), closing);
    // A key bound to a Lua function runs it through client.key, and an
    // action's rex.ui question appears in the workspace, which answers it.
    fs.writeFileSync(path.join(dir,'config','rex','init.lua'), [
      'rex.bind("ctrl+shift+u", function(ctx, ev) rex.session.set_label{ label = "Keyed " .. ev.keybinding } return true end)',
      'rex.action{ name = "ask", title = "Ask", run = function() local t, why = rex.ui.input{ title = "Branch name", value = "main" } return { t = t, why = why } end }',
      'rex.action{ name = "choose", title = "Choose", run = function() local id = rex.ui.pick{ title = "Fruit", items = { "Apple", { id = "b", title = "Banana" } } } return { id = id } end }',
    ].join('\n'));
    const keymapAgain = page.waitForResponse(r => r.url().endsWith('/api/rpc') && r.request().postDataJSON()?.method === 'client.keymap');
    run('config','reload'); await keymapAgain;
    await page.locator('.pane.active canvas').click();
    await page.keyboard.press('Control+Shift+KeyU');
    await page.waitForFunction(() => document.querySelector('#title')?.textContent === 'Keyed ctrl+shift+u');
    const doAction = name => new Promise((resolve, reject) => {
      const p = spawn(cmd, ['do', name], {env, cwd:dir, stdio:['ignore','pipe','pipe']});
      let out = ''; p.stdout.on('data', b => { out += b; });
      p.on('exit', code => code === 0 ? resolve(out.trim()) : reject(Error(`do ${name} exited ${code}`)));
    });
    let answer = doAction('ask');
    await page.locator('#prompt[open]').waitFor();
    assert.equal(await page.locator('#prompt-title').textContent(), 'Branch name');
    assert.equal(await page.locator('#prompt-text').inputValue(), 'main');
    await page.locator('#prompt-text').fill('feature'); await page.locator('#prompt-confirm').click();
    assert.equal(await answer, '{"t":"feature"}');
    answer = doAction('choose');
    await page.locator('#prompt[open]').waitFor();
    await page.getByLabel('Banana').check(); await page.locator('#prompt-confirm').click();
    assert.equal(await answer, '{"id":"b"}');
    answer = doAction('ask');
    await page.locator('#prompt[open]').waitFor(); await page.locator('#prompt-cancel').click();
    assert.equal(await answer, '{"why":"cancelled"}');
    // openrex open asks the workspace, which shows the link and opens it in a
    // new page once confirmed. Cancel answers refused.
    const openLink = url => new Promise(resolve => {
      const p = spawn(cmd, ['open', url], {env, cwd:dir, stdio:['ignore','pipe','pipe']});
      let err = ''; p.stderr.on('data', b => { err += b; });
      p.on('exit', code => resolve({code, err:err.trim()}));
    });
    const link = `${env.OPENREX_URL}/opened-by-rex-open`;
    let opened = openLink(link);
    await Promise.race([page.locator('#open-url[open]').waitFor(), opened.then(r => { throw Error(`open exited ${r.code}: ${r.err}`); })]);
    assert.equal(await page.locator('#open-url-note').textContent(), link);
    const newPage = page.context().waitForEvent('page');
    await page.locator('#open-url-form button[type="submit"]').click();
    await (await newPage).waitForURL(link);
    assert.deepEqual(await opened, {code:0, err:''});
    opened = openLink(link);
    await page.locator('#open-url[open]').waitFor(); await page.locator('#open-url-cancel').click();
    assert.deepEqual(await opened, {code:1, err:'Error: the link was not opened'});
    // A link to localhost names the server's computer, which is this one:
    // the workspace opens it as it is, as Rex's app does on the server's
    // own machine.
    const local = env.OPENREX_URL.replace('127.0.0.1', 'localhost') + '/opened-on-localhost';
    opened = openLink(local);
    await page.locator('#open-url[open]').waitFor();
    assert.equal(await page.locator('#open-url-title').textContent(), 'Open link?');
    assert.equal(await page.locator('#open-url-note').textContent(), local);
    let shown = page.context().waitForEvent('page');
    await page.locator('#open-url-form button[type="submit"]').click();
    await (await shown).waitForURL(local);
    assert.deepEqual(await opened, {code:0, err:''});
    // A file opens from the terminal's machine: the workspace downloads it
    // with the terminal's download_begin and opens the copy.
    fs.writeFileSync(path.join(dir, 'report.txt'), 'quarterly report\n');
    opened = openLink('report.txt');
    await Promise.race([page.locator('#open-url[open]').waitFor(), opened.then(r => { throw Error(`open exited ${r.code}: ${r.err}`); })]);
    assert.equal(await page.locator('#open-url-title').textContent(), 'Open a copy of report.txt?');
    assert.match(await page.locator('#open-url-note').textContent(), /report\.txt on the server's computer, 17 bytes\.$/);
    shown = page.context().waitForEvent('page');
    await page.locator('#open-url-form button[type="submit"]').click();
    const copy = await shown; await copy.waitForLoadState();
    assert.match(copy.url(), /^blob:/);
    assert.equal((await copy.locator('body').textContent()).trim(), 'quarterly report');
    assert.deepEqual(await opened, {code:0, err:''});
    opened = openLink('file:///nonexistent-openrex-file');
    assert.deepEqual(await opened, {code:1, err:'Error: Couldn\'t download /nonexistent-openrex-file: not found: /nonexistent-openrex-file does not exist'});
    run('session','rename','Workspace');
    // A drag over a pane's text selects it on the server, and a click on a
    // program's link reports the link, as with Rex.app's mouse.
    const seen = [];
    await page.route('**/api/events*', async route => {
      // A poll still open when the page leaves is cut off: ignore it.
      try {
        const response = await route.fetch(), body = await response.text();
        for (const e of JSON.parse(body).events ?? []) if (/^terminal\.(selection_copied|url_clicked)$/.test(e.kind)) seen.push(`${e.kind} ${JSON.stringify(e.payload)}`);
        await route.fulfill({response, body});
      } catch { /* The page left. */ }
    });
    const printer = run('run','-s','Workspace','--label','Links','--','/bin/sh','-c',"printf 'hello world\\n\\033]8;;https://example.com/x\\033\\\\link\\033]8;;\\033\\\\ tail\\n'; exec cat");
    run('block','focus',printer); await focused(printer);
    for (let i=0;i<40&&!run('capture','-b',printer).includes('link tail');i++) await timeout(50);
    const size = JSON.parse(run('block','call','-b',printer,'size'));
    const box = await page.locator('.pane.active canvas').boundingBox();
    const cw = box.width/size.columns, ch = box.height/size.rows, at = (x, y) => [box.x + cw*(x+0.5), box.y + ch*(y+0.5)];
    const expectEvent = async text => { for (let i=0;i<60&&!seen.includes(text);i++) await timeout(50); assert.ok(seen.includes(text), `${text} in ${seen}`); };
    await page.mouse.move(...at(0,0)); await page.mouse.down(); await page.mouse.move(...at(4,0), {steps:4}); await page.mouse.up();
    await expectEvent('terminal.selection_copied {"text":"hello","bytes":5}');
    await timeout(600);
    await page.mouse.click(...at(1,1));
    await expectEvent('terminal.url_clicked {"url":"https://example.com/x"}');
    await page.locator('#link-view[open]').waitFor();
    assert.equal(await page.locator('#terminal-link').inputValue(), 'https://example.com/x');
    await page.keyboard.press('Escape');
    await page.unroute('**/api/events*');
    // The server answers a program's queries. The workspace showing the
    // terminal does not answer them as well, so each comes back once.
    const asker = run('run','-s','Workspace','--label','Queries','--','/bin/sh','-c',
      "read go; stty raw -echo min 0 time 10; printf '\\033[c\\033[5n'; sleep 1; v=$(dd bs=256 count=1 2>/dev/null | od -An -c | tr -d ' \\n'); stty sane; printf 'replies:%s:end\\n' \"$v\"; exec cat");
    run('block','focus',asker); await focused(asker); await timeout(300);
    run('send','-b',asker,'go'); run('send-key','-b',asker,'enter');
    let replies = '';
    for (let i=0;i<60&&!(replies=run('capture','-b',asker)).includes(':end');i++) await timeout(50);
    assert.match(replies, /replies:033\[\?62;22c033\[0n:end/, 'each query answered once');
    assert.deepEqual(errors,[]);
    // Leaving the page fires pagehide, as closing a tab does. Playwright's
    // page.close() skips it.
    await page.goto('about:blank');
    let left = false;
    for (let i=0;i<40&&!(left=attached()==='cli');i++) await timeout(50);
    assert.ok(left,'closing the tab removed its client');
    console.log(`${engine}: pane and tab navigation, queued PTY input, picker, floating layers, direct splits, tab creation, reorder, confirmed close, panes closing on exit, an emptied session, config file bindings after reload, client.perform, undo close, a Lua key function, rex.ui prompts, a confirmed rex open, a localhost link, a downloaded file, and a mouse selection and link click reported by the server, and queries answered once passed.`);
  } finally {
    try { await browser?.close(); } finally { srv.kill(); await ended; fs.rmSync(dir,{recursive:true,force:true}); }
  }
})().catch(err => {
  const line = /browser-navigation\.cjs:(\d+):/.exec(err.stack)?.[1] ?? '?';
  console.error(`Browser navigation failed at fixture line ${line}: ${err.name}: ${err.message}`);
  process.exitCode=1;
});
