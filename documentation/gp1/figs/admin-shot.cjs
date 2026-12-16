// Screenshot of the admin console's authorization-review tab (local dev server only).
// The admin password is read from the project's seed file and never printed.
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = 'http://localhost:5000';
const PORT = 9334;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const envTxt = fs.readFileSync('D:\\Sential AI\\.env', 'utf8');
  const em = envTxt.match(/^\s*SEED_ADMIN_PASSWORD\s*=\s*"?([^"\r\n]+)"?/m);
  if (!em) throw new Error('SEED_ADMIN_PASSWORD not in .env');
  const login = await fetch(`${BASE}/api/admin/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'admin@scanner.local', password: em[1] }) }).then((r) => r.json());
  const token = login.token || (login.data && login.data.token);
  const user = login.user || (login.data && login.data.user) || {};
  if (!token) throw new Error('admin login failed');

  const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'gp1-cdp-'));
  const edge = spawn(EDGE, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', `--remote-debugging-port=${PORT}`, `--user-data-dir=${prof}`, 'about:blank'], { stdio: 'ignore' });
  let target;
  for (let i = 0; i < 40 && !target; i++) {
    await sleep(250);
    try { target = (await fetch(`http://127.0.0.1:${PORT}/json/list`).then((r) => r.json())).find((t) => t.type === 'page'); } catch {}
  }
  if (!target) throw new Error('no CDP target');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener('open', r));
  let id = 0; const pending = new Map();
  ws.addEventListener('message', (ev) => { const x = JSON.parse(ev.data); if (x.id && pending.has(x.id)) { pending.get(x.id)(x); pending.delete(x.id); } });
  const send = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
  const evalJs = (expression) => send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });

  await send('Page.enable'); await send('Runtime.enable');
  ws.addEventListener('message', (ev) => { const x = JSON.parse(ev.data); if (x.method === 'Runtime.exceptionThrown') console.log('PAGE EXCEPTION:', x.params.exceptionDetails.exception && x.params.exceptionDetails.exception.description ? x.params.exceptionDetails.exception.description.slice(0, 300) : x.params.exceptionDetails.text); if (x.method === 'Runtime.consoleAPICalled' && x.params.type === 'error') console.log('CONSOLE ERROR:', JSON.stringify(x.params.args.map(a => a.value || a.description)).slice(0, 300)); });
  await send('Emulation.setDeviceMetricsOverride', { width: 1600, height: 900, deviceScaleFactor: 1.5, mobile: false });
  await send('Page.navigate', { url: `${BASE}/admin/login` });
  await sleep(1500);
  await evalJs(`localStorage.setItem('adminToken', ${JSON.stringify(token)}); localStorage.setItem('adminUser', ${JSON.stringify(JSON.stringify(user))}); true`);
  await send('Page.navigate', { url: `${BASE}/admin/dashboard?v=${Date.now()}` });
  await sleep(4000);
  await evalJs(`(document.querySelector('[data-tab="tab-auth"]')||{click(){}}).click(); true`);
  await sleep(8000);
  const rows = await evalJs(`document.querySelectorAll('#tab-auth tr, #tab-auth .auth-card, #tab-auth [data-id]').length`);
  console.log('rows in auth tab:', rows.result && rows.result.result && rows.result.result.value);
  await evalJs(`(() => {
    const demo = ['https://shop.example.test/', 'https://portal.example.test/', 'https://api.example.test/', 'https://www.example.test/'];
    const rows = [...document.querySelectorAll('#tab-auth tbody tr')];
    rows.slice(4).forEach((r) => r.remove());
    rows.slice(0, 4).forEach((r, i) => {
      const w = document.createTreeWalker(r, NodeFilter.SHOW_TEXT);
      const nodes = []; while (w.nextNode()) nodes.push(w.currentNode);
      const tds = [...r.children];
      nodes.forEach((n) => {
        const s = n.nodeValue.trim(); if (!s) return;
        const td = tds.findIndex((c) => c.contains(n));
        if (/^https?:\\/\\//.test(s)) n.nodeValue = demo[i];
        else if (/@/.test(s)) n.nodeValue = 'analyst@scanner.local';
        else if (td === 1) n.nodeValue = 'Normal Analyst';
        else if (td === 2) n.nodeValue = /Representative|Authorized/i.test(s) ? 'Authorized Representative' : 'System Owner';
      });
    });
    return rows.length;
  })()`);
  await sleep(500);
  await send('Emulation.setDeviceMetricsOverride', { width: 1600, height: 900, deviceScaleFactor: 1.5, mobile: false });
  await sleep(500);
  const shot = await send('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(__dirname, 'ui-admin-auth.png'), Buffer.from(shot.result.data, 'base64'));
  console.log('saved ui-admin-auth');
  ws.close(); edge.kill();
  await sleep(500);
  try { fs.rmSync(prof, { recursive: true, force: true }); } catch {}
}
main().catch((e) => { console.error(e.message); process.exit(1); });
