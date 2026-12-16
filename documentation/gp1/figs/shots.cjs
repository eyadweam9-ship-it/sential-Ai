// Captures screenshots of the running Sential AI UI with headless Edge over the DevTools protocol.
// Usage: node shots.cjs <scanId> ; env BENCH_EMAIL / BENCH_PASSWORD (local test account).
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = 'http://localhost:5000';
const PORT = 9333;
const OUT = __dirname;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const scanId = process.argv[2];
  const login = await fetch(`${BASE}/api/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: process.env.BENCH_EMAIL, password: process.env.BENCH_PASSWORD }) }).then((r) => r.json());
  const token = login.token || (login.data && login.data.token);
  const user = login.user || (login.data && login.data.user) || {};
  if (!token) throw new Error('login failed');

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
  ws.addEventListener('message', (ev) => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } });
  const send = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
  const evalJs = (expression) => send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });

  await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1600, height: 900, deviceScaleFactor: 1.5, mobile: false });
  await send('Page.navigate', { url: `${BASE}/login.html` });
  await sleep(1500);
  await evalJs(`localStorage.setItem('sentinel_token', ${JSON.stringify(token)}); localStorage.setItem('sentinel_user', ${JSON.stringify(JSON.stringify(user))}); localStorage.setItem('sential_theme','light'); localStorage.setItem('sential_lang','${process.env.SHOT_LANG || 'en'}'); sessionStorage.setItem('sential_current_scan_id', '${scanId}'); true`);

  const shots = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
  for (const s of shots) {
    await send('Page.navigate', { url: `${BASE}/index.html?v=${Date.now()}#${s.view}` });
    await sleep(s.wait || 4000);
    if (s.js) { await evalJs(s.js); await sleep(s.after || 2500); }
    const full = s.full ? { captureBeyondViewport: true } : {};
    if (s.height) await send('Emulation.setDeviceMetricsOverride', { width: 1600, height: s.height, deviceScaleFactor: 1.5, mobile: false });
    const shot = await send('Page.captureScreenshot', { format: 'png', ...full });
    fs.writeFileSync(path.join(OUT, `ui-${s.name}.png`), Buffer.from(shot.result.data, 'base64'));
    console.log('saved ui-' + s.name);
    if (s.height) await send('Emulation.setDeviceMetricsOverride', { width: 1600, height: 900, deviceScaleFactor: 1.5, mobile: false });
  }
  ws.close(); edge.kill();
  await sleep(500);
  try { fs.rmSync(prof, { recursive: true, force: true }); } catch {}
}
main().catch((e) => { console.error(e); process.exit(1); });
