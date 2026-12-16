// Exports the real Juice Shop assessment report (scan 179) as PDF + full-page PNG,
// and captures the live "assessment in progress" view, with headless Edge over CDP.
const { spawn } = require('child_process');
const fs = require('fs'); const path = require('path'); const os = require('os');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = 'http://localhost:5000'; const PORT = 9340; const OUT = __dirname;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const scanId = process.argv[2] || '179';
  const login = await fetch(`${BASE}/api/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: process.env.BENCH_EMAIL, password: process.env.BENCH_PASSWORD }) }).then((r) => r.json());
  const token = login.token || (login.data && login.data.token);
  const user = login.user || (login.data && login.data.user) || {};
  if (!token) throw new Error('login failed');

  const prof = fs.mkdtempSync(path.join(os.tmpdir(), 'gp1-rep-'));
  const edge = spawn(EDGE, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', `--remote-debugging-port=${PORT}`, `--user-data-dir=${prof}`, 'about:blank'], { stdio: 'ignore' });
  let target; for (let i = 0; i < 40 && !target; i++) { await sleep(250); try { target = (await fetch(`http://127.0.0.1:${PORT}/json/list`).then((r) => r.json())).find((t) => t.type === 'page'); } catch {} }
  if (!target) throw new Error('no CDP target');
  const ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise((r) => ws.addEventListener('open', r));
  let id = 0; const pending = new Map();
  ws.addEventListener('message', (ev) => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } });
  const send = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
  const evalJs = (expression) => send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }).then((r) => r.result && r.result.result && r.result.result.value);

  await send('Page.enable');
  const setVp = (w, h) => send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 2, mobile: false });
  await setVp(1280, 900);
  await send('Page.navigate', { url: `${BASE}/login.html` }); await sleep(1500);
  await evalJs(`localStorage.setItem('sentinel_token', ${JSON.stringify(token)}); localStorage.setItem('sentinel_user', ${JSON.stringify(JSON.stringify(user))}); localStorage.setItem('sential_theme','light'); localStorage.setItem('sential_lang','en'); sessionStorage.setItem('sential_current_scan_id','${scanId}'); sessionStorage.setItem('sential_max_unlocked_step','7'); 1`);

  // ---- Report view: clean (hide app chrome), full-page PNG + PDF ----
  await send('Page.navigate', { url: `${BASE}/index.html?v=${Date.now()}#report` }); await sleep(8000);
  await evalJs(`(()=>{ const sb=document.getElementById('app-sidebar'); if(sb) sb.style.display='none'; const tb=document.querySelector('header.topbar'); if(tb) tb.style.display='none'; const ca=document.querySelector('.content-area'); if(ca){ ca.style.margin='0'; ca.style.width='100%'; } document.body.style.background='#ffffff'; return 1; })()`);
  await sleep(1500);
  let m = await send('Page.getLayoutMetrics');
  let h = Math.ceil((m.result.cssContentSize || m.result.contentSize).height);
  await setVp(1280, Math.min(h + 20, 20000));
  await sleep(800);
  const png = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
  fs.writeFileSync(path.join(OUT, 'juice-shop-report-179.png'), Buffer.from(png.result.data, 'base64'));
  console.log('saved juice-shop-report-179.png  (height ' + h + ')');
  const pdf = await send('Page.printToPDF', { printBackground: true, paperWidth: 8.27, paperHeight: 11.69, marginTop: 0.3, marginBottom: 0.3, marginLeft: 0.35, marginRight: 0.35, scale: 0.85 });
  fs.writeFileSync(path.join(OUT, 'juice-shop-report-179.pdf'), Buffer.from(pdf.result.data, 'base64'));
  console.log('saved juice-shop-report-179.pdf');

  // ---- Assessment in progress view (keep chrome, lifecycle evidence) ----
  await setVp(1600, 900);
  await send('Page.navigate', { url: `${BASE}/index.html?v=${Date.now()}#progress` }); await sleep(7000);
  const prog = await send('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(OUT, 'ui-progress.png'), Buffer.from(prog.result.data, 'base64'));
  console.log('saved ui-progress.png');

  ws.close(); edge.kill(); await sleep(400); try { fs.rmSync(prof, { recursive: true, force: true }); } catch {}
}
main().catch((e) => { console.error(e.message || e); process.exit(1); });
