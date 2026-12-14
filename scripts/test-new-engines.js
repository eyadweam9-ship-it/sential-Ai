// Smoke test for the advanced engines against a running server.
// Every check is PASS, FAIL or SKIP (with the reason); the process exits 1 if anything failed,
// so a CI run or a terminal can never show "all passed" over a broken endpoint.
const http = require('http');
const PORT = process.env.PORT || 5000;

// Scan endpoints require login. Defaults to the seeded test user (see src/seed.ts / README);
// override with TEST_EMAIL / TEST_PASSWORD.
let AUTH_TOKEN = '';
const results = { pass: 0, fail: 0, skip: 0 };

function authHeaders() {
  return AUTH_TOKEN ? { Authorization: `Bearer ${AUTH_TOKEN}` } : {};
}

function request(method, path, body) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : JSON.stringify(body);
    const req = http.request({
      hostname: 'localhost',
      port: PORT,
      path,
      method,
      headers: {
        ...(data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {}),
        ...authHeaders(),
      },
    }, (res) => {
      let raw = '';
      res.on('data', (chunk) => (raw += chunk));
      res.on('end', () => {
        let parsed = raw;
        try { parsed = JSON.parse(raw); } catch { /* keep text */ }
        resolve({ status: res.statusCode, body: parsed });
      });
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

function pass(name, detail) { results.pass++; console.log(`  PASS  ${name}${detail ? ' — ' + detail : ''}`); }
function fail(name, detail) { results.fail++; console.log(`  FAIL  ${name}${detail ? ' — ' + detail : ''}`); }
function skip(name, detail) { results.skip++; console.log(`  SKIP  ${name}${detail ? ' — ' + detail : ''}`); }

function describeError(res) {
  return `HTTP ${res.status}: ${(res.body && res.body.error) || JSON.stringify(res.body).slice(0, 160)}`;
}

async function runTests() {
  console.log('=== Sential AI engines smoke test ===\n');

  const login = await request('POST', '/api/auth/login', {
    email: process.env.TEST_EMAIL || 'analyst@scanner.local',
    password: process.env.TEST_PASSWORD || 'User@123456',
  });
  AUTH_TOKEN = (login.body && login.body.token) || '';
  if (!AUTH_TOKEN) throw new Error(`Test login failed (status ${login.status}). Run "npm run seed" or set TEST_EMAIL/TEST_PASSWORD.`);
  const isAdmin = String(login.body.user && login.body.user.role).toUpperCase() === 'ADMIN';

  // 1. Health
  const health = await request('GET', '/api/health');
  health.status === 200 ? pass('Health & database', health.body.message) : fail('Health & database', describeError(health));

  // 2. Security intent compiler — sends live requests, so the target must be authorized first.
  const target = process.env.TEST_TARGET || 'http://localhost:3000';
  const intent = await request('POST', '/api/scans/intent/compile-and-test', {
    targetUrl: target,
    intentText: 'every user sees only their own data; checkout must reject a negative quantity',
  });
  if (intent.status === 200 && intent.body.report) {
    pass('Intent compiler', `${intent.body.report.totalRules} rules, ${intent.body.report.violationCount} violations`);
  } else if (intent.status === 403 && intent.body.gateBlocked) {
    skip('Intent compiler', `${target} is not authorized for this account (set TEST_TARGET to an authorized one)`);
  } else {
    fail('Intent compiler', describeError(intent));
  }

  // 3. Monitoring pass — same authorization rule.
  const monitor = await request('POST', '/api/scans/monitoring/run-pass', { url: target });
  if (monitor.status === 200 && monitor.body.result) {
    pass('Monitoring pass', `status ${monitor.body.result.status}`);
  } else if (monitor.status === 403 && monitor.body.gateBlocked) {
    skip('Monitoring pass', `${target} is not authorized for this account`);
  } else {
    fail('Monitoring pass', describeError(monitor));
  }

  // 4. Alert dispatcher — platform-wide settings, administrators only.
  const alert = await request('POST', '/api/scans/alerts/test', {});
  if (isAdmin) {
    alert.status === 200 ? pass('Alert dispatcher', alert.body.message) : fail('Alert dispatcher', describeError(alert));
  } else {
    alert.status === 403 ? pass('Alert dispatcher refuses a non-admin', 'HTTP 403') : fail('Alert dispatcher refuses a non-admin', describeError(alert));
  }

  // 5. Attack graph & what-if on the caller's latest scan.
  const hist = await request('GET', '/api/scans/history');
  const latest = hist.body && hist.body.history && hist.body.history[0];
  if (!latest) {
    skip('Attack graph & what-if', 'this account has no scans yet');
  } else {
    const graph = await request('GET', `/api/scans/${latest.id}/attack-graph`);
    if (graph.status === 200 && graph.body.graph) {
      pass('Attack graph', `scan #${latest.id}: ${graph.body.graph.nodes.length} nodes, ${graph.body.graph.edges.length} edges`);
      const whatIf = await request('POST', `/api/scans/${latest.id}/what-if`, { fixedFindingIds: [] });
      whatIf.status === 200 && whatIf.body.simulation
        ? pass('What-if simulator', `projected risk ${whatIf.body.simulation.projectedRiskScore}`)
        : fail('What-if simulator', describeError(whatIf));
    } else {
      fail('Attack graph', describeError(graph));
    }
  }

  console.log(`\n=== ${results.pass} passed, ${results.fail} failed, ${results.skip} skipped ===`);
  process.exit(results.fail > 0 ? 1 : 0);
}

runTests().catch((err) => {
  console.error('Test runner fatal error:', err.message || err);
  process.exit(1);
});
