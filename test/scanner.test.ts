import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { AddressInfo } from 'net';
import { pathMatchesPattern, evaluateScope } from '../src/services/scope.service';
import { HttpGateway, isPrivateAddress, isMetadataAddress } from '../src/scanner/http-gateway';
import { NotFoundBaseline, parseForms, parseLinks, parseScriptPaths, parseOpenApi, routeShape, similarity } from '../src/scanner/site-map';
import { reconTarget } from '../src/scanner/recon';
import { referencesAnObject } from '../src/scanner/idor-auditor';
import { normalizeCwe } from '../src/services/correlation.service';
import { getRootCauseGroupKey } from '../src/services/findings-deduplication.service';
import { settleConfidence } from '../src/services/findings-normalizer.service';
import { validateFindingEvidence } from '../src/services/evidence-validator.service';
import { parseOpenApi } from '../src/scanner/site-map';
import { fingerprint } from '../src/scanner/tech-fingerprint';
import { SqliAuditorService, detectSqlError } from '../src/services/sqli-auditor.service';
import { LoginService } from '../src/services/login.service';

// Lets the gateway treat a 127.0.0.1 test server as if it were a live production site.
process.env.SENTIAL_ALLOW_LOCAL_PRODUCTION = 'true';

function startServer(handler: http.RequestListener): Promise<{ url: string; close: () => void; hits: string[] }> {
  const hits: string[] = [];
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => { hits.push(`${req.method} ${req.url}`); handler(req, res); });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({ url: `http://127.0.0.1:${port}/`, close: () => server.close(), hits });
    });
  });
}

test('scope wildcards match the crawler exclusion patterns', () => {
  assert.equal(pathMatchesPattern('/delete/5', '/delete*'), true);
  assert.equal(pathMatchesPattern('/account/checkout', '*/checkout*'), true);
  assert.equal(pathMatchesPattern('/api/v1/users', '/api/*'), true);
  assert.equal(pathMatchesPattern('/api', '/api/*'), true);
  assert.equal(pathMatchesPattern('/products', '/delete*'), false);
});

test('exclusion overrides inclusion', () => {
  const scope = { includedPaths: ['/*'], excludedPaths: ['/pay*', '/delete*'] };
  assert.equal(evaluateScope('/pay/now', scope).allowed, false);
  assert.equal(evaluateScope('/products/1', scope).allowed, true);
});

test('private and metadata addresses are recognised', () => {
  assert.equal(isMetadataAddress('169.254.169.254'), true);
  assert.equal(isPrivateAddress('10.0.0.5'), true);
  assert.equal(isPrivateAddress('192.168.1.1'), true);
  assert.equal(isPrivateAddress('8.8.8.8'), false);
});

test('gateway refuses out-of-scope hosts, writes on production, and dangerous paths', () => {
  const gw = new HttpGateway({ baseUrl: 'https://shop.example/', environment: 'PRODUCTION' });
  assert.ok(gw.check(new URL('https://evil.example/'), 'GET'), 'other host refused');
  assert.equal(gw.check(new URL('https://shop.example/products'), 'GET'), null, 'in-scope GET allowed');
  assert.ok(gw.check(new URL('https://shop.example/products'), 'POST'), 'POST refused on production');
  assert.ok(gw.check(new URL('https://shop.example/account/logout'), 'GET'), 'logout refused');
  assert.ok(gw.check(new URL('https://shop.example/orders/delete?id=1'), 'GET'), 'delete refused on production');
});

test('gateway allows safe writes off production', () => {
  const gw = new HttpGateway({ baseUrl: 'https://shop.example/', environment: 'STAGING' });
  assert.equal(gw.check(new URL('https://shop.example/api/items'), 'POST'), null, 'POST allowed on staging');
});

test('site-map parsers read forms, links, script paths and OpenAPI', () => {
  const forms = parseForms('<form action="/search" method="get"><input name="q"><input type="password" name="pw"></form>', 'https://x.test/');
  assert.equal(forms.length, 1);
  assert.equal(forms[0].hasPassword, true);
  assert.ok('q' in forms[0].fields);

  const links = parseLinks('<a href="/a">a</a><a href="https://other.test/b">b</a><script src="/app.js"></script>', 'https://x.test/');
  assert.ok(links.some((l) => l.endsWith('/a')));
  assert.ok(links.some((l) => l.endsWith('/app.js')));

  const paths = parseScriptPaths('fetch("/api/users");axios.post("/api/orders",{});const u="/v1/products";');
  const got = paths.map((p) => p.path);
  assert.ok(got.includes('/api/users'));
  assert.ok(paths.find((p) => p.path === '/api/orders')?.method === 'POST');

  const api = parseOpenApi(JSON.stringify({ openapi: '3.0.0', servers: [{ url: 'https://x.test' }], paths: { '/pets': { get: {} } } }), 'https://x.test/openapi.json');
  assert.equal(api.length, 1);
  assert.equal(api[0].method, 'GET');
});

test('route shapes collapse numeric and id segments', () => {
  assert.equal(routeShape('https://x.test/item/1'), routeShape('https://x.test/item/2'));
  assert.notEqual(routeShape('https://x.test/item/1'), routeShape('https://x.test/basket/1'));
  assert.ok(similarity('the quick brown fox', 'the quick brown fox') === 1);
});

test('NotFoundBaseline detects a site that answers everything with 200', async () => {
  const spa = `<!doctype html><html><head><title>App</title></head><body>${'<p>hi</p>'.repeat(50)}</body></html>`;
  const srv = await startServer((_req, res) => { res.setHeader('content-type', 'text/html'); res.end(spa); });
  try {
    const gw = new HttpGateway({ baseUrl: srv.url, environment: 'STAGING' });
    const baseline = await NotFoundBaseline.learn(gw);
    assert.equal(baseline.answersEverythingWith200, true);
    const res = await gw.request('/totally-made-up-path');
    assert.equal(baseline.matches(res), true, 'an invented path must be seen as "not found"');
  } finally { srv.close(); }
});

test('IDOR picks only object-referencing URLs', () => {
  assert.equal(referencesAnObject('https://x.test/orders/42'), true);
  assert.equal(referencesAnObject('https://x.test/invoice?id=7'), true);
  assert.equal(referencesAnObject('https://x.test/account?user_id=9'), true);
  assert.equal(referencesAnObject('https://x.test/about'), false);
  assert.equal(referencesAnObject('https://x.test/search?q=shoes'), false);
});

test('CWE normalisation drops generic classes', () => {
  assert.equal(normalizeCwe('CWE-89'), 'CWE-89');
  assert.equal(normalizeCwe('cwe 79'), 'CWE-79');
  assert.equal(normalizeCwe('CWE-200'), null);
  assert.equal(normalizeCwe(null), null);
  assert.equal(normalizeCwe('n/a'), null);
});

test('OpenAPI parser turns a spec into concrete endpoints with sample params', () => {
  const spec = JSON.stringify({
    openapi: '3.0.0',
    servers: [{ url: 'https://api.test/v1' }],
    paths: { '/users/{id}': { get: { parameters: [{ name: 'id', in: 'path', schema: { type: 'integer' } }, { name: 'verbose', in: 'query', schema: { type: 'string' } }] } } },
  });
  const ops = parseOpenApi(spec, 'https://api.test/openapi.json');
  assert.equal(ops.length, 1);
  assert.equal(ops[0].method, 'GET');
  assert.ok(ops[0].url.startsWith('https://api.test/v1/users/'));
  assert.ok('verbose' in ops[0].query);
});

test('technology fingerprint reads headers, cookies and HTML', () => {
  const fp = fingerprint(
    { server: 'Apache/2.4.29 (Ubuntu)', 'x-powered-by': 'PHP/7.2.5' },
    ['wordpress_logged_in_abc=1; path=/'],
    '<meta name="generator" content="WordPress 6.1"><script src="/wp-includes/js/jquery-3.5.1.min.js"></script>'
  );
  const names = fp.technologies.map((t) => t.name);
  assert.ok(names.includes('Apache httpd'));
  assert.ok(names.includes('PHP'));
  assert.ok(names.includes('WordPress'));
  assert.equal(fp.isWordPress, true);
  assert.equal(fp.cms, 'WordPress');
  // Apache and PHP both leak a version here.
  assert.ok(fp.versionDisclosures.length >= 2);
});

test('fingerprint stays empty for a bare response', () => {
  const fp = fingerprint({ 'content-type': 'text/html' }, [], '<html><body>hi</body></html>');
  assert.equal(fp.technologies.length, 0);
  assert.equal(fp.isWordPress, false);
});

test('detectSqlError recognises engine errors, ignores clean text', () => {
  assert.equal(detectSqlError('You have an error in your SQL syntax near ...'), 'MySQL');
  assert.equal(detectSqlError('Warning: pg_query(): unterminated quoted string'), 'PostgreSQL');
  assert.equal(detectSqlError('<html>welcome back</html>'), null);
});

test('SQLi auditor confirms error-based injection with evidence', async () => {
  const srv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://x');
    const id = u.searchParams.get('id') || '';
    if (id.includes("'")) {
      res.writeHead(500); res.end('Error: You have an error in your SQL syntax near "\'"');
    } else {
      res.writeHead(200); res.end('<html>product 1</html>');
    }
  });
  const findings = await SqliAuditorService.auditEndpoint(srv.url + '?id=1', [], undefined, undefined, false);
  srv.close();
  assert.equal(findings.length >= 1, true);
  assert.equal(findings[0].category, 'SQL_INJECTION');
  assert.equal(findings[0].confidence, 'CONFIRMED');
  assert.ok((findings[0].rawSnippet || '').includes('Leaked DB error'));
});

test('SQLi auditor reports nothing against a clean endpoint', async () => {
  const srv = await startServer((_req, res) => { res.writeHead(200); res.end('<html>static page</html>'); });
  const findings = await SqliAuditorService.auditEndpoint(srv.url + '?id=1', [], undefined, undefined, false);
  srv.close();
  assert.equal(findings.length, 0);
});

test('SQLi auditor confirms boolean-based blind with two agreeing pairs', async () => {
  const srv = await startServer((req, res) => {
    const id = new URL(req.url || '/', 'http://x').searchParams.get('id') || '';
    // FALSE conditions return an empty result page; everything else returns the full product page.
    const isFalse = /1'\s*=\s*'2|1\s*=\s*2/.test(id);
    res.writeHead(200);
    res.end(isFalse ? '<html>no results</html>' : '<html>product 1 — full details and a long description here</html>');
  });
  const findings = await SqliAuditorService.auditEndpoint(srv.url + '?id=1', [], undefined, undefined, false);
  srv.close();
  assert.equal(findings.some(f => f.sourceRuleId === 'sqli.boolean-blind'), true);
});

test('recon crawls a clean site within scope and stays read-only on production', async () => {
  const html = (body: string) => `<!doctype html><html><head><title>Shop</title></head><body>${body}</body></html>`;
  const srv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://x');
    if (u.pathname === '/') { res.setHeader('content-type', 'text/html'); return res.end(html('<a href="/about">about</a> <a href="/products?id=1">p</a> <form action="/contact" method="post"><input name="email"></form>')); }
    if (u.pathname === '/about') { res.setHeader('content-type', 'text/html'); return res.end(html('about us')); }
    if (u.pathname === '/products') { res.setHeader('content-type', 'text/html'); return res.end(html('product ' + (u.searchParams.get('id') || ''))); }
    res.statusCode = 404; res.end('nope');
  });
  try {
    const recon = await reconTarget(srv.url, { environment: 'PRODUCTION', rateLimitRps: 50 });
    assert.ok(recon.coverage.pagesVisited >= 3, `expected to find pages, got ${recon.coverage.pagesVisited}`);
    assert.ok(recon.coverage.inputsFound >= 1, 'expected the id query input');
    assert.equal(srv.hits.every((h) => h.startsWith('GET ') || h.startsWith('HEAD ')), true, 'no write requests on production');
    assert.equal(recon.coverage.stoppedReason, null);
  } finally { srv.close(); }
});

test('login form parser: finds the password form, CSRF token, field names and resolves the action', () => {
  const html = `<!doctype html><html><body>
    <form action="/search" method="get"><input name="q"></form>
    <form action="/auth/login" method="post">
      <input type="hidden" name="_csrf" value="tok-123">
      <input type="email" name="email" placeholder="you@x.com">
      <input type="password" name="pwd">
      <button type="submit">Sign in</button>
    </form>
  </body></html>`;
  const form = LoginService.extractLoginForm(html, 'https://site.test/login');
  assert.ok(form, 'a login form should be found');
  assert.equal(form!.method, 'POST');
  assert.equal(form!.action, 'https://site.test/auth/login');
  assert.equal(form!.passField, 'pwd');
  assert.equal(form!.userField, 'email');
  assert.equal(form!.hidden['_csrf'], 'tok-123');
});

test('login form parser: returns null when no password field exists', () => {
  const html = '<form action="/go"><input name="q"><input type="text" name="name"></form>';
  assert.equal(LoginService.extractLoginForm(html, 'https://site.test/'), null);
});

test('login form parser: falls back to the first text field when no obvious username name', () => {
  const html = '<form action="" method="post"><input type="text" name="acctid"><input type="password" name="secret"></form>';
  const form = LoginService.extractLoginForm(html, 'https://site.test/signin');
  assert.ok(form);
  assert.equal(form!.userField, 'acctid');
  assert.equal(form!.passField, 'secret');
  assert.equal(form!.action, 'https://site.test/signin'); // empty action posts to current URL
});

test('dedup groups the same eval sink from Semgrep (CWE-95) and CodeQL (CWE-94) as one root cause', () => {
  const at = (line: number) => [{ filePath: 'src/app.js', lineStart: line, rawSnippet: 'eval(req.query.code)' }];
  const semgrep = getRootCauseGroupKey({ toolName: 'SEMGREP', cwe: 'CWE-95', title: 'eval()/new Function() runs a string as code', sourceRuleId: 'semgrep:sential-eval-of-variable', evidences: at(5) });
  const codeql = getRootCauseGroupKey({ toolName: 'CODEQL', cwe: 'CWE-94', title: 'Code injection', sourceRuleId: 'codeql:js/code-injection', evidences: at(5) });
  assert.ok(semgrep);
  assert.equal(semgrep, codeql);
  // A different weakness on the same line stays separate.
  const rateLimit = getRootCauseGroupKey({ toolName: 'CODEQL', cwe: 'CWE-770', title: 'Missing rate limiting', sourceRuleId: 'codeql:js/missing-rate-limiting', evidences: at(5) });
  assert.notEqual(rateLimit, semgrep);
});

test('a static finding is not CONFIRMED just because its code reads req.query; a tool-proven one is', () => {
  const semgrep = { title: 'Shell command built from a variable', severity: 'HIGH' as const, confidence: 'POTENTIAL' as const, verificationStatus: 'NEEDS_REVIEW' as const, category: 'CODE_SECURITY', cwe: 'CWE-78', filePath: 'app.js', evidenceSummary: 'exec', rawSnippet: "exec('ls ' + req.query.dir)" };
  const v = validateFindingEvidence(semgrep);
  assert.equal(v.confidence, 'CONFIRMED'); // the text heuristic still rates it highly...
  assert.deepEqual(settleConfidence(semgrep, v.confidence, v.status), { confidence: 'HIGH', status: 'NEEDS_REVIEW' }); // ...but it is not proven
  const liveProof = { ...semgrep, confidence: 'CONFIRMED' as const, verificationStatus: 'VERIFIED' as const };
  assert.deepEqual(settleConfidence(liveProof, 'CONFIRMED', 'CONFIRMED'), { confidence: 'CONFIRMED', status: 'CONFIRMED' });
});

test('script paths: Angular-style calls with a variable host keep their method and query', () => {
  const js = 'search(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`)}'
    + 'login(e){return this.http.post(this.hostServer+`/rest/user/login`,e)}'
    + 'x=[`href`,`./redirect?to=https://example.org/`]';
  const got = parseScriptPaths(js);
  const find = (p: string) => got.find((g) => g.path === p);
  assert.equal(find('/rest/products/search?q=1')?.method, 'GET');
  assert.equal(find('/rest/user/login')?.method, 'POST');
  assert.ok(find('/redirect?to=https://example.org/'));
});

test('deep code reasoning: skips minified bundles and never marks a pattern match as confirmed', async () => {
  const { AIReasoningService } = await import('../src/services/ai-reasoning.service');
  assert.equal(AIReasoningService.looksMinified('a'.repeat(5000)), true);
  assert.equal(AIReasoningService.looksMinified('const a = 1;\nconst b = 2;\n'), false);
  const fs = await import('fs'); const os = await import('os'); const path = await import('path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dcr-'));
  fs.writeFileSync(path.join(dir, 'transfer.js'), [
    'async function transfer(req, res) {',
    '  if (account.balance >= amount) {',
    '    await new Promise((r) => setTimeout(r, 50));',
    '    account.balance -= amount;',
    '  }',
    '}',
  ].join('\n'));
  // No model call in a unit test: only the deterministic rules run.
  const { ENV } = await import('../src/config/env');
  const env = ENV as any;
  const saved = { o: env.OPENAI_API_KEY, g: env.GEMINI_API_KEY, l: process.env.LOCAL_LLM_URL };
  env.OPENAI_API_KEY = ''; env.GEMINI_API_KEY = ''; delete process.env.LOCAL_LLM_URL;
  try {
    const findings = await AIReasoningService.analyze(dir);
    assert.ok(findings.length > 0);
    for (const f of findings) { assert.equal(f.confidence, 'POTENTIAL'); assert.equal(f.verificationStatus, 'NEEDS_REVIEW'); }
  } finally {
    env.OPENAI_API_KEY = saved.o; env.GEMINI_API_KEY = saved.g;
    if (saved.l !== undefined) process.env.LOCAL_LLM_URL = saved.l;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('nuclei: only the target plus a few distinct directories get a full template pass', async () => {
  const { NucleiAdapter } = await import('../src/tools/nuclei.adapter');
  const a = new (NucleiAdapter as any)();
  const urls = ['http://h/api/Users', 'http://h/api/Products', 'http://h/rest/user/login', 'http://h/ftp/legal.md', 'http://h/ftp',
    'http://h/rest/x?q=1', 'http://other/admin', 'http://h/a', 'http://h/b', 'http://h/c'];
  assert.deepEqual(a.directoryTargets('http://h/', urls, 4), ['http://h/api/', 'http://h/rest/', 'http://h/ftp/', 'http://h/a/']);
});

test('sqlmap: picks one target per path and parameter set, sign-in calls as JSON POSTs', async () => {
  const { SqlmapAdapter } = await import('../src/tools/sqlmap.adapter');
  const a = new SqlmapAdapter();
  const targets = a.pickTargets('http://h/', [
    'http://h/rest/products/search?q=', 'http://h/rest/products/search?q=apple', 'http://h/a.js?v=1',
    'http://other/x?id=1', 'http://h/redirect?to=https://x.test/', 'http://h/page',
  ], [{ url: 'http://h/rest/user/login', method: 'POST' }, { url: 'http://h/api/Feedbacks', method: 'POST' }], 10);
  assert.deepEqual(targets.map((t) => t.url), ['http://h/rest/user/login', 'http://h/rest/products/search?q=1', 'http://h/redirect?to=https://x.test/']);
  assert.ok(targets[0].data && JSON.parse(targets[0].data).email);
});

test('sqlmap: parses injectable parameters from its log', async () => {
  const { SqlmapAdapter } = await import('../src/tools/sqlmap.adapter');
  const log = [
    'sqlmap identified the following injection point(s) with a total of 152 HTTP(s) requests:', '---',
    'Parameter: q (GET)', '    Type: boolean-based blind', '    Title: AND boolean-based blind - WHERE or HAVING clause',
    "    Payload: q=apple%' AND 5928=5928 AND 'VYvM%'='VYvM", '---', 'back-end DBMS: SQLite', '',
    'sqlmap identified the following injection point(s) with a total of 608 HTTP(s) requests:', '---',
    'Parameter: JSON email ((custom) POST)', '    Type: boolean-based blind', '    Title: SQLite AND boolean-based blind - WHERE or HAVING clause (JSON)',
    '    Payload: {"email":"x\' AND 1=1-- a"}', '---',
  ].join('\n');
  const f = SqlmapAdapter.parseLog(log, { url: 'http://h/x' });
  assert.deepEqual(f.map((x) => x.title), ['SQL injection in parameter "q"', 'SQL injection in parameter "JSON email"']);
  assert.equal(f[0].confidence, 'CONFIRMED');
  assert.equal(f[0].cwe, 'CWE-89');
  assert.match(f[1].evidenceSummary, /\(custom\) POST/);
  assert.equal(SqlmapAdapter.parseLog('nothing found', { url: 'http://h/x' }).length, 0);
  // Giving up because the server went quiet is not the same as "not injectable".
  assert.equal(SqlmapAdapter.lostConnection('[04:00:00] [CRITICAL] connection timed out to the target URL'), true);
  assert.equal(SqlmapAdapter.lostConnection('[CRITICAL] connection timed out to the target URL. sqlmap is going to retry the request(s)\n[CRITICAL] all tested parameters do not appear to be injectable.'), false);
});

test('dalfox: keeps verified and reflected findings only, once per parameter', async () => {
  const { DalfoxAdapter } = await import('../src/tools/dalfox.adapter');
  const doc = { findings: [
    { type: 'V', method: 'GET', param: 'q', data: 'http://h/search?q=%3Csvg%3E', payload: '<svg onload=alert(1)>', severity: 'High', cwe: 'CWE-79', inject_type: 'inHTML' },
    { type: 'V', method: 'GET', param: 'q', data: 'http://h/search?q=%3Cimg%3E', payload: '<img>', severity: 'High' },
    { type: 'A', method: 'GET', param: 'x', data: 'http://h/a?x=1' },
    { type: 'R', method: 'GET', param: 'id', data: 'http://h/p?id=1', severity: 'Medium' },
  ] };
  const f = DalfoxAdapter.parseReport(doc);
  assert.equal(f.length, 2);
  assert.equal(f[0].confidence, 'CONFIRMED');
  assert.equal(f[1].verificationStatus, 'NEEDS_REVIEW');
});

test('ffuf: classifies listings and metrics as confirmed, folds letter case', async () => {
  const { FfufAdapter } = await import('../src/tools/ffuf.adapter');
  assert.equal(FfufAdapter.uniqueHits([
    { url: 'http://h/ftp', status: 200, length: 1 }, { url: 'http://h/FTP', status: 200, length: 1 }, { url: 'http://h/media', status: 301, length: 1 },
  ]).length, 2);
  const listing = FfufAdapter.judge('http://h/ftp', 'ftp', 200, 'text/html', '<title>listing directory /ftp</title><ul id="files"><li><a href="/ftp/backup.bak">backup.bak</a></li></ul>');
  assert.equal(listing?.cwe, 'CWE-548');
  assert.equal(listing?.confidence, 'CONFIRMED');
  assert.equal(FfufAdapter.judge('http://h/metrics', 'metrics', 200, 'text/plain', '# HELP up 1\nup 1')?.sourceRuleId, 'ffuf:metrics-exposed');
  assert.equal(FfufAdapter.judge('http://h/admin', 'admin', 403, 'text/html', '')?.confidence, 'POTENTIAL');
  assert.equal(FfufAdapter.judge('http://h/media', 'media', 200, 'text/html', '<html>shop</html>'), null);
});

test('deep code reasoning: Gemini review picks request-handling files, not tests', async () => {
  const fs = await import('fs');
  const os = await import('os');
  const path = await import('path');
  const { AIReasoningService } = await import('../src/services/ai-reasoning.service');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sential-rc-'));
  try {
    fs.mkdirSync(path.join(dir, 'routes'));
    fs.mkdirSync(path.join(dir, 'test'));
    const route = path.join(dir, 'routes', 'orders.js');
    const spec = path.join(dir, 'test', 'orders.js');
    const util = path.join(dir, 'util.js');
    fs.writeFileSync(route, "router.get('/orders/:id', (req, res) => db.find(req.params.id))\n");
    fs.writeFileSync(spec, "router.get('/orders/:id', (req, res) => db.find(req.params.id))\n");
    fs.writeFileSync(util, 'export const add = (a, b) => a + b\n');
    assert.deepEqual(AIReasoningService.reviewCandidates(dir, [route, spec, util]), [route]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a wsl.exe failure (-1) is stored as a signed code and told apart from a scanner failure', async () => {
  const { signedExitCode } = await import('../src/scanner/process-runner');
  const { wslItselfFailed } = await import('../src/scanner/wsl');
  assert.equal(signedExitCode(4294967295), -1);
  assert.equal(signedExitCode(2), 2);
  assert.equal(signedExitCode(null), null);
  const base = { stdout: '', stderr: '', timedOut: false, cancelled: false, durationMs: 1 };
  assert.equal(wslItselfFailed({ ...base, exitCode: -1 }), true);
  assert.equal(wslItselfFailed({ ...base, exitCode: 2 }), false);
  assert.equal(wslItselfFailed({ ...base, exitCode: -1, timedOut: true }), false);
});

test('a live-tool-confirmed SQLi (payload evidence, no source file) is not dropped as a false positive', async () => {
  const { validateFindingEvidence } = await import('../src/services/evidence-validator.service');
  const sqlmap = {
    title: 'SQL injection in parameter "q"', severity: 'CRITICAL', confidence: 'CONFIRMED', verificationStatus: 'VERIFIED',
    category: 'INJECTION', cwe: 'CWE-89', targetUrl: 'http://127.0.0.1:3000/rest/products/search?q=1',
    rawSnippet: 'GET http://127.0.0.1:3000/rest/products/search?q=1\nPayload: q=1%\' AND 6697=6697 AND \'x\'=\'x',
  };
  const v = validateFindingEvidence(sqlmap);
  assert.equal(v.verdict, 'VALID');
  assert.equal(v.status, 'CONFIRMED');
  // A SAST finding (has a source file) with the same thin snippet still goes through the heuristics and is dropped.
  const sast = { ...sqlmap, confidence: 'POTENTIAL', verificationStatus: 'NEEDS_REVIEW', targetUrl: undefined, filePath: 'routes/x.ts', rawSnippet: 'const q = req.query.q' };
  assert.equal(validateFindingEvidence(sast).verdict, 'DROP_FALSE_POSITIVE');
});

test('semgrep: a native run blocked by Windows (no output file) falls back to WSL, not FAILED', async () => {
  const { nativeBlockReason } = await import('../src/tools/semgrep.adapter');
  const base = { stdout: '', stderr: '', timedOut: false, cancelled: false, durationMs: 1 };
  // A real run always writes its --output file: output present => usable, no fallback.
  assert.equal(nativeBlockReason({ ...base, exitCode: 0 }, true), '');
  // Spawn blocked outright (Smart App Control / antivirus): spawn UNKNOWN.
  assert.match(nativeBlockReason({ ...base, exitCode: null, startError: 'spawn UNKNOWN' }, false), /spawn UNKNOWN/);
  // The launcher started, hit the engine-level block, and named it.
  assert.match(nativeBlockReason({ ...base, exitCode: 1, stderr: 'PermissionError: [WinError 4551]' }, false), /4551/);
  // The exact production bug: the console-script stub exits -1 with empty stderr and no output file.
  // Previously this fell through every guard and the task was reported FAILED; now it triggers WSL.
  assert.notEqual(nativeBlockReason({ ...base, exitCode: -1 }, false), '');
});

test('supply-chain: typosquat detector flags a one-edit look-alike, not the real package or a distant name', async () => {
  const { typosquatSuspects, editDistance } = await import('../src/services/supply-chain-auditor.service');
  assert.equal(editDistance('ngy-cookie', 'ngx-cookie'), 1);
  const s = typosquatSuspects(['ngy-cookie', 'ngx-cookie', 'ng2-file-upload', 'express', 'lodash',
    '@angular/core', '@simplewebauthn/server']);
  // ngy-cookie is one edit from the real ngx-cookie -> flagged.
  const squat = s.find((x) => x.name === 'ngy-cookie');
  assert.ok(squat, 'ngy-cookie should be flagged');
  assert.equal(squat!.nearest, 'ngx-cookie');
  // The genuine package, an unrelated real package and a popular package are all left alone.
  assert.equal(s.some((x) => x.name === 'ngx-cookie'), false);
  assert.equal(s.some((x) => x.name === 'ng2-file-upload'), false);
  assert.equal(s.some((x) => x.name === 'express' || x.name === 'lodash'), false);
  // Scoped packages are not judged on their bare segment: @angular/core ("core" vs "cors") and
  // @simplewebauthn/server ("server" vs "semver") are one edit from a popular name but are NOT squats.
  assert.equal(s.some((x) => x.name.startsWith('@')), false);
});

test('supply-chain: end-of-life base images are flagged, current ones and floating tags are not', async () => {
  const { parseImageRefs, outdatedImage } = await import('../src/services/supply-chain-auditor.service');
  const refs = parseImageRefs(
    'FROM node:24 AS build\nFROM node:16\nservices:\n  db:\n    image: mongo:4.4.29\n  cache:\n    image: redis:7.4.4-alpine\n  web:\n    image: nginx:latest\n',
    'docker-compose.yml'
  );
  const byTag = Object.fromEntries(refs.map((r) => [`${r.name}:${r.version}`, r]));
  assert.ok(outdatedImage(byTag['mongo:4.4.29']), 'mongo 4.4 is EOL');
  assert.ok(outdatedImage(byTag['node:16']), 'node 16 is EOL');
  assert.equal(outdatedImage(byTag['node:24']), null); // current
  assert.equal(outdatedImage(byTag['redis:7.4.4-alpine']), null); // current
  assert.equal(outdatedImage(byTag['nginx:latest']), null); // floating tag: can't judge
});

test('exposed-files: content classifiers tell a real file from an SPA catch-all page', async () => {
  const { looksLikeIac, looksLikeSecurityTxt, SENSITIVE_PROBES } = await import('../src/scanner/exposed-files-auditor');
  assert.equal(looksLikeIac('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}'), true);
  assert.equal(looksLikeIac('<!DOCTYPE html><html><body>Juice Shop</body></html>'), false);
  assert.equal(looksLikeSecurityTxt('Contact: mailto:security@example.com\nExpires: 2026-01-01T00:00:00z'), true);
  assert.equal(looksLikeSecurityTxt('<!DOCTYPE html><html><head><title>Shop</title></head></html>'), false);
  // Every probe is a read-only path, and both target weaknesses are represented.
  assert.ok(SENSITIVE_PROBES.some((p) => p.kind === 'SECURITY_TXT'));
  assert.ok(SENSITIVE_PROBES.some((p) => p.kind === 'IAC'));
});

test('response-leak: password hashes and user dumps are caught, ordinary JSON/HTML is not', async () => {
  const { detectSensitiveLeak } = await import('../src/scanner/response-leak-auditor');
  // A bcrypt hash in a JSON body.
  const bcrypt = detectSensitiveLeak('{"email":"a@b.c","password":"$2a$10$abcdefghijklmnopqrstuAbCdEfGhIjKlMnOpQrStUvWxYz012345"}', 'application/json');
  assert.equal(bcrypt?.kind, 'PASSWORD_HASH');
  // An md5-style hex password value.
  assert.equal(detectSensitiveLeak('{"password":"5f4dcc3b5aa765d61d8327deb882cf99"}', 'application/json')?.kind, 'PASSWORD_HASH');
  // Three+ user records with credential fields = an over-broad dump.
  const dump = detectSensitiveLeak(JSON.stringify([
    { email: 'a@x.c', passwordHash: 'x' }, { email: 'b@x.c', passwordHash: 'y' }, { email: 'c@x.c', passwordHash: 'z' },
  ]), 'application/json');
  assert.equal(dump?.kind, 'USER_DUMP');
  // Clean data and the HTML app shell raise nothing.
  assert.equal(detectSensitiveLeak('{"products":[{"id":1,"name":"Apple Juice"}]}', 'application/json'), null);
  assert.equal(detectSensitiveLeak('<!DOCTYPE html><html><body>{"password":"hunter2"}</body></html>', 'text/html'), null);
});

test('exposed-files: a real IaC file is reported, an SPA catch-all 200 is not', async () => {
  const { auditExposedFiles } = await import('../src/scanner/exposed-files-auditor');
  const spa = '<!DOCTYPE html><html><body><app-root></app-root></body></html>';
  const server = await startServer((req, res) => {
    if (req.url === '/terraform/main.tf') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('resource "aws_instance" "web" {\n  ami = "ami-123"\n}\n');
    } else {
      // Angular-style catch-all: every unknown path returns the same index page with HTTP 200.
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(spa);
    }
  });
  try {
    const { findings } = await auditExposedFiles(server.url, { environment: 'PRODUCTION', rateLimitRps: 50 });
    const iac = findings.filter((f) => f.cwe === 'CWE-552');
    assert.equal(iac.length, 1, 'exactly the terraform file, not every 200');
    assert.match(String(iac[0].targetUrl), /terraform\/main\.tf$/);
  } finally {
    server.close();
  }
});
