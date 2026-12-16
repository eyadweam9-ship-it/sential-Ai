const fs = require('fs');
const { C, box, group, arrow, line, page, text, actor, ellipse, cyl } = require('./lib.cjs');
const out = (name, w, h, s) => fs.writeFileSync(`${__dirname}/${name}.html`, page(w, h, s));

// ---------------------------------------------------------------- Use case
{
  const W = 1120, H = 790; let s = '';
  s += `<rect x="250" y="18" width="620" height="756" rx="14" fill="${C.fill2}" stroke="${C.navy}" stroke-width="1.5"/>`;
  s += text(560, 40, 'Sential AI Platform', { size: 15, weight: 700, fill: C.navy });
  const left = ['Register / log in', 'Verify domain ownership (DNS)', 'Verify domain ownership (file)', 'Submit written authorization', 'Configure target, environment & scope', 'Upload source code (ZIP / folder)', 'Run security assessment', 'Monitor live progress', 'Review & triage findings', 'Compare with previous scan', 'Export reports (HTML / PDF / CSV / SARIF)', 'Ask the AI security assistant'];
  const ly = (i) => 84 + i * 58;
  left.forEach((u, i) => { s += ellipse(430, ly(i), 140, 23, u, { size: 11.5 }); });
  const right = [['Review authorization requests', 258], ['Manage user accounts', 348], ['View audit logs', 438], ['View platform statistics', 528]];
  right.forEach(([u, y]) => { s += ellipse(735, y, 112, 23, u, { size: 11.5, fill: C.vfill, stroke: C.violet }); });
  s += ellipse(735, 650, 112, 26, 'Check authorization gate', { size: 11.5, fill: C.rfill, stroke: C.red });
  s += arrow([[570, ly(6)], [640, 626]], { dash: true, label: '«include»', at: [610, 540] });
  s += arrow([[623, 258], [572, 258]], { dash: true, label: '«reviews»', at: [597, 243] });
  s += actor(110, 380, 'Security Analyst');
  left.forEach((u, i) => { s += line([[128, 402], [290, ly(i)]], { color: C.line }); });
  s += actor(1010, 370, 'Administrator');
  right.forEach(([u, y]) => { s += line([[992, 392], [847, y]], { color: C.line }); });
  s += box(940, 620, 160, 56, 'Target application', ['(external system)'], { fill: C.white, stroke: C.line, tsize: 12 });
  s += box(940, 710, 160, 56, 'Gemini AI model', ['(external service)'], { fill: C.white, stroke: C.line, tsize: 12 });
  s += line([[940, 648], [847, 650]], { color: C.line });
  s += line([[570, ly(11)], [940, 738]], { color: C.line });
  out('usecase', W, H, s);
}

// ---------------------------------------------------------------- DFD level 0
{
  const W = 1040, H = 560; let s = '';
  s += `<circle cx="520" cy="280" r="105" fill="${C.fill}" stroke="${C.navy}" stroke-width="1.8"/>` + text(520, 262, '0', { size: 15, weight: 700, fill: C.navy }) + text(520, 290, ['Sential AI', 'Platform'], { size: 15, weight: 700 });
  const ent = (x, y, label) => box(x, y, 190, 62, label, [], { fill: C.white, stroke: C.ink, r: 2, sw: 1.6 });
  s += ent(30, 70, 'Security Analyst'); s += ent(30, 420, 'Administrator');
  s += ent(820, 50, 'Target Application'); s += ent(820, 250, 'Vulnerability Databases'); s += ent(820, 450, 'Gemini AI Service');
  s += arrow([[220, 92], [430, 210]], { label: ['credentials, targets, scope,', 'source archive, questions'], at: [300, 120] });
  s += arrow([[425, 245], [220, 118]], { label: ['findings, reports,', 'progress, answers'], at: [330, 200] });
  s += arrow([[220, 440], [425, 330]], { label: ['authorization decisions,', 'user management'], at: [255, 372] });
  s += arrow([[430, 355], [220, 465]], { label: ['pending requests,', 'audit logs, statistics'], at: [385, 478] });
  s += arrow([[612, 225], [820, 72]], { label: ['scoped HTTP probes', '(rate-limited)'], at: [720, 120] });
  s += arrow([[820, 98], [625, 255]], { label: 'responses, evidence', at: [740, 200] });
  s += arrow([[625, 280], [820, 280]], { label: 'package versions', at: [722, 268] });
  s += arrow([[820, 300], [625, 300]], { label: 'advisories (CVE / GHSA)', at: [722, 314] });
  s += arrow([[612, 335], [820, 470]], { label: 'question + context', at: [700, 380] });
  s += arrow([[820, 495], [600, 360]], { label: 'generated answer', at: [700, 460] });
  out('dfd0', W, H, s);
}

// ---------------------------------------------------------------- DFD level 1
{
  const W = 1180, H = 780; let s = '';
  const proc = (cx, cy, n, label) => `<circle cx="${cx}" cy="${cy}" r="64" fill="${C.fill}" stroke="${C.navy}" stroke-width="1.6"/>` + text(cx, cy - 30, n, { size: 13, weight: 700, fill: C.navy }) + text(cx, cy + 6, label, { size: 12.2, weight: 600 });
  const store = (x, y, w, id, label) => line([[x, y], [x + w, y]], { sw: 1.6 }) + line([[x, y + 34], [x + w, y + 34]], { sw: 1.6 }) + line([[x + 34, y], [x + 34, y + 34]], { sw: 1.2 }) + text(x + 17, y + 17, id, { size: 12, weight: 700 }) + text(x + 34 + (w - 34) / 2, y + 17, label, { size: 12 });
  const ent = (x, y, label) => box(x, y, 150, 54, label, [], { fill: C.white, stroke: C.ink, r: 2, sw: 1.6, tsize: 12.5 });
  s += proc(300, 110, '1.0', ['Authenticate &', 'manage accounts']);
  s += proc(590, 110, '2.0', ['Verify', 'authorization']);
  s += proc(880, 110, '3.0', ['Configure &', 'plan scan']);
  s += proc(880, 420, '4.0', ['Execute', 'security tools']);
  s += proc(590, 420, '5.0', ['Analyse', 'findings']);
  s += proc(300, 420, '6.0', ['Generate', 'reports']);
  s += proc(300, 680, '7.0', ['AI', 'assistance']);
  s += store(225, 232, 160, 'D1', 'Users & audit log');
  s += store(510, 232, 170, 'D2', 'Targets & authorizations');
  s += store(800, 232, 160, 'D3', 'Scans & tasks');
  s += store(505, 560, 175, 'D4', 'Findings & evidence');
  s += store(225, 560, 160, 'D5', 'Reports');
  s += ent(20, 83, 'Security Analyst'); s += ent(690, 292, 'Administrator');
  s += ent(1010, 393, 'Target Application'); s += ent(1010, 520, 'Vulnerability DBs'); s += ent(560, 690, 'Gemini AI Service');
  s += arrow([[170, 110], [236, 110]], { label: 'credentials', at: [203, 96] });
  s += arrow([[300, 174], [300, 232]]);
  s += arrow([[364, 110], [526, 110]], { label: 'authenticated user', at: [445, 96] });
  s += arrow([[590, 174], [590, 232]]);
  s += arrow([[654, 110], [816, 110]], { label: 'gate: allowed / blocked', at: [735, 96] });
  s += arrow([[880, 174], [880, 232]]);
  s += arrow([[730, 292], [638, 154]], { label: ['approve / reject', 'signed letter'], at: [728, 205] });
  s += arrow([[880, 266], [880, 356]], { label: 'task plan', at: [915, 310] });
  s += arrow([[944, 410], [1010, 410]]);
  s += arrow([[1010, 432], [944, 432]], { label: 'evidence', at: [978, 448] });
  s += arrow([[1010, 545], [930, 470]], { label: 'advisories', at: [985, 500] });
  s += arrow([[816, 420], [654, 420]], { label: 'raw tool findings', at: [735, 406] });
  s += arrow([[590, 484], [590, 560]], { label: 'normalized, de-duplicated', at: [670, 525] });
  s += arrow([[526, 420], [364, 420]], { label: 'scored findings', at: [445, 406] });
  s += arrow([[300, 484], [300, 560]]);
  s += arrow([[236, 420], [95, 420], [95, 137]], { label: ['HTML / PDF', 'reports'], at: [95, 300] });
  s += arrow([[300, 594], [300, 616]]);
  s += arrow([[364, 680], [560, 712]], { label: 'question + context', at: [455, 680] });
  s += arrow([[560, 725], [362, 702]], { label: 'answer', at: [455, 735] });
  out('dfd1', W, H, s);
}

// ---------------------------------------------------------------- ERD
{
  // Laid out for a landscape page: larger type, coordinates derived from the box sizes.
  const BW = 310, GX = 46, GY = 54, FH = 23, HEAD = 36, M = 16;
  const grid = [
    [['User', ['id|PK', 'name', 'email|UQ', 'passwordHash', 'role (USER / ADMIN)', 'isActive']],
     ['Project', ['id|PK', 'userId|FK', 'name', 'status']],
     ['Target', ['id|PK', 'projectId|FK', 'url', 'targetType (URL / FILE_ZIP / HYBRID)', 'environment', 'scope (JSON)', 'authorizationStatus · authorizedAt']],
     ['AuthorizationVerification', ['id|PK', 'targetId|FK', 'method (DNS / FILE / WRITTEN)', 'status', 'token', 'letterFileUrl', 'reviewedBy · reviewNotes']]],
    [['AuditLog', ['id|PK', 'userId|FK', 'action', 'details', 'createdAt']],
     ['Report', ['id|PK', 'projectId|FK', 'scanId|FK', 'format', 'storagePath', 'summaryJson']],
     ['Scan', ['id|PK', 'targetId|FK', 'scanMode · environment', 'status · progress', 'startedAt · finishedAt', 'summaryJson (coverage, diff)']],
     ['ScanConfiguration', ['id|PK', 'targetId|FK', 'configJson']]],
    [['Vulnerability (legacy)', ['id|PK', 'scanId|FK', 'title', 'severity', 'status'], { head: C.line, stroke: C.line }],
     ['ScanTask', ['id|PK', 'scanId|FK', 'toolName', 'status', 'attempts', 'errorMessage']],
     ['Finding', ['id|PK', 'scanId|FK', 'toolName · sourceRuleId', 'title · category', 'severity · cvssScore · cvssVector', 'confidence · verificationStatus', 'cwe · cve', 'fingerprint', 'status · reviewedBy']],
     ['FindingEvidence', ['id|PK', 'findingId|FK', 'url · httpMethod · paramName', 'filePath · lineStart · lineEnd', 'evidenceSummary', 'rawSnippet']]],
    [['FalsePositiveSignature', ['id|PK', 'fingerprint|UQ', 'reason', 'createdBy']],
     ['ToolExecution', ['id|PK', 'scanTaskId|FK', 'toolVersion', 'exitCode', 'durationMs', 'resultPath']],
     ['AIAnalysis', ['id|PK', 'scanId|FK', 'findingId|FK', 'model', 'summary · impact', 'recommendedRemediation']],
     ['FindingOccurrence', ['id|PK', 'findingId|FK', 'scanner · ruleId', 'filePath · lineStart', 'normalizedEvidence']]],
  ];
  const boxH = (n) => HEAD + 6 + n * FH + 6;
  const rowTop = []; let yAcc = M;
  grid.forEach((row) => { rowTop.push(yAcc); yAcc += Math.max(...row.map((e) => boxH(e[1].length))) + GY; });
  const W = M * 2 + 4 * BW + 3 * GX, H = yAcc - GY + 34;
  const colX = (c) => M + c * (BW + GX);
  const pos = {}; let s = '';
  grid.forEach((row, r) => row.forEach(([name, fields, o = {}], c) => {
    const x = colX(c), y = rowTop[r], h = boxH(fields.length);
    pos[name] = { x, y, w: BW, h, cx: x + BW / 2, b: y + h };
    s += `<rect x="${x}" y="${y}" width="${BW}" height="${h}" rx="6" fill="#fff" stroke="${o.stroke || C.navy}" stroke-width="1.5"/>`;
    s += `<rect x="${x}" y="${y}" width="${BW}" height="${HEAD}" rx="6" fill="${o.head || C.navy}"/><rect x="${x}" y="${y + HEAD - 10}" width="${BW}" height="10" fill="${o.head || C.navy}"/>`;
    s += text(x + BW / 2, y + HEAD / 2, name, { size: 16, weight: 700, fill: '#fff' });
    fields.forEach((f, i) => {
      const [n, tag] = f.split('|');
      const yy = y + HEAD + 6 + FH / 2 + i * FH;
      s += text(x + 12, yy, n, { size: 14, anchor: 'start', fill: tag === 'PK' ? C.navy : C.ink, weight: tag === 'PK' ? 700 : 400 });
      if (tag) s += text(x + BW - 12, yy, tag, { size: 12.5, anchor: 'end', fill: tag === 'PK' ? C.navy : C.blue, weight: 700 });
    });
  }));
  const P = (n) => pos[n];
  const lab = (x, y, t) => text(x, y, t, { size: 14, weight: 700, fill: C.red });
  const rel = (pts, o = {}) => line(pts, { color: C.ink, sw: 1.4, dash: o.dash });
  // 1:N between neighbours in a row (left box is the "1" side unless flipped)
  const horiz = (a, b, flip = false) => {
    const y = P(a).y + 52; const x1 = P(a).x + BW, x2 = P(b).x;
    return rel([[x1, y], [x2, y]]) + lab(x1 + 9, y - 10, flip ? 'N' : '1') + lab(x2 - 9, y - 10, flip ? '1' : 'N');
  };
  // 1:N downwards; offset = where the line leaves the parent box; lane = height inside the gap
  const down = (a, b, offset, lane, o = {}) => {
    const x1 = P(a).x + offset, y1 = P(a).b, x2 = P(b).cx, y2 = P(b).y, yl = y1 + (lane || 0);
    const pts = x1 === x2 ? [[x1, y1], [x2, y2]] : [[x1, y1], [x1, yl], [x2, yl], [x2, y2]];
    return rel(pts, o) + lab(x1 + 11, y1 + 12, '1') + lab(x2 + 11, y2 - 11, 'N');
  };
  s += horiz('User', 'Project') + horiz('Project', 'Target') + horiz('Target', 'AuthorizationVerification');
  s += down('User', 'AuditLog', BW / 2) + down('Project', 'Report', BW / 2) + down('Target', 'Scan', BW / 2);
  const gap0 = rowTop[1] - P('Target').b;
  s += down('Target', 'ScanConfiguration', BW - 40, gap0 / 2);
  s += horiz('Report', 'Scan', true);
  const gap1 = rowTop[2] - P('Scan').b;
  s += down('Scan', 'Vulnerability (legacy)', 24, gap1 * 0.3, { dash: true });
  s += down('Scan', 'ScanTask', 80, gap1 * 0.65);
  s += down('Scan', 'Finding', BW / 2);
  s += horiz('Finding', 'FindingEvidence');
  const gap2 = rowTop[3] - P('Finding').b;
  s += down('ScanTask', 'ToolExecution', BW / 2) + down('Finding', 'AIAnalysis', BW / 2);
  s += down('Finding', 'FindingOccurrence', BW - 40, gap2 / 2);
  s += text(P('FalsePositiveSignature').cx, P('FalsePositiveSignature').b + 18, 'matched to Finding by fingerprint', { size: 13, fill: C.mute, italic: true });
  out('erd', W, H, s);
  console.log('erd size', W, H);
}

// ---------------------------------------------------------------- Sequence diagrams
function sequence(name, W, H, actors, msgs, frames = []) {
  let s = '';
  const xs = {}; const gap = (W - 80) / actors.length;
  actors.forEach((a, i) => { xs[a] = 40 + gap * i + gap / 2; s += box(xs[a] - gap / 2 + 8, 16, gap - 16, 46, a, [], { fill: C.fill, tsize: 12 }); s += line([[xs[a], 62], [xs[a], H - 16]], { color: C.line, dash: true }); });
  const drawFrames = () => frames.forEach((f) => {
    const x1 = xs[f.from] - gap / 2 + 4, x2 = xs[f.to] + gap / 2 - 4;
    s += `<rect x="${x1}" y="${f.y1}" width="${x2 - x1}" height="${f.y2 - f.y1}" fill="none" stroke="${C.violet}" stroke-width="1.2"/>`;
    s += `<path d="M${x1},${f.y1} h52 v14 l-8,8 h-44 z" fill="${C.vfill}" stroke="${C.violet}" stroke-width="1"/>` + text(x1 + 24, f.y1 + 11, f.kind, { size: 11, weight: 700, fill: C.violet });
    (f.guards || []).forEach(([y, g]) => { s += text(x2 - 10, y + 2, g, { size: 11.5, fill: C.violet, anchor: 'end', weight: 700 }); });
    (f.splits || []).forEach((y) => { s += line([[x1, y], [x2, y]], { color: C.violet, dash: true }); });
  });
  msgs.forEach(([from, to, label, y, o = {}]) => {
    if (from === to) {
      s += arrow([[xs[from], y - 8], [xs[from] + 40, y - 8], [xs[from] + 40, y + 8], [xs[from] + 4, y + 8]], { dash: o.ret });
      s += text(xs[from] + 48, y, label, { size: 11.5, anchor: 'start' });
    } else {
      s += arrow([[xs[from], y], [xs[to] + (xs[to] > xs[from] ? -2 : 2), y]], { dash: o.ret, marker: o.ret ? 'aho' : undefined, label, at: [(xs[from] + xs[to]) / 2, y - 11], lsize: 11.5, lcolor: o.ret ? C.mute : C.ink });
    }
  });
  drawFrames();
  out(name, W, H, s);
}
sequence('seq-scan', 1220, 900,
  ['Security Analyst', 'Web client', 'Scan API', 'Authorization Gate', 'Orchestrator', 'Tool adapters', 'Analysis pipeline', 'Database'],
  [
    ['Security Analyst', 'Web client', 'target URL, environment, scope', 100],
    ['Web client', 'Scan API', 'POST /api/scans/create', 140],
    ['Scan API', 'Authorization Gate', 'checkAuthorizationGate(url, env, userId)', 180],
    ['Authorization Gate', 'Database', "caller's targets for exact host", 220],
    ['Database', 'Authorization Gate', 'status, method, authorizedAt', 255, { ret: true }],
    ['Authorization Gate', 'Scan API', 'blocked: reason (unverified / expired)', 320, { ret: true }],
    ['Scan API', 'Web client', '403 + reason shown to user', 345, { ret: true }],
    ['Authorization Gate', 'Scan API', 'allowed (method, scope)', 400, { ret: true }],
    ['Scan API', 'Database', 'create Target, Scan, planned ScanTasks', 435],
    ['Scan API', 'Web client', '201 { scan.id }', 470, { ret: true }],
    ['Scan API', 'Orchestrator', 'runScan(scanId)  (asynchronous)', 505],
    ['Orchestrator', 'Tool adapters', 'run phase group in parallel (DAST → SAST → SCA/IaC)', 560],
    ['Tool adapters', 'Orchestrator', 'raw findings, exit status, duration', 595, { ret: true }],
    ['Orchestrator', 'Database', 'task status COMPLETED / SKIPPED / FAILED', 630],
    ['Orchestrator', 'Analysis pipeline', 'normalize · validate · de-duplicate · correlate · diff', 685],
    ['Analysis pipeline', 'Database', 'findings, evidence, occurrences, report', 720],
    ['Web client', 'Scan API', 'GET /api/scans/progress', 775],
    ['Scan API', 'Web client', 'progress %, current tool, status', 810, { ret: true }],
    ['Orchestrator', 'Database', 'final status (COMPLETED / PARTIAL / FAILED)', 860],
  ],
  [
    { kind: 'alt', from: 'Scan API', to: 'Database', y1: 285, y2: 860 - 340, guards: [[300, '[not authorized]'], [384, '[authorized]']], splits: [370] },
    { kind: 'loop', from: 'Web client', to: 'Authorization Gate', y1: 748, y2: 828, guards: [[762, '[every few seconds]']] },
  ]);
sequence('seq-auth', 1080, 640,
  ['Security Analyst', 'Web client', 'Authorization API', 'Administrator', 'Database'],
  [
    ['Security Analyst', 'Web client', 'request letter template', 100],
    ['Web client', 'Authorization API', 'GET /api/authorization/template', 135],
    ['Authorization API', 'Web client', 'printable letter (HTML)', 170, { ret: true }],
    ['Security Analyst', 'Web client', 'upload signed letter + owner details', 225],
    ['Web client', 'Authorization API', 'POST /api/authorization/letter/submit', 260],
    ['Authorization API', 'Database', "request PENDING on caller's own target", 295],
    ['Administrator', 'Authorization API', 'GET /api/authorization/admin/list', 350],
    ['Authorization API', 'Administrator', 'pending requests with letter', 385, { ret: true }],
    ['Administrator', 'Authorization API', 'PATCH /admin/:id/review  APPROVED', 440],
    ['Authorization API', 'Database', 'target authorized, authorizedAt = now', 475],
    ['Authorization API', 'Administrator', 'decision recorded (audit log)', 510, { ret: true }],
    ['Security Analyst', 'Authorization API', 'later scans pass the gate for 30 days', 575, { ret: true }],
  ]);

// ---------------------------------------------------------------- State diagrams
{
  const W = 1180, H = 600; let s = '';
  const st = (x, y, w, label, o = {}) => box(x, y, w, 44, label, [], { fill: o.fill || C.fill, stroke: o.stroke || C.navy, r: 20, tsize: 12.5 });
  const start = (x, y) => `<circle cx="${x}" cy="${y}" r="9" fill="${C.ink}"/>`;
  const end = (x, y) => `<circle cx="${x}" cy="${y}" r="11" fill="none" stroke="${C.ink}" stroke-width="1.5"/><circle cx="${x}" cy="${y}" r="6" fill="${C.ink}"/>`;
  s += text(20, 22, '(a) Scan lifecycle  (Scan.status)', { size: 14, weight: 700, anchor: 'start', fill: C.navy });
  s += start(40, 110); s += arrow([[49, 110], [110, 110]], { label: 'create', at: [80, 96] });
  s += st(110, 88, 140, 'RUNNING'); s += arrow([[250, 110], [400, 110]], { label: 'all tasks finished', at: [325, 96] });
  s += st(400, 88, 150, 'ANALYZING');
  s += st(720, 40, 150, 'COMPLETED', { fill: C.gfill, stroke: C.green });
  s += st(720, 100, 150, 'PARTIAL', { fill: C.afill, stroke: C.amber });
  s += st(720, 160, 150, 'FAILED', { fill: C.rfill, stroke: C.red });
  s += arrow([[550, 102], [720, 62]], { label: 'no task failed', at: [625, 66] });
  s += arrow([[550, 112], [720, 122]], { label: 'some tasks failed', at: [640, 128] });
  s += arrow([[545, 128], [720, 182]], { label: 'no task succeeded', at: [610, 178] });
  s += st(110, 190, 140, 'CANCELLED', { fill: C.fill2, stroke: C.line });
  s += arrow([[180, 132], [180, 190]], { label: 'user cancels', at: [228, 160] });
  [62, 122, 182].forEach((y) => { s += arrow([[870, y], [960, y]]); s += end(972, y); });
  s += arrow([[250, 212], [960, 242]]); s += end(972, 242);
  s += line([[20, 278], [1160, 278]], { color: C.line, dash: true });

  s += text(20, 302, '(b) Verification level  (set by the pipeline)', { size: 14, weight: 700, anchor: 'start', fill: C.navy });
  s += start(40, 420); s += arrow([[49, 420], [90, 420]]);
  s += st(90, 398, 130, 'DETECTED');
  s += st(300, 330, 170, 'NEEDS_REVIEW', { fill: C.afill, stroke: C.amber });
  s += st(300, 470, 170, 'CONFIRMED', { fill: C.rfill, stroke: C.red });
  s += arrow([[220, 410], [300, 356]], { label: ['heuristic', 'match only'], at: [240, 360] });
  s += arrow([[220, 430], [300, 488]], { label: ['proven by', 'the tool'], at: [240, 482] });
  s += arrow([[385, 374], [385, 470]], { label: ['same CWE found by', 'SAST and DAST'], at: [455, 422] });
  s += `<line x1="565" y1="300" x2="565" y2="560" stroke="${C.line}" stroke-dasharray="5 4"/>`;

  s += text(590, 302, '(c) Triage status  (set by the analyst)', { size: 14, weight: 700, anchor: 'start', fill: C.navy });
  s += start(610, 420); s += arrow([[619, 420], [660, 420]]);
  s += st(660, 398, 110, 'OPEN');
  s += st(930, 320, 190, 'FIXED', { fill: C.gfill, stroke: C.green });
  s += st(930, 398, 190, 'FALSE_POSITIVE', { fill: C.fill2, stroke: C.line });
  s += st(930, 476, 190, 'MUTED', { fill: C.fill2, stroke: C.line });
  s += arrow([[770, 408], [930, 344]], { label: 'remediated', at: [850, 360] });
  s += arrow([[770, 420], [930, 420]], { label: 'not a real issue', at: [850, 408] });
  s += arrow([[770, 432], [930, 496]], { label: 'accepted risk', at: [850, 482] });
  s += arrow([[1120, 342], [1150, 342], [1150, 560], [715, 560], [715, 442]], { dash: true, label: 'reopen', at: [930, 560] });
  s += text(870, 588, 'Marking a false positive stores its fingerprint; the same finding is suppressed in later scans.', { size: 11.5, fill: C.mute, italic: true });
  out('states', W, H, s);
}
// ---------------------------------------------------------------- Pipeline flowchart
{
  const W = 1100, H = 1060; let s = '';
  const step = (x, y, w, h, t, b = [], o = {}) => box(x, y, w, h, t, b, o);
  const dia = (cx, cy, w, h, label) => `<path d="M${cx},${cy - h / 2} L${cx + w / 2},${cy} L${cx},${cy + h / 2} L${cx - w / 2},${cy} Z" fill="${C.afill}" stroke="${C.amber}" stroke-width="1.4"/>` + text(cx, cy, label, { size: 12, weight: 600 });
  const X = 400, Wd = 300;
  s += box(X, 16, Wd, 40, 'Scan request', [], { r: 20, fill: C.navy, tfill: '#fff', stroke: C.navy });
  s += arrow([[550, 56], [550, 80]]);
  s += dia(550, 120, 300, 80, ['Development environment', 'or uploaded code?']);
  s += arrow([[700, 120], [820, 120], [820, 150]], { label: 'no', at: [760, 108] });
  s += dia(820, 190, 260, 80, ['Authorization gate', 'allows this host?']);
  s += arrow([[950, 190], [1010, 190], [1010, 250]], { label: 'no', at: [980, 178] });
  s += box(940, 250, 140, 50, 'Blocked', ['reason shown'], { fill: C.rfill, stroke: C.red });
  s += arrow([[820, 230], [820, 262], [700, 262]], { label: 'yes', at: [835, 248] });
  s += arrow([[550, 160], [550, 240]], { label: 'yes', at: [565, 200] });
  s += step(X, 240, Wd, 56, 'Intake', ['safe ZIP extraction · source extraction from URL']);
  s += arrow([[550, 296], [550, 318]]);
  s += step(X, 318, Wd, 56, 'Classify files & map attack surface', ['manifests · IaC · suspicious files · routes']);
  s += arrow([[550, 374], [550, 396]]);
  s += step(X, 396, Wd, 56, 'Plan tasks by profile', ['PURE_SAST · URL_BASED_DAST · HYBRID']);
  s += arrow([[550, 452], [550, 478]]);
  s += group(40, 478, 1020, 210, 'PHASED EXECUTION  (tools inside a phase run in parallel; missing inputs → task SKIPPED with reason)', { stroke: C.blue, lfill: C.blue });
  const ph = [['Phase 1  DAST', ['OWASP ZAP · Nuclei', '+ crawl & active auditors', '(SQLi, SSTI, LFI: not on prod)']], ['Phase 2  Fingerprint', ['WPScan · Tech Fingerprint', 'TLS Auditor']], ['Phase 3  SAST', ['Semgrep · CodeQL', 'Gitleaks']], ['Phase 4  SCA / IaC', ['Trivy · OSV-Scanner', 'npm audit · Checkov']]];
  ph.forEach(([t, b], i) => { s += step(60 + i * 250, 510, 230, 96, t, b, { fill: C.white, stroke: C.blue }); if (i) s += arrow([[60 + i * 250 - 20, 558], [60 + i * 250, 558]], { color: C.blue }); });
  s += text(550, 650, 'Code-only scans run Phase 3 → Phase 4; IaC/SCA phases are skipped when no manifests or IaC files exist.', { size: 11.5, fill: C.mute, italic: true });
  s += arrow([[550, 688], [550, 712]]);
  s += step(X, 712, Wd, 52, 'Normalize & validate', ['redact secrets · evidence checks · CVSS 3.1']);
  s += arrow([[550, 764], [550, 786]]);
  s += step(X, 786, Wd, 52, 'Fingerprint & de-duplicate', ['root-cause grouping · occurrences']);
  s += arrow([[550, 838], [550, 860]]);
  s += step(X, 860, Wd, 52, 'Correlate & compare', ['SAST↔DAST by CWE · diff vs previous scan']);
  s += arrow([[550, 912], [550, 934]]);
  s += step(X, 934, Wd, 52, 'Report & final status', ['COMPLETED · PARTIAL · FAILED']);
  s += box(760, 712, 280, 52, 'Learning loop', ['fingerprints marked false positive'], { fill: C.gfill, stroke: C.green });
  s += arrow([[760, 738], [700, 738]], { color: C.green });
  out('pipeline', W, H, s);
}

// ---------------------------------------------------------------- Deployment
{
  const W = 1180, H = 560; let s = '';
  s += group(20, 20, 260, 200, 'CLIENT DEVICE', { solid: true, stroke: C.navy, lfill: C.navy });
  s += box(40, 60, 220, 70, 'Web browser', ['SPA (HTML · CSS · JS)', 'EN / AR · light / dark'], { fill: C.white });
  s += group(320, 20, 840, 400, 'APPLICATION HOST  ·  Windows 11 (development / demonstration server)', { solid: true, stroke: C.navy, lfill: C.navy });
  s += box(340, 60, 260, 96, 'Node.js 24 process', ['Express 5 API + static SPA', 'Scan orchestrator (in-process)', 'port 5000'], { fill: C.fill });
  s += box(340, 176, 260, 64, 'Prisma Client', ['type-safe ORM'], { fill: C.fill });
  s += cyl(340, 262, 260, 80, 'dev.db (SQLite)', ['16 tables']);
  s += box(340, 358, 260, 46, 'storage/ · uploads/', [], { fill: C.afill, stroke: C.amber });
  s += group(630, 50, 250, 350, 'NATIVE TOOLS', { stroke: C.blue, lfill: C.blue });
  ['OWASP ZAP (Java)', 'Nuclei + templates', 'Gitleaks', 'Trivy (+ vuln DB cache)', 'Checkov', 'npm audit'].forEach((t, i) => { s += box(645, 80 + i * 52, 220, 40, t, [], { fill: C.white, stroke: C.blue, tsize: 12 }); });
  s += group(895, 50, 250, 350, 'WSL 1  ·  UBUNTU', { stroke: C.green, lfill: C.green });
  ['Semgrep', 'CodeQL CLI', 'WPScan 4.2 (Ruby)', 'OSV-Scanner 2.7'].forEach((t, i) => { s += box(910, 80 + i * 52, 220, 40, t, [], { fill: C.white, stroke: C.green, tsize: 12 }); });
  s += text(1020, 310, ['used when Windows Smart App', 'Control blocks a native binary'], { size: 11, fill: C.mute, italic: true });
  s += group(20, 450, 1140, 96, 'INTERNET', { solid: true, stroke: C.line, lfill: C.mute });
  s += box(40, 476, 260, 56, 'Authorized target', ['HTTPS / HTTP'], { fill: C.fill2, stroke: C.line });
  s += box(320, 476, 260, 56, 'OSV.dev / NVD / GHSA', ['advisory data'], { fill: C.fill2, stroke: C.line });
  s += box(600, 476, 260, 56, 'Google Gemini API', ['generativelanguage.googleapis.com'], { fill: C.fill2, stroke: C.line });
  s += box(880, 476, 260, 56, 'Chat-ops webhooks', ['Slack · Teams (optional)'], { fill: C.fill2, stroke: C.line });
  s += arrow([[260, 95], [340, 95]], { both: true, label: 'HTTPS / JSON', at: [300, 80] });
  s += arrow([[470, 156], [470, 176]]); s += arrow([[470, 240], [470, 262]]);
  s += arrow([[600, 108], [630, 108]]); s += arrow([[880, 108], [895, 108]]);
  s += arrow([[620, 420], [620, 440], [170, 440], [170, 476]], { label: 'scoped probes', at: [400, 440] });
  s += arrow([[450, 420], [450, 476]]); s += arrow([[730, 420], [730, 476]]); s += arrow([[1010, 420], [1010, 476]]);
  out('deployment', W, H, s);
}

// ---------------------------------------------------------------- GP-2 Gantt
{
  const W = 1200, H = 560; let s = '';
  const weeks = 16, x0 = 380, cw = (W - x0 - 30) / weeks, y0 = 60, rh = 38;
  for (let w = 0; w < weeks; w++) {
    s += `<rect x="${x0 + w * cw}" y="${y0 - 34}" width="${cw}" height="26" fill="${w % 2 ? C.fill : '#fff'}" stroke="${C.line}" stroke-width="0.6"/>` + text(x0 + w * cw + cw / 2, y0 - 21, 'W' + (w + 1), { size: 11, weight: 600 });
  }
  const tasks = [
    ['Benchmark expansion (Juice Shop, DVWA, OWASP Benchmark)', 1, 4, C.blue, 'QA & Evaluation'],
    ['Detection rules for missed weakness classes', 3, 7, C.blue, 'Security Engine'],
    ['Authenticated & API-aware DAST (OpenAPI / GraphQL)', 4, 9, C.blue, 'Security Engine'],
    ['Job queue, PostgreSQL migration, containerised tools', 5, 10, C.violet, 'Backend & Infra'],
    ['CI/CD security gate (GitHub Actions, SARIF upload)', 8, 11, C.violet, 'Backend & Infra'],
    ['UI/UX refinement, accessibility, full Arabic coverage', 6, 12, C.green, 'Frontend'],
    ['AI assistant grounding on scan evidence', 7, 11, C.green, 'AI & Reporting'],
    ['Performance & load testing', 10, 13, C.amber, 'QA & Evaluation'],
    ['User acceptance testing', 11, 13, C.amber, 'QA & Evaluation'],
    ['Final documentation & evaluation chapter', 12, 15, C.navy, 'All members'],
    ['Defense preparation & rehearsal', 15, 16, C.red, 'All members'],
  ];
  tasks.forEach(([t, a, b, col, owner], i) => {
    const y = y0 + i * rh;
    s += `<rect x="20" y="${y}" width="${W - 50}" height="${rh}" fill="${i % 2 ? C.fill2 : '#fff'}"/>`;
    s += text(30, y + rh / 2 - 6, t, { size: 12, anchor: 'start', weight: 600 });
    s += text(30, y + rh / 2 + 10, owner, { size: 10.5, anchor: 'start', fill: C.mute });
    s += `<rect x="${x0 + (a - 1) * cw + 2}" y="${y + 9}" width="${(b - a + 1) * cw - 4}" height="${rh - 18}" rx="5" fill="${col}" opacity="0.85"/>`;
  });
  const ms = [[4, 'M1 benchmark baseline'], [10, 'M2 feature freeze'], [13, 'M3 UAT signed off'], [16, 'M4 final defense']];
  const ym = y0 + tasks.length * rh + 26;
  ms.forEach(([w, l]) => {
    const x = x0 + w * cw - cw / 2;
    s += line([[x, y0], [x, ym - 12]], { color: C.red, dash: true, sw: 1 });
    s += `<path d="M${x},${ym - 10} l9,9 l-9,9 l-9,-9 z" fill="${C.red}"/>` + text(x, ym + 22, l, { size: 11, weight: 600, fill: C.red });
  });
  out('gantt', W, H, s);
}
console.log('figures written');
