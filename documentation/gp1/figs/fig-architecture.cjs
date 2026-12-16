const fs = require('fs');
const { C, box, group, arrow, page, text, cyl } = require('./lib.cjs');
const W = 1200, H = 860;
let s = '';

// Presentation
s += group(20, 16, 1160, 98, 'PRESENTATION LAYER  ·  browser (vanilla JavaScript single-page app)', { stroke: C.navy });
const ui = ['Scan wizard', 'Findings dashboard', 'Finding detail & triage', 'Reports (EN/AR)', 'AI security assistant', 'Admin console'];
ui.forEach((u, i) => { s += box(40 + i * 188, 44, 172, 54, u, [], { fill: C.white, tsize: 12.5 }); });

// API
s += group(20, 130, 1160, 104, 'API LAYER  ·  Node.js 24 + Express 5 (REST/JSON)', { stroke: C.navy });
s += box(40, 158, 250, 62, 'Security middleware', ['Helmet · rate limiting · JWT auth'], { fill: C.white });
const routers = ['auth', 'projects', 'authorization', 'scans', 'findings', 'reports', 'ai', 'admin'];
s += box(310, 158, 850, 62, 'Routers', [routers.map((r) => '/api/' + r).join('   ')], { fill: C.white });

// Governance column (left)
s += group(20, 252, 300, 300, 'GOVERNANCE & SAFETY', { stroke: C.red, lfill: C.red });
s += box(36, 280, 268, 74, 'Authorization Gate', ['DNS TXT · hosted file · signed letter', 'per-account, exact host, 30-day TTL'], { fill: C.rfill, stroke: C.red });
s += box(36, 366, 268, 74, 'Scope Engine', ['include / exclude paths, wildcards', 'exclusion always wins'], { fill: C.rfill, stroke: C.red });
s += box(36, 452, 268, 84, 'Safe HTTP Gateway', ['rate limit (10 rps prod / 25 staging)', 'read-only on production', 'blocks metadata & private IPs'], { fill: C.rfill, stroke: C.red });

// Execution (middle)
s += group(336, 252, 520, 300, 'SCAN EXECUTION', { stroke: C.blue, lfill: C.blue });
s += box(352, 280, 230, 60, 'Scan Planner', ['profile: SAST · DAST · HYBRID'], { fill: C.white, stroke: C.blue });
s += box(610, 280, 230, 60, 'Scan Orchestrator', ['phased, parallel tool groups'], { fill: C.white, stroke: C.blue });
s += box(352, 346, 488, 100, '15 external tool adapters', ['DAST: OWASP ZAP · Nuclei · WPScan · Tech Fingerprint · TLS Auditor', 'Dynamic (non-production): sqlmap · Dalfox · ffuf', 'SAST: Semgrep · CodeQL · Gitleaks', 'SCA / IaC: Trivy · OSV-Scanner · npm audit · Checkov'], { fill: C.fill, stroke: C.blue, bsize: 10.5 });
s += box(352, 454, 488, 84, 'Built-in active auditors', ['SQLi · SSTI · SSRF · LFI / command injection · IDOR · JWT', 'GraphQL · form XSS fuzzer · TLS cipher · recon crawler', 'source extraction · file classifier · attack surface'], { fill: C.fill, stroke: C.blue, bsize: 11.3 });

// Analysis (right)
s += group(872, 252, 308, 300, 'FINDINGS ANALYSIS', { stroke: C.green, lfill: C.green });
const steps = ['Normalizer + evidence sanitizer', 'Evidence validator', 'Severity engine · CVSS 3.1', 'Fingerprint & de-duplication', 'SAST ↔ DAST correlation', 'Scan-to-scan diff', 'AI analysis (Gemini, optional)'];
steps.forEach((t, i) => { s += box(888, 278 + i * 38, 276, 30, t, [], { fill: C.gfill, stroke: C.green, tsize: 11.8, tweight: 500 }); if (i) s += arrow([[1026, 278 + i * 38 - 8], [1026, 278 + i * 38]], { color: C.green }); });

// Output + data
s += group(20, 570, 560, 120, 'OUTPUTS', { stroke: C.violet, lfill: C.violet });
s += box(36, 598, 260, 76, 'Report generator', ['executive + technical · EN / AR', 'HTML · PDF'], { fill: C.vfill, stroke: C.violet });
s += box(306, 598, 258, 76, 'Exports & integrations', ['CSV · SARIF 2.1 · security gate', 'chat-ops alerts (Slack / Teams webhooks)'], { fill: C.vfill, stroke: C.violet });
s += group(596, 570, 584, 120, 'PERSISTENCE', { stroke: C.amber, lfill: C.amber });
s += cyl(616, 596, 250, 82, 'SQLite via Prisma ORM', ['16 tables']);
s += cyl(890, 596, 270, 82, 'File storage', ['uploads · tool results · reports']);

// External
s += group(20, 708, 1160, 136, 'EXTERNAL RUNTIME & SERVICES', { stroke: C.line, lfill: C.mute });
s += box(36, 736, 270, 92, 'Windows host (native)', ['ZAP · Nuclei · Gitleaks · Trivy', 'Checkov · npm audit'], { fill: C.fill2, stroke: C.line });
s += box(318, 736, 270, 92, 'WSL Ubuntu (Linux builds)', ['Semgrep · CodeQL · WPScan', 'OSV-Scanner'], { fill: C.fill2, stroke: C.line });
s += box(600, 736, 270, 92, 'Target under assessment', ['authorized URL (staging / production)', 'or uploaded source archive'], { fill: C.fill2, stroke: C.line });
s += box(882, 736, 282, 92, 'Third-party data', ['OSV / NVD / GitHub advisories', 'Google Gemini API'], { fill: C.fill2, stroke: C.line });

// Main flow arrows
s += arrow([[600, 114], [600, 130]]);
s += arrow([[600, 234], [600, 252]]);
s += arrow([[320, 310], [352, 310]], { color: C.red });
s += arrow([[582, 310], [610, 310]]);
s += arrow([[840, 310], [872, 310]]);
s += arrow([[1026, 552], [1026, 570], [880, 570]], {});
s += arrow([[300, 690], [300, 708]]);
s += arrow([[750, 690], [750, 708]]);

fs.writeFileSync(__dirname + '/arch.html', page(W, H, s));
