const { PrismaClient } = require('D:/Sential AI/node_modules/@prisma/client');
const p = new PrismaClient();
const by = (arr, k) => arr.reduce((m, x) => { const v = x[k] || '(null)'; m[v] = (m[v] || 0) + 1; return m; }, {});
(async () => {
  const id = Number(process.argv[2] || 179);
  const scan = await p.scan.findUnique({ where: { id }, include: { target: true } });
  const findings = await p.finding.findMany({ where: { scanId: id } });
  const tasks = await p.scanTask.findMany({ where: { scanId: id }, include: { executions: true } });
  const occ = await p.findingOccurrence.count({ where: { finding: { scanId: id } } });
  const vulns = await p.vulnerability.count({ where: { scanId: id } });
  console.log('=== SCAN', id, '===');
  console.log('target:', scan && scan.target && scan.target.url, '| env:', scan && scan.environment, '| mode:', scan && scan.scanMode, '| status:', scan && scan.status);
  const dur = scan && scan.startedAt && (scan.finishedAt || scan.endedAt) ? Math.round((new Date(scan.finishedAt || scan.endedAt) - new Date(scan.startedAt)) / 1000) : null;
  console.log('started:', scan && scan.startedAt, '| finished:', scan && (scan.finishedAt || scan.endedAt), '| duration_s:', dur);
  if (scan && scan.summaryJson) { try { console.log('summary:', JSON.stringify(JSON.parse(scan.summaryJson))); } catch { console.log('summaryRaw:', scan.summaryJson.slice(0, 400)); } }
  console.log('\n=== FINDINGS total:', findings.length, '| occurrences:', occ, '| vulnerabilities:', vulns, '===');
  console.log('by severity:', JSON.stringify(by(findings, 'severity')));
  console.log('by status:', JSON.stringify(by(findings, 'status')));
  console.log('by confidence:', JSON.stringify(by(findings, 'confidence')));
  console.log('by verificationStatus:', JSON.stringify(by(findings, 'verificationStatus')));
  console.log('by tool:', JSON.stringify(by(findings, 'toolName')));
  console.log('by category:', JSON.stringify(by(findings, 'category')));
  const activeFindings = findings.filter(f => f.status !== 'FALSE_POSITIVE' && f.confidence !== 'LIKELY_FALSE_POSITIVE');
  console.log('active (report) count:', activeFindings.length, '| active severities:', JSON.stringify(by(activeFindings, 'severity')));
  console.log('\n=== TASKS (per tool) ===');
  for (const t of tasks.sort((a, b) => a.toolName.localeCompare(b.toolName))) {
    const d = t.executions.map(e => e.durationMs).filter(Boolean);
    const td = t.startedAt && t.finishedAt ? Math.round((new Date(t.finishedAt) - new Date(t.startedAt)) / 1000) : null;
    console.log(`${t.toolName.padEnd(22)} ${t.status.padEnd(10)} task_s=${td ?? '-'}  exec_ms=[${d.join(',')}]  ${t.errorMessage ? 'ERR:' + t.errorMessage.slice(0, 80) : ''}`);
  }
  console.log('\n=== FINDINGS detail (title | tool | sev | conf | cwe | cvss | verif) ===');
  for (const f of findings.sort((a, b) => (a.toolName || '').localeCompare(b.toolName || ''))) {
    console.log(`- ${(f.title || '').slice(0, 55).padEnd(55)} | ${(f.toolName || '').padEnd(16)} | ${(f.severity || '').padEnd(8)} | ${(f.confidence || '').padEnd(10)} | ${(f.cwe || '-').padEnd(9)} | ${f.cvssScore ?? '-'} | ${f.verificationStatus}`);
  }
  await p.$disconnect();
})().catch(e => { console.error(e.message); process.exit(1); });
