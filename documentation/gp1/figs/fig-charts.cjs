// Result charts from the measured benchmark numbers (bench/RESULTS-*.md).
const fs = require('fs');
const { C, page, text, line } = require('./lib.cjs');
const BAR = '#2f6fde', BAR2 = '#1f3b73', GRID = '#e3e8f0';

function hbar(name, title, rows, o = {}) {
  const W = 780, rowH = 50, top = 72, left = o.left || 255, right = 135;
  const H = top + rows.length * rowH + 50;
  const max = o.max || Math.max(...rows.map((r) => r.v));
  const pw = W - left - right;
  let s = text(20, 26, title, { size: 19, weight: 700, anchor: 'start', fill: C.ink });
  if (o.sub) s += text(20, 52, o.sub, { size: 13.5, anchor: 'start', fill: C.mute });
  const ticks = o.ticks || [0, max / 4, max / 2, (3 * max) / 4, max];
  ticks.forEach((t) => {
    const x = left + (t / max) * pw;
    s += line([[x, top - 6], [x, top + rows.length * rowH]], { color: GRID, sw: 1 });
    s += text(x, top + rows.length * rowH + 20, o.tickFmt ? o.tickFmt(t) : String(t), { size: 13, fill: C.mute });
  });
  rows.forEach((r, i) => {
    const y = top + i * rowH;
    const w = Math.max(2, (r.v / max) * pw);
    s += text(left - 14, y + rowH / 2, r.label, { size: 15.5, anchor: 'end', weight: r.strong ? 700 : 500 });
    s += `<rect x="${left}" y="${y + 10}" width="${w}" height="${rowH - 20}" rx="4" fill="${r.strong ? BAR2 : BAR}"/>`;
    s += text(left + w + 10, y + rowH / 2, r.text, { size: 15, anchor: 'start', weight: 600, fill: C.ink });
  });
  fs.writeFileSync(`${__dirname}/${name}.html`, page(W, H, s));
  return [W, H];
}

const sizes = {};
sizes['chart-detection'] = hbar('chart-detection', 'Detection rate by assessment category', [
  { label: 'Code weaknesses (SAST)', v: 75, text: '12 / 16  (75.0%)' },
  { label: 'Vulnerable dependencies (SCA)', v: 100, text: '6 / 6  (100%)' },
  { label: 'IaC misconfigurations', v: 100, text: '10 / 10  (100%)' },
  { label: 'Live application (DAST)', v: 83.3, text: '10 / 12  (83.3%)' },
], { max: 100, ticks: [0, 25, 50, 75, 100], tickFmt: (t) => t + '%', sub: 'Planted weaknesses detected (code results identical in all three runs)' });

sizes['chart-tools-code'] = hbar('chart-tools-code', 'Planted code weaknesses detected per tool (out of 16)', [
  { label: 'CodeQL', v: 9, text: '9' },
  { label: 'Semgrep', v: 6, text: '6' },
  { label: 'Gitleaks', v: 2, text: '2' },
  { label: 'Attack-surface discovery', v: 1, text: '1' },
  { label: 'Sential AI (union)', v: 12, text: '12', strong: true },
], { max: 16, ticks: [0, 4, 8, 12, 16] });

sizes['chart-tools-live'] = hbar('chart-tools-live', 'Planted live weaknesses detected per tool (out of 12)', [
  { label: 'OWASP ZAP', v: 7, text: '7' },
  { label: 'Built-in auditors & recon', v: 6, text: '6' },
  { label: 'Tech Fingerprint', v: 1, text: '1' },
  { label: 'Nuclei', v: 0, text: '0' },
  { label: 'Sential AI (union)', v: 10, text: '10', strong: true },
], { max: 12, ticks: [0, 3, 6, 9, 12] });

sizes['chart-time'] = hbar('chart-time', 'Mean execution time per tool, code assessment (3 runs)', [
  { label: 'CodeQL', v: 60.7, text: '60.7 s' },
  { label: 'Semgrep', v: 42.6, text: '42.6 s' },
  { label: 'OSV-Scanner', v: 5.5, text: '5.5 s' },
  { label: 'Checkov', v: 5.4, text: '5.4 s' },
  { label: 'npm audit', v: 4.5, text: '4.5 s' },
  { label: 'Trivy', v: 4.2, text: '4.2 s' },
  { label: 'Gitleaks', v: 0.8, text: '0.8 s' },
], { max: 80, ticks: [0, 20, 40, 60, 80], tickFmt: (t) => t + ' s', sub: 'Whole assessment: 142.0 s, 137.0 s, 142.1 s (mean 140.4 s)' });

fs.writeFileSync(`${__dirname}/chart-sizes.json`, JSON.stringify(sizes));
console.log(JSON.stringify(sizes));
