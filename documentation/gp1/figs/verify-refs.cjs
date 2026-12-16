// Static check: enumerate every figure/table caption in build order and verify
// every "Figure X.Y" / "Table X.Y" reference in the prose resolves to one.
const fs = require('fs'); const path = require('path');
const DOC = path.join(__dirname, '..', 'doc');
const order = ['ch0-1.cjs', 'ch1supp.cjs', 'ch2.cjs', 'ch3.cjs', 'ch4.cjs', 'ch5.cjs', 'ch6.cjs'];

let chap = null, fig = 0, tab = 0;
const figs = new Map(), tabs = new Map(), refs = [];
const setChap = (c) => { chap = c; fig = 0; tab = 0; };

for (const f of order) {
  const lines = fs.readFileSync(path.join(DOC, f), 'utf8').split(/\r?\n/);
  lines.forEach((ln, i) => {
    const loc = `${f}:${i + 1}`;
    // chapter(N) or chapter('S'|'A'...)
    let m = ln.match(/\bchapter\(\s*'?([0-9A-FS])'?\s*\)/);
    if (m) setChap(m[1]);
    // figure('name', ...)  (also inside { landscape: figure(...) })
    const figMatches = [...ln.matchAll(/\bfigure\(\s*'([^']+)'/g)];
    for (const fm of figMatches) { fig++; figs.set(`${chap}.${fig}`, { name: fm[1], loc }); }
    // tableBlock('title'...) / kv(... , 'title')  -> one table caption each
    const tbMatches = [...ln.matchAll(/\btableBlock\(\s*'((?:[^'\\]|\\.)*)'/g)];
    for (const tm of tbMatches) { tab++; tabs.set(`${chap}.${tab}`, { title: tm[1].slice(0, 40), loc }); }
    if (/\bkv\(/.test(ln)) { /* kv title is on a later line */ }
    // standalone caption('Table'|'Figure', 'title')
    const capT = [...ln.matchAll(/\bcaption\(\s*'Table'\s*,\s*'((?:[^'\\]|\\.)*)'/g)];
    for (const cm of capT) { tab++; tabs.set(`${chap}.${tab}`, { title: cm[1].slice(0, 40), loc }); }
    const capF = [...ln.matchAll(/\bcaption\(\s*'Figure'\s*,/g)];
    for (const _ of capF) { fig++; figs.set(`${chap}.${fig}`, { name: '(standalone)', loc }); }
    // references in prose
    const r = [...ln.matchAll(/\b(Figure|Table)\s+([0-9A-FS]+)\.(\d+)/g)];
    for (const rm of r) refs.push({ kind: rm[1], key: `${rm[2]}.${rm[3]}`, loc, text: ln.trim().slice(0, 60) });
  });
}

// kv() produces a Table caption but its title is the 2nd arg, often on a later line.
// Count kv( occurrences separately and fold into tab numbering by re-scanning in order.
// (Re-scan precisely: treat kv( like tableBlock for numbering.)
chap = null; fig = 0; tab = 0; figs.clear(); tabs.clear();
for (const f of order) {
  const text = fs.readFileSync(path.join(DOC, f), 'utf8');
  const lines = text.split(/\r?\n/);
  lines.forEach((ln, i) => {
    const loc = `${f}:${i + 1}`;
    let m = ln.match(/\bchapter\(\s*'?([0-9A-FS])'?\s*\)/); if (m) setChap(m[1]);
    for (const fm of [...ln.matchAll(/\bfigure\(\s*'([^']+)'/g)]) { fig++; figs.set(`${chap}.${fig}`, { name: fm[1], loc }); }
    for (const _ of [...ln.matchAll(/\bcaption\(\s*'Figure'\s*,/g)]) { fig++; figs.set(`${chap}.${fig}`, { name: '(standalone)', loc }); }
    for (const tm of [...ln.matchAll(/\btableBlock\(\s*'((?:[^'\\]|\\.)*)'/g)]) { tab++; tabs.set(`${chap}.${tab}`, { title: tm[1].slice(0, 44), loc }); }
    for (const _ of [...ln.matchAll(/\bkv\(/g)]) { tab++; tabs.set(`${chap}.${tab}`, { title: '(kv use-case table)', loc }); }
    for (const cm of [...ln.matchAll(/\bcaption\(\s*'Table'\s*,\s*'((?:[^'\\]|\\.)*)'/g)]) { tab++; tabs.set(`${chap}.${tab}`, { title: cm[1].slice(0, 44), loc }); }
  });
}

console.log('=== FIGURES ===');
for (const [k, v] of figs) console.log(`Figure ${k.padEnd(5)} ${v.name.padEnd(16)} ${v.loc}`);
console.log('\n=== TABLES ===');
for (const [k, v] of tabs) console.log(`Table ${k.padEnd(5)} ${v.title.padEnd(46)} ${v.loc}`);

console.log('\n=== REFERENCE CHECK ===');
let bad = 0;
for (const rf of refs) {
  const reg = rf.kind === 'Figure' ? figs : tabs;
  const ok = reg.has(rf.key);
  if (!ok) { bad++; console.log(`MISSING ${rf.kind} ${rf.key}  @ ${rf.loc}  :: ${rf.text}`); }
}
console.log(bad === 0 ? `All ${refs.length} references resolve.` : `${bad} of ${refs.length} references BROKEN.`);
