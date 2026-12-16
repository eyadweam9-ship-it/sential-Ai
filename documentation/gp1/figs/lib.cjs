// Small SVG drawing helpers for the GP-1 figures. Each figure is an HTML page with one inline SVG,
// rendered to PNG by Edge headless (render.ps1).
const C = {
  navy: '#1f3b73', blue: '#2f6fde', ink: '#1d2433', mute: '#5b6475', line: '#8a94a6',
  fill: '#eef3fb', fill2: '#f6f8fc', green: '#1b7f4b', gfill: '#e8f5ee', red: '#b3261e', rfill: '#fdecea',
  amber: '#9a6700', afill: '#fff6e0', violet: '#5b3fa8', vfill: '#f1edfb', white: '#ffffff',
};
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function text(x, y, s, o = {}) {
  const size = o.size || 13, weight = o.weight || 400, fill = o.fill || C.ink, anchor = o.anchor || 'middle';
  const lines = Array.isArray(s) ? s : [s];
  const lh = o.lh || size * 1.25;
  const y0 = y - ((lines.length - 1) * lh) / 2;
  return lines.map((l, i) => `<text x="${x}" y="${y0 + i * lh}" font-size="${size}" font-weight="${weight}" fill="${fill}" text-anchor="${anchor}" dominant-baseline="middle"${o.italic ? ' font-style="italic"' : ''}>${esc(l)}</text>`).join('');
}

// Rounded box with a bold title and optional body lines.
function box(x, y, w, h, title, body = [], o = {}) {
  const fill = o.fill || C.fill, stroke = o.stroke || C.navy, r = o.r ?? 8, tsize = o.tsize || 13.5;
  let s = `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill}" stroke="${stroke}" stroke-width="${o.sw || 1.4}"${o.dash ? ' stroke-dasharray="5 4"' : ''}/>`;
  if (!body.length) return s + text(x + w / 2, y + h / 2, title, { size: tsize, weight: o.tweight || 600, fill: o.tfill || C.ink });
  const bsize = o.bsize || 11.5, lh = bsize * 1.3;
  const total = tsize * 1.3 + body.length * lh;
  let cy = y + h / 2 - total / 2 + tsize * 0.65;
  s += text(x + w / 2, cy, title, { size: tsize, weight: o.tweight || 600, fill: o.tfill || C.ink });
  cy += tsize * 0.65 + lh * 0.55 + 2;
  body.forEach((b, i) => { s += text(x + w / 2, cy + i * lh, b, { size: bsize, fill: o.bfill || C.mute }); });
  return s;
}

// Container / group with a label tab in the top-left corner.
function group(x, y, w, h, label, o = {}) {
  const stroke = o.stroke || C.line, fill = o.fill || 'none';
  return `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10" fill="${fill}" stroke="${stroke}" stroke-width="1.2" stroke-dasharray="${o.solid ? '0' : '6 4'}"/>` +
    text(x + 12, y + 14, label, { size: o.size || 12, weight: 700, fill: o.lfill || stroke, anchor: 'start' });
}

const defs = `<defs>
 <marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${C.ink}"/></marker>
 <marker id="ahb" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${C.blue}"/></marker>
 <marker id="aho" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10" fill="none" stroke="${C.ink}" stroke-width="1.2"/></marker>
</defs>`;

// Polyline arrow through points [[x,y],...]; optional label at a point.
function arrow(pts, o = {}) {
  const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0] + ',' + p[1]).join(' ');
  const color = o.color || C.ink;
  let s = `<path d="${d}" fill="none" stroke="${color}" stroke-width="${o.sw || 1.3}"${o.dash ? ' stroke-dasharray="5 4"' : ''} marker-end="url(#${o.marker || (color === C.blue ? 'ahb' : 'ah')})"${o.both ? ` marker-start="url(#${o.marker || 'ah'})"` : ''}/>`;
  if (o.label) {
    const [lx, ly] = o.at || [(pts[0][0] + pts[pts.length - 1][0]) / 2, (pts[0][1] + pts[pts.length - 1][1]) / 2];
    const lines = Array.isArray(o.label) ? o.label : [o.label];
    const w = Math.max(...lines.map((l) => l.length)) * (o.lsize || 11) * 0.56 + 10;
    const h = lines.length * (o.lsize || 11) * 1.3 + 4;
    if (!o.nobg) s += `<rect x="${lx - w / 2}" y="${ly - h / 2}" width="${w}" height="${h}" fill="#ffffff" opacity="0.92"/>`;
    s += text(lx, ly, lines, { size: o.lsize || 11, fill: o.lcolor || C.mute });
  }
  return s;
}
const line = (pts, o = {}) => `<path d="${pts.map((p, i) => (i ? 'L' : 'M') + p[0] + ',' + p[1]).join(' ')}" fill="none" stroke="${o.color || C.ink}" stroke-width="${o.sw || 1.2}"${o.dash ? ' stroke-dasharray="5 4"' : ''}/>`;

function page(w, h, inner) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><style>
html,body{margin:0;padding:0;background:#fff;}
svg{display:block;font-family:"Segoe UI",Arial,sans-serif;}
</style></head><body><svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">${defs}<rect width="${w}" height="${h}" fill="#fff"/>${inner}</svg></body></html>`;
}

function actor(x, y, label) {
  return `<circle cx="${x}" cy="${y}" r="11" fill="none" stroke="${C.ink}" stroke-width="1.5"/>` +
    line([[x, y + 11], [x, y + 42]], { sw: 1.5 }) + line([[x - 18, y + 22], [x + 18, y + 22]], { sw: 1.5 }) +
    line([[x, y + 42], [x - 14, y + 64]], { sw: 1.5 }) + line([[x, y + 42], [x + 14, y + 64]], { sw: 1.5 }) +
    text(x, y + 82, label, { size: 12.5, weight: 600 });
}
const ellipse = (cx, cy, rx, ry, label, o = {}) => `<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" fill="${o.fill || C.fill}" stroke="${o.stroke || C.navy}" stroke-width="1.3"/>` + text(cx, cy, label, { size: o.size || 12 });
const cyl = (x, y, w, h, label, body = []) => {
  const e = 9;
  return `<path d="M${x},${y + e} A${w / 2},${e} 0 0 1 ${x + w},${y + e} L${x + w},${y + h - e} A${w / 2},${e} 0 0 1 ${x},${y + h - e} Z" fill="${C.afill}" stroke="${C.amber}" stroke-width="1.3"/>` +
    `<ellipse cx="${x + w / 2}" cy="${y + e}" rx="${w / 2}" ry="${e}" fill="${C.afill}" stroke="${C.amber}" stroke-width="1.3"/>` +
    text(x + w / 2, y + h / 2 + 5 - (body.length ? 8 : 0), label, { size: 12.5, weight: 600 }) +
    body.map((b, i) => text(x + w / 2, y + h / 2 + 12 + i * 14, b, { size: 11, fill: C.mute })).join('');
};

module.exports = { C, esc, text, box, group, arrow, line, page, actor, ellipse, cyl };
