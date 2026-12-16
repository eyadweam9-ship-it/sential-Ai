// Formatting helpers for the GP-1 report (docx-js 9).
const fs = require('fs');
const path = require('path');
const D = require('docx');
const {
  Paragraph, TextRun, HeadingLevel, AlignmentType, Table, TableRow, TableCell, WidthType, ShadingType,
  BorderStyle, ImageRun, PageBreak, LevelFormat, TableLayoutType, VerticalAlign,
} = D;

const FONT = 'Calibri';
const BODY = 23; // half-points: 11.5 pt
const CONTENT_W = 9026; // A4 width 11906 - 2 x 1440 margins
const FIG = path.join(__dirname, '..', 'figs');
const COLORS = { navy: '1F3B73', head: 'E8EEF8', zebra: 'F6F8FC', border: 'B8C2D6', mute: '5B6475', ph: 'FFF2CC' };

// ---- running numbers for figures and tables, per chapter
const state = { chapter: 0, fig: 0, tab: 0, figures: [], tables: [] };
function chapter(n) { state.chapter = n; state.fig = 0; state.tab = 0; }

// ---- inline text: **bold**, *italic*, `code`, [[placeholder]]
function runs(text, base = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\[\[[^\]]+\]\])/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const t = m[0];
    if (t.startsWith('**')) out.push(new TextRun({ text: t.slice(2, -2), bold: true, ...base }));
    else if (t.startsWith('`')) out.push(new TextRun({ text: t.slice(1, -1), font: 'Consolas', size: (base.size || BODY) - 3, ...base, bold: false }));
    else if (t.startsWith('[[')) out.push(new TextRun({ text: t.slice(2, -2), highlight: 'yellow', ...base }));
    else out.push(new TextRun({ text: t.slice(1, -1), italics: true, ...base }));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), ...base }));
  return out;
}

const P = (text, o = {}) => new Paragraph({
  children: runs(text, o.run || {}),
  alignment: o.align || AlignmentType.JUSTIFIED,
  spacing: { after: o.after ?? 140, before: o.before ?? 0, line: o.line || 300 },
  indent: o.indent ? { left: o.indent } : undefined,
  keepNext: o.keepNext,
});
const H1 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(text)], pageBreakBefore: true });
const H2 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(text)] });
const H3 = (text) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(text)] });
const bullets = (items, level = 0) => items.map((t) => new Paragraph({ children: runs(t), numbering: { reference: 'bullets', level }, spacing: { after: 70, line: 288 }, alignment: AlignmentType.LEFT }));
// Each call is its own list instance, so every numbered list restarts at 1.
let listInstance = 0;
const numbered = (items, ref = 'numbers') => { const instance = ++listInstance; return items.map((t) => new Paragraph({ children: runs(t), numbering: { reference: ref, level: 0, instance }, spacing: { after: 70, line: 288 }, alignment: AlignmentType.LEFT })); };
const spacer = (after = 120) => new Paragraph({ children: [], spacing: { after } });
const pageBreak = () => new Paragraph({ children: [new PageBreak()] });

// ---- captions
function caption(kind, text) {
  const n = `${state.chapter}.${kind === 'Figure' ? ++state.fig : ++state.tab}`;
  (kind === 'Figure' ? state.figures : state.tables).push({ n, text });
  return new Paragraph({
    style: kind === 'Figure' ? 'FigureCaption' : 'TableCaption',
    alignment: AlignmentType.CENTER,
    spacing: { before: kind === 'Figure' ? 60 : 160, after: kind === 'Figure' ? 220 : 80 },
    keepNext: kind === 'Table',
    children: [new TextRun({ text: `${kind} ${n}: `, bold: true, size: 20, color: COLORS.navy }), new TextRun({ text, size: 20, color: COLORS.navy })],
  });
}

// ---- figure from a PNG in figs/ (rendered at 2x; width in points of the page)
function pngSize(file) {
  const b = fs.readFileSync(file);
  return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
}
function figure(name, text, widthPt = 450, box = {}) {
  const file = path.join(FIG, name + '.png');
  const { w, h } = pngSize(file);
  // docx-js sizes images in pixels (96 dpi); the content width is 451 pt = 601 px
  const widthPx = Math.min(box.maxW || 600, Math.round((widthPt * 96) / 72));
  let width = widthPx, height = Math.round((widthPx * h) / w);
  const maxH = box.maxH || 820; if (height > maxH) { width = Math.round((width * maxH) / height); height = maxH; }
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 60 }, children: [new ImageRun({ type: 'png', data: fs.readFileSync(file), transformation: { width, height } })] }),
    caption('Figure', text),
  ];
}

// ---- tables: widths in DXA must sum to CONTENT_W (scaled if not)
const border = { style: BorderStyle.SINGLE, size: 4, color: COLORS.border };
const borders = { top: border, bottom: border, left: border, right: border };
function table(header, rows, widths, o = {}) {
  const total = widths.reduce((a, b) => a + b, 0);
  const w = widths.map((x) => Math.round((x * CONTENT_W) / total));
  w[w.length - 1] += CONTENT_W - w.reduce((a, b) => a + b, 0);
  const size = o.size || 19;
  const centerCols = o.center === true ? header.map((_, i) => i).slice(1) : (o.center || []);
  const keep = rows.length <= 8;
  const cell = (t, i, isHead, zebra, last) => new TableCell({
    width: { size: w[i], type: WidthType.DXA },
    borders,
    verticalAlign: VerticalAlign.CENTER,
    shading: isHead ? { fill: COLORS.navy, type: ShadingType.CLEAR, color: 'auto' } : zebra ? { fill: COLORS.zebra, type: ShadingType.CLEAR, color: 'auto' } : undefined,
    margins: { top: 60, bottom: 60, left: 100, right: 100 },
    children: String(t).split('\n').map((line) => new Paragraph({
      alignment: centerCols.includes(i) ? AlignmentType.CENTER : AlignmentType.LEFT,
      spacing: { after: 0, line: 252 },
      keepNext: keep && !last,
      children: runs(line, { size, bold: isHead || ((o.boldFirst && i === 0) ? true : undefined), color: isHead ? 'FFFFFF' : undefined }),
    })),
  });
  const trs = [new TableRow({ tableHeader: true, cantSplit: true, children: header.map((h, i) => cell(h, i, true, false, false)) })];
  rows.forEach((r, ri) => trs.push(new TableRow({ cantSplit: true, children: r.map((c, i) => cell(c, i, false, ri % 2 === 1, ri === rows.length - 1)) })));
  return new Table({ width: { size: CONTENT_W, type: WidthType.DXA }, columnWidths: w, layout: TableLayoutType.FIXED, rows: trs });
}
function tableBlock(title, header, rows, widths, o) { return [caption('Table', title), table(header, rows, widths, o), spacer(160)]; }

// ---- key-value box (used for use-case descriptions)
function kv(rows, title) {
  return [caption('Table', title), table(['Field', 'Description'], rows, [2200, 6826], { boldFirst: true }), spacer(160)];
}

module.exports = { D, FONT, BODY, COLORS, CONTENT_W, state, chapter, runs, P, H1, H2, H3, bullets, numbered, spacer, pageBreak, caption, figure, table, tableBlock, kv };
