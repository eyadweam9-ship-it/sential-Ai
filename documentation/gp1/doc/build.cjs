// Assembles the GP-1 report. Usage: node build.cjs <out.docx>
const fs = require('fs');
const path = require('path');
const D = require('docx');
const {
  Document, Packer, Paragraph, TextRun, AlignmentType, LevelFormat, Footer, PageNumber, NumberFormat,
  TableOfContents, StyleLevel, BorderStyle,
} = D;
const { COLORS, FONT, BODY } = require('./lib.cjs');
const { titlePage, approvalPage, acknowledgments, abstract, abbreviations, chapter1 } = require('./ch0-1.cjs');
const { chapter1Supplement } = require('./ch1supp.cjs');
const { chapter2 } = require('./ch2.cjs');
const { chapter3 } = require('./ch3.cjs');
const { chapter4 } = require('./ch4.cjs');
const { chapter5 } = require('./ch5.cjs');
const { chapter6, references, appendices } = require('./ch6.cjs');

const out = process.argv[2] || path.join(__dirname, 'out.docx');
const stats = JSON.parse(fs.readFileSync(path.join(__dirname, 'stats.json'), 'utf8'));
const endpoints = JSON.parse(fs.readFileSync(path.join(__dirname, 'endpoints.json'), 'utf8'));

const frontTitle = (t) => new Paragraph({ pageBreakBefore: true, alignment: AlignmentType.CENTER, spacing: { after: 300 }, children: [new TextRun({ text: t, bold: true, size: 32, color: COLORS.navy })] });

// body first, so that figure and table numbering runs in order
const body = [
  ...chapter1(), ...chapter1Supplement(), ...chapter2(), ...chapter3(stats), ...chapter4(), ...chapter5(), ...chapter6(),
  ...references(), ...appendices(endpoints),
];

const front = [
  ...titlePage(), ...approvalPage(), ...acknowledgments(), ...abstract(),
  frontTitle('Table of Contents'),
  new TableOfContents('Table of Contents', { hyperlink: true, headingStyleRange: '1-3' }),
  frontTitle('List of Figures'),
  new TableOfContents('List of Figures', { hyperlink: true, stylesWithLevels: [new StyleLevel('FigureCaption', 1)] }),
  frontTitle('List of Tables'),
  new TableOfContents('List of Tables', { hyperlink: true, stylesWithLevels: [new StyleLevel('TableCaption', 1)] }),
  ...abbreviations(),
];

const footer = new Footer({
  children: [new Paragraph({
    alignment: AlignmentType.CENTER,
    border: { top: { style: BorderStyle.SINGLE, size: 4, color: COLORS.border, space: 4 } },
    children: [new TextRun({ text: 'Sential AI  |  GP-1 Report  |  ', size: 18, color: COLORS.mute }), new TextRun({ children: [PageNumber.CURRENT], size: 18, color: COLORS.mute })],
  })],
});
const page = { size: { width: 11906, height: 16838 }, margin: { top: 1440, bottom: 1300, left: 1440, right: 1440, footer: 600 } };

// Body sections: portrait, with a landscape page wherever a chapter put a { landscape } marker.
const landscapePage = { size: { width: 11906, height: 16838, orientation: D.PageOrientation.LANDSCAPE }, margin: { top: 900, bottom: 1000, left: 1100, right: 1100, footer: 500 } };
const bodySections = [];
let chunk = [];
const pushPortrait = () => {
  const first = bodySections.length === 0;
  bodySections.push({ properties: { page: { ...page, ...(first ? { pageNumbers: { start: 1, formatType: NumberFormat.DECIMAL } } : {}) } }, footers: { default: footer }, children: chunk });
  chunk = [];
};
for (const item of body) {
  if (item && item.landscape) {
    pushPortrait();
    bodySections.push({ properties: { page: landscapePage }, footers: { default: footer }, children: item.landscape });
  } else chunk.push(item);
}
pushPortrait();

const bulletLevels = [0, 1].map((l) => ({ level: l, format: LevelFormat.BULLET, text: l ? '–' : '•', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540 + l * 360, hanging: 300 } } } }));
const numLevels = [{ level: 0, format: LevelFormat.DECIMAL, text: '%1.', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 340 } } } }];

const capStyle = (id, name) => ({ id, name, basedOn: 'Normal', quickFormat: true, run: { font: FONT, size: 20, color: COLORS.navy }, paragraph: { alignment: AlignmentType.CENTER } });

const doc = new Document({
  creator: 'Sential AI Team',
  title: 'Sential AI – Graduation Project 1 Report',
  features: { updateFields: true },
  styles: {
    default: { document: { run: { font: FONT, size: BODY } } },
    paragraphStyles: [
      { id: 'Heading1', name: 'Heading 1', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 34, bold: true, color: COLORS.navy }, paragraph: { spacing: { before: 0, after: 280 }, keepNext: true, outlineLevel: 0 } },
      { id: 'Heading2', name: 'Heading 2', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 27, bold: true, color: COLORS.navy }, paragraph: { spacing: { before: 300, after: 140 }, keepNext: true, outlineLevel: 1 } },
      { id: 'Heading3', name: 'Heading 3', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 24, bold: true, color: '2B4A86' }, paragraph: { spacing: { before: 220, after: 100 }, keepNext: true, outlineLevel: 2 } },
      capStyle('FigureCaption', 'Figure Caption'),
      capStyle('TableCaption', 'Table Caption'),
    ],
  },
  numbering: {
    config: [
      { reference: 'bullets', levels: bulletLevels },
      { reference: 'numbers', levels: numLevels },
      { reference: 'numbers2', levels: numLevels },
    ],
  },
  sections: [
    { properties: { page: { ...page, pageNumbers: { start: 1, formatType: NumberFormat.LOWER_ROMAN } }, titlePage: true }, footers: { default: footer, first: new Footer({ children: [] }) }, children: front },
    ...bodySections,
  ],
});

Packer.toBuffer(doc).then((b) => { fs.writeFileSync(out, b); console.log('written', out, b.length); });
