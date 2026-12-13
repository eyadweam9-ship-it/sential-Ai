import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { runProcess } from '../scanner/process-runner';

/**
 * PdfExportService
 * Converts a finished HTML report into a real, self-contained PDF using a headless Chromium browser
 * (Microsoft Edge or Google Chrome) already present on the host — no extra npm dependency and no
 * download. This is a genuine print-to-PDF of the exact report HTML, not a browser "Save as" prompt.
 *
 * If no Chromium browser is found the caller can fall back to serving the HTML (browser print).
 */
export class PdfExportService {
  /** Common install locations for Edge / Chrome / Chromium across Windows, macOS and Linux. */
  private static candidatePaths(): string[] {
    if (process.platform === 'win32') {
      const pf = process.env['ProgramFiles'] || 'C:\\Program Files';
      const pfx86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
      const local = process.env['LOCALAPPDATA'] || '';
      return [
        path.join(pfx86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(pfx86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        local ? path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe') : '',
      ].filter(Boolean);
    }
    if (process.platform === 'darwin') {
      return [
        '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/Applications/Chromium.app/Contents/MacOS/Chromium',
      ];
    }
    return [
      '/usr/bin/microsoft-edge',
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
      '/snap/bin/chromium',
    ];
  }

  /** The first browser binary that exists on this host, or null if none is installed. */
  static findBrowser(): string | null {
    for (const p of this.candidatePaths()) {
      try { if (fs.existsSync(p)) return p; } catch { /* ignore */ }
    }
    return null;
  }

  static isAvailable(): boolean {
    return this.findBrowser() !== null;
  }

  /**
   * Render the given HTML to a PDF and return the file's bytes. Throws if no browser is available or the
   * conversion produced no file, so the route can fall back to the HTML view.
   */
  static async htmlToPdf(html: string): Promise<Buffer> {
    const browser = this.findBrowser();
    if (!browser) throw new Error('No Chromium-based browser (Edge/Chrome) found on the host for PDF rendering.');

    const tmp = path.join(os.tmpdir(), `sential-pdf-${crypto.randomBytes(6).toString('hex')}`);
    fs.mkdirSync(tmp, { recursive: true });
    const htmlPath = path.join(tmp, 'report.html');
    const pdfPath = path.join(tmp, 'report.pdf');
    fs.writeFileSync(htmlPath, html, 'utf8');

    // file:// URL so the browser loads the local document; no network, no header/footer chrome.
    const fileUrl = 'file:///' + htmlPath.replace(/\\/g, '/');
    const args = [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--no-pdf-header-footer',
      '--print-to-pdf-no-header',
      `--print-to-pdf=${pdfPath}`,
      '--run-all-compositor-stages-before-draw',
      '--virtual-time-budget=10000',
      fileUrl,
    ];

    try {
      const run = await runProcess(browser, args, { timeoutMs: 60_000 });
      if (!fs.existsSync(pdfPath)) {
        throw new Error(`PDF renderer wrote no file (exit ${run.exitCode}). ${(run.stderr || '').slice(0, 300)}`);
      }
      return fs.readFileSync(pdfPath);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
}
