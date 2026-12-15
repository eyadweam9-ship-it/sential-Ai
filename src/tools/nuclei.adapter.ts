import fs from 'fs';
import os from 'os';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { ToolLocator } from '../scanner/tool-locator';
import { runProcess, lastLines } from '../scanner/process-runner';

/**
 * Runs the real ProjectDiscovery Nuclei binary from .tools. Nuclei carries the exploit templates;
 * this adapter only starts it safely, reads its JSON output, and maps it to our finding shape.
 * When Nuclei is not installed it says so plainly rather than inventing findings.
 */
export class NucleiAdapter implements SecurityToolAdapter {
  readonly name = 'NUCLEI';
  readonly version = 'v3.11.1';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return ToolLocator.nuclei() !== null;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const bin = ToolLocator.nuclei();
    const resultsDir = path.join(process.cwd(), 'storage', 'tool-results', 'nuclei');
    fs.mkdirSync(resultsDir, { recursive: true });
    const outPath = path.join(resultsDir, `scan-${input.scanId}.jsonl`);

    if (!bin) {
      return this.notInstalled(started);
    }
    if (!input.targetUrl || !/^https?:\/\//i.test(input.targetUrl)) {
      return { toolName: this.name, toolVersion: this.version, success: true, exitCode: 0, durationMs: Date.now() - started, findings: [], skippedReason: 'No live URL to scan (source-only target).' };
    }
    // Nuclei is useless without its template library and exits fatally if it is missing. If the
    // templates were never downloaded (often because the machine had no network during setup), say so
    // clearly as a skip instead of a hard failure.
    const templatesDir = ToolLocator.nucleiTemplates();
    if (!templatesDir) {
      return { toolName: this.name, toolVersion: this.version, success: true, exitCode: 0, durationMs: Date.now() - started, findings: [], skippedReason: 'Nuclei templates are not downloaded. Run "nuclei -update-templates" (needs internet) or scripts/install-tools.ps1 when online.' };
    }

    const rps = Math.max(1, Math.round(input.rateLimitRps ?? (input.environment === 'PRODUCTION' ? 5 : 20)));
    // On a live site stay with passive/safe templates; the heavier intrusive set is for staging only.
    const severities = 'critical,high,medium,low';
    const args = [
      '-target', input.targetUrl,
      '-jsonl', '-o', outPath,
      '-rate-limit', String(rps),
      '-timeout', '10',
      '-retries', '1',
      '-no-interactsh',
      '-disable-update-check',
      '-severity', severities,
      '-stats', '-silent',
      '-header', 'User-Agent: SentialAI-Scanner/1.0 (authorized security assessment)',
    ];
    if (input.environment === 'PRODUCTION') {
      args.push('-exclude-tags', 'intrusive,fuzz,dos,brute-force,sqli,xss,rce');
    }
    // Nuclei's templates add their own paths to each target ({{BaseURL}}/.git/config, /metrics, ...),
    // so every extra target re-runs the whole template set: on one local target that is ~6 minutes at
    // 20 requests/s. Feeding it every crawled endpoint (74 on a single-page app) means hours and a
    // timeout. Besides the target itself, only a few distinct directories are worth a full pass.
    const extra = this.directoryTargets(input.targetUrl, input.discoveredUrls || [], 4);
    if (extra.length) {
      const capped = [input.targetUrl, ...extra];
      const listPath = path.join(resultsDir, `targets-${input.scanId}.txt`);
      try {
        fs.writeFileSync(listPath, capped.join('\n'), 'utf8');
        args.splice(args.indexOf('-target'), 2, '-list', listPath);
      } catch { /* fall back to the single -target already in args */ }
    }

    args.push('-templates', templatesDir);
    if (input.sessionCookie) args.push('-header', `Cookie: ${input.sessionCookie}`);
    if (input.authHeader) args.push('-header', `Authorization: ${input.authHeader}`);

    try { fs.writeFileSync(outPath, ''); } catch { /* best effort */ }

    // Nuclei copies a .nuclei-ignore file into its config dir on startup; if the dir does not exist
    // it fails before scanning. Create it first so the run is not lost to a missing folder.
    const configDir = path.join(resultsDir, 'config');
    try { fs.mkdirSync(configDir, { recursive: true }); } catch { /* best effort */ }

    // Safety net only: Nuclei finishes naturally once it has run its templates over every target. We
    // do not cap that; this timeout just kills a genuinely stuck process (never below an hour).
    const timeoutMs = Math.max(input.timeoutMs ?? 0, 3_600_000);
    const run = await runProcess(bin, args, {
      timeoutMs,
      env: { HOME: os.tmpdir(), NUCLEI_CONFIG_DIR: configDir },
    });

    const findings = this.parse(outPath);

    if (run.startError) return this.notInstalled(started, run.startError);
    if (run.cancelled) {
      return { toolName: this.name, toolVersion: this.version, success: false, exitCode: run.exitCode ?? 1, durationMs: Date.now() - started, findings, errorSummary: 'Cancelled by user.', resultPath: outPath };
    }
    // Nuclei exits 0 whether or not it finds anything; a non-zero code or a timeout is a real failure.
    const ok = !run.timedOut && (run.exitCode === 0 || findings.length > 0);
    return {
      toolName: this.name,
      toolVersion: this.version,
      success: ok,
      exitCode: run.exitCode ?? -1,
      durationMs: Date.now() - started,
      findings,
      resultPath: outPath,
      errorSummary: ok ? undefined : run.timedOut ? `Timed out after ${Math.round(timeoutMs / 1000)}s` : lastLines(run.stderr) || `Exited with code ${run.exitCode}`,
    };
  }

  /** Up to `max` crawled directory URLs (no file extension, no query), one per top-level folder. */
  directoryTargets(targetUrl: string, urls: string[], max: number): string[] {
    let root: URL;
    try { root = new URL(targetUrl); } catch { return []; }
    const byFolder = new Map<string, string>();
    for (const raw of urls) {
      let u: URL;
      try { u = new URL(raw); } catch { continue; }
      if (u.origin !== root.origin || u.search || /\.[a-z0-9]{1,5}$/i.test(u.pathname)) continue;
      const folder = u.pathname.split('/').filter(Boolean)[0];
      if (!folder || byFolder.has(folder)) continue;
      const rootPath = root.pathname.replace(/\/$/, '');
      if (`/${folder}` === rootPath) continue;
      byFolder.set(folder, `${u.origin}/${folder}/`);
    }
    return [...byFolder.values()].slice(0, max);
  }

  private notInstalled(started: number, detail?: string): ToolExecutionResult {
    return {
      toolName: this.name,
      toolVersion: this.version,
      success: false,
      exitCode: -1,
      durationMs: Date.now() - started,
      findings: [],
      skippedReason: `Nuclei is not installed. Run scripts/install-tools.ps1 to enable it.${detail ? ` (${detail})` : ''}`,
    };
  }

  private parse(outPath: string): RawToolFinding[] {
    let raw = '';
    try { raw = fs.readFileSync(outPath, 'utf8'); } catch { return []; }
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      let j: any;
      try { j = JSON.parse(line); } catch { continue; }
      const info = j.info || {};
      const sev = this.mapSeverity(info.severity);
      if (!sev) continue;
      const at = j['matched-at'] || j.host || j.url || '';
      const key = `${j['template-id']}@${at}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const cwe = Array.isArray(info.classification?.['cwe-id']) ? info.classification['cwe-id'][0] : info.classification?.['cwe-id'];
      const cve = Array.isArray(info.classification?.['cve-id']) ? info.classification['cve-id'][0] : info.classification?.['cve-id'];
      const req = j.request ? String(j.request).slice(0, 1500) : '';
      const resp = j.response ? String(j.response).slice(0, 2000) : '';
      findings.push({
        title: info.name || j['template-id'] || 'Nuclei finding',
        severity: sev,
        // Nuclei only reports when its matcher fired against the live response, so these are observed, not guessed.
        confidence: 'CONFIRMED',
        verificationStatus: 'VERIFIED',
        category: (info.tags && info.tags[0] ? String(info.tags[0]).toUpperCase() : 'MISCONFIGURATION'),
        sourceRuleId: `nuclei:${j['template-id']}`,
        targetUrl: at,
        evidenceSummary: `${info.description || info.name || 'Template matched the live response.'}${j['extracted-results'] ? ` Extracted: ${JSON.stringify(j['extracted-results']).slice(0, 200)}` : ''}`,
        rawSnippet: [req, resp].filter(Boolean).join('\n\n').slice(0, 3000) || `Matched at ${at}`,
        remediation: info.remediation || 'See the referenced template and vendor guidance for this issue.',
        cwe: typeof cwe === 'string' ? cwe.toUpperCase() : undefined,
        cve: typeof cve === 'string' ? cve.toUpperCase() : undefined,
      });
    }
    return findings;
  }

  private mapSeverity(s?: string): SeverityLevel | null {
    switch (String(s || '').toLowerCase()) {
      case 'critical': return 'CRITICAL';
      case 'high': return 'HIGH';
      case 'medium': return 'MEDIUM';
      case 'low': return 'LOW';
      case 'info': case 'unknown': return null; // informational templates are noise in this report
      default: return null;
    }
  }
}
