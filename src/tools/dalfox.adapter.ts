import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { runProcess, lastLines, ProcessOptions, ProcessResult } from '../scanner/process-runner';
import { runInWsl, wslHasTool, toWslPath } from '../scanner/wsl';
import { resultsDir, notInstalled, skipped, ok, failed } from '../scanner/adapter-helpers';
import { SqlmapAdapter } from './sqlmap.adapter';

/**
 * Runs Dalfox (https://github.com/hahwul/dalfox), an XSS scanner that injects payloads into each
 * query parameter the crawl found and checks whether they land in an executable position of the
 * parsed response. Only findings Dalfox grades "V" (verified) or "R" (reflected unencoded) are kept.
 *
 * Load is bounded: few workers, the scan's request rate, a per-target time limit. Staging and
 * development targets only, because it sends attack payloads.
 */
export class DalfoxAdapter implements SecurityToolAdapter {
  readonly name = 'DALFOX';
  readonly version = '3.3.0';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  private get useWsl(): boolean {
    return process.platform === 'win32';
  }

  async isAvailable(): Promise<boolean> {
    if (this.useWsl) return wslHasTool('dalfox');
    const r = await runProcess('dalfox', ['--version'], { timeoutMs: 60_000 });
    return !r.startError && r.exitCode === 0;
  }

  private dalfox(args: string[], options: ProcessOptions): Promise<ProcessResult> {
    if (this.useWsl) return runInWsl('dalfox', args, { HOME: '/tmp/sential-dalfox', NO_COLOR: '1' }, options);
    return runProcess('dalfox', args, options);
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    if (!input.targetUrl || !/^https?:\/\//i.test(input.targetUrl)) return skipped(this.name, this.version, started, 'No live URL to test.');
    if (input.environment === 'PRODUCTION') {
      return skipped(this.name, this.version, started, 'XSS payload testing runs on staging and development targets only.');
    }
    // The same parameter selection as sqlmap: one URL per path + parameter-name set, GET only.
    const targets = new SqlmapAdapter().pickTargets(input.targetUrl, input.discoveredUrls || [], [], 25).filter((t) => !t.data).map((t) => t.url);
    if (targets.length === 0) return skipped(this.name, this.version, started, 'The crawl found no query parameters to test.');
    if (!(await this.isAvailable())) {
      return notInstalled(this.name, this.version, started, 'Run scripts/setup-wsl-tools.sh in WSL (Windows), or put dalfox on PATH.');
    }

    const dir = resultsDir('dalfox');
    const listPath = path.join(dir, `targets-${input.scanId}.txt`);
    const outPath = path.join(dir, `scan-${input.scanId}.json`);
    fs.writeFileSync(listPath, targets.join('\n'), 'utf8');
    try { fs.rmSync(outPath, { force: true }); } catch { /* stale */ }
    const host = (p: string) => (this.useWsl ? toWslPath(p) : p);
    const rps = Math.max(1, Math.round(input.rateLimitRps ?? 20));

    const args = [
      'scan', '-i', 'file', host(listPath),
      '-f', 'json', '-o', host(outPath), '--silence', '--no-color',
      '--workers', '5', '--rate-limit', String(rps), '--timeout', '10', '--scan-timeout', '300',
      '--skip-mining-dict', '--max-concurrent-targets', '2',
      '--user-agent', 'SentialAI-Scanner/1.0 (authorized security assessment)',
    ];
    if (input.sessionCookie) args.push('--cookies', input.sessionCookie);
    if (input.authHeader) args.push('-H', `Authorization: ${input.authHeader}`);

    const timeoutMs = Math.min(input.timeoutMs ?? 3_600_000, 3_600_000);
    const r = await this.dalfox(args, { timeoutMs });
    if (r.startError) return notInstalled(this.name, this.version, started, 'Run scripts/setup-wsl-tools.sh.', r.startError);

    let doc: any = null;
    try { doc = JSON.parse(fs.readFileSync(outPath, 'utf8')); } catch { /* no report */ }
    if (!doc) {
      return failed(this.name, this.version, started, [], r.timedOut ? `Timed out after ${Math.round(timeoutMs / 1000)}s` : lastLines(r.stderr || r.stdout) || `Exited with code ${r.exitCode}`, r.exitCode ?? 1);
    }
    const findings = DalfoxAdapter.parseReport(doc);
    const meta = doc.meta || {};
    if (meta.incomplete) {
      const skippedTargets = (meta.target_summary || []).filter((t: any) => t.status === 'skipped').length;
      return { ...ok(this.name, this.version, started, findings, outPath), errorSummary: `Partial: ${skippedTargets} of ${targets.length} targets could not be completed (${meta.failed_requests || 0} failed requests).` };
    }
    return ok(this.name, this.version, started, findings, outPath);
  }

  static parseReport(doc: any): RawToolFinding[] {
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();
    for (const f of doc?.findings || []) {
      const type = String(f.type || '').toUpperCase();
      if (type !== 'V' && type !== 'R') continue; // "A" (static DOM hints) and "I" (informational) are not proof
      let pathKey = '';
      try { pathKey = new URL(f.data).pathname; } catch { pathKey = String(f.data || ''); }
      const key = `${f.method}|${pathKey}|${f.param}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const verified = type === 'V';
      findings.push({
        title: `Cross-site scripting (${verified ? 'verified' : 'unencoded reflection'}) in parameter "${f.param}"`,
        severity: verified ? 'HIGH' : DalfoxAdapter.severity(f.severity),
        confidence: verified ? 'CONFIRMED' : 'POTENTIAL',
        verificationStatus: verified ? 'VERIFIED' : 'NEEDS_REVIEW',
        category: 'XSS',
        sourceRuleId: `dalfox:${verified ? 'verified' : 'reflected'}`,
        targetUrl: f.data,
        evidenceSummary: `${f.message_str || 'Payload reflected.'} ${f.evidence ? `(${f.evidence})` : ''} Context: ${f.inject_type || 'unknown'}.`.trim(),
        rawSnippet: `${f.method || 'GET'} ${f.data}\nPayload: ${f.payload}`.slice(0, 3000),
        remediation: 'Encode output for the context it is written to (HTML, attribute, JavaScript, URL) and add a strict Content-Security-Policy.',
        cwe: f.cwe || 'CWE-79',
      });
    }
    return findings;
  }

  private static severity(s: unknown): SeverityLevel {
    switch (String(s || '').toLowerCase()) {
      case 'critical': case 'high': return 'HIGH';
      case 'medium': return 'MEDIUM';
      default: return 'LOW';
    }
  }
}
