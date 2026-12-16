import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding } from './security-tool.interface';
import { runProcess, lastLines, ProcessOptions, ProcessResult } from '../scanner/process-runner';
import { runInWsl, wslHasTool, toWslPath } from '../scanner/wsl';
import { resultsDir, notInstalled, skipped, ok, failed } from '../scanner/adapter-helpers';
import { requestSignal } from '../scanner/cancellation';

const WORDLIST = '/opt/sential/wordlists/raft-small-directories.txt';
const UA = 'SentialAI-Scanner/1.0 (authorized security assessment)';

/** Path names that usually should not be public when they answer with content. */
const SENSITIVE_NAME = /^(admin|administrator|backup|backups|bak|old|logs?|debug|metrics|actuator|status|server-status|server-info|config|configuration|private|internal|console|phpinfo|dump|db|database|sql|ftp|uploads?|tmp|temp|\.git|\.svn|\.env|swagger|api-docs)$/i;

export interface FfufHit { url: string; status: number; length: number; }

/**
 * Content discovery with ffuf (https://github.com/ffuf/ffuf): requests each name of a small public
 * wordlist (SecLists raft-small-directories, ~20k entries) under the target and keeps the answers
 * that differ from the site's "not found" page (ffuf's auto-calibration also removes single-page-app
 * fallbacks). Each hit is then fetched once and classified: an open directory listing or a
 * Prometheus metrics page is reported as confirmed; other sensitive-looking names as needing review.
 *
 * It sends many GET requests, so it runs on staging and development targets only.
 */
export class FfufAdapter implements SecurityToolAdapter {
  readonly name = 'FFUF';
  readonly version = '2.3.0';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  private get useWsl(): boolean {
    return process.platform === 'win32';
  }

  async isAvailable(): Promise<boolean> {
    if (this.useWsl) {
      // ffuf has no --version; -V prints it and exits 0.
      const r = await runInWsl('ffuf', ['-V'], {}, { timeoutMs: 60_000 });
      return !r.startError && r.exitCode === 0;
    }
    const r = await runProcess('ffuf', ['-V'], { timeoutMs: 60_000 });
    return !r.startError && r.exitCode === 0;
  }

  private ffuf(args: string[], options: ProcessOptions): Promise<ProcessResult> {
    if (this.useWsl) return runInWsl('ffuf', args, { HOME: '/tmp/sential-ffuf' }, options);
    return runProcess('ffuf', args, options);
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    if (!input.targetUrl || !/^https?:\/\//i.test(input.targetUrl)) return skipped(this.name, this.version, started, 'No live URL to test.');
    if (input.environment === 'PRODUCTION') {
      return skipped(this.name, this.version, started, 'Content discovery sends ~20,000 requests; it runs on staging and development targets only.');
    }
    if (!(await this.isAvailable())) {
      return notInstalled(this.name, this.version, started, 'Run scripts/setup-wsl-tools.sh in WSL (Windows), or put ffuf on PATH with the wordlist.');
    }

    const base = input.targetUrl.replace(/[?#].*$/, '').replace(/\/?$/, '/');
    const dir = resultsDir('ffuf');
    const outPath = path.join(dir, `scan-${input.scanId}.json`);
    try { fs.rmSync(outPath, { force: true }); } catch { /* stale */ }
    const rps = Math.min(30, Math.max(1, Math.round(input.rateLimitRps ?? 20)));
    const args = [
      '-u', `${base}FUZZ`, '-w', WORDLIST,
      '-ac', '-ic', '-rate', String(rps), '-t', '10', '-timeout', '10',
      '-mc', '200,204,301,302,307,401,403',
      '-H', `User-Agent: ${UA}`,
      '-of', 'json', '-o', this.useWsl ? toWslPath(outPath) : outPath,
      '-s', '-noninteractive',
    ];
    if (input.sessionCookie) args.push('-H', `Cookie: ${input.sessionCookie}`);
    if (input.authHeader) args.push('-H', `Authorization: ${input.authHeader}`);

    const timeoutMs = Math.min(input.timeoutMs ?? 3_600_000, 3_600_000);
    const r = await this.ffuf(args, { timeoutMs });
    if (r.startError) return notInstalled(this.name, this.version, started, 'Run scripts/setup-wsl-tools.sh.', r.startError);

    let doc: any = null;
    try { doc = JSON.parse(fs.readFileSync(outPath, 'utf8')); } catch { /* no report */ }
    if (!doc) {
      return failed(this.name, this.version, started, [], r.timedOut ? `Timed out after ${Math.round(timeoutMs / 1000)}s` : lastLines(r.stderr || r.stdout) || `Exited with code ${r.exitCode}`, r.exitCode ?? 1);
    }
    const hits = FfufAdapter.uniqueHits((doc.results || []).map((x: any) => ({ url: String(x.url), status: Number(x.status), length: Number(x.length) })));
    const findings: RawToolFinding[] = [];
    for (const hit of hits.slice(0, 40)) {
      const f = await this.classify(hit, input);
      if (f) findings.push(f);
    }
    return ok(this.name, this.version, started, findings, outPath);
  }

  /** One hit per path, ignoring letter case (the wordlist holds FTP, Ftp and ftp). */
  static uniqueHits(hits: FfufHit[]): FfufHit[] {
    const byPath = new Map<string, FfufHit>();
    for (const h of hits) {
      const key = h.url.toLowerCase().replace(/\/$/, '');
      if (!byPath.has(key)) byPath.set(key, h);
    }
    return [...byPath.values()];
  }

  private async classify(hit: FfufHit, input: ToolInput): Promise<RawToolFinding | null> {
    const name = decodeURIComponent(hit.url.replace(/\/$/, '').split('/').pop() || '');
    let body = '';
    let type = '';
    let status = hit.status;
    try {
      const headers: Record<string, string> = { 'User-Agent': UA };
      if (input.sessionCookie) headers.Cookie = input.sessionCookie;
      if (input.authHeader) headers.Authorization = input.authHeader;
      const res = await fetch(hit.url, { headers, redirect: 'follow', signal: requestSignal(15_000) });
      status = res.status;
      type = res.headers.get('content-type') || '';
      if (/text|json|xml|html/i.test(type)) body = (await res.text()).slice(0, 200_000);
      else await res.body?.cancel();
    } catch {
      return null;
    }
    return FfufAdapter.judge(hit.url, name, status, type, body);
  }

  /** Decides what a discovered path is, from one response. Pure, so it is unit-tested. */
  static judge(url: string, name: string, status: number, contentType: string, body: string): RawToolFinding | null {
    if (status >= 400 && status !== 401 && status !== 403) return null;
    const listing = /<title>\s*(listing directory|index of)\b/i.test(body) || /<h1>\s*Index of\b/i.test(body) || /<ul id="files"/i.test(body);
    if (status === 200 && listing) {
      const files = [...body.matchAll(/href="([^"?#]+)"/gi)].map((m) => decodeURIComponent(m[1])).filter((h) => !/^(\.\.?\/?|\/)$/.test(h)).slice(0, 25);
      return {
        title: `Directory listing enabled at ${new URL(url).pathname}`,
        severity: 'MEDIUM',
        confidence: 'CONFIRMED',
        verificationStatus: 'VERIFIED',
        category: 'MISCONFIGURATION',
        sourceRuleId: 'ffuf:directory-listing',
        targetUrl: url,
        evidenceSummary: `The folder ${new URL(url).pathname} answers with a browsable file list (${files.length} entries shown), so every file in it can be found and downloaded.`,
        rawSnippet: `GET ${url} -> ${status}\n${files.join('\n')}`.slice(0, 2000),
        remediation: 'Turn off directory listing (serve-index / autoindex) and serve only named files, or protect the folder with authentication.',
        cwe: 'CWE-548',
      };
    }
    if (status === 200 && /^# (HELP|TYPE) \w+/m.test(body)) {
      return {
        title: `Prometheus metrics exposed at ${new URL(url).pathname}`,
        severity: 'MEDIUM',
        confidence: 'CONFIRMED',
        verificationStatus: 'VERIFIED',
        category: 'INFORMATION_DISCLOSURE',
        sourceRuleId: 'ffuf:metrics-exposed',
        targetUrl: url,
        evidenceSummary: 'The metrics endpoint is public and reveals internal counters, versions and request statistics.',
        rawSnippet: `GET ${url} -> ${status}\n${body.split('\n').slice(0, 12).join('\n')}`.slice(0, 2000),
        remediation: 'Expose metrics only on an internal port or behind authentication.',
        cwe: 'CWE-200',
      };
    }
    if (SENSITIVE_NAME.test(name) && (status === 200 || status === 401 || status === 403)) {
      const open = status === 200;
      return {
        title: `Sensitive path ${open ? 'publicly reachable' : 'exists'}: /${name}`,
        severity: open ? 'LOW' : 'INFO',
        confidence: 'POTENTIAL',
        verificationStatus: 'NEEDS_REVIEW',
        category: 'INFORMATION_DISCLOSURE',
        sourceRuleId: 'ffuf:sensitive-path',
        targetUrl: url,
        evidenceSummary: `Content discovery found /${name} (HTTP ${status}${contentType ? `, ${contentType.split(';')[0]}` : ''}). It is not linked from the site; check that it is meant to be ${open ? 'public' : 'there'}.`,
        rawSnippet: `GET ${url} -> ${status}\n${body.slice(0, 600)}`,
        remediation: 'Remove the path from the deployed site or restrict it to authorised users.',
        cwe: 'CWE-538',
      };
    }
    return null;
  }
}
