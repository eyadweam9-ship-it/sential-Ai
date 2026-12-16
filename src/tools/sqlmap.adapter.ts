import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding } from './security-tool.interface';
import { runProcess, ProcessOptions, ProcessResult } from '../scanner/process-runner';
import { runInWsl, wslHasTool, toWslPath } from '../scanner/wsl';
import { resultsDir, notInstalled, skipped, ok, failed } from '../scanner/adapter-helpers';
import { cancellableSleep } from '../scanner/cancellation';

export interface SqlmapTarget {
  url: string;
  /** JSON body for a POST target; GET targets carry their parameters in the URL. */
  data?: string;
}

const SIGN_IN = /(?:login|signin|sign-in|authenticate)(?:[/?]|$)/i;
const SAMPLE_SIGN_IN = JSON.stringify({ email: 'scanner@example.test', password: 'Sample-Passw0rd' });

/**
 * Runs sqlmap (https://sqlmap.org) against the parameters the crawl found, to prove SQL injection
 * on the live application instead of guessing it from source.
 *
 * Kept non-destructive on purpose: risk level 1 only (no OR-based payloads, which can touch every
 * row of an UPDATE/DELETE), no time-based or stacked-query techniques (they tie up the database and
 * can take a small server down), a request delay derived from the scan's rate limit, and never on a
 * PRODUCTION target. sqlmap only reports a parameter after its true/false or error responses
 * differ as predicted, so each finding is an observed result.
 */
export class SqlmapAdapter implements SecurityToolAdapter {
  readonly name = 'SQLMAP';
  readonly version = '1.10.12';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  private get useWsl(): boolean {
    return process.platform === 'win32';
  }

  async isAvailable(): Promise<boolean> {
    if (this.useWsl) return wslHasTool('sqlmap');
    const r = await runProcess('sqlmap', ['--version'], { timeoutMs: 60_000 });
    return !r.startError && r.exitCode === 0;
  }

  private sqlmap(args: string[], options: ProcessOptions): Promise<ProcessResult> {
    if (this.useWsl) return runInWsl('sqlmap', args, { HOME: '/tmp/sential-sqlmap' }, options);
    return runProcess('sqlmap', args, options);
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    if (!input.targetUrl || !/^https?:\/\//i.test(input.targetUrl)) return skipped(this.name, this.version, started, 'No live URL to test.');
    if (input.environment === 'PRODUCTION') {
      return skipped(this.name, this.version, started, 'SQL injection testing sends attack payloads; it runs on staging and development targets only.');
    }
    const targets = this.pickTargets(input.targetUrl, input.discoveredUrls || [], input.discoveredRequests || [], 12);
    if (targets.length === 0) return skipped(this.name, this.version, started, 'The crawl found no parameters to test.');
    if (!(await this.isAvailable())) {
      return notInstalled(this.name, this.version, started, 'Run scripts/setup-wsl-tools.sh in WSL (Windows), or put sqlmap on PATH.');
    }

    const dir = path.join(resultsDir('sqlmap'), `scan-${input.scanId}`);
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* stale run */ }
    fs.mkdirSync(dir, { recursive: true });
    const rps = Math.max(1, input.rateLimitRps ?? 20);
    const delay = (1 / rps).toFixed(2);
    const deadline = started + Math.min(input.timeoutMs ?? 3_600_000, 3_600_000);
    const findings: RawToolFinding[] = [];
    const errors: string[] = [];
    let tested = 0;

    for (const [i, t] of targets.entries()) {
      const left = deadline - Date.now();
      if (left < 60_000) { errors.push(`time budget used up after ${tested} of ${targets.length} targets`); break; }
      const out = path.join(dir, `t${i}`);
      const args = [
        '-u', t.url,
        '--batch', '--level', '3', '--risk', '1', '--technique', 'BEU',
        '--threads', '2', '--delay', delay, '--timeout', '30', '--retries', '3',
        '--flush-session', '--disable-coloring', '--skip-static', '--ignore-code', '401',
        '--user-agent', 'SentialAI-Scanner/1.0 (authorized security assessment)',
        '--output-dir', this.useWsl ? toWslPath(out) : out,
      ];
      if (t.data) args.push('--data', t.data);
      if (input.sessionCookie) args.push('--cookie', input.sessionCookie);
      if (input.authHeader) args.push('--headers', `Authorization: ${input.authHeader}`);

      let r = await this.sqlmap(args, { timeoutMs: Math.min(600_000, left) });
      // A server busy with other scan traffic may stop answering for a moment. sqlmap then gives up on
      // the target, which must not be mistaken for "not injectable": wait, then try it once more.
      if (!r.startError && !r.cancelled && SqlmapAdapter.lostConnection(r.stdout)) {
        await cancellableSleep(20_000);
        r = await this.sqlmap(args, { timeoutMs: Math.max(60_000, Math.min(600_000, deadline - Date.now())) });
      }
      tested++;
      if (r.startError) { errors.push(r.startError); break; }
      const found = this.parseOutputDir(out, t);
      findings.push(...found);
      if (r.cancelled) break;
      if (found.length === 0 && SqlmapAdapter.lostConnection(r.stdout)) errors.push(`${new URL(t.url).pathname}: the target stopped answering`);
      else if (r.timedOut) errors.push(`${new URL(t.url).pathname}: time limit reached`);
    }

    const resultPath = dir;
    if (errors.length && findings.length === 0 && tested === 0) return failed(this.name, this.version, started, [], errors.join(' | ').slice(0, 900), 1, resultPath);
    if (errors.length) return { ...ok(this.name, this.version, started, findings, resultPath), errorSummary: `Partial: ${errors.join(' | ')}`.slice(0, 900) };
    return ok(this.name, this.version, started, findings, resultPath);
  }

  /**
   * Same-origin URLs with a query string (one per path + parameter-name set), then sign-in calls as
   * JSON POSTs. Static files are left out.
   */
  pickTargets(targetUrl: string, urls: string[], requests: Array<{ url: string; method: string }>, max: number): SqlmapTarget[] {
    let origin: string;
    try { origin = new URL(targetUrl).origin; } catch { return []; }
    const seen = new Set<string>();
    const out: SqlmapTarget[] = [];
    for (const raw of urls) {
      let u: URL;
      try { u = new URL(raw); } catch { continue; }
      if (u.origin !== origin || !u.search || /\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map)$/i.test(u.pathname)) continue;
      const names = [...new Set([...u.searchParams.keys()])].sort();
      if (names.length === 0) continue;
      const key = `GET ${u.pathname}?${names.join('&')}`;
      if (seen.has(key)) continue;
      seen.add(key);
      // Give empty parameters a harmless value: sqlmap needs one to compare responses against.
      for (const n of names) if (!u.searchParams.get(n)) u.searchParams.set(n, '1');
      out.push({ url: u.toString() });
    }
    for (const r of requests) {
      let u: URL;
      try { u = new URL(r.url); } catch { continue; }
      if (u.origin !== origin || r.method !== 'POST' || !SIGN_IN.test(u.pathname)) continue;
      const key = `POST ${u.pathname}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ url: u.toString(), data: SAMPLE_SIGN_IN });
    }
    // Sign-in calls first: they are few and the most valuable; then the GET parameters.
    return [...out.filter((t) => t.data), ...out.filter((t) => !t.data)].slice(0, max);
  }

  /** sqlmap writes <output-dir>/<host>/log with one block per injectable parameter. */
  private parseOutputDir(out: string, target: SqlmapTarget): RawToolFinding[] {
    let hosts: string[] = [];
    try { hosts = fs.readdirSync(out); } catch { return []; }
    const findings: RawToolFinding[] = [];
    for (const h of hosts) {
      let text = '';
      try { text = fs.readFileSync(path.join(out, h, 'log'), 'utf8'); } catch { continue; }
      findings.push(...SqlmapAdapter.parseLog(text, target));
    }
    return findings;
  }

  /** True when sqlmap ended because the target did not answer, so nothing was really tested. */
  static lostConnection(stdout: string): boolean {
    const t = String(stdout || '');
    return /CRITICAL\].*(connection (timed out|refused|reset)|unable to connect|no route to host)/i.test(t)
      && !/all tested parameters do not appear to be injectable|identified the following injection point/i.test(t);
  }

  static parseLog(text: string, target: SqlmapTarget): RawToolFinding[] {
    const dbms = (text.match(/back-end DBMS:\s*(.+)/) || [])[1]?.trim();
    const findings: RawToolFinding[] = [];
    // Blocks look like: "Parameter: q (GET)\n    Type: ...\n    Title: ...\n    Payload: ...\n\n    Type: ..."
    // and "Parameter: JSON email ((custom) POST)". A run of the same target may log a block twice.
    const seen = new Set<string>();
    for (const block of text.split(/^(?=Parameter:)/m).slice(1)) {
      const head = block.split(/\r?\n/)[0].match(/^Parameter:\s*(.+?)\s+\((.+)\)\s*$/);
      if (!head) continue;
      const param = head[1].trim();
      const place = head[2].trim();
      const body = block.split(/^---\s*$/m)[0];
      if (seen.has(`${param}|${place}`)) continue;
      seen.add(`${param}|${place}`);
      const techniques = [...body.matchAll(/Title:\s*(.+)/g)].map((x) => x[1].trim());
      const payloads = [...body.matchAll(/Payload:\s*(.+)/g)].map((x) => x[1].trim());
      if (techniques.length === 0) continue;
      findings.push({
        title: `SQL injection in parameter "${param}"`,
        severity: 'CRITICAL',
        confidence: 'CONFIRMED',
        verificationStatus: 'VERIFIED',
        category: 'INJECTION',
        sourceRuleId: 'sqlmap:sqli',
        targetUrl: target.url,
        evidenceSummary: `sqlmap confirmed ${place} parameter "${param}" as injectable (${techniques.join('; ')})${dbms ? `; back-end DBMS: ${dbms}` : ''}.`,
        rawSnippet: [target.data ? `POST ${target.url}\n${target.data}` : `GET ${target.url}`, ...payloads.map((p) => `Payload: ${p}`)].join('\n').slice(0, 3000),
        remediation: 'Use parameterised queries (bound placeholders or ORM replacements) for every value that reaches SQL; never build SQL text from request input.',
        cwe: 'CWE-89',
      });
    }
    return findings;
  }
}
