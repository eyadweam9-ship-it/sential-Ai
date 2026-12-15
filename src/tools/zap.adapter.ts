import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { ToolLocator } from '../scanner/tool-locator';
import { runProcess, lastLines } from '../scanner/process-runner';
import { resultsDir, notInstalled, skipped, ok, failed } from '../scanner/adapter-helpers';

/**
 * Runs the real OWASP ZAP via its Automation Framework, using the bundled Temurin JRE. On live
 * (production) sites only the spider and passive scanner run — nothing is injected. Active attack
 * scanning runs only on staging/development. The alerts come straight from ZAP's JSON report.
 */
export class ZapAdapter implements SecurityToolAdapter {
  readonly name = 'OWASP_ZAP';
  readonly version = 'v2.17.1';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return ToolLocator.zapJar() !== null && ToolLocator.java() !== null;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const jar = ToolLocator.zapJar();
    const java = ToolLocator.java();
    if (!jar || !java) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it (needs the ZAP package and a JRE).');
    if (!input.targetUrl || !/^https?:\/\//i.test(input.targetUrl)) {
      return skipped(this.name, this.version, started, 'No live URL to scan (source-only target).');
    }

    const dir = resultsDir('zap');
    const runDir = path.join(dir, `scan-${input.scanId}`);
    const home = path.join(runDir, 'home');
    fs.rmSync(runDir, { recursive: true, force: true });
    fs.mkdirSync(home, { recursive: true });

    const active = input.environment !== 'PRODUCTION';
    const planPath = path.join(runDir, 'plan.yaml');
    fs.writeFileSync(planPath, this.plan(input, runDir, active), 'utf8');

    // Safety net only. ZAP's own jobs run unbounded (maxDuration: 0) and stop naturally, then it writes
    // its report; this timeout just kills a genuinely hung process. Never let it be smaller than an hour.
    const timeoutMs = Math.max(input.timeoutMs ?? 0, 3_600_000);
    const run = await runProcess(
      java,
      ['-Xmx1g', '-jar', jar, '-cmd', '-dir', home, '-silent', '-nostdout', '-autorun', planPath],
      { timeoutMs, env: { JAVA_TOOL_OPTIONS: '-Djava.awt.headless=true' } }
    );
    if (run.startError) return notInstalled(this.name, this.version, started, 'Java could not start ZAP.', run.startError);

    const reportPath = path.join(runDir, `zap-${input.scanId}.json`);
    const findings = this.parse(reportPath);
    if (run.cancelled) return failed(this.name, this.version, started, findings, 'Cancelled by user.', run.exitCode ?? 1, reportPath);
    if (!fs.existsSync(reportPath)) {
      if (run.timedOut) return failed(this.name, this.version, started, [], `ZAP timed out after ${Math.round(timeoutMs / 1000)}s before writing a report.`, 124);
      return failed(this.name, this.version, started, [], lastLines(run.stderr) || `ZAP exited with code ${run.exitCode} and wrote no report.`, run.exitCode ?? 1);
    }
    return ok(this.name, this.version, started, findings, reportPath);
  }

  private plan(input: ToolInput, runDir: string, active: boolean): string {
    const url = input.targetUrl;
    const rps = Math.max(1, Math.round(input.rateLimitRps ?? (active ? 20 : 5)));
    const headers = [
      input.sessionCookie ? `          - name: "Cookie"\n            value: ${JSON.stringify(input.sessionCookie)}` : '',
      input.authHeader ? `          - name: "Authorization"\n            value: ${JSON.stringify(input.authHeader)}` : '',
    ].filter(Boolean).join('\n');

    // Feed every page the shared crawl found into ZAP's requestor so its passive scanner inspects
    // them even when ZAP's own spider cannot reach them (single-page-app routes, API endpoints).
    const extra = (input.discoveredUrls || []).filter((u) => /^https?:\/\//i.test(u)).slice(0, 300);
    const lines = extra.map((u) => `      - url: ${JSON.stringify(u)}\n        method: "GET"`);
    // Sign-in calls a single-page app makes with a JSON body (found in its scripts). Sending one sample
    // request gives the active scan named parameters to test; without it ZAP never sees the body.
    // Only where active testing is allowed, and only sign-in calls, which change no data.
    if (active) {
      const logins = (input.discoveredRequests || [])
        .filter((r) => r.method === 'POST' && /^https?:\/\//i.test(r.url) && /(?:login|signin|sign-in|authenticate)(?:[/?]|$)/i.test(r.url))
        .slice(0, 5);
      for (const r of logins) {
        lines.push(`      - url: ${JSON.stringify(r.url)}\n        method: "POST"\n        headers:\n          - "Content-Type: application/json"\n        data: ${JSON.stringify(JSON.stringify({ email: 'scanner@example.test', password: 'Sample-Passw0rd' }))}`);
      }
    }
    const requestorRequests = lines.length ? '\n' + lines.join('\n') : ' []';

    // Authenticated scan: the replacer adds the session to every request ZAP sends (requestor, both
    // spiders and the active scan), not only to the spider, so pages behind the login are tested too.
    const authRules = [
      input.authHeader ? { name: 'Authorization', value: input.authHeader } : null,
      input.sessionCookie ? { name: 'Cookie', value: input.sessionCookie } : null,
    ].filter(Boolean) as Array<{ name: string; value: string }>;
    const replacerJob = authRules.length
      ? `  - type: replacer
    parameters:
      deleteAllRules: true
    rules:
${authRules.map((r) => `      - description: ${JSON.stringify(`Sential session ${r.name}`)}
        url: ${JSON.stringify(`${this.escapeRegex(new URL(url).origin)}.*`)}
        matchType: req_header
        matchString: ${JSON.stringify(r.name)}
        matchRegex: false
        replacementString: ${JSON.stringify(r.value)}`).join('\n')}
`
      : '';

    // The AJAX spider drives a headless Chrome through the app, so routes and parameters that only exist
    // after JavaScript runs (single-page apps) reach the site tree, and ZAP's DOM XSS rule can then test
    // them in a real browser. It clicks through the UI, so it runs only where active testing is allowed.
    const ajaxJob = active
      ? `  - type: spiderAjax
    parameters:
      context: target
      url: ${JSON.stringify(url)}
      maxDuration: 10
      maxCrawlDepth: 6
      numberOfBrowsers: 2
      browserId: chrome-headless
      inScopeOnly: true
      clickDefaultElems: true
      clickElemsOnce: true
`
      : '';

    const activeJob = active
      ? `  - type: activeScan
    parameters:
      context: target
      maxRuleDurationInMins: 0
      maxScanDurationInMins: 0
      threadPerHost: 2
`
      : '';

    return `env:
  contexts:
    - name: target
      urls:
        - ${JSON.stringify(url)}
      includePaths:
        - '${this.escapeRegex(url).replace(/'/g, "''")}.*'
  parameters:
    failOnError: false
    failOnWarning: false
    progressToStdout: false
jobs:
${replacerJob}  - type: requestor
    parameters: {}
    requests:${requestorRequests}
  - type: spider
    parameters:
      context: target
      url: ${JSON.stringify(url)}
      maxDuration: 0
      maxChildren: 30
      maxParseSizeBytes: 2621440
${headers ? `      requestHeaders:\n${headers}\n` : ''}${ajaxJob}  - type: passiveScan-wait
    parameters:
      maxDuration: 0
${activeJob}  - type: report
    parameters:
      template: traditional-json
      reportDir: ${JSON.stringify(runDir)}
      reportFile: zap-${input.scanId}
      reportFileNamePattern: "[[reportFile]].json"
`;
  }

  private escapeRegex(s: string): string {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  private parse(reportPath: string): RawToolFinding[] {
    let doc: any;
    try { doc = JSON.parse(fs.readFileSync(reportPath, 'utf8')); } catch { return []; }
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();
    for (const site of doc?.site || []) {
      for (const a of site.alerts || []) {
        const sev = this.mapRisk(a.riskcode);
        if (!sev) continue;
        const inst = (a.instances || [])[0] || {};
        const confirmed = String(a.confidence) === '3' || String(a.confidence) === '4';
        const key = `${a.pluginid}:${a.alertRef || a.name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          title: a.name || `ZAP alert ${a.pluginid}`,
          severity: sev,
          // ZAP's own confidence drives whether we treat it as verified or needing review.
          confidence: confirmed ? 'CONFIRMED' : 'POTENTIAL',
          verificationStatus: confirmed ? 'VERIFIED' : 'NEEDS_REVIEW',
          category: 'DAST',
          sourceRuleId: `zap:${a.pluginid}`,
          targetUrl: inst.uri || site['@name'],
          evidenceSummary: this.stripHtml(a.desc) + (a.count ? ` (${a.count} instance${a.count === '1' ? '' : 's'}).` : ''),
          rawSnippet: [inst.method && inst.uri ? `${inst.method} ${inst.uri}` : '', inst.param ? `parameter: ${inst.param}` : '', inst.evidence ? `evidence: ${inst.evidence}` : ''].filter(Boolean).join('\n').slice(0, 1500) || undefined,
          remediation: this.stripHtml(a.solution) || 'See the ZAP alert reference for remediation.',
          cwe: a.cweid && a.cweid !== '-1' ? `CWE-${a.cweid}` : undefined,
        });
      }
    }
    return findings;
  }

  private mapRisk(code: any): SeverityLevel | null {
    switch (String(code)) {
      case '3': return 'HIGH';
      case '2': return 'MEDIUM';
      case '1': return 'LOW';
      default: return null; // 0 = informational, skipped as noise
    }
  }

  private stripHtml(s?: string): string {
    return String(s || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 1500);
  }
}
