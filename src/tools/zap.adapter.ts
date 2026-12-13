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

    // The process budget must exceed the sum of ZAP's own job durations below (spider + passive + active
    // + report), or ZAP is killed before it writes the report — which is exactly what failed every run.
    // Take at least this tool's own need; the orchestrator may extend it but must not starve it.
    const timeoutMs = Math.max(input.timeoutMs ?? 0, active ? 540_000 : 360_000);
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
    const requestorRequests = extra.length
      ? '\n' + extra.map((u) => `      - url: ${JSON.stringify(u)}\n        method: "GET"`).join('\n')
      : ' []';

    const activeJob = active
      ? `  - type: activeScan
    parameters:
      context: target
      maxRuleDurationInMins: 1
      maxScanDurationInMins: 3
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
  - type: requestor
    parameters: {}
    requests:${requestorRequests}
  - type: spider
    parameters:
      context: target
      url: ${JSON.stringify(url)}
      maxDuration: 2
      maxChildren: 30
      maxParseSizeBytes: 2621440
${headers ? `      requestHeaders:\n${headers}\n` : ''}  - type: passiveScan-wait
    parameters:
      maxDuration: 2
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
