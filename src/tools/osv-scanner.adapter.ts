import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { ToolLocator } from '../scanner/tool-locator';
import { runProcess, lastLines } from '../scanner/process-runner';
import { resultsDir, notInstalled, skipped, ok, failed, hasSource } from '../scanner/adapter-helpers';

/**
 * Runs Google's real osv-scanner binary over uploaded lockfiles. Results come from the live OSV
 * database query the tool performs; there are no hand-written advisories.
 */
export class OsvScannerAdapter implements SecurityToolAdapter {
  readonly name = 'OSV_SCANNER';
  readonly version = 'v2.7.1';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['FILE_ZIP', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return ToolLocator.osvScanner() !== null;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const bin = ToolLocator.osvScanner();
    if (!bin) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.');
    if (!hasSource(input.sourcePath)) return skipped(this.name, this.version, started, 'No source code was provided for dependency scanning.');

    const dir = resultsDir('osv-scanner');
    const outPath = path.join(dir, `scan-${input.scanId}.json`);
    const run = await runProcess(bin, ['scan', 'source', '--recursive', '--format', 'json', '--output', outPath, input.sourcePath], { timeoutMs: input.timeoutMs ?? 180_000 });
    if (run.startError) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.', run.startError);

    const findings = this.parse(outPath, input.sourcePath);
    if (run.timedOut) return failed(this.name, this.version, started, findings, 'Timed out.', 124, outPath);
    // osv-scanner exits 1 when it finds vulnerabilities and 0 when clean; 127/128 mean it could not run.
    if (!fs.existsSync(outPath) && run.exitCode !== 0) {
      const stderr = `${lastLines(run.stderr)}\n${lastLines(run.stdout)}`;
      if (/network|connection|lookup|dial|timeout/i.test(stderr)) return skipped(this.name, this.version, started, 'Could not reach the OSV database (offline); dependency check skipped.');
      // A URL scan often extracts only front-end scripts with no dependency manifest. That is "nothing
      // to scan", not a failure, so report it as skipped rather than a scary error.
      if (/no package sources found|could not extract|no lockfiles/i.test(stderr)) {
        return skipped(this.name, this.version, started, 'No dependency manifests (package-lock.json, requirements.txt, etc.) were found to scan.');
      }
      return failed(this.name, this.version, started, findings, lastLines(run.stderr) || `Exited with code ${run.exitCode}`, run.exitCode ?? 1, outPath);
    }
    return ok(this.name, this.version, started, findings, outPath);
  }

  private parse(outPath: string, root: string): RawToolFinding[] {
    let doc: any;
    try { doc = JSON.parse(fs.readFileSync(outPath, 'utf8')); } catch { return []; }
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();
    for (const res of doc?.results || []) {
      const source = path.relative(root, res.source?.path || '').replace(/\\/g, '/') || res.source?.path;
      for (const pkg of res.packages || []) {
        const name = pkg.package?.name;
        const ver = pkg.package?.version;
        for (const v of pkg.vulnerabilities || []) {
          if (seen.has(v.id)) continue;
          seen.add(v.id);
          const cve = (v.aliases || []).find((a: string) => /^CVE-/i.test(a));
          const fixed = this.firstFix(v, ver);
          findings.push({
            title: `${name} ${ver}: ${v.id}`,
            severity: this.severityFrom(pkg.groups, v.id) ,
            confidence: 'CONFIRMED',
            verificationStatus: 'VERIFIED',
            category: 'VULNERABLE_DEPENDENCY',
            sourceRuleId: `osv:${v.id}`,
            filePath: source,
            evidenceSummary: `${v.summary || v.id} affects ${name} ${ver}.${fixed ? ` Fixed in ${fixed}.` : ''}`,
            rawSnippet: `${name}@${ver} (${source})`,
            remediation: fixed ? `Update ${name} to ${fixed} or later.` : `Track ${v.id}; follow the advisory for a mitigation.`,
            cve: cve || (/^CVE-/i.test(v.id) ? v.id : undefined),
          });
        }
      }
    }
    return findings;
  }

  private firstFix(v: any, _current?: string): string | null {
    for (const a of v.affected || []) {
      for (const r of a.ranges || []) {
        for (const e of r.events || []) if (e.fixed) return e.fixed;
      }
    }
    return null;
  }

  private severityFrom(groups: any[], id: string): SeverityLevel {
    const g = (groups || []).find((x) => (x.ids || []).includes(id));
    const score = Number(g?.max_severity);
    if (Number.isFinite(score)) {
      if (score >= 9) return 'CRITICAL';
      if (score >= 7) return 'HIGH';
      if (score >= 4) return 'MEDIUM';
      return 'LOW';
    }
    return 'HIGH';
  }
}
