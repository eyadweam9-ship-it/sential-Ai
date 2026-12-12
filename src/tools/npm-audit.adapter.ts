import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { runProcess, lastLines } from '../scanner/process-runner';
import { notInstalled, skipped, ok, failed, hasSource } from '../scanner/adapter-helpers';

/**
 * Runs the npm that ships with the installed Node, invoked as `node npm-cli.js audit` so it works
 * on Windows without a shell (the old execFile('npm.cmd') call failed with EINVAL on Node 24).
 * Needs a package-lock.json in the uploaded project and registry access.
 */
export class NpmAuditAdapter implements SecurityToolAdapter {
  readonly name = 'NPM_AUDIT';
  readonly version = 'npm-cli';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['FILE_ZIP', 'HYBRID'];

  private npmCli(): string | null {
    const guess = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
    return fs.existsSync(guess) ? guess : null;
  }

  async isAvailable(): Promise<boolean> {
    return this.npmCli() !== null;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    if (!hasSource(input.sourcePath)) return skipped(this.name, this.version, started, 'No source code was provided.');
    const root = this.findLockDir(input.sourcePath);
    if (!root) return skipped(this.name, this.version, started, 'No package-lock.json found; npm audit needs one.');
    const cli = this.npmCli();
    if (!cli) return notInstalled(this.name, this.version, started, 'npm was not found next to the running Node.');

    const run = await runProcess(process.execPath, [cli, 'audit', '--json', '--audit-level', 'low'], { cwd: root, timeoutMs: input.timeoutMs ?? 120_000 });
    if (run.startError) return notInstalled(this.name, this.version, started, 'npm could not be started.', run.startError);

    let doc: any = null;
    try { doc = JSON.parse(run.stdout); } catch { /* handled below */ }
    if (!doc) {
      const stderr = lastLines(run.stderr);
      if (/ENETUNREACH|ETIMEDOUT|ENOTFOUND|network|registry|offline/i.test(run.stderr)) return skipped(this.name, this.version, started, 'Could not reach the npm registry (offline); dependency audit skipped.');
      return failed(this.name, this.version, started, [], stderr || 'npm audit produced no JSON.', run.exitCode ?? 1);
    }
    return ok(this.name, this.version, started, this.parse(doc));
  }

  private findLockDir(root: string, depth = 2): string | null {
    if (fs.existsSync(path.join(root, 'package-lock.json'))) return root;
    if (depth <= 0) return null;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch { return null; }
    for (const e of entries) {
      if (e.isDirectory() && e.name !== 'node_modules' && !e.name.startsWith('.')) {
        const hit = this.findLockDir(path.join(root, e.name), depth - 1);
        if (hit) return hit;
      }
    }
    return null;
  }

  private parse(doc: any): RawToolFinding[] {
    const findings: RawToolFinding[] = [];
    const vulns = doc.vulnerabilities || {};
    for (const [name, v] of Object.entries<any>(vulns)) {
      const via = (v.via || []).find((x: any) => typeof x === 'object');
      const title = via?.title || `Vulnerable dependency: ${name}`;
      const cwe = Array.isArray(via?.cwe) ? via.cwe[0] : undefined;
      const cveMatch = via?.url && /CVE-[\d-]+/i.exec(via.url);
      findings.push({
        title: `${name}: ${title}`,
        severity: this.mapSeverity(v.severity),
        confidence: 'CONFIRMED',
        verificationStatus: 'VERIFIED',
        category: 'VULNERABLE_DEPENDENCY',
        sourceRuleId: `npm-audit:${via?.source || name}`,
        filePath: 'package-lock.json',
        evidenceSummary: `npm audit reports ${name} (${v.range || 'affected range'}) as ${String(v.severity).toUpperCase()}.${v.fixAvailable ? ' A fix is available.' : ''}`,
        remediation: v.fixAvailable ? `Run npm audit fix, or update ${name} to a patched version.` : `No automatic fix; review ${name} and consider an alternative.`,
        cwe: typeof cwe === 'string' ? cwe.toUpperCase() : undefined,
        cve: cveMatch ? cveMatch[0].toUpperCase() : undefined,
      });
    }
    return findings;
  }

  private mapSeverity(s?: string): SeverityLevel {
    switch (String(s || '').toLowerCase()) {
      case 'critical': return 'CRITICAL';
      case 'high': return 'HIGH';
      case 'moderate': case 'medium': return 'MEDIUM';
      default: return 'LOW';
    }
  }
}
