import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { ToolLocator } from '../scanner/tool-locator';
import { runProcess, lastLines } from '../scanner/process-runner';
import { resultsDir, notInstalled, skipped, ok, failed, hasSource } from '../scanner/adapter-helpers';

/**
 * Runs the real Aqua Trivy binary in filesystem mode over uploaded source: it reads the project's
 * own dependency manifests and reports known CVEs from its offline database.
 */
export class TrivyAdapter implements SecurityToolAdapter {
  readonly name = 'TRIVY';
  readonly version = 'v0.77.0';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['FILE_ZIP', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return ToolLocator.trivy() !== null;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const bin = ToolLocator.trivy();
    if (!bin) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.');
    if (!hasSource(input.sourcePath)) return skipped(this.name, this.version, started, 'No source code was provided for dependency scanning.');

    const dir = resultsDir('trivy');
    const outPath = path.join(dir, `scan-${input.scanId}.json`);
    const cache = path.join(dir, 'cache');
    const run = await runProcess(
      bin,
      ['fs', '--scanners', 'vuln,secret,misconfig', '--format', 'json', '--output', outPath, '--cache-dir', cache, '--timeout', '10m', '--no-progress', '--skip-db-update', '--skip-java-db-update', input.sourcePath],
      { timeoutMs: input.timeoutMs ?? 300_000, env: { TRIVY_DISABLE_VEX_NOTICE: 'true' } }
    );
    if (run.startError) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.', run.startError);

    const findings = this.parse(outPath, input.sourcePath);
    if (run.timedOut) return failed(this.name, this.version, started, findings, 'Timed out.', 124, outPath);
    // The offline DB may be empty on a first run; treat "no vulns, clean exit" as success either way.
    if (run.exitCode !== 0 && findings.length === 0 && !fs.existsSync(outPath)) {
      const stderr = lastLines(run.stderr);
      if (/DB|database|download/i.test(stderr)) return skipped(this.name, this.version, started, 'Trivy vulnerability database is not available offline; dependency CVE check skipped.');
      return failed(this.name, this.version, started, findings, stderr || `Exited with code ${run.exitCode}`, run.exitCode ?? 1, outPath);
    }
    return ok(this.name, this.version, started, findings, outPath);
  }

  private parse(outPath: string, root: string): RawToolFinding[] {
    let doc: any;
    try { doc = JSON.parse(fs.readFileSync(outPath, 'utf8')); } catch { return []; }
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();
    for (const res of doc?.Results || []) {
      // Trivy reports targets relative to the scanned folder already ("Dockerfile"); only absolute paths
      // need trimming. Resolving a relative one against the server's cwd produced "../../../Dockerfile".
      const rawTarget = String(res.Target || '');
      const target = (path.isAbsolute(rawTarget) ? path.relative(root, rawTarget) : rawTarget).replace(/\\/g, '/') || rawTarget;
      for (const v of res.Vulnerabilities || []) {
        const key = `${v.VulnerabilityID}:${v.PkgName}:${v.InstalledVersion}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          title: `${v.PkgName} ${v.InstalledVersion}: ${v.VulnerabilityID}`,
          severity: this.mapSeverity(v.Severity),
          confidence: 'CONFIRMED',
          verificationStatus: 'VERIFIED',
          category: 'VULNERABLE_DEPENDENCY',
          sourceRuleId: `trivy:${v.VulnerabilityID}`,
          filePath: target,
          evidenceSummary: `${v.Title || v.VulnerabilityID} in ${v.PkgName} ${v.InstalledVersion}.${v.FixedVersion ? ` Fixed in ${v.FixedVersion}.` : ' No fixed version published yet.'}`,
          rawSnippet: `${v.PkgName}@${v.InstalledVersion} (${target})`,
          remediation: v.FixedVersion ? `Update ${v.PkgName} to ${v.FixedVersion} or later.` : `Track ${v.VulnerabilityID}; no fix is published yet. Consider a workaround or alternative package.`,
          cwe: Array.isArray(v.CweIDs) ? v.CweIDs[0] : undefined,
          cve: /^CVE-/i.test(v.VulnerabilityID) ? v.VulnerabilityID : undefined,
        });
      }
      for (const m of res.Misconfigurations || []) {
        if (m.Status && m.Status !== 'FAIL') continue;
        const key = `${m.ID}:${target}:${m.CauseMetadata?.StartLine || 0}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          title: `${m.Title || m.ID}`,
          severity: this.mapSeverity(m.Severity),
          confidence: 'POTENTIAL',
          verificationStatus: 'NEEDS_REVIEW',
          category: 'MISCONFIGURATION',
          sourceRuleId: `trivy:${m.ID}`,
          filePath: target,
          lineStart: m.CauseMetadata?.StartLine,
          evidenceSummary: `${m.Description || m.Title || m.ID}`,
          remediation: m.Resolution || 'Follow the referenced benchmark to correct this setting.',
          cwe: undefined,
        });
      }
    }
    return findings;
  }

  private mapSeverity(s?: string): SeverityLevel {
    switch (String(s || '').toUpperCase()) {
      case 'CRITICAL': return 'CRITICAL';
      case 'HIGH': return 'HIGH';
      case 'MEDIUM': return 'MEDIUM';
      case 'LOW': return 'LOW';
      default: return 'LOW';
    }
  }
}
