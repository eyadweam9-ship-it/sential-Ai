import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { ToolLocator } from '../scanner/tool-locator';
import { runProcess, lastLines } from '../scanner/process-runner';
import { resultsDir, notInstalled, skipped, ok, failed, hasSource } from '../scanner/adapter-helpers';

const IAC = /(?:dockerfile|docker-compose|\.tf|\.ya?ml|\.json)$/i;

/**
 * Runs the real Checkov engine over uploaded infrastructure files (Dockerfile, Compose, Kubernetes,
 * Terraform). Findings are Checkov's failed checks; we only translate the JSON.
 */
export class CheckovAdapter implements SecurityToolAdapter {
  readonly name = 'CHECKOV';
  readonly version = 'v3.4.14';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['FILE_ZIP', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return ToolLocator.checkov() !== null;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const bin = ToolLocator.checkov();
    if (!bin) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.');
    if (!hasSource(input.sourcePath)) return skipped(this.name, this.version, started, 'No source code was provided for infrastructure scanning.');
    if (!this.hasIac(input.sourcePath)) return skipped(this.name, this.version, started, 'No Dockerfile, Compose, Kubernetes or Terraform files were found.');

    const dir = resultsDir('checkov');
    // Run from inside the source tree and read JSON from stdout. This keeps every path Checkov
    // computes on the same drive as the files it scans (Windows throws on a C:\ vs D:\ relpath) and
    // avoids an output directory that could sit on a different volume from an uploaded project.
    const run = await runProcess(
      bin,
      ['-m', 'checkov.main', '--directory', '.', '--output', 'json', '--compact', '--quiet', '--skip-download'],
      { timeoutMs: input.timeoutMs ?? 180_000, cwd: input.sourcePath, env: { HOME: dir, PYTHONUTF8: '1' } }
    );
    if (run.startError) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.', run.startError);
    if (run.timedOut) return failed(this.name, this.version, started, [], 'Timed out.', 124);

    // Checkov exits 1 when a check fails — a normal result. A failed run prints no JSON to stdout.
    const jsonStart = run.stdout.indexOf('{');
    const jsonArr = run.stdout.indexOf('[');
    const at = jsonStart < 0 ? jsonArr : (jsonArr < 0 ? jsonStart : Math.min(jsonStart, jsonArr));
    if (at < 0) {
      return failed(this.name, this.version, started, [], lastLines(run.stderr) || lastLines(run.stdout) || `Exited with code ${run.exitCode} without producing a report.`, run.exitCode ?? 1);
    }
    return ok(this.name, this.version, started, this.parse(run.stdout.slice(at)), undefined);
  }

  private hasIac(root: string, depth = 4): boolean {
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(root, { withFileTypes: true }); } catch { return false; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name.startsWith('.git')) continue;
      const full = path.join(root, e.name);
      if (e.isFile() && (IAC.test(e.name) || /^dockerfile/i.test(e.name))) return true;
      if (e.isDirectory() && depth > 0 && this.hasIac(full, depth - 1)) return true;
    }
    return false;
  }

  private parse(jsonText: string): RawToolFinding[] {
    let doc: any;
    try { doc = JSON.parse(jsonText); } catch { return []; }
    const blocks = Array.isArray(doc) ? doc : [doc];
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();
    for (const block of blocks) {
      for (const c of block?.results?.failed_checks || []) {
        const file = (c.file_path || '').replace(/^[\\/]/, '');
        const key = `${c.check_id}:${file}:${c.file_line_range?.[0] || 0}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({
          title: c.check_name || c.check_id,
          severity: this.mapSeverity(c.severity),
          confidence: 'POTENTIAL',
          verificationStatus: 'NEEDS_REVIEW',
          category: 'MISCONFIGURATION',
          sourceRuleId: `checkov:${c.check_id}`,
          filePath: file,
          lineStart: c.file_line_range?.[0],
          lineEnd: c.file_line_range?.[1],
          evidenceSummary: `${c.check_name}${c.resource ? ` (resource: ${c.resource})` : ''}.`,
          rawSnippet: (c.code_block || []).map((l: any[]) => l[1]).join('').slice(0, 1200) || undefined,
          remediation: c.guideline ? `See: ${c.guideline}` : 'Correct this infrastructure setting per the referenced policy.',
          cwe: undefined,
        });
      }
    }
    return findings;
  }

  private mapSeverity(s?: string): SeverityLevel {
    switch (String(s || '').toUpperCase()) {
      case 'CRITICAL': return 'HIGH';
      case 'HIGH': return 'HIGH';
      case 'MEDIUM': return 'MEDIUM';
      case 'LOW': return 'LOW';
      default: return 'MEDIUM';
    }
  }
}
