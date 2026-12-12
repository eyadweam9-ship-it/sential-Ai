import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding } from './security-tool.interface';
import { ToolLocator } from '../scanner/tool-locator';
import { runProcess, lastLines } from '../scanner/process-runner';
import { resultsDir, notInstalled, skipped, ok, failed, hasSource, redactSecret } from '../scanner/adapter-helpers';

/**
 * Runs the real Gitleaks binary over uploaded source. Gitleaks finds the secrets; this adapter
 * reads its JSON and keeps only a redacted fingerprint, never the secret value itself.
 */
export class GitleaksAdapter implements SecurityToolAdapter {
  readonly name = 'GITLEAKS';
  readonly version = 'v8.30.1';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['FILE_ZIP', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return ToolLocator.gitleaks() !== null;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const bin = ToolLocator.gitleaks();
    if (!bin) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.');
    if (!hasSource(input.sourcePath)) return skipped(this.name, this.version, started, 'No source code was provided for secret scanning.');

    const dir = resultsDir('gitleaks');
    const outPath = path.join(dir, `scan-${input.scanId}.json`);
    const run = await runProcess(bin, ['dir', input.sourcePath, '--report-format', 'json', '--report-path', outPath, '--no-banner', '--redact', '--exit-code', '0'], { timeoutMs: input.timeoutMs ?? 120_000 });
    if (run.startError) return notInstalled(this.name, this.version, started, 'Run scripts/install-tools.ps1 to enable it.', run.startError);

    const findings = this.parse(outPath, input.sourcePath);
    if (run.timedOut) return failed(this.name, this.version, started, findings, 'Timed out.', 124, outPath);
    // Gitleaks returns 0 (no leaks) or, without --exit-code 0, 1 (leaks found). We force 0; anything else is an error.
    if (run.exitCode !== 0 && findings.length === 0) return failed(this.name, this.version, started, findings, lastLines(run.stderr) || `Exited with code ${run.exitCode}`, run.exitCode ?? 1, outPath);
    return ok(this.name, this.version, started, findings, outPath);
  }

  private parse(outPath: string, root: string): RawToolFinding[] {
    let arr: any[];
    try { arr = JSON.parse(fs.readFileSync(outPath, 'utf8')); } catch { return []; }
    if (!Array.isArray(arr)) return [];
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();
    for (const r of arr) {
      const file = path.relative(root, r.File || '').replace(/\\/g, '/') || r.File;
      // A secret inside an example or test fixture is not a live leak; note it low instead of critical.
      const isSample = /(?:^|\/)(?:\.env\.example|example|sample|fixtures?|tests?|__tests__|mocks?|node_modules)(?:\/|$)/i.test(file);
      const key = `${r.RuleID}:${file}:${r.StartLine}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        title: `Hard-coded secret: ${r.Description || r.RuleID}`,
        severity: isSample ? 'LOW' : 'HIGH',
        confidence: isSample ? 'POTENTIAL' : 'CONFIRMED',
        verificationStatus: isSample ? 'NEEDS_REVIEW' : 'VERIFIED',
        category: 'HARDCODED_SECRET',
        sourceRuleId: `gitleaks:${r.RuleID}`,
        filePath: file,
        lineStart: r.StartLine,
        lineEnd: r.EndLine,
        evidenceSummary: `Gitleaks matched rule "${r.RuleID}" in ${file} at line ${r.StartLine}.${isSample ? ' This path looks like an example or test file — confirm it is not a real credential.' : ''}`,
        rawSnippet: redactSecret(r.Match || ''),
        remediation: 'Remove the secret from the code, rotate it at the provider, and load it from an environment variable or a secrets manager instead.',
        cwe: 'CWE-798',
      });
    }
    return findings;
  }
}
