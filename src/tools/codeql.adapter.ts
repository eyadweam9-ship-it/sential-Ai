import fs from 'fs';
import path from 'path';
import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding, SeverityLevel } from './security-tool.interface';
import { runProcess, lastLines, ProcessOptions, ProcessResult } from '../scanner/process-runner';
import { runInWsl, wslHasTool, toWslPath, WSL_DISTRO } from '../scanner/wsl';
import { resultsDir, notInstalled, skipped, ok, failed, hasSource } from '../scanner/adapter-helpers';
import { ignoringCancellation } from '../scanner/cancellation';

/** CodeQL languages that analyse straight from source (--build-mode=none), keyed by file extension. */
const LANGUAGE_BY_EXT: Record<string, string> = {
  '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript',
  '.ts': 'javascript', '.tsx': 'javascript', '.vue': 'javascript',
  '.py': 'python',
  '.rb': 'ruby',
  '.java': 'java',
  '.cs': 'csharp',
};
const SKIP_DIRS = new Set(['node_modules', 'vendor', 'dist', 'build', '.venv', 'venv', '__pycache__']);

/**
 * Runs GitHub's CodeQL engine: builds a CodeQL database from the uploaded source, then runs the
 * security-extended query suite (dataflow/taint queries) and reads the SARIF it writes.
 *
 * On Windows it runs the Linux CodeQL bundle inside WSL (see scripts/setup-wsl-tools.sh); elsewhere it
 * uses `codeql` from PATH. Compiled languages that need a build (C/C++, Go, Swift) are not analysed.
 * Licence: CodeQL is free for open-source code and academic research; other use needs GitHub's licence.
 */
export class CodeqlAdapter implements SecurityToolAdapter {
  readonly name = 'CODEQL';
  readonly version = 'v2.27.6';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['FILE_ZIP', 'HYBRID'];

  private get useWsl(): boolean {
    return process.platform === 'win32';
  }

  async isAvailable(): Promise<boolean> {
    if (this.useWsl) return wslHasTool('codeql');
    const r = await runProcess('codeql', ['--version'], { timeoutMs: 60_000 });
    return !r.startError && r.exitCode === 0;
  }

  /** Runs codeql in WSL (Windows) or natively. Paths must already be in the right form for that side. */
  private codeql(args: string[], options: ProcessOptions): Promise<ProcessResult> {
    // codeql-python/bin holds a python3 that forces multiprocessing's "fork" start method, which the
    // Python extractor needs under WSL1 (see scripts/setup-wsl-tools.sh).
    if (this.useWsl) {
      return runInWsl('codeql', args, {
        HOME: '/tmp/sential-codeql',
        PATH: '/opt/sential/codeql-python/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      }, options);
    }
    return runProcess('codeql', args, options);
  }

  private hostPath(p: string): string {
    return this.useWsl ? toWslPath(p) : p;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    if (!hasSource(input.sourcePath)) return skipped(this.name, this.version, started, 'No source code was provided for static analysis.');
    if (!(await this.isAvailable())) {
      return notInstalled(this.name, this.version, started, 'Install WSL + Ubuntu and run scripts/setup-wsl-tools.sh (Windows), or put codeql on PATH.');
    }

    const languages = this.detectLanguages(input.sourcePath);
    if (languages.length === 0) {
      return skipped(this.name, this.version, started, 'No JavaScript/TypeScript, Python, Ruby, Java or C# source files were found.');
    }

    const dir = resultsDir('codeql');
    const timeoutMs = input.timeoutMs ?? 1_800_000;
    // The database lives inside the Linux filesystem: building it on /mnt/<drive> is far slower under WSL.
    const dbRoot = this.useWsl ? `/tmp/sential-codeql/scan-${input.scanId}` : path.join(dir, `db-${input.scanId}`);
    const findings: RawToolFinding[] = [];
    const errors: string[] = [];
    const sarifPaths: string[] = [];

    try {
      if (this.useWsl) await runInWsl('mkdir', ['-p', dbRoot], {}, { timeoutMs: 60_000 });
      else fs.mkdirSync(dbRoot, { recursive: true });
      for (const lang of languages) {
        const db = this.useWsl ? `${dbRoot}/${lang}` : path.join(dbRoot, lang);
        const sarif = path.join(dir, `scan-${input.scanId}-${lang}.sarif`);
        try { fs.rmSync(sarif, { force: true }); } catch { /* stale result from an earlier run */ }

        const create = await this.codeql(
          ['database', 'create', db, `--language=${lang}`, '--build-mode=none', `--source-root=${this.hostPath(input.sourcePath)}`, '--overwrite', '--threads=0', '--quiet'],
          { timeoutMs },
        );
        if (create.startError || create.timedOut || create.exitCode !== 0) {
          errors.push(`${lang}: database build ${create.timedOut ? 'timed out' : 'failed'} (${lastLines(create.startError || create.stderr || create.stdout) || `exit ${create.exitCode}`})`);
          continue;
        }

        const analyze = await this.codeql(
          // security-extended: the default code-scanning queries plus GitHub's lower-precision security
          // queries (weak password hashing, incomplete URL checks, ...). Shipped with the CodeQL bundle.
          ['database', 'analyze', db, `codeql/${lang}-queries:codeql-suites/${lang}-security-extended.qls`, '--format=sarif-latest', `--output=${this.hostPath(sarif)}`, '--threads=0', '--quiet'],
          { timeoutMs },
        );
        if (analyze.startError || analyze.timedOut || analyze.exitCode !== 0 || !fs.existsSync(sarif)) {
          errors.push(`${lang}: analysis ${analyze.timedOut ? 'timed out' : 'failed'} (${lastLines(analyze.startError || analyze.stderr || analyze.stdout) || `exit ${analyze.exitCode}`})`);
          continue;
        }
        sarifPaths.push(sarif);
        findings.push(...this.parse(sarif, input.sourcePath));
      }
    } finally {
      // Databases are large and only needed to produce the SARIF.
      if (this.useWsl) await ignoringCancellation(() => runInWsl('rm', ['-rf', dbRoot], {}, { timeoutMs: 120_000 })).catch(() => undefined);
      else try { fs.rmSync(dbRoot, { recursive: true, force: true }); } catch { /* best effort */ }
    }

    if (this.useWsl) console.log(`[CODEQL] Ran inside WSL (${WSL_DISTRO}) for: ${languages.join(', ')}.`);
    if (sarifPaths.length === 0) {
      return failed(this.name, this.version, started, [], errors.join(' | ').slice(0, 900) || 'CodeQL produced no results.', 1);
    }
    // Some languages analysed, others failed: keep the real findings and say what was missed.
    if (errors.length) return failed(this.name, this.version, started, findings, `Partial: ${errors.join(' | ')}`.slice(0, 900), 1, sarifPaths[0]);
    return ok(this.name, this.version, started, findings, sarifPaths[0]);
  }

  private detectLanguages(root: string): string[] {
    const found = new Set<string>();
    const walk = (dir: string, depth: number) => {
      if (depth < 0 || found.size === new Set(Object.values(LANGUAGE_BY_EXT)).size) return;
      let entries: fs.Dirent[];
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of entries) {
        if (e.name.startsWith('.') || SKIP_DIRS.has(e.name)) continue;
        if (e.isDirectory()) walk(path.join(dir, e.name), depth - 1);
        else {
          const lang = LANGUAGE_BY_EXT[path.extname(e.name).toLowerCase()];
          if (lang) found.add(lang);
        }
      }
    };
    walk(root, 8);
    return [...found];
  }

  private parse(sarifPath: string, sourceRoot: string): RawToolFinding[] {
    let doc: any;
    try { doc = JSON.parse(fs.readFileSync(sarifPath, 'utf8')); } catch { return []; }
    const findings: RawToolFinding[] = [];
    const seen = new Set<string>();

    for (const run of doc?.runs || []) {
      const rules = new Map<string, any>();
      for (const r of run?.tool?.driver?.rules || []) rules.set(r.id, r);
      for (const ext of run?.tool?.extensions || []) for (const r of ext?.rules || []) rules.set(r.id, r);

      for (const res of run?.results || []) {
        const ruleId: string = res.ruleId || res.rule?.id || 'codeql';
        const rule = rules.get(ruleId) || {};
        const loc = res.locations?.[0]?.physicalLocation || {};
        const file = decodeURIComponent(String(loc.artifactLocation?.uri || '')).replace(/^file:\/\//, '').replace(/\\/g, '/');
        const lineStart: number | undefined = loc.region?.startLine;
        const lineEnd: number | undefined = loc.region?.endLine ?? lineStart;
        const key = `${ruleId}:${file}:${lineStart}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const message = this.plain(res.message?.text || rule.shortDescription?.text || ruleId);
        const flow = this.flowSummary(res);
        const props = rule.properties || {};
        const cweTag = (props.tags || []).find((t: string) => /cwe-\d+/i.test(t));
        findings.push({
          title: (rule.shortDescription?.text || message).split('\n')[0].slice(0, 160),
          severity: this.mapSeverity(props['security-severity'], res.level || rule.defaultConfiguration?.level),
          // Static dataflow evidence; a live (DAST) check is what confirms it is exploitable.
          confidence: 'POTENTIAL',
          verificationStatus: 'NEEDS_REVIEW',
          category: 'CODE_SECURITY',
          sourceRuleId: `codeql:${ruleId}`,
          filePath: file,
          lineStart,
          lineEnd,
          evidenceSummary: flow ? `${message} ${flow}` : message,
          rawSnippet: this.snippet(sourceRoot, file, lineStart, lineEnd),
          remediation: this.plain(rule.help?.text || rule.fullDescription?.text || '').split('\n').find((l) => l.trim()) || 'Validate or encode the untrusted data before it reaches this sink.',
          cwe: cweTag ? `CWE-${Number(cweTag.match(/cwe-(\d+)/i)[1])}` : undefined,
        });
      }
    }
    return findings;
  }

  /** "[user-provided value](1)" -> "user-provided value" */
  private plain(text: string): string {
    return String(text).replace(/\[([^\]]+)\]\(\d+\)/g, '$1').trim();
  }

  /** Source -> sink summary from the first code flow, when CodeQL reports one. */
  private flowSummary(res: any): string {
    const steps = res.codeFlows?.[0]?.threadFlows?.[0]?.locations || [];
    if (steps.length < 2) return '';
    const at = (s: any) => {
      const p = s?.location?.physicalLocation;
      return `${p?.artifactLocation?.uri || '?'}:${p?.region?.startLine || '?'}`;
    };
    return `Data flows from ${at(steps[0])} to ${at(steps[steps.length - 1])} (${steps.length} steps).`;
  }

  private snippet(root: string, file: string, start?: number, end?: number): string | undefined {
    if (!file || !start) return undefined;
    const full = path.resolve(root, file);
    if (!full.startsWith(path.resolve(root))) return undefined;
    try {
      const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
      return lines.slice(start - 1, Math.min(end || start, start + 15)).join('\n').slice(0, 1500);
    } catch {
      return undefined;
    }
  }

  private mapSeverity(securitySeverity: unknown, level?: string): SeverityLevel {
    // Static findings are capped at HIGH (same as Semgrep): CRITICAL is kept for confirmed issues.
    const score = Number(securitySeverity);
    if (Number.isFinite(score) && score > 0) {
      if (score >= 7) return 'HIGH';
      if (score >= 4) return 'MEDIUM';
      return 'LOW';
    }
    switch (String(level || '').toLowerCase()) {
      case 'error': return 'HIGH';
      case 'warning': return 'MEDIUM';
      case 'note': return 'LOW';
      default: return 'MEDIUM';
    }
  }
}
