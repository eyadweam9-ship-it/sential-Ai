import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding } from './security-tool.interface';
import { ToolLocator } from '../scanner/tool-locator';
import { runProcess, ProcessResult } from '../scanner/process-runner';
import { runInWsl, wslHasTool, WSL_DISTRO } from '../scanner/wsl';

/** The Linux gem's launcher inside WSL (absolute, so WSL never picks up a Windows copy through /mnt/c). */
const WSL_WPSCAN = '/usr/local/bin/wpscan';

/**
 * WPScan — the real WordPress security scanner (Ruby gem). It only produces results on WordPress
 * targets; on anything else it is skipped honestly. Vulnerability data for plugins/themes/core needs a
 * free WPScan API token (env WPSCAN_API_TOKEN); without one WPScan still fingerprints the site and
 * reports interesting findings, but cannot look up known CVEs. Nothing is faked: if WPScan is not
 * installed, cannot run, or the target is not WordPress, the task is a clear skip.
 */
export class WpscanAdapter implements SecurityToolAdapter {
  readonly name = 'WPSCAN';
  readonly version = '4.x';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return ToolLocator.wpscan() !== null || (await wslHasTool(WSL_WPSCAN));
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const base = { toolName: this.name, toolVersion: this.version, exitCode: 0 };

    const loc = ToolLocator.wpscan();
    const inWsl = await wslHasTool(WSL_WPSCAN);
    if (!loc && !inWsl) {
      return { ...base, success: true, durationMs: 0, findings: [], skippedReason: 'WPScan is not installed (needs Ruby with the wpscan gem, natively or inside WSL: scripts/setup-wsl-tools.sh). CMS checks are also covered by Nuclei templates.' };
    }
    if (!input.targetUrl) {
      return { ...base, success: true, durationMs: 0, findings: [], skippedReason: 'WPScan needs a URL target.' };
    }

    const token = process.env.WPSCAN_API_TOKEN;
    const args = [
      '--url', input.targetUrl,
      '--format', 'json',
      '--no-banner',
      '--random-user-agent',
      '--disable-tls-checks',
      '--request-timeout', '30',
      '--connect-timeout', '15',
      '--max-threads', '5',
    ];
    // Only enumerate (and so look up vulnerabilities) when we have a data token — otherwise it is slow
    // and returns no vuln data anyway.
    if (token) {
      args.push('--api-token', token, '--enumerate', 'vp,vt,cb,dbe');
    }

    // Windows Ruby first; if it is missing or the OS blocks its native extensions (Smart App Control),
    // run the Linux gem inside WSL instead. WSL1 shares the Windows network, so the same URL works.
    let run: ProcessResult | null = null;
    let parsed: any | null = null;
    if (loc) {
      run = await runProcess(loc.ruby, [loc.script, ...args], { timeoutMs: 600_000, env: {} });
      parsed = this.parseJson(run.stdout);
    }
    if (!parsed && inWsl) {
      run = await runInWsl(WSL_WPSCAN, args, {}, { timeoutMs: 600_000 });
      parsed = this.parseJson(run.stdout);
      if (parsed) console.log(`[WPSCAN] Windows Ruby unavailable or blocked; ran inside WSL (${WSL_DISTRO}).`);
    }
    run = run!;
    const durationMs = Date.now() - started;

    if (run.startError) {
      return { ...base, success: true, durationMs, findings: [], skippedReason: `WPScan could not be launched: ${run.startError}` };
    }

    if (!parsed) {
      // WPScan writes a non-JSON error, or the host blocked its native Ruby extensions (Windows
      // Application Control / Smart App Control). Report honestly rather than inventing results.
      const msg = (run.stderr || run.stdout || '').slice(0, 300).replace(/\s+/g, ' ').trim();
      if (/Application Control policy/i.test(msg) || /LoadError/i.test(msg)) {
        return { ...base, success: true, durationMs, findings: [], skippedReason: `WPScan is installed but blocked from running by the host OS security policy (native Ruby extensions blocked). ${msg}` };
      }
      return { ...base, success: run.timedOut ? false : true, durationMs, findings: [], skippedReason: run.timedOut ? 'WPScan timed out.' : `WPScan produced no parsable JSON. ${msg}` };
    }

    if (parsed.scan_aborted) {
      return { ...base, success: true, durationMs, findings: [], skippedReason: `WPScan aborted: ${String(parsed.scan_aborted)}` };
    }

    // A site with no WordPress version and no WP-specific findings is simply not WordPress.
    const findings = this.mapFindings(parsed, input.targetUrl);
    if (findings.length === 0 && !parsed.version) {
      return { ...base, success: true, durationMs, findings: [], skippedReason: 'Target does not appear to run WordPress — no WordPress fingerprint found.' };
    }

    return { ...base, success: true, durationMs, findings };
  }

  private parseJson(stdout: string): any | null {
    if (!stdout) return null;
    // WPScan prints a single JSON document; be tolerant of leading progress noise.
    const start = stdout.indexOf('{');
    const end = stdout.lastIndexOf('}');
    if (start === -1 || end <= start) return null;
    try { return JSON.parse(stdout.slice(start, end + 1)); } catch { return null; }
  }

  private mapFindings(data: any, targetUrl: string): RawToolFinding[] {
    const findings: RawToolFinding[] = [];

    const refUrls = (v: any): string | undefined => {
      const r = v?.references || {};
      const cve = (r.cve || []).map((c: string) => `CVE-${c}`);
      const urls = (r.url || []).concat(r.wpvulndb || []);
      const all = [...cve, ...urls];
      return all.length ? all.slice(0, 4).join(' ') : undefined;
    };

    const pushVuln = (v: any, scope: string, extra = '') => {
      const cve = (v?.references?.cve || [])[0];
      findings.push({
        title: `WordPress: ${v.title}`,
        severity: 'HIGH',
        confidence: 'POTENTIAL',
        verificationStatus: 'NEEDS_REVIEW',
        category: 'VULNERABLE_COMPONENT',
        sourceRuleId: `wpscan.${scope}`,
        targetUrl,
        evidenceSummary: `${scope} vulnerability reported by WPScan${extra}. ${v.fixed_in ? `Fixed in ${v.fixed_in}. ` : ''}${refUrls(v) ? `Refs: ${refUrls(v)}` : ''}`.trim(),
        remediation: v.fixed_in ? `Update to version ${v.fixed_in} or later.` : 'Update the affected WordPress component to the latest version.',
        cve: cve ? `CVE-${cve}` : undefined,
      });
    };

    // Core version vulnerabilities
    if (data.version?.vulnerabilities?.length) {
      for (const v of data.version.vulnerabilities) pushVuln(v, 'core', ` (WordPress ${data.version.number || ''})`);
    }

    // Plugin vulnerabilities
    for (const slug of Object.keys(data.plugins || {})) {
      const p = data.plugins[slug];
      for (const v of (p.vulnerabilities || [])) pushVuln(v, 'plugin', ` (plugin "${slug}" ${p.version?.number || ''})`);
    }

    // Theme vulnerabilities
    for (const slug of Object.keys(data.themes || {})) {
      const t = data.themes[slug];
      for (const v of (t.vulnerabilities || [])) pushVuln(v, 'theme', ` (theme "${slug}" ${t.version?.number || ''})`);
    }
    if (data.main_theme?.vulnerabilities?.length) {
      for (const v of data.main_theme.vulnerabilities) pushVuln(v, 'theme', ` (active theme "${data.main_theme.slug || ''}")`);
    }

    // Interesting findings (config backups, db exports, readme, debug log) — lower severity signals.
    for (const f of (data.interesting_findings || [])) {
      const t = (f.to_s || f.type || '').toString();
      const sevHigh = /backup|db_export|debug_log|full_path_disclosure/i.test(f.type || '');
      findings.push({
        title: `WordPress exposure: ${f.type || 'interesting finding'}`,
        severity: sevHigh ? 'MEDIUM' : 'LOW',
        confidence: 'POTENTIAL',
        verificationStatus: 'NEEDS_REVIEW',
        category: 'INFO_LEAK',
        sourceRuleId: `wpscan.interesting.${(f.type || 'generic')}`,
        targetUrl: (f.url || targetUrl),
        evidenceSummary: `WPScan noted: ${t || f.type}. ${(f.interesting_entries || []).slice(0, 3).join(', ')}`.trim(),
        remediation: 'Review this exposed resource and remove or restrict access if it should not be public.',
      });
    }

    return findings;
  }
}
