import { SecurityToolAdapter, ToolInput, ToolExecutionResult, RawToolFinding } from './security-tool.interface';
import { HttpGateway } from '../scanner/http-gateway';
import { fingerprint } from '../scanner/tech-fingerprint';

/**
 * Native technology fingerprinting — the job WhatWeb does — without needing a Ruby runtime. It makes
 * one safe request through the gateway (read-only, in-scope, rate-limited) and identifies the server,
 * language, framework, CMS and client libraries from the response. The technology list is reported as
 * an informational finding; a version banner that a server leaks is reported as a real LOW issue.
 */
export class WhatwebAdapter implements SecurityToolAdapter {
  readonly name = 'WHATWEB';
  readonly version = 'native-1.0';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return true;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    const base = { toolName: this.name, toolVersion: this.version, exitCode: 0, durationMs: 0 };
    if (!input.targetUrl || !/^https?:\/\//i.test(input.targetUrl)) {
      return { ...base, success: true, durationMs: Date.now() - started, findings: [], skippedReason: 'No live URL to fingerprint (source-only target).' };
    }

    try {
      // Prefer the home page the shared crawl already fetched: making a second request while the heavy
      // DAST tools are hammering the site is what a WAF/tarpit throttles, which failed the task before.
      let res: { headers: Record<string, string>; setCookies: string[]; body: string } | null =
        input.prefetchedHomepage || null;

      if (!res) {
        const gw = new HttpGateway({
          baseUrl: input.targetUrl,
          environment: (input.environment || 'PRODUCTION').toUpperCase() as any,
          scope: input.scope,
          rateLimitRps: input.rateLimitRps,
          // Fingerprinting only needs headers and a little HTML. The default 12s was too short for slow
          // sites, so allow longer and cap the body.
          timeoutMs: 30_000,
          credentials: { cookie: input.sessionCookie, authorization: input.authHeader },
        });
        // One retry: a single slow first byte should not lose the whole fingerprint.
        res = await gw.tryRequest(input.targetUrl, { followRedirects: true, maxBodyBytes: 300 * 1024 });
        if (!res) res = await gw.tryRequest(input.targetUrl, { followRedirects: true, maxBodyBytes: 300 * 1024 });
      }

      if (!res) {
        // A recon tool that could not reach a slow target under load is a skip, not a hard failure.
        return { ...base, success: true, durationMs: Date.now() - started, findings: [], skippedReason: 'No usable home-page response to fingerprint (target did not respond under scan load).' };
      }

      const fp = fingerprint(res.headers, res.setCookies, res.body);
      const findings: RawToolFinding[] = [];

      if (fp.technologies.length > 0) {
        const list = fp.technologies.map((t) => (t.version ? `${t.name} ${t.version}` : t.name)).join(', ');
        findings.push({
          title: 'Technology fingerprint',
          severity: 'INFO',
          confidence: 'INFORMATIONAL',
          verificationStatus: 'VERIFIED',
          category: 'RECON',
          sourceRuleId: 'whatweb:fingerprint',
          targetUrl: input.targetUrl,
          evidenceSummary: `Detected technologies: ${list}.${fp.cms ? ` CMS: ${fp.cms}.` : ''}`,
          rawSnippet: `Server: ${res.headers['server'] || 'n/a'}\nX-Powered-By: ${res.headers['x-powered-by'] || 'n/a'}\nTechnologies: ${list}`,
          remediation: 'Informational — confirms the stack the other auditors should target. No action needed by itself.',
        });
      }

      for (const d of fp.versionDisclosures) {
        findings.push({
          title: `Server discloses software version (${d.header})`,
          severity: 'LOW',
          confidence: 'CONFIRMED',
          verificationStatus: 'VERIFIED',
          category: 'INFORMATION_DISCLOSURE',
          sourceRuleId: 'whatweb:version-disclosure',
          targetUrl: input.targetUrl,
          evidenceSummary: `The "${d.header}" response header reveals an exact software version ("${d.value}"). Attackers use the version to look up known exploits for that build.`,
          rawSnippet: `${d.header}: ${d.value}`,
          remediation: `Suppress version details in the "${d.header}" header (e.g. ServerTokens Prod on Apache, server_tokens off on nginx, remove X-Powered-By).`,
          cwe: 'CWE-200',
        });
      }

      return { ...base, success: true, durationMs: Date.now() - started, findings, resultPath: undefined };
    } catch (err) {
      // Fingerprinting is best-effort recon: if it could not run, skip honestly rather than fail the scan.
      return { ...base, success: true, durationMs: Date.now() - started, findings: [], skippedReason: `Fingerprinting could not run: ${(err as Error).message}` };
    }
  }
}
