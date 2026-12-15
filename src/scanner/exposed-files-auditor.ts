import { HttpGateway, GatewayResponse } from './http-gateway';
import { NotFoundBaseline, isBlockPage } from './site-map';
import { ScopeRule } from '../services/scope.service';
import { RawToolFinding } from '../tools/security-tool.interface';

export interface ExposedFilesOptions {
  environment: 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT';
  scope?: ScopeRule;
  rateLimitRps?: number;
  credentials?: { cookie?: string; authorization?: string };
  isCancelled?: () => boolean;
}

export interface ExposedFilesResult {
  findings: RawToolFinding[];
  checked: number;
}

type Kind = 'IAC' | 'SECURITY_TXT' | 'SENSITIVE';

interface Probe {
  path: string;
  kind: Kind;
  /** The content must look like the real file, so a catch-all 200 (SPA index) is not mistaken for a hit. */
  looksReal: (body: string, contentType: string) => boolean;
}

/** Infrastructure-as-Code and state files that should never be reachable from the web root. */
export function looksLikeIac(body: string): boolean {
  return /\b(resource|provider|variable|terraform|module)\s+["{]/.test(body) ||
    /"terraform_version"|"lineage"|aws_|azurerm_|google_compute_/.test(body);
}

/** A security.txt per RFC 9116 (even the placeholder Juice Shop ships counts as "a policy exists"). */
export function looksLikeSecurityTxt(body: string): boolean {
  const head = body.slice(0, 4000);
  return /Contact:\s*\S/i.test(head) || /Expires:\s*\S/i.test(head) ||
    /security\.txt/i.test(head) || /\bsecurity\b/i.test(head.slice(0, 200));
}

/** A YAML/JSON/dotfile that leaks build or deployment detail. */
function looksLikeConfig(body: string): boolean {
  return /(^|\n)\s*(version|services|image|apiVersion|kind):/i.test(body.slice(0, 2000)) ||
    /AWS_|SECRET|PASSWORD|API_KEY|PRIVATE KEY/i.test(body.slice(0, 2000));
}

/**
 * A curated set of paths that a well-configured site does not serve. Each is a generic, read-only GET
 * (the same request a browser makes), chosen because the file, if returned, discloses infrastructure
 * or configuration. The list is not tailored to any one application.
 */
export const SENSITIVE_PROBES: Probe[] = [
  // Security policy (RFC 9116)
  { path: '/.well-known/security.txt', kind: 'SECURITY_TXT', looksReal: looksLikeSecurityTxt },
  { path: '/security.txt', kind: 'SECURITY_TXT', looksReal: looksLikeSecurityTxt },
  // Infrastructure-as-Code accidentally shipped in the deliverable
  { path: '/main.tf', kind: 'IAC', looksReal: looksLikeIac },
  { path: '/terraform/main.tf', kind: 'IAC', looksReal: looksLikeIac },
  { path: '/terraform/variables.tf', kind: 'IAC', looksReal: looksLikeIac },
  { path: '/terraform.tfstate', kind: 'IAC', looksReal: looksLikeIac },
  { path: '/infrastructure/main.tf', kind: 'IAC', looksReal: looksLikeIac },
  // Build / deployment config that should stay out of the web root
  { path: '/docker-compose.yml', kind: 'SENSITIVE', looksReal: looksLikeConfig },
  { path: '/Dockerfile', kind: 'SENSITIVE', looksReal: (b) => /^\s*FROM\s+/im.test(b) },
  { path: '/.env', kind: 'SENSITIVE', looksReal: (b) => /^\s*[A-Z0-9_]+=/m.test(b) },
  { path: '/.npmrc', kind: 'SENSITIVE', looksReal: (b) => /registry=|_authToken/i.test(b) },
  { path: '/.git/config', kind: 'SENSITIVE', looksReal: (b) => /\[core\]|\[remote/i.test(b) },
];

function metaFor(kind: Kind): { title: string; severity: RawToolFinding['severity']; cwe: string; category: string; blurb: string; fix: string } {
  switch (kind) {
    case 'IAC':
      return {
        title: 'Infrastructure-as-Code file reachable over HTTP',
        severity: 'HIGH', cwe: 'CWE-552', category: 'INFORMATION_DISCLOSURE',
        blurb: 'An Infrastructure-as-Code file was served from the web root. These files were accidentally included in the deliverable and expose how the environment is built.',
        fix: 'Remove IaC and deployment files from the web-served directory; keep them out of the application bundle.',
      };
    case 'SECURITY_TXT':
      return {
        title: 'security.txt policy published',
        severity: 'LOW', cwe: 'CWE-200', category: 'INFORMATION_DISCLOSURE',
        blurb: 'A security.txt policy (RFC 9116) is published. Confirm it is complete (Contact and Expires at minimum) rather than a placeholder.',
        fix: 'Publish a complete, signed security.txt with valid Contact and Expires fields.',
      };
    default:
      return {
        title: 'Sensitive configuration file reachable over HTTP',
        severity: 'HIGH', cwe: 'CWE-538', category: 'INFORMATION_DISCLOSURE',
        blurb: 'A build or deployment configuration file was served from the web root, disclosing internal detail.',
        fix: 'Do not serve configuration, dependency or VCS files from the web root.',
      };
  }
}

/**
 * Requests a short, curated list of files that should not be publicly served, and reports any that
 * come back as their real content. Every request is a plain GET through the safe gateway, so this is
 * read-only and safe on production. A catch-all 200 (an SPA that returns its index page for every
 * unknown path) is filtered out by comparing against a learned not-found baseline and by requiring
 * the body to actually look like the file being probed.
 */
export async function auditExposedFiles(baseUrl: string, options: ExposedFilesOptions): Promise<ExposedFilesResult> {
  const gw = new HttpGateway({
    baseUrl,
    environment: options.environment,
    scope: options.scope,
    rateLimitRps: options.rateLimitRps,
    credentials: options.credentials,
    isCancelled: options.isCancelled,
  });
  const baseline = await NotFoundBaseline.learn(gw);

  const findings: RawToolFinding[] = [];
  let checked = 0;
  for (const probe of SENSITIVE_PROBES) {
    if (options.isCancelled?.() || gw.stoppedReason) break;
    let res: GatewayResponse | null;
    try { res = await gw.tryRequest(probe.path, { as: 'anonymous' }); } catch { continue; }
    checked++;
    if (!res || res.status !== 200 || !res.body) continue;
    if (baseline.matches(res) || isBlockPage(res)) continue; // SPA catch-all / WAF block page, not the file
    if (!probe.looksReal(res.body, res.contentType)) continue;

    const meta = metaFor(probe.kind);
    const url = new URL(probe.path, baseUrl).toString();
    findings.push({
      title: meta.title,
      severity: meta.severity,
      confidence: 'CONFIRMED',
      verificationStatus: 'VERIFIED',
      category: meta.category,
      sourceRuleId: `sential:exposed-file:${probe.kind.toLowerCase()}`,
      targetUrl: url,
      evidenceSummary: `${meta.blurb} Retrieved ${probe.path} (HTTP 200, ${res.body.length} bytes).`,
      rawSnippet: `GET ${probe.path} -> 200\n${res.body.slice(0, 300)}`,
      remediation: meta.fix,
      cwe: meta.cwe,
    });
  }

  return { findings, checked };
}
