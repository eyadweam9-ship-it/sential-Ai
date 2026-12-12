import { HttpGateway, GatewayResponse } from './http-gateway';
import { NotFoundBaseline, isBlockPage, normalizeBody, similarity, routeShape } from './site-map';
import { ScopeRule } from '../services/scope.service';
import { RawToolFinding } from '../tools/security-tool.interface';

export interface IdorOptions {
  environment: 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT';
  scope?: ScopeRule;
  rateLimitRps?: number;
  credentials?: { cookie?: string; authorization?: string };
  secondCredentials?: { cookie?: string; authorization?: string };
  isCancelled?: () => boolean;
  maxTargets?: number;
}

export interface IdorResult {
  findings: RawToolFinding[];
  checked: number;
  skippedReason: string | null;
}

/** A URL worth testing references one object by id: a numeric path segment or an id-like query key. */
export function referencesAnObject(url: string): boolean {
  let u: URL;
  try { u = new URL(url); } catch { return false; }
  if (/\/\d+(?:\/|$)/.test(u.pathname) || /\/[0-9a-f]{8}-[0-9a-f-]{27}/i.test(u.pathname) || /\/[0-9a-f]{24,}(?:\/|$)/i.test(u.pathname)) return true;
  for (const k of u.searchParams.keys()) if (/(?:^|_)(?:id|uid|user|account|order|invoice|doc|file|ref|no|num)$/i.test(k)) return true;
  return false;
}

function isProtected(anon: GatewayResponse | null): boolean {
  if (!anon) return false;
  if (anon.status === 401 || anon.status === 403) return true;
  if (anon.status >= 300 && anon.status < 400) {
    const loc = (anon.headers['location'] || '').toLowerCase();
    return /login|signin|sign-in|auth|account|session/.test(loc);
  }
  // A 200 that is really a login form is still "protected".
  if (anon.status === 200 && /<input[^>]+type=["']?password/i.test(anon.body.slice(0, 20000))) return true;
  return false;
}

/**
 * Horizontal access / IDOR check. For each object-referencing URL the crawl found, it compares what
 * three identities can read: nobody (anonymous), user A, and a second logged-in user B. When a
 * resource is closed to anonymous users yet a *different* logged-in user B can read the exact same
 * content as A, per-object authorization is likely missing. Every request is a GET — nothing is
 * written — so this is safe to run on production. Findings are POTENTIAL: a reviewer confirms whether
 * the resource is genuinely private, because some resources are legitimately shared between users.
 */
export async function auditIdor(baseUrl: string, candidateUrls: string[], options: IdorOptions): Promise<IdorResult> {
  const hasA = Boolean(options.credentials?.cookie || options.credentials?.authorization);
  const hasB = Boolean(options.secondCredentials?.cookie || options.secondCredentials?.authorization);
  if (!hasA || !hasB) {
    return { findings: [], checked: 0, skippedReason: 'Needs two logged-in sessions (sessionCookie + sessionCookieB) to compare what each user can read.' };
  }

  const gw = new HttpGateway({
    baseUrl,
    environment: options.environment,
    scope: options.scope,
    rateLimitRps: options.rateLimitRps,
    credentials: options.credentials,
    secondCredentials: options.secondCredentials,
    isCancelled: options.isCancelled,
  });
  const baseline = await NotFoundBaseline.learn(gw);

  const targets: string[] = [];
  const seenShapes = new Set<string>();
  for (const url of candidateUrls) {
    if (!gw.isSameSite(url) || !referencesAnObject(url)) continue;
    const shape = routeShape(url);
    if (seenShapes.has(shape)) continue;
    seenShapes.add(shape);
    targets.push(url);
    if (targets.length >= (options.maxTargets ?? (options.environment === 'PRODUCTION' ? 30 : 80))) break;
  }

  const findings: RawToolFinding[] = [];
  let checked = 0;
  for (const url of targets) {
    if (options.isCancelled?.() || gw.stoppedReason) break;
    const path = new URL(url).pathname + new URL(url).search;
    const anon = await gw.tryRequest(path, { as: 'anonymous' });
    const a = await gw.tryRequest(path, { as: 'user' });
    if (!a || a.status !== 200 || baseline.matches(a) || isBlockPage(a)) continue;
    if (!isProtected(anon)) continue; // open to everyone: not an access-control issue
    const b = await gw.tryRequest(path, { as: 'second' });
    if (!b || b.status !== 200 || baseline.matches(b) || isBlockPage(b)) continue;
    checked++;

    const aNorm = normalizeBody(a.body);
    const bNorm = normalizeBody(b.body);
    const sameContent = similarity(aNorm, bNorm) > 0.9 && aNorm.length > 0;
    if (!sameContent) continue;

    findings.push({
      title: 'Possible broken object-level authorization (IDOR)',
      severity: 'HIGH',
      confidence: 'POTENTIAL',
      verificationStatus: 'NEEDS_REVIEW',
      category: 'ACCESS_CONTROL',
      sourceRuleId: 'sential:idor-horizontal',
      targetUrl: url,
      evidenceSummary:
        `This resource is closed to anonymous users (anonymous got HTTP ${anon?.status}), but a second, unrelated logged-in user read the exact same content as the first user (body match >90%). That points to missing per-owner authorization. Confirm the resource is meant to be private to its owner.`,
      rawSnippet: `GET ${url}\nanonymous -> ${anon?.status}\nuser A -> ${a.status} (${aNorm.length} chars)\nuser B -> ${b.status} (match ${(similarity(aNorm, bNorm) * 100).toFixed(0)}%)`,
      remediation: 'Enforce authorization on every object access: check that the authenticated user owns or may access the requested object id, not just that they are logged in.',
      cwe: 'CWE-639',
    });
  }

  return { findings, checked, skippedReason: null };
}
