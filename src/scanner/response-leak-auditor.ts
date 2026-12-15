import { HttpGateway, GatewayResponse } from './http-gateway';
import { NotFoundBaseline, isBlockPage } from './site-map';
import { RawToolFinding } from '../tools/security-tool.interface';

/**
 * Passive sensitive-data-exposure check. It re-reads endpoints the crawl already found with plain
 * GETs (read-only, safe on production) and looks for secrets a response should never contain:
 * password hashes and large dumps of user records. Nothing is injected and nothing is written; the
 * weakness is judged purely from what the server volunteers.
 *
 * This is generic: it flags whichever endpoint leaks, by the shape of the data returned, not by any
 * known path. A clean API returns nothing here.
 */

export type LeakKind = 'PASSWORD_HASH' | 'USER_DUMP';

export interface LeakHit { kind: LeakKind; sample: string; count: number; }

const BCRYPT = /\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}/g;
// A "password": "<hash>" pair where the value is a 32/40/64-char hex digest (md5/sha1/sha256).
const HEX_PASSWORD = /["']?password["']?\s*[:=]\s*["']([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})["']/gi;
// A record that pairs an email with a password/hash field — the hallmark of an over-broad user dump.
const USER_RECORD = /["']email["']\s*:\s*["'][^"']+@[^"']+["'][^}]{0,400}?["'](?:password|passwordHash|hash|salt)["']\s*:/gi;

/** Decides whether a response body leaks credentials or an over-broad set of user records. */
export function detectSensitiveLeak(body: string, contentType: string): LeakHit | null {
  if (!body) return null;
  // HTML pages are the app shell, not data; this check is about API/data responses.
  if (/html/.test(contentType) && !/json/.test(contentType)) return null;
  const text = body.slice(0, 500_000);

  const bcrypt = text.match(BCRYPT) || [];
  const hex = text.match(HEX_PASSWORD) || [];
  const hashes = bcrypt.length + hex.length;
  if (hashes > 0) {
    const sample = (bcrypt[0] || (hex[0] || '').slice(0, 40)).slice(0, 12) + '…';
    return { kind: 'PASSWORD_HASH', sample, count: hashes };
  }

  const records = text.match(USER_RECORD) || [];
  if (records.length >= 3) {
    return { kind: 'USER_DUMP', sample: `${records.length} user records with credential fields`, count: records.length };
  }
  return null;
}

export interface ResponseLeakOptions {
  isCancelled?: () => boolean;
  maxTargets?: number;
}

export interface ResponseLeakResult { findings: RawToolFinding[]; checked: number; }

/** Endpoints most likely to return data rather than markup are probed first. */
function looksLikeData(url: string): boolean {
  return /\/(api|rest|v\d|graphql|users?|accounts?|customers?|members?|orders?|profile)\b/i.test(url) ||
    /\.(json|xml)(\?|$)/i.test(url);
}

export async function auditResponseLeaks(
  gw: HttpGateway,
  discoveredUrls: string[],
  options: ResponseLeakOptions = {}
): Promise<ResponseLeakResult> {
  const baseline = await NotFoundBaseline.learn(gw);
  const findings: RawToolFinding[] = [];
  const seen = new Set<string>();

  const candidates = discoveredUrls.filter((u) => gw.isSameSite(u) && looksLikeData(u));
  const max = options.maxTargets ?? 60;
  let checked = 0;
  for (const url of candidates.slice(0, max)) {
    if (options.isCancelled?.() || gw.stoppedReason) break;
    let res: GatewayResponse | null;
    try { res = await gw.request(new URL(url).pathname + new URL(url).search, { as: 'user' }); } catch { continue; }
    checked++;
    if (!res || res.status !== 200 || baseline.matches(res) || isBlockPage(res)) continue;
    const hit = detectSensitiveLeak(res.body, res.contentType);
    if (!hit) continue;
    const key = `${hit.kind}:${new URL(url).pathname}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const isHash = hit.kind === 'PASSWORD_HASH';
    findings.push({
      title: isHash ? 'Password hashes exposed in an API response' : 'Excessive user data exposed in an API response',
      severity: 'HIGH',
      confidence: 'CONFIRMED',
      verificationStatus: 'VERIFIED',
      category: 'SENSITIVE_DATA_EXPOSURE',
      sourceRuleId: `sential:response-leak:${hit.kind.toLowerCase()}`,
      targetUrl: url,
      evidenceSummary: isHash
        ? `This endpoint returned ${hit.count} password hash${hit.count > 1 ? 'es' : ''} in its response body. Password hashes must never be sent to clients; anyone who can call this endpoint can take them offline and crack them.`
        : `This endpoint returned ${hit.sample}. Returning whole user records (email plus credential fields) to a client is excessive data exposure.`,
      rawSnippet: `GET ${url} -> 200\nleaked: ${hit.sample}`,
      remediation: 'Strip password, hash and salt fields from API responses; return only the attributes the client needs, and enforce per-user authorization on record access.',
      cwe: isHash ? 'CWE-200' : 'CWE-213',
    });
  }
  return { findings, checked };
}
