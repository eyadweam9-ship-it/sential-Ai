import { RawToolFinding } from '../tools/security-tool.interface';
import { HttpGateway } from '../scanner/http-gateway';
import { requestSignal } from '../scanner/cancellation';

/**
 * SentialAI — Active SQL Injection Auditor
 *
 * Confirms SQL injection with live, non-destructive evidence instead of guessing from source patterns.
 * Two safe detection strategies, both read-only (GET):
 *
 *   1. Error-based: inject a single quote and look for a database engine error in the response that the
 *      baseline (clean) request did not contain. A leaked SQL error proves the input reaches the query.
 *   2. Boolean-based: compare a request whose injected condition is always TRUE (' OR '1'='1) against one
 *      that is always FALSE (' AND '1'='2). If the TRUE page matches the baseline and the FALSE page
 *      differs clearly, the parameter changes the query's result set — the hallmark of injection.
 *
 * No data is written, dropped or time-delayed (no stacked queries, no sleep). A finding is only emitted
 * when the evidence is reproducible, and it carries the exact request and the response marker, so the
 * report shows real proof, not a "maybe".
 */

const SQL_ERROR_SIGNATURES: Array<{ re: RegExp; engine: string }> = [
  { re: /you have an error in your sql syntax/i, engine: 'MySQL' },
  { re: /warning:\s*mysqli?_/i, engine: 'MySQL' },
  { re: /unclosed quotation mark after the character string/i, engine: 'SQL Server' },
  { re: /quoted string not properly terminated/i, engine: 'Oracle' },
  { re: /pg_query\(\)|unterminated quoted string|syntax error at or near/i, engine: 'PostgreSQL' },
  { re: /sqlite3?::|sqlite_error|no such column/i, engine: 'SQLite' },
  { re: /odbc_|sql(?:state)?\s*error|ora-\d{5}/i, engine: 'Generic SQL' },
];

export function detectSqlError(text: string): string | null {
  for (const sig of SQL_ERROR_SIGNATURES) {
    if (sig.re.test(text)) return sig.engine;
  }
  return null;
}

/** Rough similarity of two response bodies by length ratio — enough to tell "same page" from "different page". */
function similarity(a: string, b: string): number {
  if (a === b) return 1;
  const longer = Math.max(a.length, b.length);
  if (longer === 0) return 1;
  return 1 - Math.abs(a.length - b.length) / longer;
}

export class SqliAuditorService {
  private static readonly COMMON_PARAMS = ['id', 'user', 'userid', 'user_id', 'pid', 'item', 'cat', 'category', 'q', 'search', 'page', 'name'];

  public static async auditEndpoint(
    targetUrl: string,
    discoveredUrls: string[] = [],
    sessionCookie?: string,
    authHeader?: string,
    isProd = false,
    gateway?: HttpGateway
  ): Promise<RawToolFinding[]> {
    const findings: RawToolFinding[] = [];
    const tested = new Set<string>();

    const headers: Record<string, string> = {
      'User-Agent': 'Sential-Security-Scanner/2.0 (SQLi-Auditor; Safe-Read-Only)',
    };
    if (sessionCookie) headers['Cookie'] = sessionCookie;
    if (authHeader) headers['Authorization'] = authHeader;

    // Build the list of (url, param) pairs to probe from real discovered parameters, then common names.
    const candidates: Array<{ url: string; param: string }> = [];
    for (const u of [targetUrl, ...discoveredUrls]) {
      try {
        const parsed = new URL(u);
        for (const [key] of parsed.searchParams.entries()) {
          candidates.push({ url: parsed.origin + parsed.pathname, param: key });
        }
      } catch {}
    }
    if (candidates.length === 0) {
      for (const p of this.COMMON_PARAMS) candidates.push({ url: targetUrl, param: p });
    }

    const maxTargets = isProd ? 8 : 20;

    // When a gateway is supplied, every probe goes through it, so scope, rate limits, the
    // production read-only rule and metadata/private-IP blocking all apply. Otherwise fall back to fetch.
    const get = async (u: string): Promise<{ status: number; body: string } | null> => {
      if (gateway) {
        const res = await gateway.tryRequest(u, { method: 'GET', headers });
        return res ? { status: res.status, body: res.body } : null;
      }
      try {
        const res = await fetch(u, { method: 'GET', headers, signal: requestSignal(6000), redirect: 'manual' });
        return { status: res.status, body: await res.text() };
      } catch {
        return null;
      }
    };

    for (const item of candidates.slice(0, maxTargets)) {
      const key = `${item.url}?${item.param}`;
      if (tested.has(key)) continue;
      tested.add(key);

      // Baseline value: keep an existing one if present, else a neutral "1".
      let baseVal = '1';
      try {
        const existing = new URL(item.url + (item.url.includes('?') ? '' : ''));
        const fromUrl = new URL(targetUrl).searchParams.get(item.param);
        if (fromUrl) baseVal = fromUrl;
        void existing;
      } catch {}

      const mk = (val: string) => {
        const u = new URL(item.url);
        u.searchParams.set(item.param, val);
        return u.toString();
      };

      const baselineUrl = mk(baseVal);
      const baseline = await get(baselineUrl);
      if (!baseline) continue;
      // A parameter that errors on a clean value is noise, not a signal — skip it.
      const baselineEngine = detectSqlError(baseline.body);

      // --- Strategy 1: error-based (single quote) ---
      const quoteUrl = mk(baseVal + "'");
      const quoted = await get(quoteUrl);
      if (quoted && !baselineEngine) {
        const engine = detectSqlError(quoted.body);
        if (engine) {
          const idx = quoted.body.search(SQL_ERROR_SIGNATURES.find(s => s.re.test(quoted.body))!.re);
          const snippet = quoted.body.substring(Math.max(0, idx - 20), Math.min(quoted.body.length, idx + 120)).trim();
          findings.push({
            title: `SQL Injection (error-based) in parameter '${item.param}'`,
            severity: 'CRITICAL',
            confidence: 'CONFIRMED',
            verificationStatus: 'VERIFIED',
            category: 'SQL_INJECTION',
            sourceRuleId: 'sqli.error-based',
            targetUrl: quoteUrl,
            evidenceSummary: `Injecting a single quote into '${item.param}' produced a ${engine} database error that the clean request did not return, proving the input reaches the SQL query.`,
            rawSnippet: `Baseline: GET ${baselineUrl}  ->  HTTP ${baseline.status} (no SQL error)\nInjected: GET ${quoteUrl}  ->  HTTP ${quoted.status}\nLeaked DB error: "${snippet}"`,
            remediation: 'Use parameterized queries / prepared statements (bound parameters), never string concatenation. Apply an allowlist for identifiers and least-privilege DB accounts.',
            cwe: 'CWE-89',
          });
          continue; // confirmed on this param; move on
        }
      }

      // --- Strategy 2: boolean-based (only off production; it needs several comparison requests) ---
      if (!isProd && !baselineEngine) {
        const trueUrl = mk(`${baseVal}' OR '1'='1`);
        const falseUrl = mk(`${baseVal}' AND '1'='2`);
        const t = await get(trueUrl);
        const f = await get(falseUrl);
        if (t && f && t.status < 500 && f.status < 500) {
          const trueVsBase = similarity(t.body, baseline.body);
          const falseVsBase = similarity(f.body, baseline.body);

          // Second, independent pair to cut false positives from naturally dynamic pages: a numeric
          // tautology that does not rely on quoting. Confirm only when BOTH pairs behave the same way.
          const t2 = await get(mk(`${baseVal} OR 1=1`));
          const f2 = await get(mk(`${baseVal} AND 1=2`));
          const pair2Agrees = !!(t2 && f2 &&
            similarity(t2.body, baseline.body) > 0.9 &&
            similarity(f2.body, baseline.body) < 0.9 &&
            Math.abs(t2.body.length - f2.body.length) > 40);

          // TRUE condition looks like the normal page, FALSE condition clearly differs, and the
          // independent numeric pair agrees — so this is not just page-to-page noise.
          if (trueVsBase > 0.95 && falseVsBase < 0.85 && Math.abs(t.body.length - f.body.length) > 40 && pair2Agrees) {
            findings.push({
              title: `SQL Injection (boolean-based blind) in parameter '${item.param}'`,
              severity: 'CRITICAL',
              confidence: 'CONFIRMED',
              verificationStatus: 'VERIFIED',
              category: 'SQL_INJECTION',
              sourceRuleId: 'sqli.boolean-blind',
              targetUrl: trueUrl,
              evidenceSummary: `A TRUE injected condition returned the normal page while a FALSE one returned a different page, proving '${item.param}' alters the SQL result set (boolean-based blind SQLi).`,
              rawSnippet: `TRUE  : GET ${trueUrl}  -> HTTP ${t.status}, ${t.body.length} bytes (matches baseline)\nFALSE : GET ${falseUrl}  -> HTTP ${f.status}, ${f.body.length} bytes (differs)\nBaseline: ${baseline.body.length} bytes`,
              remediation: 'Use parameterized queries / prepared statements. Do not build SQL by concatenating request input, even inside WHERE clauses.',
              cwe: 'CWE-89',
            });
          }
        }
      }
    }

    return findings;
  }
}
