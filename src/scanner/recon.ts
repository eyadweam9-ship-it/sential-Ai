import { HttpGateway } from './http-gateway';
import { buildSiteMap, SeedUrl } from './site-map';
import { ScopeRule } from '../services/scope.service';

export interface ReconResult {
  /** Every page/endpoint URL we confirmed exists, deduplicated by shape. */
  urls: string[];
  /** HTML bodies of the pages that returned markup, for the form/XSS auditors. */
  htmlContents: string[];
  /** API calls that are not plain GETs (POST/PUT/...), with the method the page's scripts use. */
  apiRequests: Array<{ url: string; method: string }>;
  /** The home page's response (headers, cookies, body) so tools like the fingerprinter can reuse it
   *  instead of making a second request that a site under scan load may throttle. */
  homepage?: { url: string; headers: Record<string, string>; setCookies: string[]; body: string };
  /** A plain-language account of what was reached and what was left out. */
  coverage: {
    pagesVisited: number;
    inputsFound: number;
    formsFound: number;
    apisFound: number;
    scriptsRead: number;
    reachedPageLimit: boolean;
    requestsSent: number;
    finalRps: number;
    stoppedReason: string | null;
    answersEverythingWith200: boolean;
    sources: Record<string, number>;
  };
  gatewaySummary: ReturnType<HttpGateway['summary']>;
}

export interface ReconOptions {
  environment: 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT';
  scope?: ScopeRule;
  rateLimitRps?: number;
  maxPages?: number;
  maxRequests?: number;
  sessionCookie?: string;
  authHeader?: string;
  /** Extra starting points: paths found in uploaded source, an imported API spec, etc. */
  seeds?: SeedUrl[];
  isCancelled?: () => boolean;
}

/**
 * One shared crawl of the target through the safe gateway. Every auditor works from this map, so the
 * scan reaches real pages (not just the home page) while staying inside scope and rate limits.
 */
export async function reconTarget(baseUrl: string, options: ReconOptions): Promise<ReconResult> {
  const gw = new HttpGateway({
    baseUrl,
    environment: options.environment,
    scope: options.scope,
    rateLimitRps: options.rateLimitRps,
    maxRequests: options.maxRequests,
    credentials: { cookie: options.sessionCookie, authorization: options.authHeader },
    isCancelled: options.isCancelled,
  });

  const map = await buildSiteMap(gw, { maxPages: options.maxPages, seeds: options.seeds });

  const urls = new Set<string>();
  for (const p of map.pages) urls.add(p.url);
  for (const i of map.inputs) urls.add(i.url);
  for (const a of map.apis) urls.add(a.url);

  const htmlContents: string[] = [];
  for (const [url, res] of map.responses) {
    if ((res.contentType.includes('html') || /<form|<html/i.test(res.body.slice(0, 2000))) && res.body) {
      htmlContents.push(res.body);
    }
    urls.add(url);
  }

  // Capture the home page response (prefer the exact base URL, else the first HTML page we saw) so the
  // fingerprinter can reuse it without a second, throttle-prone request.
  let homepage: ReconResult['homepage'];
  const baseResp = map.responses.get(baseUrl) || [...map.responses.values()].find((r) => r.contentType.includes('html') && r.body);
  if (baseResp) {
    homepage = { url: baseResp.url, headers: baseResp.headers, setCookies: baseResp.setCookies, body: baseResp.body };
  }

  return {
    urls: [...urls],
    htmlContents,
    apiRequests: map.apis.filter((a) => a.method !== 'GET').map((a) => ({ url: a.url, method: a.method })),
    homepage,
    coverage: {
      pagesVisited: map.pages.length,
      inputsFound: map.inputs.length,
      formsFound: map.forms.length,
      apisFound: map.apis.length,
      scriptsRead: map.scripts.length,
      reachedPageLimit: map.limits.reachedLimit,
      requestsSent: gw.sent,
      finalRps: gw.currentRps,
      stoppedReason: gw.stoppedReason,
      answersEverythingWith200: map.baseline.answersEverythingWith200,
      sources: map.sources,
    },
    gatewaySummary: gw.summary(),
  };
}
