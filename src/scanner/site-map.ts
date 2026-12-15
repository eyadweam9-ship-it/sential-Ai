import crypto from 'crypto';
import { GatewayResponse, HttpGateway } from './http-gateway';

export interface SitePage {
  url: string;
  status: number;
  contentType: string;
  title: string;
  length: number;
  source: string;
}

export type ParamLocation = 'query' | 'form';

export interface InputPoint {
  /** Full URL for query inputs, the form action for form inputs. */
  url: string;
  method: string;
  location: ParamLocation;
  name: string;
  /** Every field sent together with this one, with harmless sample values. */
  fields: Record<string, string>;
  source: string;
}

export interface SiteForm {
  pageUrl: string;
  action: string;
  method: string;
  fields: Record<string, string>;
  hasPassword: boolean;
  hasFile: boolean;
  hiddenNames: string[];
}

export interface SiteMap {
  pages: SitePage[];
  inputs: InputPoint[];
  forms: SiteForm[];
  apis: Array<{ url: string; method: string; source: string }>;
  scripts: string[];
  responses: Map<string, GatewayResponse>;
  baseline: NotFoundBaseline;
  home: GatewayResponse | null;
  limits: { maxPages: number; pagesLeft: number; reachedLimit: boolean };
  sources: Record<string, number>;
}

const ASSET = /\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|css|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|avi|mov|pdf|zip|rar|7z|gz|tar|exe|dmg|apk|docx?|xlsx?|pptx?)$/i;
const SCRIPT = /\.m?js$/i;

export function decodeEntities(s: string): string {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

/** Removes what changes between two loads of the same page (tokens, dates, numbers, the URL itself). */
export function normalizeBody(body: string, ...reflected: string[]): string {
  let text = body;
  for (const r of reflected) if (r && r.length > 3) text = text.split(r).join('');
  return text
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/[0-9a-f]{16,}/gi, '#')
    .replace(/\d+/g, '#')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Word-overlap similarity from 0 to 1. Cheap, and steady against small dynamic parts. */
export function similarity(a: string, b: string): number {
  if (a === b) return 1;
  const wa = a.split(' ').slice(0, 4000);
  const wb = b.split(' ').slice(0, 4000);
  if (!wa.length || !wb.length) return 0;
  const counts = new Map<string, number>();
  for (const w of wa) counts.set(w, (counts.get(w) || 0) + 1);
  let common = 0;
  for (const w of wb) {
    const c = counts.get(w) || 0;
    if (c > 0) { common++; counts.set(w, c - 1); }
  }
  return (2 * common) / (wa.length + wb.length);
}

const BLOCK_PAGE = /attention required!? \| cloudflare|cf-chl-|just a moment\.\.\.|access denied[\s\S]{0,200}(?:akamai|edgesuite)|request unsuccessful\. incapsula|sucuri website firewall|the requested url was rejected|ddos protection by|aws waf/i;

/** A firewall or bot-protection page says nothing about the application behind it. */
export function isBlockPage(res: GatewayResponse): boolean {
  return [401, 403, 405, 406, 429, 503].includes(res.status) && BLOCK_PAGE.test(res.body.slice(0, 20_000)) ||
    /cf-chl-|just a moment\.\.\./i.test(res.body.slice(0, 5000));
}

/**
 * Remembers how the site answers for addresses that do not exist. Many sites (single-page apps in
 * particular) answer 200 with the home page for anything, which must never count as "found".
 */
export class NotFoundBaseline {
  private samples: Array<{ status: number; text: string; location: string }> = [];

  static async learn(gw: HttpGateway): Promise<NotFoundBaseline> {
    const b = new NotFoundBaseline();
    const token = () => crypto.randomBytes(8).toString('hex');
    for (const path of [`/sx-${token()}`, `/sx-${token()}/${token()}.json`, `/.sx-${token()}`]) {
      const res = await gw.tryRequest(path);
      if (res) b.samples.push({ status: res.status, text: normalizeBody(res.body, path), location: res.headers['location'] || '' });
    }
    return b;
  }

  get answersEverythingWith200(): boolean {
    return this.samples.some((s) => s.status === 200);
  }

  /** True when the response is what this site gives for a page that does not exist. */
  matches(res: GatewayResponse): boolean {
    if (res.status === 404 || res.status === 410) return true;
    const text = normalizeBody(res.body, new URL(res.url).pathname);
    return this.samples.some((s) => {
      if (s.status !== res.status) return false;
      if (s.status >= 300 && s.status < 400) return s.location.split('?')[0] === (res.headers['location'] || '').split('?')[0];
      return similarity(s.text, text) > 0.92;
    });
  }
}

function attr(tag: string, name: string): string | null {
  const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return m ? decodeEntities(m[1] ?? m[2] ?? m[3] ?? '') : null;
}

function sampleValue(name: string, type: string): string {
  const n = name.toLowerCase();
  if (type === 'email' || n.includes('mail')) return 'scanner@example.com';
  if (type === 'number' || /(?:^|_|-)(?:id|page|qty|quantity|count|limit|age|year)$/.test(n)) return '1';
  if (type === 'tel' || n.includes('phone')) return '5550100';
  if (type === 'url') return 'https://example.com/';
  if (type === 'date') return '2025-01-01';
  return 'test';
}

export function parseForms(html: string, pageUrl: string): SiteForm[] {
  const forms: SiteForm[] = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)(?:<\/form>|$)/gi;
  for (let m = formRe.exec(html); m; m = formRe.exec(html)) {
    const head = ` ${m[1]}`;
    let action: string;
    try { action = new URL(attr(head, 'action') || pageUrl, pageUrl).toString(); } catch { continue; }
    const form: SiteForm = {
      pageUrl, action, method: (attr(head, 'method') || 'GET').toUpperCase(), fields: {}, hasPassword: false, hasFile: false, hiddenNames: [],
    };
    const inputRe = /<(input|textarea|select|button)\b([^>]*)>/gi;
    for (let i = inputRe.exec(m[2]); i; i = inputRe.exec(m[2])) {
      const tag = ` ${i[2]}`;
      const name = attr(tag, 'name');
      const type = (attr(tag, 'type') || 'text').toLowerCase();
      if (type === 'password') form.hasPassword = true;
      if (type === 'file') form.hasFile = true;
      if (!name || type === 'file' || type === 'reset' || type === 'image' || (i[1].toLowerCase() === 'button' && !attr(tag, 'value'))) continue;
      if (type === 'hidden') form.hiddenNames.push(name);
      form.fields[name] = attr(tag, 'value') || sampleValue(name, type);
    }
    forms.push(form);
  }
  return forms;
}

/** Links a visitor or a browser would follow from this page. */
export function parseLinks(html: string, pageUrl: string): string[] {
  const links = new Set<string>();
  const base = /<base\b[^>]*\shref\s*=\s*["']([^"']+)["']/i.exec(html)?.[1];
  const from = (() => { try { return new URL(base || pageUrl, pageUrl).toString(); } catch { return pageUrl; } })();
  const re = /\s(?:href|src|action|data-href|data-url|formaction)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))/gi;
  for (let m = re.exec(html); m; m = re.exec(html)) {
    const raw = decodeEntities(m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (!raw || /^(?:#|javascript:|mailto:|tel:|data:|blob:)/i.test(raw)) continue;
    try {
      const u = new URL(raw, from);
      u.hash = '';
      links.add(u.toString());
    } catch { /* not a usable link */ }
  }
  return [...links];
}

/** Finds API and page addresses written inside JavaScript, where single-page apps keep them. */
export function parseScriptPaths(js: string): Array<{ path: string; method: string }> {
  const found = new Map<string, string>();
  const add = (p: string, method = 'GET') => {
    const clean = p.replace(/\$\{[^}]*\}/g, '1').replace(/\/:[A-Za-z_]\w*/g, '/1');
    if (clean.length < 2 || clean.length > 200 || /[\s<>\\^`|(){}*+]/.test(clean) || ASSET.test(clean.split('?')[0]) || SCRIPT.test(clean.split('?')[0])) return;
    if (!found.has(clean) || method !== 'GET') found.set(clean, method);
  };
  const calls = /(?:\bfetch|\baxios|\bhttp|\$http|\bapi|\bclient|\brequest|\$)(?:\.(get|post|put|patch|delete|ajax))?\s*\(\s*(["'`])((?:https?:\/\/|\/)[^"'`\s]{1,200})\2(?:\s*,\s*\{[^{}]{0,200}?method\s*:\s*["'`](\w+)["'`])?/gi;
  for (let m = calls.exec(js); m; m = calls.exec(js)) add(m[3], (m[4] || m[1] || 'GET').toUpperCase().replace('AJAX', 'GET'));
  // Calls whose address starts with a variable: http.post(host + '/rest/login', ...) and
  // http.get(`${host}/rest/search?q=${t}`), the usual shape in Angular/React service classes.
  const prefixed = /\.(get|post|put|patch|delete)\s*\(\s*(?:[\w$.]+\s*\+\s*(["'`])(\/[^"'`\s]{1,200})\2|`(?:\$\{[^}`]{1,80}\})+(\/[^`\s]{1,200})`)/gi;
  for (let m = prefixed.exec(js); m; m = prefixed.exec(js)) add(m[3] || m[4], m[1].toUpperCase());
  const literals = /(["'`])(\/(?:api|rest|v\d|graphql|gql|ajax|services?|admin|users?|auth|account|search|products?|orders?|data|wp-json)(?:[\/?][^"'`\s]{0,160})?)\1/gi;
  for (let m = literals.exec(js); m; m = literals.exec(js)) add(m[2]);
  // Relative links with a query string (./redirect?to=...), e.g. in compiled templates.
  const relative = /(["'`])\.(\/[A-Za-z][\w\-\/]{0,80}\?[\w\-]+=[^"'`\s]{0,160})\1/g;
  for (let m = relative.exec(js); m; m = relative.exec(js)) add(m[2]);
  return [...found].map(([path, method]) => ({ path, method }));
}

export function parseOpenApi(text: string, docUrl: string): Array<{ url: string; method: string; query: Record<string, string> }> {
  let doc: any;
  try { doc = JSON.parse(text); } catch { return []; }
  if (!doc || typeof doc.paths !== 'object' || !(doc.openapi || doc.swagger)) return [];
  let base = new URL(docUrl).origin;
  try {
    if (doc.servers?.[0]?.url) base = new URL(doc.servers[0].url, docUrl).toString();
    else if (doc.basePath) base = new URL(doc.basePath, docUrl).toString();
  } catch { /* keep the origin */ }
  const out: Array<{ url: string; method: string; query: Record<string, string> }> = [];
  for (const [p, ops] of Object.entries<any>(doc.paths)) {
    for (const [method, op] of Object.entries<any>(ops || {})) {
      if (!/^(get|post|put|patch|delete)$/i.test(method)) continue;
      const params = [...(ops.parameters || []), ...(op?.parameters || [])];
      let path = p;
      const query: Record<string, string> = {};
      for (const prm of params) {
        const value = String(prm?.example ?? prm?.schema?.example ?? prm?.schema?.default ?? sampleValue(prm?.name || '', prm?.schema?.type === 'integer' || prm?.type === 'integer' ? 'number' : 'text'));
        if (prm?.in === 'path') path = path.replace(`{${prm.name}}`, encodeURIComponent(value));
        if (prm?.in === 'query' && prm.name) query[prm.name] = value;
      }
      try { out.push({ url: base.replace(/\/$/, '') + path.replace(/\{[^}]+\}/g, '1'), method: method.toUpperCase(), query }); } catch { /* skip */ }
    }
  }
  return out;
}

/** Two addresses with the same shape (/item/1, /item/2) test the same code, so one sample is enough. */
export function routeShape(url: string): string {
  const u = new URL(url);
  const path = u.pathname
    .split('/')
    .map((s) => (/^\d+$/.test(s) ? '{n}' : /^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(s) || /^[0-9a-f]{24,}$/i.test(s) ? '{id}' : s))
    .join('/');
  return `${u.origin}${path}?${[...u.searchParams.keys()].sort().join('&')}`;
}

export interface SeedUrl { url: string; method?: string; source: string }

export interface SiteMapOptions {
  maxPages?: number;
  /** Addresses learned elsewhere: Katana, uploaded source code, an imported API description. */
  seeds?: SeedUrl[];
  onProgress?: (pages: number) => void;
}

const COMMON_STARTS = ['/robots.txt', '/sitemap.xml', '/openapi.json', '/swagger.json', '/v2/api-docs', '/v3/api-docs', '/api-docs/swagger.json', '/api/openapi.json'];

export async function buildSiteMap(gw: HttpGateway, options: SiteMapOptions = {}): Promise<SiteMap> {
  const maxPages = options.maxPages ?? (gw.isProduction ? 80 : 250);
  const map: SiteMap = {
    pages: [], inputs: [], forms: [], apis: [], scripts: [], responses: new Map(),
    baseline: await NotFoundBaseline.learn(gw), home: null,
    limits: { maxPages, pagesLeft: 0, reachedLimit: false }, sources: {},
  };

  const queue: SeedUrl[] = [];
  const seenUrls = new Set<string>();
  const shapes = new Map<string, number>();
  const inputKeys = new Set<string>();
  const apiKeys = new Set<string>();

  const addInput = (point: InputPoint) => {
    const key = `${point.location} ${point.method} ${routeShape(point.url)} ${point.name}`;
    if (inputKeys.has(key)) return;
    inputKeys.add(key);
    map.inputs.push(point);
  };
  const addApi = (url: string, method: string, source: string) => {
    const key = `${method} ${routeShape(url)}`;
    if (apiKeys.has(key)) return;
    apiKeys.add(key);
    map.apis.push({ url, method, source });
  };
  const enqueue = (raw: string, source: string, method = 'GET', first = false) => {
    let u: URL;
    try { u = new URL(raw, gw.origin); } catch { return; }
    u.hash = '';
    if (!gw.isSameSite(u)) return;
    u.protocol = gw.origin.protocol;
    u.hostname = gw.origin.hostname;
    const url = u.toString();
    if (method !== 'GET') { addApi(url, method, source); return; }
    if (seenUrls.has(url) || ASSET.test(u.pathname)) return;
    seenUrls.add(url);
    for (const name of new Set(u.searchParams.keys())) {
      if (!gw.check(u, 'GET')) addInput({ url, method: 'GET', location: 'query', name, fields: Object.fromEntries(u.searchParams), source });
    }
    const shape = routeShape(url);
    const n = shapes.get(shape) || 0;
    if (n >= 3) return;
    shapes.set(shape, n + 1);
    map.sources[source] = (map.sources[source] || 0) + 1;
    if (first) queue.unshift({ url, source }); else queue.push({ url, source });
  };

  enqueue(gw.origin.toString(), 'start');
  for (const p of COMMON_STARTS) enqueue(p, 'well-known files');
  for (const s of options.seeds || []) enqueue(s.url, s.source, s.method || 'GET');

  let scriptBudget = gw.isProduction ? 25 : 60;

  while (queue.length && map.pages.length < maxPages && !gw.stoppedReason) {
    const next = queue.shift()!;
    const path = new URL(next.url).pathname;
    const isScript = SCRIPT.test(path);
    if (isScript && scriptBudget-- <= 0) continue;

    const res = await gw.tryRequest(next.url, { followRedirects: true });
    if (!res) continue;
    const isHome = next.source === 'start';
    if (isHome) map.home = res;
    if (!isHome && (map.baseline.matches(res) || isBlockPage(res))) continue;
    if (map.responses.has(res.url)) continue;
    map.responses.set(res.url, res);

    if (/(?:sitemap[^/]*\.xml|\.xml)$/i.test(path) && /<(?:urlset|sitemapindex)/i.test(res.body)) {
      for (const m of [...res.body.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/gi)].slice(0, 500)) enqueue(decodeEntities(m[1]), 'sitemap');
      continue;
    }
    if (path === '/robots.txt') {
      for (const line of res.body.split(/\r?\n/)) {
        const m = /^\s*(?:allow|disallow)\s*:\s*(\/[^\s*$#]*)/i.exec(line);
        if (m && m[1].length > 1) enqueue(m[1], 'robots.txt');
        const sm = /^\s*sitemap\s*:\s*(\S+)/i.exec(line);
        if (sm) enqueue(sm[1], 'robots.txt', 'GET', true);
      }
      continue;
    }
    if (isScript || res.contentType.includes('javascript')) {
      map.scripts.push(res.url);
      for (const p of parseScriptPaths(res.body)) enqueue(p.path, 'JavaScript files', p.method);
      continue;
    }
    if (res.contentType.includes('json') || /^\s*[{[]/.test(res.body.slice(0, 50))) {
      const ops = parseOpenApi(res.body, res.url);
      for (const op of ops) {
        const u = new URL(op.url);
        for (const [k, v] of Object.entries(op.query)) u.searchParams.set(k, v);
        enqueue(u.toString(), 'API description', op.method);
      }
      if (!ops.length) addApi(res.url, 'GET', next.source);
    }

    const isHtml = res.contentType.includes('html') || (!res.contentType && /<html/i.test(res.body.slice(0, 2000)));
    map.pages.push({
      url: res.url, status: res.status, contentType: res.contentType.split(';')[0], length: res.body.length, source: next.source,
      title: decodeEntities(/<title[^>]*>([^<]{0,200})/i.exec(res.body)?.[1] || '').trim(),
    });
    options.onProgress?.(map.pages.length);
    if (!isHtml) continue;

    for (const form of parseForms(res.body, res.url)) {
      if (!gw.isSameSite(form.action)) continue;
      map.forms.push(form);
      if (gw.check(new URL(form.action), form.method)) continue;
      for (const name of Object.keys(form.fields)) {
        if (form.method === 'GET') {
          const u = new URL(form.action);
          for (const [k, v] of Object.entries(form.fields)) u.searchParams.set(k, v);
          addInput({ url: u.toString(), method: 'GET', location: 'query', name, fields: form.fields, source: 'form' });
        } else {
          addInput({ url: form.action, method: form.method, location: 'form', name, fields: form.fields, source: 'form' });
        }
      }
    }
    // Scripts go first: in single-page apps they are where the remaining addresses are written.
    for (const link of parseLinks(res.body, res.url)) enqueue(link, 'page links', 'GET', SCRIPT.test(new URL(link).pathname));
    const inline = [...res.body.matchAll(/<script\b(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]).join('\n');
    for (const p of parseScriptPaths(inline)) enqueue(p.path, 'inline scripts', p.method);
  }

  map.limits.pagesLeft = queue.length;
  map.limits.reachedLimit = queue.length > 0;
  return map;
}
