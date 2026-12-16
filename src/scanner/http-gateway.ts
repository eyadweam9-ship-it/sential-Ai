import dns from 'dns';
import http from 'http';
import https from 'https';
import net from 'net';
import zlib from 'zlib';
import { evaluateScope, ScopeRule } from '../services/scope.service';
import { scanCancelled } from './cancellation';

export const SCANNER_USER_AGENT = 'SentialAI-Scanner/1.0 (authorized security assessment)';

export type Identity = 'user' | 'second' | 'anonymous';

export interface Credentials {
  cookie?: string;
  authorization?: string;
}

export interface GatewayOptions {
  baseUrl: string;
  environment: 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT';
  scope?: ScopeRule;
  rateLimitRps?: number;
  maxRequests?: number;
  timeoutMs?: number;
  credentials?: Credentials;
  secondCredentials?: Credentials;
  isCancelled?: () => boolean;
}

export interface GatewayRequest {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  as?: Identity;
  /** Redirects are returned as-is unless this is set. Every hop is checked against scope again. */
  followRedirects?: boolean;
  maxBodyBytes?: number;
}

export interface GatewayResponse {
  url: string;
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  contentType: string;
  body: string;
  durationMs: number;
}

export interface RequestLogEntry {
  at: string;
  method: string;
  url: string;
  status: number | null;
  durationMs: number;
  as: Identity;
}

/** Raised when a request is refused before it leaves this machine. */
export class RequestBlockedError extends Error {
  constructor(public readonly code: 'SCOPE' | 'READ_ONLY' | 'DANGEROUS_PATH' | 'BUDGET' | 'STOPPED' | 'ADDRESS', message: string) {
    super(message);
    this.name = 'RequestBlockedError';
  }
}

// Following these links can end the session or change data even with a plain GET.
const ALWAYS_SKIP = /(?:^|[\/_.=-])(?:log-?out|sign-?out|logoff|deactivate|close-?account)(?:$|[\/_.?&=-])/i;
const SKIP_ON_LIVE_SITES =
  /(?:^|[\/_.=-])(?:delete|remove|destroy|drop|purge|reset|cancel|unsubscribe|checkout|pay|payment|purchase|place-?order|refund|transfer|withdraw|approve|reject|publish|send|resend|restore|uninstall|shutdown|restart)(?:$|[\/_.?&=-])/i;

/** Metadata services are refused everywhere; other private ranges only for live sites. */
export function isMetadataAddress(ip: string): boolean {
  const clean = ip.toLowerCase().replace(/^::ffff:/, '');
  return clean.startsWith('169.254.') || clean === 'fd00:ec2::254' || clean === '100.100.100.200';
}

export function isPrivateAddress(ip: string): boolean {
  const clean = ip.toLowerCase().replace(/^::ffff:/, '');
  if (net.isIPv6(clean)) return clean === '::1' || clean === '::' || /^f[cd]/.test(clean) || /^fe[89ab]/.test(clean);
  const [a, b] = clean.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/**
 * The only way the scanner's own checks reach a target. It keeps every request inside the agreed
 * host and paths, caps speed and volume, refuses anything that could change data on a live site,
 * and stops by itself when the site shows signs of strain.
 */
export class HttpGateway {
  readonly origin: URL;
  readonly isProduction: boolean;
  readonly log: RequestLogEntry[] = [];
  readonly refused: Record<string, number> = {};

  stoppedReason: string | null = null;
  sent = 0;

  private readonly maxRequests: number;
  private readonly timeoutMs: number;
  private intervalMs: number;
  private nextSlot = 0;
  private pausedUntil = 0;
  private throttledInARow = 0;
  private failuresInARow = 0;
  private slowInARow = 0;
  private latencyBaseline: number[] = [];
  private allowedHosts: Set<string>;

  constructor(private readonly options: GatewayOptions) {
    this.origin = new URL(options.baseUrl);
    this.isProduction = options.environment === 'PRODUCTION';
    const rps = Math.max(0.2, options.rateLimitRps ?? (this.isProduction ? 5 : 20));
    this.intervalMs = 1000 / rps;
    this.maxRequests = options.maxRequests ?? (this.isProduction ? 600 : 3000);
    this.timeoutMs = options.timeoutMs ?? 12_000;

    const host = this.origin.hostname.toLowerCase();
    const twin = host.startsWith('www.') ? host.slice(4) : `www.${host}`;
    this.allowedHosts = new Set([host, twin]);
  }

  get currentRps(): number {
    return Math.round((1000 / this.intervalMs) * 10) / 10;
  }

  hasCredentials(as: Identity): boolean {
    const c = as === 'second' ? this.options.secondCredentials : as === 'user' ? this.options.credentials : undefined;
    return Boolean(c && (c.cookie || c.authorization));
  }

  isSameSite(url: string | URL): boolean {
    try {
      const u = typeof url === 'string' ? new URL(url, this.origin) : url;
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
      if (!this.allowedHosts.has(u.hostname.toLowerCase())) return false;
      // A custom port is a different application; the usual 80/443 pair is the same site.
      return u.port === this.origin.port || (!u.port && !this.origin.port);
    } catch {
      return false;
    }
  }

  /** Explains why a request would be refused, or returns null when it may be sent. */
  check(url: URL, method: string): RequestBlockedError | null {
    if (!this.isSameSite(url)) return new RequestBlockedError('SCOPE', `Outside the target host: ${url.host}`);
    const scope = this.options.scope;
    if (scope) {
      const verdict = evaluateScope(url.pathname, scope);
      if (!verdict.allowed) return new RequestBlockedError('SCOPE', verdict.reason);
    }
    if (this.isProduction && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      return new RequestBlockedError('READ_ONLY', `${method} is not sent to live sites`);
    }
    let target = url.pathname + url.search;
    try { target = decodeURIComponent(target); } catch { /* keep the raw form */ }
    if (ALWAYS_SKIP.test(target)) return new RequestBlockedError('DANGEROUS_PATH', `Skipped ${url.pathname}: it could end the session`);
    const actions = url.pathname + Array.from(url.searchParams.keys()).map((k) => `/${k}`).join('') + '/' +
      ['action', 'do', 'cmd', 'op'].map((k) => url.searchParams.get(k) || '').join('/');
    if (this.isProduction && SKIP_ON_LIVE_SITES.test(actions)) {
      return new RequestBlockedError('DANGEROUS_PATH', `Skipped ${url.pathname}: it could change data on a live site`);
    }
    return null;
  }

  async request(rawUrl: string, req: GatewayRequest = {}): Promise<GatewayResponse> {
    let url = new URL(rawUrl, this.origin);
    const method = (req.method || 'GET').toUpperCase();
    for (let hop = 0; ; hop++) {
      const res = await this.sendOnce(url, method, req);
      const location = res.headers['location'];
      if (!req.followRedirects || hop >= 5 || !location || res.status < 300 || res.status >= 400) return res;
      let next: URL;
      try { next = new URL(location, url); } catch { return res; }
      if (this.check(next, method)) return res;
      url = next;
    }
  }

  /** Same as request(), but returns null instead of throwing for refused or failed requests. */
  async tryRequest(url: string, req: GatewayRequest = {}): Promise<GatewayResponse | null> {
    try {
      return await this.request(url, req);
    } catch {
      return null;
    }
  }

  private refuse(err: RequestBlockedError): never {
    this.refused[err.code] = (this.refused[err.code] || 0) + 1;
    throw err;
  }

  private async sendOnce(url: URL, method: string, req: GatewayRequest): Promise<GatewayResponse> {
    const blocked = this.check(url, method);
    if (blocked) this.refuse(blocked);
    await this.waitForTurn();

    const as = req.as || 'user';
    const started = Date.now();
    const entry: RequestLogEntry = { at: new Date().toISOString(), method, url: url.toString(), status: null, durationMs: 0, as };
    this.log.push(entry);
    try {
      const res = await this.transport(url, method, req, as);
      res.durationMs = Date.now() - started;
      entry.status = res.status;
      entry.durationMs = res.durationMs;
      this.observe(res);
      return res;
    } catch (err) {
      entry.durationMs = Date.now() - started;
      if (err instanceof RequestBlockedError) this.refuse(err);
      this.failuresInARow++;
      if (this.failuresInARow >= 8) this.stop('The site stopped answering (8 failed requests in a row).');
      throw err;
    }
  }

  private async waitForTurn(): Promise<void> {
    if (scanCancelled() || this.options.isCancelled?.()) this.stop('The scan was cancelled.');
    if (this.stoppedReason) this.refuse(new RequestBlockedError('STOPPED', this.stoppedReason));
    if (this.sent >= this.maxRequests) this.refuse(new RequestBlockedError('BUDGET', `Request limit reached (${this.maxRequests}).`));
    this.sent++;
    const now = Date.now();
    const slot = Math.max(now, this.nextSlot, this.pausedUntil);
    this.nextSlot = slot + this.intervalMs;
    if (slot > now) await new Promise((r) => setTimeout(r, slot - now));
    if (scanCancelled()) this.stop('The scan was cancelled.');
    if (this.stoppedReason) this.refuse(new RequestBlockedError('STOPPED', this.stoppedReason));
  }

  stop(reason: string): void {
    if (!this.stoppedReason) this.stoppedReason = reason;
  }

  private observe(res: GatewayResponse): void {
    this.failuresInARow = 0;
    if (res.status === 429 || res.status === 503) {
      this.throttledInARow++;
      this.intervalMs = Math.min(this.intervalMs * 2, 5000);
      const retryAfter = Number(res.headers['retry-after']);
      const waitMs = Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter, 30) * 1000 : 2000 * this.throttledInARow;
      this.pausedUntil = Date.now() + waitMs;
      if (this.throttledInARow >= 5) this.stop(`The site asked us to slow down repeatedly (HTTP ${res.status}).`);
      return;
    }
    this.throttledInARow = 0;

    if (this.latencyBaseline.length < 10) {
      this.latencyBaseline.push(res.durationMs);
      return;
    }
    const sorted = [...this.latencyBaseline].sort((a, b) => a - b);
    const normal = sorted[Math.floor(sorted.length / 2)];
    if (res.durationMs > Math.max(3000, normal * 5)) {
      this.slowInARow++;
      this.intervalMs = Math.min(this.intervalMs * 1.5, 5000);
      if (this.isProduction && this.slowInARow >= 8) this.stop('The site became much slower than normal, so the scan stopped to protect its users.');
    } else {
      this.slowInARow = 0;
    }
  }

  /** Resolves the name once per connection and checks the exact address that will be used. */
  private readonly guardedLookup = (hostname: string, opts: any, cb: any): void => {
    dns.lookup(hostname, { all: true, family: opts?.family || 0 }, (err, addresses) => {
      if (err) return cb(err);
      const bad = addresses.find((a) => isMetadataAddress(a.address) || (this.isProduction && isPrivateAddress(a.address) && !this.localTestTarget()));
      if (bad) return cb(new RequestBlockedError('ADDRESS', `${hostname} resolves to a restricted address.`));
      if (opts?.all) return cb(null, addresses);
      cb(null, addresses[0].address, addresses[0].family);
    });
  };

  /** Lets the automated tests scan a throwaway local server with live-site rules switched on. */
  private localTestTarget(): boolean {
    return process.env.SENTIAL_ALLOW_LOCAL_PRODUCTION === 'true';
  }

  private transport(url: URL, method: string, req: GatewayRequest, as: Identity): Promise<GatewayResponse> {
    if (net.isIP(url.hostname.replace(/^\[|\]$/g, ''))) {
      const ip = url.hostname.replace(/^\[|\]$/g, '');
      if (isMetadataAddress(ip) || (this.isProduction && isPrivateAddress(ip) && !this.localTestTarget())) {
        return Promise.reject(new RequestBlockedError('ADDRESS', `${ip} is a restricted address.`));
      }
    }
    const headers: Record<string, string> = {
      'User-Agent': SCANNER_USER_AGENT,
      Accept: '*/*',
      'Accept-Encoding': 'gzip, deflate, br',
    };
    const creds = as === 'user' ? this.options.credentials : as === 'second' ? this.options.secondCredentials : undefined;
    if (creds?.cookie) headers['Cookie'] = creds.cookie;
    if (creds?.authorization) headers['Authorization'] = creds.authorization;
    Object.assign(headers, req.headers || {});
    if (req.body !== undefined) headers['Content-Length'] = String(Buffer.byteLength(req.body));

    const limit = req.maxBodyBytes ?? 3 * 1024 * 1024;
    const client = url.protocol === 'https:' ? https : http;

    return new Promise((resolve, reject) => {
      const outgoing = client.request(
        url,
        // Certificate problems are reported by the TLS check; they must not hide the rest of the site.
        { method, headers, timeout: this.timeoutMs, lookup: this.guardedLookup as any, rejectUnauthorized: false } as https.RequestOptions,
        (res) => {
          const encoding = String(res.headers['content-encoding'] || '').toLowerCase();
          let stream: NodeJS.ReadableStream = res;
          if (encoding === 'gzip' || encoding === 'deflate') stream = res.pipe(zlib.createUnzip());
          else if (encoding === 'br') stream = res.pipe(zlib.createBrotliDecompress());

          const chunks: Buffer[] = [];
          let size = 0;
          let done = false;
          const finish = () => {
            if (done) return;
            done = true;
            clearTimeout(hardStop);
            const flat: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) flat[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
            resolve({
              url: url.toString(),
              status: res.statusCode || 0,
              headers: flat,
              setCookies: res.headers['set-cookie'] || [],
              contentType: (flat['content-type'] || '').toLowerCase(),
              body: Buffer.concat(chunks).toString('utf8'),
              durationMs: 0,
            });
          };
          stream.on('data', (c: Buffer) => {
            if (done) return;
            chunks.push(size + c.length > limit ? c.subarray(0, limit - size) : c);
            size += c.length;
            if (size >= limit) { finish(); outgoing.destroy(); }
          });
          stream.on('end', finish);
          stream.on('error', finish);
          res.on('aborted', finish);
        }
      );
      // Endless streams (SSE, slow drips) must not hold a scan open.
      const hardStop = setTimeout(() => outgoing.destroy(new Error('Response took too long')), this.timeoutMs * 2);
      outgoing.on('timeout', () => outgoing.destroy(new Error('Request timed out')));
      outgoing.on('error', (e) => { clearTimeout(hardStop); reject(e); });
      if (req.body !== undefined) outgoing.write(req.body);
      outgoing.end();
    });
  }

  summary() {
    const byMethod: Record<string, number> = {};
    const byStatus: Record<string, number> = {};
    for (const e of this.log) {
      byMethod[e.method] = (byMethod[e.method] || 0) + 1;
      const s = e.status === null ? 'no answer' : String(e.status);
      byStatus[s] = (byStatus[s] || 0) + 1;
    }
    return {
      total: this.log.length,
      byMethod,
      byStatus,
      refused: { ...this.refused },
      finalRps: this.currentRps,
      stoppedReason: this.stoppedReason,
      budgetReached: this.sent >= this.maxRequests,
    };
  }
}
