import { HttpGateway } from '../scanner/http-gateway';
import { ScopeRule } from './scope.service';

export interface LoginOptions {
  loginUrl: string;
  username: string;
  password: string;
  /** Override auto-detection of the form field names when a site uses unusual names. */
  usernameField?: string;
  passwordField?: string;
  environment: 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT';
  scope?: ScopeRule;
  rateLimitRps?: number;
}

export interface LoginResult {
  success: boolean;
  /** The session cookie string to send on subsequent requests (name=value; name2=value2). */
  cookie?: string;
  message: string;
}

interface ParsedLoginForm {
  action: string;
  method: 'GET' | 'POST';
  hidden: Record<string, string>;
  userField: string | null;
  passField: string;
}

/**
 * LoginService — real form-based login replay. Instead of asking the user to paste a session cookie,
 * it loads the login page, extracts the form (including any hidden CSRF token and the real field
 * names), submits the supplied credentials and captures the resulting session cookie. Everything goes
 * through the safe HttpGateway (scope, rate limit). It never runs against PRODUCTION, where the gateway
 * is read-only (a login POST is blocked by design) — there the user still pastes a cookie.
 */
export class LoginService {
  private static readonly USERNAME_NAMES = ['username', 'user', 'email', 'login', 'user_login', 'userid', 'user_id', 'account', 'identity', 'name', 'log'];

  static async login(opts: LoginOptions): Promise<LoginResult> {
    if (opts.environment === 'PRODUCTION') {
      return { success: false, message: 'Automatic login is disabled on PRODUCTION targets (the scanner is read-only there). Paste a session cookie instead.' };
    }

    let gw: HttpGateway;
    try {
      gw = new HttpGateway({ baseUrl: opts.loginUrl, environment: opts.environment, scope: opts.scope, rateLimitRps: opts.rateLimitRps });
    } catch (e) {
      return { success: false, message: `Login page is outside the allowed scope: ${(e as Error).message}` };
    }

    // 1. Load the login page to read the form and pick up any pre-auth cookies (CSRF token cookie).
    const page = await gw.tryRequest(opts.loginUrl, { method: 'GET', followRedirects: true, maxBodyBytes: 512 * 1024 });
    if (!page) return { success: false, message: 'Could not load the login page (no response).' };

    const form = this.extractLoginForm(page.body, opts.loginUrl);
    if (!form) return { success: false, message: 'No login form with a password field was found on the page.' };

    const userField = opts.usernameField || form.userField;
    const passField = opts.passwordField || form.passField;
    if (!userField) return { success: false, message: 'Could not identify the username field; set it explicitly in the authenticated-scan options.' };

    // 2. Build the POST body: every hidden field (CSRF token included) plus the credentials.
    const body = new URLSearchParams();
    for (const [k, v] of Object.entries(form.hidden)) body.append(k, v);
    body.set(userField, opts.username);
    body.set(passField, opts.password);

    // Carry the login page's cookies into the submit (many frameworks tie the CSRF token to a cookie).
    const preCookies = (page.setCookies || []).map((c) => c.split(';')[0]).join('; ');
    const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (preCookies) headers['Cookie'] = preCookies;

    // 3. Submit. Do not auto-follow: a redirect (302) after login is the usual success signal.
    const res = await gw.tryRequest(form.action, { method: 'POST', headers, body: body.toString(), followRedirects: false });
    if (!res) return { success: false, message: 'The login request got no response.' };

    const newCookies = (res.setCookies || []).map((c) => c.split(';')[0]).filter(Boolean);
    const merged = this.mergeCookies(preCookies, newCookies);

    // 4. Judge success: a session cookie was issued and we were redirected away, OR the response no
    //    longer shows a password field. Avoids falsely reporting success on a re-rendered login page.
    const gotNewSessionCookie = newCookies.length > 0;
    const redirectedAway = res.status >= 300 && res.status < 400;
    const stillOnLoginForm = res.status === 200 && /type\s*=\s*["']?password/i.test(res.body || '');

    if ((gotNewSessionCookie && redirectedAway) || (gotNewSessionCookie && !stillOnLoginForm)) {
      return { success: true, cookie: merged, message: `Logged in as "${opts.username}"; captured session cookie (HTTP ${res.status}).` };
    }
    if (stillOnLoginForm) {
      return { success: false, message: 'Login appears to have been rejected (the login form was returned again). Check the credentials or field names.' };
    }
    if (merged) {
      return { success: true, cookie: merged, message: `Submitted login (HTTP ${res.status}); using the returned cookies.` };
    }
    return { success: false, message: `Login did not yield a session cookie (HTTP ${res.status}).` };
  }

  private static mergeCookies(pre: string, fresh: string[]): string {
    const jar = new Map<string, string>();
    for (const part of pre.split(';').map((p) => p.trim()).filter(Boolean)) {
      const i = part.indexOf('=');
      if (i > 0) jar.set(part.slice(0, i), part.slice(i + 1));
    }
    for (const c of fresh) {
      const i = c.indexOf('=');
      if (i > 0) jar.set(c.slice(0, i), c.slice(i + 1)); // fresh overrides pre-auth values
    }
    return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  /** Extract the first form that contains a password input, with its fields resolved. Regex-based so it
   *  works without a DOM; tolerant of attribute order and quoting. */
  static extractLoginForm(html: string, baseUrl: string): ParsedLoginForm | null {
    if (!html) return null;
    const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    let m: RegExpExecArray | null;
    while ((m = formRe.exec(html)) !== null) {
      const attrs = m[1];
      const inner = m[2];
      if (!/type\s*=\s*["']?password/i.test(inner)) continue; // not a login form

      const action = this.attr(attrs, 'action');
      const methodRaw = (this.attr(attrs, 'method') || 'post').toLowerCase();
      const method: 'GET' | 'POST' = methodRaw === 'get' ? 'GET' : 'POST';

      const hidden: Record<string, string> = {};
      let passField = '';
      let userField: string | null = null;
      let firstTextField: string | null = null;

      const inputRe = /<input\b([^>]*)>/gi;
      let im: RegExpExecArray | null;
      while ((im = inputRe.exec(inner)) !== null) {
        const ia = im[1];
        const name = this.attr(ia, 'name');
        if (!name) continue;
        const type = (this.attr(ia, 'type') || 'text').toLowerCase();
        const value = this.attr(ia, 'value') || '';
        if (type === 'password') { passField = name; continue; }
        if (type === 'hidden') { hidden[name] = value; continue; }
        if (type === 'submit' || type === 'button' || type === 'checkbox' || type === 'radio') continue;
        if (!firstTextField) firstTextField = name;
        if (this.USERNAME_NAMES.includes(name.toLowerCase())) userField = userField || name;
      }

      if (!passField) continue;
      // Fall back to the first text/email field if no obvious username name matched.
      if (!userField) userField = firstTextField;

      return {
        action: this.resolveUrl(action, baseUrl),
        method,
        hidden,
        userField,
        passField,
      };
    }
    return null;
  }

  private static attr(attrs: string, name: string): string | null {
    const re = new RegExp(`\\b${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
    const m = re.exec(attrs);
    if (!m) return null;
    return (m[2] ?? m[3] ?? m[4] ?? '').trim();
  }

  private static resolveUrl(action: string | null, baseUrl: string): string {
    if (!action) return baseUrl; // a form with no action posts to the current URL
    try { return new URL(action, baseUrl).toString(); } catch { return baseUrl; }
  }
}
