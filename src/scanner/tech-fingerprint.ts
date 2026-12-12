export interface TechMatch {
  name: string;
  version?: string;
  category: 'server' | 'language' | 'framework' | 'cms' | 'js-library' | 'cdn' | 'analytics' | 'waf';
}

export interface FingerprintResult {
  technologies: TechMatch[];
  /** Server/framework banners that leak a version (useful to hide). */
  versionDisclosures: Array<{ header: string; value: string }>;
  isWordPress: boolean;
  cms: string | null;
}

const HEADER_TECH: Array<{ header: string; test: RegExp; name: string; category: TechMatch['category']; version?: RegExp }> = [
  { header: 'server', test: /apache/i, name: 'Apache httpd', category: 'server', version: /apache\/([\d.]+)/i },
  { header: 'server', test: /nginx/i, name: 'nginx', category: 'server', version: /nginx\/([\d.]+)/i },
  { header: 'server', test: /iis/i, name: 'Microsoft IIS', category: 'server', version: /iis\/([\d.]+)/i },
  { header: 'server', test: /litespeed/i, name: 'LiteSpeed', category: 'server' },
  { header: 'server', test: /cloudflare/i, name: 'Cloudflare', category: 'cdn' },
  { header: 'x-powered-by', test: /php/i, name: 'PHP', category: 'language', version: /php\/([\d.]+)/i },
  { header: 'x-powered-by', test: /asp\.net/i, name: 'ASP.NET', category: 'framework', version: /asp\.net/i },
  { header: 'x-powered-by', test: /express/i, name: 'Express', category: 'framework' },
  { header: 'x-powered-by', test: /next\.js/i, name: 'Next.js', category: 'framework' },
  { header: 'x-aspnet-version', test: /.+/, name: 'ASP.NET', category: 'framework', version: /([\d.]+)/ },
  { header: 'x-generator', test: /drupal/i, name: 'Drupal', category: 'cms', version: /drupal\s*([\d.]+)/i },
  { header: 'x-drupal-cache', test: /.+/, name: 'Drupal', category: 'cms' },
  { header: 'cf-ray', test: /.+/, name: 'Cloudflare', category: 'cdn' },
  { header: 'x-shopify-stage', test: /.+/, name: 'Shopify', category: 'cms' },
];

const COOKIE_TECH: Array<{ test: RegExp; name: string; category: TechMatch['category'] }> = [
  { test: /laravel_session/i, name: 'Laravel', category: 'framework' },
  { test: /ci_session/i, name: 'CodeIgniter', category: 'framework' },
  { test: /PHPSESSID/, name: 'PHP', category: 'language' },
  { test: /JSESSIONID/, name: 'Java (Servlet)', category: 'language' },
  { test: /wordpress_logged_in|wp-settings/i, name: 'WordPress', category: 'cms' },
  { test: /ASP\.NET_SessionId/i, name: 'ASP.NET', category: 'framework' },
];

const HTML_TECH: Array<{ test: RegExp; name: string; category: TechMatch['category']; version?: RegExp }> = [
  { test: /wp-content|wp-includes|\/wp-json/i, name: 'WordPress', category: 'cms' },
  { test: /<meta[^>]+name=["']generator["'][^>]+wordpress\s*([\d.]+)/i, name: 'WordPress', category: 'cms', version: /wordpress\s*([\d.]+)/i },
  { test: /\/sites\/default\/files|drupal\.js/i, name: 'Drupal', category: 'cms' },
  { test: /\/media\/jui\/|joomla/i, name: 'Joomla', category: 'cms' },
  { test: /cdn\.shopify\.com/i, name: 'Shopify', category: 'cms' },
  { test: /data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js/i, name: 'React', category: 'js-library' },
  { test: /vue(?:\.runtime)?(?:\.min)?\.js|__vue__/i, name: 'Vue.js', category: 'js-library' },
  { test: /ng-version|angular(?:\.min)?\.js/i, name: 'Angular', category: 'js-library' },
  { test: /jquery[.-]?([\d.]+)?(?:\.min)?\.js/i, name: 'jQuery', category: 'js-library', version: /jquery[.-]?([\d]+\.[\d.]+)/i },
  { test: /bootstrap(?:\.min)?\.(?:js|css)/i, name: 'Bootstrap', category: 'js-library' },
  { test: /www\.googletagmanager\.com|gtag\(/i, name: 'Google Tag Manager', category: 'analytics' },
];

/** Identifies the technologies behind a site from its response headers, cookies and HTML — the job
 *  WhatWeb does — without any external binary. Pure function, so it is easy to test. */
export function fingerprint(headers: Record<string, string>, setCookies: string[], html: string): FingerprintResult {
  const techs = new Map<string, TechMatch>();
  const add = (t: TechMatch) => {
    const key = t.name;
    const prev = techs.get(key);
    if (!prev || (!prev.version && t.version)) techs.set(key, t);
  };
  const versionDisclosures: Array<{ header: string; value: string }> = [];

  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers || {})) lower[k.toLowerCase()] = Array.isArray(v) ? v.join(' ') : String(v);

  for (const rule of HEADER_TECH) {
    const val = lower[rule.header];
    if (val && rule.test.test(val)) {
      const version = rule.version ? (rule.version.exec(val)?.[1]) : undefined;
      add({ name: rule.name, category: rule.category, version });
      if (version && (rule.header === 'server' || rule.header === 'x-powered-by' || rule.header === 'x-aspnet-version')) {
        versionDisclosures.push({ header: rule.header, value: val });
      }
    }
  }

  const cookieBlob = (setCookies || []).join('; ');
  for (const rule of COOKIE_TECH) if (rule.test.test(cookieBlob)) add({ name: rule.name, category: rule.category });

  const head = (html || '').slice(0, 60_000);
  for (const rule of HTML_TECH) {
    const m = rule.test.exec(head);
    if (m) add({ name: rule.name, category: rule.category, version: rule.version ? rule.version.exec(head)?.[1] : undefined });
  }

  const technologies = [...techs.values()];
  const cms = technologies.find((t) => t.category === 'cms')?.name || null;
  return {
    technologies,
    versionDisclosures,
    isWordPress: technologies.some((t) => t.name === 'WordPress'),
    cms,
  };
}
