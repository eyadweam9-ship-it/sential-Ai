import fs from 'fs';
import path from 'path';
import { RawToolFinding } from '../tools/security-tool.interface';

/**
 * Static supply-chain hygiene checks that run on uploaded source, with no network calls.
 *
 * Two generic weakness classes that the dependency-CVE scanners (OSV, Trivy, npm audit) do not cover:
 *   1. Typosquatting — a declared dependency whose name is one or two edits away from a well-known
 *      package. These never show up as a CVE because the malicious/imposter package is simply a
 *      different name, so an advisory database has nothing to match.
 *   2. End-of-life container base images — a Dockerfile `FROM` or a compose `image:` pinned to a
 *      major/minor line that no longer receives security updates. Filesystem CVE scans read the
 *      app's own manifests, not the base image its containers are built on.
 *
 * Both are heuristics written against general package/image naming, not against any one project, so
 * every finding is reported as NEEDS_REVIEW for a human to confirm.
 */

/** Damerau-Levenshtein edit distance (insert, delete, substitute, adjacent transposition). */
export function editDistance(a: string, b: string): number {
  const al = a.length;
  const bl = b.length;
  if (al === 0) return bl;
  if (bl === 0) return al;
  const d: number[][] = Array.from({ length: al + 1 }, () => new Array(bl + 1).fill(0));
  for (let i = 0; i <= al; i++) d[i][0] = i;
  for (let j = 0; j <= bl; j++) d[0][j] = j;
  for (let i = 1; i <= al; i++) {
    for (let j = 1; j <= bl; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[al][bl];
}

/**
 * A curated list of widely-used npm / Angular package names. It does not need to be exhaustive: a
 * typosquat is only reported when a dependency sits one edit away from one of these, so the list
 * bounds false positives rather than coverage.
 */
export const POPULAR_PACKAGES: string[] = [
  // general npm
  'lodash', 'react', 'react-dom', 'express', 'axios', 'chalk', 'commander', 'debug', 'moment',
  'request', 'async', 'bluebird', 'underscore', 'jquery', 'webpack', 'babel-core', 'typescript',
  'eslint', 'mocha', 'chai', 'jest', 'socket.io', 'mongoose', 'mysql', 'pg', 'redis', 'bcrypt',
  'jsonwebtoken', 'passport', 'body-parser', 'cookie-parser', 'dotenv', 'cors', 'helmet', 'morgan',
  'nodemailer', 'validator', 'uuid', 'crypto-js', 'node-fetch', 'form-data', 'ws', 'yargs',
  'rimraf', 'glob', 'minimist', 'semver', 'colors', 'inquirer', 'sanitize-html', 'marked',
  'cookieconsent', 'cookie', 'cookies', 'js-cookie', 'ng2-file-upload',
  // Angular / ngx ecosystem
  'ngx-cookie', 'ngx-cookie-service', 'ngx-bootstrap', 'ngx-toastr', 'ngx-translate', 'ngx-pagination',
  'ngx-infinite-scroll', 'ngx-clipboard', 'ngx-device-detector', 'ngx-socket-io', 'ngx-markdown',
  'ng2-charts', 'angular', 'rxjs', 'zone.js', 'tslib',
];

const POPULAR_SET = new Set(POPULAR_PACKAGES.map((p) => p.toLowerCase()));

/**
 * Ordinary words that happen to sit one edit from a popular package name (core vs cors, server vs
 * semver). They are not typosquats, so a dependency whose name is one of them must not be flagged.
 */
const GENERIC_WORDS = new Set([
  'core', 'server', 'client', 'common', 'utils', 'util', 'shared', 'types', 'model', 'models',
  'config', 'router', 'store', 'theme', 'icons', 'forms', 'cache', 'logger', 'parser', 'schema',
]);

export interface TyposquatSuspect {
  name: string;
  nearest: string;
  distance: number;
}

/**
 * Returns dependency names that are a near-miss of a popular package. A name is suspicious when it is
 * exactly one edit from a popular name (classic typosquat: a swapped, dropped or doubled character)
 * and is not itself a popular package.
 *
 * Deliberately conservative, to keep this heuristic's false-positive rate low:
 *   - Scoped packages (@scope/name) are skipped. An npm scope is an owned namespace that an attacker
 *     cannot publish into, so the real-world typosquat is an unscoped look-alike; comparing a scope's
 *     bare segment ("@angular/core" -> "core") only invites collisions with ordinary words.
 *   - Names whose bare form is a common English word (core, server, ...) are skipped for the same
 *     reason — "core" is one edit from "cors" but is not an imposter of it.
 */
export function typosquatSuspects(depNames: string[]): TyposquatSuspect[] {
  const out: TyposquatSuspect[] = [];
  const seen = new Set<string>();
  for (const raw of depNames) {
    const name = String(raw || '').toLowerCase();
    if (name.startsWith('@')) continue; // scoped: owned namespace, cannot be squatted this way
    if (name.length < 5) continue; // too short to judge
    if (GENERIC_WORDS.has(name)) continue;
    if (POPULAR_SET.has(name)) continue; // the real thing
    if (seen.has(name)) continue;
    let best: TyposquatSuspect | null = null;
    for (const pop of POPULAR_SET) {
      if (Math.abs(pop.length - name.length) > 1) continue; // an edit of 1 can't bridge a bigger gap
      const dist = editDistance(name, pop);
      if (dist === 1 && (!best || pop.length > best.nearest.length)) {
        best = { name: raw, nearest: pop, distance: dist };
      }
    }
    if (best) {
      out.push(best);
      seen.add(name);
    }
  }
  return out;
}

/**
 * Base image lines that no longer receive security updates. Keyed by image name, each entry is the
 * highest major (or major.minor) that is already end-of-life, with the month it reached EOL. Pinning
 * at or below that line means the image ships known-unpatched components.
 */
export const EOL_IMAGE_LINES: Record<string, { atOrBelow: number; label: string }> = {
  mongo: { atOrBelow: 4, label: 'MongoDB 4.x reached end-of-life (4.4 in February 2024)' },
  node: { atOrBelow: 16, label: 'Node.js 16 and earlier are end-of-life (Node 16 in September 2023)' },
  python: { atOrBelow: 307, label: 'Python 3.7 and earlier are end-of-life (3.7 in June 2023)' }, // encoded 3.minor as 300+minor
  postgres: { atOrBelow: 11, label: 'PostgreSQL 11 and earlier are end-of-life (11 in November 2023)' },
  mysql: { atOrBelow: 56, label: 'MySQL 5.6 and earlier are end-of-life' }, // 5.minor encoded as 50+minor
  redis: { atOrBelow: 5, label: 'Redis 5 and earlier are end-of-life' },
  ubuntu: { atOrBelow: 18, label: 'Ubuntu 18.04 and earlier are end of standard support' }, // major only
  debian: { atOrBelow: 10, label: 'Debian 10 (buster) and earlier are end-of-life' },
  nginx: { atOrBelow: 118, label: 'nginx 1.18 and earlier are no longer maintained stable lines' }, // 1.minor as 100+minor
};

export interface ImageRef { raw: string; name: string; version: string; file: string; line: number; }

/** Pulls `FROM x` (Dockerfile) and `image: x` (compose) image references out of a file's text. */
export function parseImageRefs(text: string, file: string): ImageRef[] {
  const refs: ImageRef[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let m = /^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)/i.exec(line);
    if (!m) m = /^\s*image:\s*["']?([^\s"'#]+)/i.exec(line);
    if (!m) continue;
    const raw = m[1];
    if (raw.startsWith('$') || raw.includes('${')) continue; // a variable, not a concrete image
    const noDigest = raw.split('@')[0];
    const lastColon = noDigest.lastIndexOf(':');
    // A colon that is part of a registry:port (before a slash) is not the tag separator.
    const hasTag = lastColon > noDigest.lastIndexOf('/');
    const name = (hasTag ? noDigest.slice(0, lastColon) : noDigest).split('/').pop() || noDigest;
    const version = hasTag ? noDigest.slice(lastColon + 1) : 'latest';
    refs.push({ raw, name: name.toLowerCase(), version, file, line: i + 1 });
  }
  return refs;
}

/** Encodes a tag like "4.4.29", "3.7", "1.18" into a comparable number matching EOL_IMAGE_LINES. */
function encodeVersion(name: string, version: string): number | null {
  const parts = version.split(/[.\-]/).map((p) => parseInt(p, 10));
  const major = parts[0];
  const minor = Number.isFinite(parts[1]) ? parts[1] : 0;
  if (!Number.isFinite(major)) return null;
  if (name === 'python' || name === 'nginx') return major * 100 + minor; // 3.7 -> 307, 1.18 -> 118
  if (name === 'mysql') return major * 10 + minor; // 5.6 -> 56
  return major;
}

export function outdatedImage(ref: ImageRef): { label: string } | null {
  const rule = EOL_IMAGE_LINES[ref.name];
  if (!rule) return null;
  if (ref.version === 'latest' || ref.version === '') return null; // can't judge a floating tag
  const code = encodeVersion(ref.name, ref.version);
  if (code === null) return null;
  if (code <= rule.atOrBelow) return { label: rule.label };
  return null;
}

const MANIFEST = /(^|[\\/])package\.json$/i;
const DOCKER_FILE = /(^|[\\/])Dockerfile(\.[\w.-]+)?$/i;
const COMPOSE_FILE = /(^|[\\/])docker-compose[\w.-]*\.ya?ml$/i;

function walk(root: string, match: (rel: string) => boolean, limit = 200): string[] {
  const out: string[] = [];
  const recurse = (dir: string, depth: number) => {
    if (depth > 8 || out.length >= limit) return;
    let entries: fs.Dirent[] = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (out.length >= limit) return;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!['node_modules', '.git', 'vendor', '.venv', 'venv', 'target', 'dist', 'build'].includes(e.name)) recurse(full, depth + 1);
      } else if (match(path.relative(root, full))) {
        out.push(full);
      }
    }
  };
  recurse(root, 0);
  return out;
}

export class SupplyChainAuditorService {
  static async analyze(sourcePath: string): Promise<RawToolFinding[]> {
    const findings: RawToolFinding[] = [];
    if (!sourcePath || !fs.existsSync(sourcePath)) return findings;

    // 1. Typosquatting across every package.json in the tree (root app + frontend/workspaces).
    const seenSquat = new Set<string>();
    for (const file of walk(sourcePath, (rel) => MANIFEST.test(rel))) {
      let pkg: any;
      try { pkg = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { continue; }
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}), ...(pkg.optionalDependencies || {}) };
      const rel = path.relative(sourcePath, file).replace(/\\/g, '/');
      for (const s of typosquatSuspects(Object.keys(deps))) {
        const key = `${s.name}`;
        if (seenSquat.has(key)) continue;
        seenSquat.add(key);
        findings.push({
          title: `Possible typosquatting dependency: "${s.name}"`,
          severity: 'HIGH',
          confidence: 'POTENTIAL',
          verificationStatus: 'NEEDS_REVIEW',
          category: 'VULNERABLE_DEPENDENCY',
          sourceRuleId: 'sential:typosquat',
          filePath: rel,
          evidenceSummary:
            `The dependency "${s.name}" is one character away from the well-known package "${s.nearest}". ` +
            `Attackers publish such look-alike names to get a malicious package installed by mistake (typosquatting). ` +
            `Confirm "${s.name}" is a package you intend to use and not an imposter of "${s.nearest}".`,
          rawSnippet: `"${s.name}": "${deps[s.name]}"  (vs. "${s.nearest}")`,
          remediation: `Verify the package on the registry. If it is an imposter, remove it and install "${s.nearest}" instead.`,
          cwe: 'CWE-1357',
        });
      }
    }

    // 2. End-of-life container base images in Dockerfiles and compose files.
    const seenImg = new Set<string>();
    const imageFiles = [
      ...walk(sourcePath, (rel) => DOCKER_FILE.test(rel)),
      ...walk(sourcePath, (rel) => COMPOSE_FILE.test(rel)),
    ];
    for (const file of imageFiles) {
      let text = '';
      try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
      const rel = path.relative(sourcePath, file).replace(/\\/g, '/');
      for (const ref of parseImageRefs(text, rel)) {
        const verdict = outdatedImage(ref);
        if (!verdict) continue;
        const key = `${ref.name}:${ref.version}`;
        if (seenImg.has(key)) continue;
        seenImg.add(key);
        findings.push({
          title: `End-of-life container image: ${ref.raw}`,
          severity: 'HIGH',
          confidence: 'POTENTIAL',
          verificationStatus: 'NEEDS_REVIEW',
          category: 'VULNERABLE_DEPENDENCY',
          sourceRuleId: 'sential:eol-base-image',
          filePath: rel,
          lineStart: ref.line,
          evidenceSummary:
            `The image "${ref.raw}" is used as a vulnerable infrastructure component. ${verdict.label}. ` +
            `An end-of-life base image no longer receives security patches, so any vulnerability found in it stays unfixed.`,
          rawSnippet: `${ref.raw}  (${rel}:${ref.line})`,
          remediation: `Update the base image to a currently-supported release line.`,
          cwe: 'CWE-1104',
        });
      }
    }

    return findings;
  }
}
