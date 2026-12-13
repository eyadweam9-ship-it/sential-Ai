import fs from 'fs';
import path from 'path';

/**
 * Finds the real scanner binaries that scripts/install-tools.ps1 unpacked into .tools.
 * Nothing here is faked: if a tool is not on disk, the adapter reports "not installed" instead of
 * inventing results. A team member who has not run the installer simply gets honest coverage gaps.
 */

const TOOLS_DIR = path.join(process.cwd(), '.tools');
const exe = (name: string) => (process.platform === 'win32' ? `${name}.exe` : name);

const cache = new Map<string, string | null>();

/** True when a directory tree actually contains at least one .yaml template (not just an empty folder). */
function hasYaml(dir: string, maxDepth: number): boolean {
  let entries: fs.Dirent[];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return false; }
  for (const e of entries) {
    if (e.isFile() && /\.ya?ml$/i.test(e.name)) return true;
    if (e.isDirectory() && maxDepth > 0 && !e.name.startsWith('.') && hasYaml(path.join(dir, e.name), maxDepth - 1)) return true;
  }
  return false;
}

function findUnder(dir: string, fileName: string, maxDepth = 4): string | null {
  if (!fs.existsSync(dir)) return null;
  const direct = path.join(dir, fileName);
  if (fs.existsSync(direct)) return direct;
  if (maxDepth <= 0) return null;
  let entries: fs.Dirent[];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return null; }
  for (const e of entries) {
    if (e.isDirectory() && !e.name.startsWith('.')) {
      const hit = findUnder(path.join(dir, e.name), fileName, maxDepth - 1);
      if (hit) return hit;
    }
  }
  return null;
}

function resolve(key: string, finder: () => string | null): string | null {
  if (cache.has(key)) return cache.get(key)!;
  const found = finder();
  cache.set(key, found && fs.existsSync(found) ? found : null);
  return cache.get(key)!;
}

export const ToolLocator = {
  /** A single-binary tool unpacked straight into .tools/<name>/. */
  binary(name: string): string | null {
    return resolve(name, () => findUnder(path.join(TOOLS_DIR, name), exe(name)));
  },

  nuclei() { return this.binary('nuclei'); },
  katana() { return this.binary('katana'); },
  httpx() { return this.binary('httpx'); },
  gitleaks() { return this.binary('gitleaks'); },
  trivy() { return this.binary('trivy'); },

  osvScanner(): string | null {
    return resolve('osv-scanner', () => findUnder(path.join(TOOLS_DIR, 'osv-scanner'), exe('osv-scanner')));
  },

  /** Python tools live in a uv virtual environment under .tools/<name>/Scripts|bin. */
  pythonTool(name: string): string | null {
    return resolve(`py:${name}`, () => {
      const base = path.join(TOOLS_DIR, name);
      return findUnder(path.join(base, 'Scripts'), exe(name), 1) || findUnder(path.join(base, 'bin'), name, 1);
    });
  },

  /**
   * The Python interpreter of a tool's virtual environment. We run `python -m semgrep` rather than
   * the console-script .exe, which Node's spawn cannot always launch on Windows (spawn UNKNOWN).
   */
  venvPython(name: string): string | null {
    return resolve(`pyexe:${name}`, () => {
      const base = path.join(TOOLS_DIR, name);
      return findUnder(path.join(base, 'Scripts'), exe('python'), 1) || findUnder(path.join(base, 'bin'), 'python3', 1) || findUnder(path.join(base, 'bin'), 'python', 1);
    });
  },

  // Semgrep ships a real .exe launcher Node can spawn. Checkov ships only a .cmd/shebang script, so
  // it runs through the venv's Python via `python -m checkov` (not deprecated, unlike semgrep's).
  semgrep() { return this.pythonTool('semgrep'); },
  checkov() { return this.venvPython('checkov'); },

  /** The Temurin JRE bundled for ZAP; falls back to a JRE already on the machine. */
  java(): string | null {
    return resolve('java', () => findUnder(path.join(TOOLS_DIR, 'jre'), exe('java'), 3) || null);
  },

  /** ZAP ships as a cross-platform jar run through the bundled JRE. */
  zapJar(): string | null {
    return resolve('zap-jar', () => findUnder(path.join(TOOLS_DIR, 'zap'), 'zap-2.17.1.jar', 2) || findUnder(path.join(TOOLS_DIR, 'zap'), 'zap.jar', 2));
  },

  /**
   * WPScan is a Ruby gem. We run it as `ruby <wpscan-stub> ...` because Node's spawn cannot launch the
   * .bat/.cmd console script directly on Windows. Looks on PATH and in the standard C:\RubyNN-x64 dirs.
   */
  wpscan(): { ruby: string; script: string } | null {
    const dirs: string[] = [];
    for (const d of (process.env.PATH || process.env.Path || '').split(path.delimiter)) if (d) dirs.push(d);
    if (process.platform === 'win32') {
      for (const root of ['C:\\', process.env.SystemDrive ? `${process.env.SystemDrive}\\` : 'C:\\']) {
        try {
          for (const e of fs.readdirSync(root, { withFileTypes: true })) {
            if (e.isDirectory() && /^Ruby\d/i.test(e.name)) dirs.push(path.join(root, e.name, 'bin'));
          }
        } catch { /* keep looking */ }
      }
    }
    for (const d of dirs) {
      const ruby = path.join(d, exe('ruby'));
      const script = path.join(d, 'wpscan'); // RubyGems stub placed next to ruby.exe
      try { if (fs.existsSync(ruby) && fs.existsSync(script)) return { ruby, script }; } catch { /* next */ }
    }
    return null;
  },

  nucleiTemplates(): string | null {
    return resolve('nuclei-templates', () => {
      // Prefer the copy bundled under .tools; fall back to nuclei's default home location. A directory
      // only counts if it actually holds templates — an empty folder would make nuclei fail with
      // "no templates provided".
      const candidates = [
        path.join(TOOLS_DIR, 'nuclei-templates'),
        path.join(process.env.USERPROFILE || process.env.HOME || '', 'nuclei-templates'),
      ];
      for (const dir of candidates) {
        try {
          if (fs.existsSync(dir) && hasYaml(dir, 3)) return dir;
        } catch { /* keep looking */ }
      }
      return null;
    });
  },
};
