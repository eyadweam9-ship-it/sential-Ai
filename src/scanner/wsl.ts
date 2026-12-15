import path from 'path';
import { runProcess, ProcessOptions, ProcessResult } from './process-runner';

/**
 * Runs Linux builds of scanners inside WSL when Windows will not launch the native binary
 * (e.g. Smart App Control blocks Semgrep's unsigned engine). wsl.exe itself is a signed
 * Windows component, so it is allowed to start; the scanner then runs in the Linux VM.
 *
 * Commands run as root in the distro so no Linux user account is needed. Distro name is
 * configurable with SENTIAL_WSL_DISTRO (default "Ubuntu").
 */
export const WSL_DISTRO = process.env.SENTIAL_WSL_DISTRO || 'Ubuntu';

function wslExe(): string {
  const root = process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows';
  return path.join(root, 'System32', 'wsl.exe');
}

/** D:\Sential AI\storage\x -> /mnt/d/Sential AI/storage/x */
export function toWslPath(winPath: string): string {
  const abs = path.resolve(winPath);
  const m = abs.match(/^([A-Za-z]):[\\/](.*)$/);
  if (!m) return abs.replace(/\\/g, '/');
  return `/mnt/${m[1].toLowerCase()}/${m[2].replace(/\\/g, '/')}`;
}

/** /mnt/d/Sential AI/storage/x -> D:\Sential AI\storage\x (other paths are returned unchanged) */
export function fromWslPath(p: string): string {
  const m = p.match(/^\/mnt\/([a-z])\/(.*)$/i);
  if (!m) return p;
  return `${m[1].toUpperCase()}:\\${m[2].replace(/\//g, '\\')}`;
}

/** Runs `program args...` inside the WSL distro. Env vars are passed through `env` so they reach Linux. */
export async function runInWsl(program: string, args: string[], env: Record<string, string>, options: ProcessOptions): Promise<ProcessResult> {
  const envArgs = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  // `-e` execs directly (no Linux shell), so paths with spaces such as "/mnt/d/Sential AI" stay one argument.
  const run = () => runProcess(wslExe(), ['-d', WSL_DISTRO, '-u', 'root', '-e', 'env', ...envArgs, program, ...args], {
    ...options,
    env: {},
  });
  const first = await run();
  if (!wslItselfFailed(first)) return first;
  console.warn(`[WSL] wsl.exe failed while running ${program}; trying once more.`);
  await new Promise((res) => setTimeout(res, 3000));
  return run();
}

/** Linux programs exit with 0-255, so -1 means wsl.exe broke, not the scanner. */
export function wslItselfFailed(r: ProcessResult): boolean {
  return !r.startError && !r.timedOut && !r.cancelled && r.exitCode === -1;
}

const toolCache = new Set<string>();

/**
 * True when WSL is installed, the distro exists and `program --version` runs inside it.
 * Only a positive answer is cached, so installing WSL or the tool later works without a restart.
 */
export async function wslHasTool(program: string): Promise<boolean> {
  if (process.platform !== 'win32') return false;
  if (toolCache.has(program)) return true;
  try {
    const r = await runInWsl(program, ['--version'], {}, { timeoutMs: 60_000 });
    const okRun = !r.startError && !r.timedOut && r.exitCode === 0;
    if (okRun) toolCache.add(program);
    return okRun;
  } catch {
    return false;
  }
}

/** Forget cached availability (e.g. after the user installs WSL or a tool while the server runs). */
export function resetWslCache(): void {
  toolCache.clear();
}
