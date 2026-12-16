import { spawn, execFile } from 'child_process';
import { currentScanSignal } from './cancellation';

export interface ProcessResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  cancelled: boolean;
  durationMs: number;
  /** Set when the program could not be started at all. */
  startError?: string;
}

export interface ProcessOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs: number;
  isCancelled?: () => boolean;
  maxOutputBytes?: number;
}

function killTree(pid: number | undefined): void {
  if (!pid) return;
  if (process.platform === 'win32') execFile('taskkill', ['/PID', String(pid), '/T', '/F'], () => undefined);
  else {
    try { process.kill(-pid, 'SIGKILL'); } catch { /* already gone */ }
  }
}

// Scanners only get what they need to run; the platform's own secrets are never passed on.
const PASSED_ENV = ['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'windir', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'APPDATA',
  'LOCALAPPDATA', 'ProgramData', 'ProgramFiles', 'ProgramFiles(x86)', 'ComSpec', 'PATHEXT', 'LANG', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY'];

/** Runs a scanner as a child process without a shell, so arguments can never be read as commands. */
export function runProcess(file: string, args: string[], options: ProcessOptions): Promise<ProcessResult> {
  const started = Date.now();
  const cap = options.maxOutputBytes ?? 64 * 1024 * 1024;
  const env: Record<string, string> = {};
  for (const key of PASSED_ENV) if (process.env[key]) env[key] = process.env[key] as string;
  Object.assign(env, options.env || {});

  const scan = currentScanSignal();
  const cancelRequested = () => Boolean(scan?.aborted || options.isCancelled?.());
  if (cancelRequested()) {
    return Promise.resolve({ exitCode: null, stdout: '', stderr: '', timedOut: false, cancelled: true, durationMs: 0 });
  }

  return new Promise((resolve) => {
    let timedOut = false;
    let cancelled = false;
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let outSize = 0;
    let errSize = 0;
    let settled = false;

    let child;
    try {
      child = spawn(file, args, {
        cwd: options.cwd,
        env,
        windowsHide: true,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (e: any) {
      // On Windows, spawn can throw synchronously (e.g. "spawn UNKNOWN", errno -4094) when the OS
      // blocks the binary — Smart App Control / Application Control, antivirus, or a broken launcher.
      // Surface it as a start error so the adapter reports an honest skip instead of crashing to FAILED.
      resolve({
        exitCode: null, stdout: '', stderr: '', timedOut: false, cancelled: false,
        durationMs: Date.now() - started, startError: e?.message || String(e),
      });
      return;
    }

    const finish = (exitCode: number | null, startError?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(watcher);
      resolve({
        exitCode,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
        timedOut,
        cancelled,
        durationMs: Date.now() - started,
        startError,
      });
    };

    const timer = setTimeout(() => { timedOut = true; killTree(child.pid); }, options.timeoutMs);
    const watcher = setInterval(() => {
      if (cancelRequested()) { cancelled = true; killTree(child.pid); }
    }, 1000);

    child.stdout.on('data', (c: Buffer) => { if (outSize < cap) { out.push(c); outSize += c.length; } });
    child.stderr.on('data', (c: Buffer) => { if (errSize < 1024 * 1024) { err.push(c); errSize += c.length; } });
    child.on('error', (e) => finish(null, e.message));
    child.on('close', (code) => finish(signedExitCode(code)));
  });
}

/** Windows reports exit codes as unsigned 32-bit numbers (-1 arrives as 4294967295), which the database's INT column rejects. */
export function signedExitCode(code: number | null): number | null {
  return code === null ? null : code | 0;
}

export function lastLines(text: string, count = 3): string {
  return text
    .replace(/\u001b\[[0-9;]*m/g, '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(-count)
    .join(' | ')
    .slice(0, 400);
}
