import fs from 'fs';
import path from 'path';
import { ToolExecutionResult, RawToolFinding } from '../tools/security-tool.interface';

export function resultsDir(tool: string): string {
  const dir = path.join(process.cwd(), 'storage', 'tool-results', tool);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function notInstalled(name: string, version: string, started: number, how: string, detail?: string): ToolExecutionResult {
  return {
    toolName: name, toolVersion: version, success: false, exitCode: -1,
    durationMs: Date.now() - started, findings: [],
    skippedReason: `${name} is not installed. ${how}${detail ? ` (${detail})` : ''}`,
  };
}

export function skipped(name: string, version: string, started: number, reason: string): ToolExecutionResult {
  return { toolName: name, toolVersion: version, success: true, exitCode: 0, durationMs: Date.now() - started, findings: [], skippedReason: reason };
}

export function ok(name: string, version: string, started: number, findings: RawToolFinding[], resultPath?: string): ToolExecutionResult {
  return { toolName: name, toolVersion: version, success: true, exitCode: 0, durationMs: Date.now() - started, findings, resultPath };
}

export function failed(name: string, version: string, started: number, findings: RawToolFinding[], errorSummary: string, exitCode = 1, resultPath?: string): ToolExecutionResult {
  return { toolName: name, toolVersion: version, success: false, exitCode, durationMs: Date.now() - started, findings, errorSummary, resultPath };
}

/** Only the real source tree is scanned; a URL-only target has nothing for a code tool to read. */
export function hasSource(sourcePath?: string): sourcePath is string {
  return Boolean(sourcePath && fs.existsSync(sourcePath));
}

const SECRET = /(password|passwd|pwd|secret|token|api[_-]?key|auth)/i;

/** Keeps a fingerprint of the secret for matching but never stores the secret itself. */
export function redactSecret(text: string): string {
  return (text || '')
    .replace(/\b(AKIA[0-9A-Z]{16})\b/g, '[aws-key]')
    .replace(/\b(gh[pousr]_[A-Za-z0-9]{20,})\b/g, '[github-token]')
    .replace(/\b(sk_(?:live|test)_[A-Za-z0-9]{10,})\b/g, '[stripe-key]')
    .replace(/(["']?(?:password|passwd|pwd|secret|token|api[_-]?key)["']?\s*[:=]\s*)(['"]?)[^'"\s,}]{3,}\2/gi, '$1$2[redacted]$2')
    .slice(0, 2000);
}

export function isLikelySecret(text: string): boolean {
  return SECRET.test(text);
}
