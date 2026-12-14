import dotenv from 'dotenv';
dotenv.config();

export const ENV = {
  PORT: Number(process.env.PORT || 3000),
  NODE_ENV: process.env.NODE_ENV || 'development',
  DATABASE_URL: process.env.DATABASE_URL || 'file:./dev.db',
  REDIS_URL: process.env.REDIS_URL || 'redis://127.0.0.1:6379',
  OPENAI_API_KEY: process.env.OPENAI_API_KEY || '',
  GEMINI_API_KEY: process.env.GEMINI_API_KEY || '',
  // Google retires model names; override here without touching code.
  GEMINI_MODEL: process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
  STORAGE_DIR: process.env.STORAGE_DIR || 'storage',
  MAX_UPLOAD_SIZE_MB: Number(process.env.MAX_UPLOAD_SIZE_MB || 50),
  // Presentation-only switch: lets the fictional demo domains skip DNS/file ownership checks.
  // Off by default so the Authorization Gate cannot be bypassed in normal operation.
  DEMO_MODE: String(process.env.DEMO_MODE || '').toLowerCase() === 'true',
};

/**
 * True only when DEMO_MODE is on AND the host is one of the fictional demo domains.
 * Real hosts (even ones containing the word "demo") never qualify.
 */
export function isDemoHost(hostname: string): boolean {
  if (!ENV.DEMO_MODE) return false;
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  return host === 'northstar.io' || host.endsWith('.northstar.io') || host === 'demo.sential.local';
}
