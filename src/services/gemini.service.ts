import { ENV } from '../config/env';
import { requestSignal } from '../scanner/cancellation';

/**
 * One place that talks to Google Gemini. The model is configurable (GEMINI_MODEL) because Google
 * retires model names over time: the old hard-coded "gemini-1.5-flash" no longer answers.
 * The key goes in a header, not the URL, so it never lands in logs or error messages.
 */

export interface GeminiContent {
  role?: 'user' | 'model';
  parts: Array<{ text: string }>;
}

export type GeminiResult =
  | { ok: true; text: string; model: string }
  | { ok: false; reason: 'no-key' | 'http-error' | 'empty' | 'network'; status?: number; message: string; model: string };

export function geminiModel(): string {
  return (process.env.GEMINI_MODEL || ENV.GEMINI_MODEL || 'gemini-3.5-flash-lite').trim();
}

/** Primary model, then backups (GEMINI_FALLBACK_MODELS, comma-separated) for when it is busy or retired. */
export function geminiModels(): string[] {
  const backups = (process.env.GEMINI_FALLBACK_MODELS || 'gemini-flash-lite-latest').split(',').map((m) => m.trim()).filter(Boolean);
  return [...new Set([geminiModel(), ...backups])];
}

export function geminiConfigured(): boolean {
  return Boolean((process.env.GEMINI_API_KEY || ENV.GEMINI_API_KEY || '').trim());
}

/** Busy (429/503), retired or unknown (404), or no answer in time: worth trying the next model. */
function worthRetrying(r: GeminiResult): boolean {
  return !r.ok && (r.reason === 'network' || r.status === 404 || r.status === 429 || r.status === 503);
}

export async function geminiGenerate(
  contents: GeminiContent[],
  generationConfig: Record<string, unknown> = {},
  timeoutMs = 20_000,
  systemInstruction?: string
): Promise<GeminiResult> {
  let last: GeminiResult | null = null;
  for (const model of geminiModels()) {
    last = await geminiGenerateWith(model, contents, generationConfig, timeoutMs, systemInstruction);
    if (last.ok || !worthRetrying(last)) return last;
  }
  return last!;
}

async function geminiGenerateWith(
  model: string,
  contents: GeminiContent[],
  generationConfig: Record<string, unknown> = {},
  timeoutMs = 20_000,
  systemInstruction?: string
): Promise<GeminiResult> {
  const key = (process.env.GEMINI_API_KEY || ENV.GEMINI_API_KEY || '').trim();
  if (!key) return { ok: false, reason: 'no-key', message: 'GEMINI_API_KEY is not set in .env', model };

  try {
    const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
      body: JSON.stringify({
        contents,
        generationConfig,
        ...(systemInstruction ? { systemInstruction: { parts: [{ text: systemInstruction }] } } : {}),
      }),
      signal: requestSignal(timeoutMs),
    });
    if (!res.ok) {
      let message = `HTTP ${res.status}`;
      try {
        const body = (await res.json()) as any;
        if (body?.error?.message) message = `HTTP ${res.status}: ${body.error.message}`;
      } catch { /* keep the status */ }
      return { ok: false, reason: 'http-error', status: res.status, message, model };
    }
    const data = (await res.json()) as any;
    const text = (data?.candidates?.[0]?.content?.parts || []).map((p: any) => p?.text || '').join('').trim();
    if (!text) return { ok: false, reason: 'empty', message: 'Gemini returned no text', model };
    return { ok: true, text, model };
  } catch (err) {
    return { ok: false, reason: 'network', message: (err as Error).message, model };
  }
}
