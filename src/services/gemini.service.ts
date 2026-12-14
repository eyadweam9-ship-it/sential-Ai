import { ENV } from '../config/env';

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
  return (process.env.GEMINI_MODEL || ENV.GEMINI_MODEL || 'gemini-2.5-flash').trim();
}

export function geminiConfigured(): boolean {
  return Boolean((process.env.GEMINI_API_KEY || ENV.GEMINI_API_KEY || '').trim());
}

export async function geminiGenerate(
  contents: GeminiContent[],
  generationConfig: Record<string, unknown> = {},
  timeoutMs = 20_000,
  systemInstruction?: string
): Promise<GeminiResult> {
  const model = geminiModel();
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
      signal: AbortSignal.timeout(timeoutMs),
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
