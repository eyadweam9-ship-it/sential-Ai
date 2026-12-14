/**
 * The one Security Score formula used everywhere (dashboard, reports, AI summary, attack graph).
 *
 *   score = 100 - (25 x Critical + 15 x High + 8 x Medium + 3 x Low), kept within [15, 100]
 *
 * The floor of 15 keeps a very noisy scan from reading as "0 / no security at all".
 * The frontend (assets/js/app.js) mirrors these weights; change both together.
 */
export const SCORE_WEIGHTS = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 3 } as const;
export const SCORE_FLOOR = 15;

export interface SeverityCounts {
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
}

export function computeSecurityScore(counts: SeverityCounts): number {
  const penalty =
    (counts.critical || 0) * SCORE_WEIGHTS.CRITICAL +
    (counts.high || 0) * SCORE_WEIGHTS.HIGH +
    (counts.medium || 0) * SCORE_WEIGHTS.MEDIUM +
    (counts.low || 0) * SCORE_WEIGHTS.LOW;
  return Math.max(SCORE_FLOOR, Math.min(100, 100 - penalty));
}

export function countBySeverity(findings: Array<{ severity?: string | null }>): Required<SeverityCounts> {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    switch ((f.severity || '').toUpperCase()) {
      case 'CRITICAL': counts.critical++; break;
      case 'HIGH': counts.high++; break;
      case 'MEDIUM': counts.medium++; break;
      case 'LOW': counts.low++; break;
    }
  }
  return counts;
}
