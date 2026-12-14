import { prisma } from '../config/db';

// Tools that read the source code (static analysis / dependency scanning).
const CODE_TOOLS = new Set(['SEMGREP', 'CODEQL', 'GITLEAKS', 'CHECKOV', 'NPM_AUDIT', 'OSV_SCANNER', 'TRIVY']);

export function normalizeCwe(cwe?: string | null): string | null {
  if (!cwe) return null;
  const m = /CWE[-\s]?(\d+)/i.exec(cwe);
  if (!m) return null;
  // CWE-200 (information exposure) and CWE-noinfo are too generic to correlate on reliably.
  if (['200', '1', '0'].includes(m[1])) return null;
  return `CWE-${m[1]}`;
}

export interface CorrelationResult {
  correlatedPairs: number;
  confirmedByCode: number;
}

/**
 * Links a weakness found in the source code (SAST) to the same weakness seen on the running site
 * (DAST) when they share a specific CWE. A flaw proven in both places is far more credible than one
 * seen in only one, so the live finding is raised to CONFIRMED and each side records the other under
 * its related findings. This is the single most useful signal that separates a real issue from noise.
 */
export async function correlateFindings(scanId: number): Promise<CorrelationResult> {
  const findings = await prisma.finding.findMany({
    where: { scanId },
    select: { id: true, toolName: true, title: true, cwe: true, confidence: true, verificationStatus: true, relatedFindingsJson: true },
  });

  const byCwe = new Map<string, typeof findings>();
  for (const f of findings) {
    const cwe = normalizeCwe(f.cwe);
    if (!cwe) continue;
    (byCwe.get(cwe) || byCwe.set(cwe, []).get(cwe)!).push(f);
  }

  let correlatedPairs = 0;
  let confirmedByCode = 0;

  for (const [cwe, group] of byCwe) {
    const codeSide = group.filter((f) => CODE_TOOLS.has(f.toolName));
    const liveSide = group.filter((f) => !CODE_TOOLS.has(f.toolName));
    if (!codeSide.length || !liveSide.length) continue;

    for (const live of liveSide) {
      for (const code of codeSide) {
        correlatedPairs++;
        await addRelated(live, { id: code.id, tool: code.toolName, title: code.title });
        await addRelated(code, { id: live.id, tool: live.toolName, title: live.title });
      }
      // The live finding is corroborated by code evidence of the same weakness class.
      if (live.verificationStatus !== 'VERIFIED') {
        await prisma.finding.update({
          where: { id: live.id },
          data: {
            confidence: 'CONFIRMED',
            verificationStatus: 'VERIFIED',
          },
        });
        confirmedByCode++;
      }
    }
  }

  return { correlatedPairs, confirmedByCode };
}

async function addRelated(finding: { id: number; relatedFindingsJson: string | null }, rel: { id: number; tool: string; title: string }): Promise<void> {
  type Rel = { id?: number; tool?: string; title: string };
  // De-duplication stores an object ({ rootCauseGroup, occurrences, related: [...] }); older rows hold a bare array.
  let parsed: unknown = null;
  try { parsed = finding.relatedFindingsJson ? JSON.parse(finding.relatedFindingsJson) : null; } catch { parsed = null; }
  const container: Record<string, unknown> | null = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  const list: Rel[] = Array.isArray(parsed) ? (parsed as Rel[]) : container && Array.isArray(container.related) ? (container.related as Rel[]) : [];
  if (list.some((r) => r && r.id === rel.id)) return;
  list.push(rel);
  const value = container ? { ...container, related: list } : list;
  await prisma.finding.update({ where: { id: finding.id }, data: { relatedFindingsJson: JSON.stringify(value) } }).catch(() => null);
}
