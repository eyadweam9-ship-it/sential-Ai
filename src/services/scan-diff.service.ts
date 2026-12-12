import { prisma } from '../config/db';

export interface ScanDiff {
  previousScanId: number | null;
  newCount: number;
  fixedCount: number;
  unchangedCount: number;
  new: Array<{ title: string; severity: string; fingerprint: string }>;
  fixed: Array<{ title: string; severity: string; fingerprint: string }>;
}

/**
 * Compares this scan with the previous completed scan of the same target and reports what changed:
 * findings that appeared (new), findings that are gone (fixed), and findings still present
 * (unchanged). Matching is by fingerprint, which is keyed on the target (not the scan id), so a
 * finding matches its earlier self across runs.
 */
export async function diffAgainstPreviousScan(scanId: number): Promise<ScanDiff> {
  const scan = await prisma.scan.findUnique({ where: { id: scanId }, select: { targetId: true } });
  const empty: ScanDiff = { previousScanId: null, newCount: 0, fixedCount: 0, unchangedCount: 0, new: [], fixed: [] };
  if (!scan) return empty;

  const previous = await prisma.scan.findFirst({
    where: { targetId: scan.targetId, id: { lt: scanId }, status: { in: ['COMPLETED', 'PARTIAL', 'COMPLETED_WITH_ERRORS'] } },
    orderBy: { id: 'desc' },
    select: { id: true },
  });
  if (!previous) return empty;

  const [current, prior] = await Promise.all([
    prisma.finding.findMany({ where: { scanId }, select: { title: true, severity: true, fingerprint: true } }),
    prisma.finding.findMany({ where: { scanId: previous.id }, select: { title: true, severity: true, fingerprint: true } }),
  ]);

  const priorByFp = new Map(prior.map((f) => [f.fingerprint, f]));
  const currentByFp = new Map(current.map((f) => [f.fingerprint, f]));

  const isNew = current.filter((f) => !priorByFp.has(f.fingerprint));
  const isFixed = prior.filter((f) => !currentByFp.has(f.fingerprint));
  const unchanged = current.filter((f) => priorByFp.has(f.fingerprint));

  return {
    previousScanId: previous.id,
    newCount: isNew.length,
    fixedCount: isFixed.length,
    unchangedCount: unchanged.length,
    new: isNew.map((f) => ({ title: f.title, severity: f.severity, fingerprint: f.fingerprint })),
    fixed: isFixed.map((f) => ({ title: f.title, severity: f.severity, fingerprint: f.fingerprint })),
  };
}
