import { prisma } from '../config/db';

/** Short, human-readable name for a target: the host of a URL, or the folder/file name of uploaded code. */
export function targetDisplayName(location?: string | null): string {
  const raw = (location || '').trim();
  if (!raw) return '';
  if (/^https?:\/\//i.test(raw)) {
    try { return new URL(raw).host; } catch { return raw; }
  }
  const base = raw.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || raw;
  return base.replace(/^\d{10,}-/, '');
}

/**
 * Files a target under the project named after it, so scans of the same site or the same
 * code folder always land together and a second scan never creates a duplicate project.
 */
export async function autoProjectFor(userId: number, targetLocation: string, isCode: boolean): Promise<number> {
  const name = (targetDisplayName(targetLocation) || 'Untitled target').slice(0, 120);
  const existing = await prisma.project.findFirst({ where: { userId, name }, orderBy: { id: 'asc' } });
  if (existing) return existing.id;
  const created = await prisma.project.create({
    data: {
      userId,
      name,
      description: isCode ? 'Source code analysed with static (SAST) tools' : `Web application at ${name}`,
    },
  });
  await prisma.auditLog
    .create({ data: { userId, action: 'PROJECT_AUTO_CREATE', details: `Project "${name}" (#${created.id}) created for its first scan.` } })
    .catch(() => null);
  return created.id;
}
