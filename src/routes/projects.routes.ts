import { Router, Response } from 'express';
import { prisma } from '../config/db';
import { requireAuth, AuthenticatedRequest } from '../middlewares/auth.middleware';

export const projectsRouter = Router();

// All project management requires a logged-in user.
projectsRouter.use(requireAuth);

function isAdmin(req: AuthenticatedRequest): boolean {
  return !!(req.user && req.user.role && req.user.role.toUpperCase() === 'ADMIN');
}

/**
 * GET /api/projects
 * List the current user's projects (admins see all), with target and scan counts.
 */
projectsRouter.get('/', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const user = req.user!;
    const where = isAdmin(req) ? {} : { userId: user.id };
    const projects = await prisma.project.findMany({
      where,
      orderBy: { id: 'desc' },
      include: {
        _count: { select: { targets: true, reports: true } },
        targets: { select: { id: true, url: true, environment: true, authorizationStatus: true } },
      },
    });
    res.json({ success: true, count: projects.length, projects });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/projects
 * Create a new project for the current user.
 */
projectsRouter.post('/', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const user = req.user!;
    const { name, description } = req.body;
    if (!name || !String(name).trim()) {
      res.status(400).json({ success: false, error: 'Project name is required.' });
      return;
    }
    const project = await prisma.project.create({
      data: {
        userId: user.id,
        name: String(name).trim().slice(0, 120),
        description: description ? String(description).slice(0, 1000) : null,
      },
    });
    await prisma.auditLog
      .create({ data: { userId: user.id, action: 'PROJECT_CREATE', details: `Created project "${project.name}" (#${project.id}).` } })
      .catch(() => null);
    res.status(201).json({ success: true, project });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * GET /api/projects/:id
 * Fetch one project with its targets and recent scans (ownership enforced).
 */
projectsRouter.get('/:id', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const user = req.user!;
    const id = Number(req.params.id);
    if (!id || isNaN(id)) {
      res.status(400).json({ success: false, error: 'Valid project ID required.' });
      return;
    }
    const project = await prisma.project.findUnique({
      where: { id },
      include: {
        targets: { include: { scans: { orderBy: { id: 'desc' }, take: 10 } } },
      },
    });
    if (!project) {
      res.status(404).json({ success: false, error: 'Project not found.' });
      return;
    }
    if (!isAdmin(req) && project.userId !== user.id) {
      res.status(403).json({ success: false, error: 'Access denied: this project is not yours.' });
      return;
    }
    res.json({ success: true, project });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * PUT /api/projects/:id
 * Rename / re-describe a project (ownership enforced).
 */
projectsRouter.put('/:id', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const user = req.user!;
    const id = Number(req.params.id);
    const { name, description, status } = req.body;
    const existing = await prisma.project.findUnique({ where: { id } });
    if (!existing) {
      res.status(404).json({ success: false, error: 'Project not found.' });
      return;
    }
    if (!isAdmin(req) && existing.userId !== user.id) {
      res.status(403).json({ success: false, error: 'Access denied: this project is not yours.' });
      return;
    }
    const project = await prisma.project.update({
      where: { id },
      data: {
        ...(name ? { name: String(name).trim().slice(0, 120) } : {}),
        ...(description !== undefined ? { description: description ? String(description).slice(0, 1000) : null } : {}),
        ...(status ? { status: String(status) } : {}),
      },
    });
    res.json({ success: true, project });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * DELETE /api/projects/:id
 * Delete a project and everything under it (targets, scans, findings cascade).
 */
projectsRouter.delete('/:id', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const user = req.user!;
    const id = Number(req.params.id);
    const existing = await prisma.project.findUnique({ where: { id } });
    if (!existing) {
      res.status(404).json({ success: false, error: 'Project not found.' });
      return;
    }
    if (!isAdmin(req) && existing.userId !== user.id) {
      res.status(403).json({ success: false, error: 'Access denied: this project is not yours.' });
      return;
    }
    await prisma.project.delete({ where: { id } });
    await prisma.auditLog
      .create({ data: { userId: user.id, action: 'PROJECT_DELETE', details: `Deleted project "${existing.name}" (#${id}).` } })
      .catch(() => null);
    res.json({ success: true, message: `Project #${id} deleted.` });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});
