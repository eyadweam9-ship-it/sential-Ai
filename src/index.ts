import dotenv from 'dotenv';
dotenv.config();
process.on('uncaughtException', (err) => {
  console.error('❌ UNCAUGHT EXCEPTION:', err);
});
process.on('unhandledRejection', (reason) => {
  console.error('❌ UNHANDLED REJECTION:', reason);
});

import express, { Request, Response } from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import path from 'path';
import { prisma } from './config/db';
import { adminRouter } from './routes/admin.routes';
import { authRouter } from './routes/auth.routes';
import { projectsRouter } from './routes/projects.routes';
import { scanRouter } from './routes/scan.routes';
import { authorizationRouter } from './routes/authorization.routes';
import { findingsRouter } from './routes/findings.routes';
import { reportsRouter } from './routes/reports.routes';
import { threatIntelRouter } from './routes/threat-intel.routes';
import { aiChatRouter } from './routes/ai-chat.routes';

const app = express();
const port = process.env.PORT || 3000;

// Security headers. CSP is left off because the SPA relies on inline scripts/styles;
// everything else (X-Content-Type-Options, frameguard, HSTS, no X-Powered-By) is kept.
app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
  })
);

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

// Inbound API rate limiting to protect Sential's own endpoints from abuse / DoS.
// General limit is generous so live progress polling and dashboards are not blocked.
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, error: 'Too many requests. Please slow down and try again shortly.' },
});

// Strict limit on authentication to blunt credential brute-forcing.
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, error: 'Too many authentication attempts. Please wait 15 minutes and try again.' },
});

// Serve static frontend files
const rootDir = process.cwd();

// Block web access to the project's own internals. Serving process.cwd() as static otherwise
// exposed prisma/dev.db, .env, the TypeScript source, uploads and the downloaded tools to anyone.
const BLOCKED_STATIC = /(?:^|[\\/])(?:\.env|\.git|\.tools|src|prisma|node_modules|storage|uploads|dist|scripts|\.claude)(?:[\\/]|$)|\.(?:db|sqlite3?|ts|map|log|pem|key|md)$|package(?:-lock)?\.json$|tsconfig|\.bat$/i;
app.use((req: Request, res: Response, next) => {
  let decoded = req.path;
  try { decoded = decodeURIComponent(req.path); } catch { /* use raw */ }
  if (req.path.startsWith('/api/')) return next();
  if (BLOCKED_STATIC.test(decoded) || decoded.includes('..')) {
    res.status(404).send('Not found');
    return;
  }
  next();
});

app.use(express.static(rootDir, { dotfiles: 'deny', index: false }));
if (require('fs').existsSync(path.join(rootDir, 'public'))) {
  app.use(express.static(path.join(rootDir, 'public'), { dotfiles: 'deny', index: false }));
}

app.get('/', (req: Request, res: Response) => {
  res.sendFile(path.join(rootDir, 'index.html'));
});

app.get('/admin', (req: Request, res: Response) => {
  res.redirect('/admin/login');
});

app.get('/admin/login', (req: Request, res: Response) => {
  if (require('fs').existsSync(path.join(rootDir, 'admin', 'login.html'))) {
    res.sendFile(path.join(rootDir, 'admin', 'login.html'));
  } else {
    res.sendFile(path.join(rootDir, 'public', 'admin', 'login.html'));
  }
});

app.get('/admin/dashboard', (req: Request, res: Response) => {
  if (require('fs').existsSync(path.join(rootDir, 'admin', 'dashboard.html'))) {
    res.sendFile(path.join(rootDir, 'admin', 'dashboard.html'));
  } else {
    res.sendFile(path.join(rootDir, 'public', 'admin', 'dashboard.html'));
  }
});

app.get('/admin/add-admin', (req: Request, res: Response) => {
  if (require('fs').existsSync(path.join(rootDir, 'admin', 'add-admin.html'))) {
    res.sendFile(path.join(rootDir, 'admin', 'add-admin.html'));
  } else {
    res.sendFile(path.join(rootDir, 'public', 'admin', 'add-admin.html'));
  }
});

app.get(['/admin/Admin-management', '/admin/admin-management'], (req: Request, res: Response) => {
  if (require('fs').existsSync(path.join(rootDir, 'admin', 'Admin-management.html'))) {
    res.sendFile(path.join(rootDir, 'admin', 'Admin-management.html'));
  } else {
    res.sendFile(path.join(rootDir, 'public', 'admin', 'Admin-management.html'));
  }
});

app.get(['/login', '/login.html'], (req: Request, res: Response) => {
  res.sendFile(path.join(rootDir, 'login.html'));
});

app.get(['/signup', '/signup.html'], (req: Request, res: Response) => {
  res.sendFile(path.join(rootDir, 'signup.html'));
});

app.get(['/dashboard', '/dashboard.html'], (req: Request, res: Response) => {
  res.sendFile(path.join(rootDir, 'dashboard.html'));
});

// Public health check — registered before the routers because scanRouter is also mounted
// on '/api' and requires authentication for everything it receives.
app.get('/api/health', async (req: Request, res: Response) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.json({
      status: 'success',
      database: 'SQLite (prisma/dev.db)',
      message: 'Backend is connected to SQLite Database successfully!',
      timestamp: new Date(),
    });
  } catch (error) {
    res.status(500).json({
      status: 'error',
      database: 'SQLite (prisma/dev.db)',
      message: 'Database connection failed',
      error: (error as Error).message,
    });
  }
});

// Apply rate limiters before the routers (health check above stays unlimited).
app.use('/api', apiLimiter);
app.use('/api/auth', authLimiter);

app.use('/api/admin', adminRouter);
app.use('/api/auth', authRouter);
app.use('/api/projects', projectsRouter);
app.use('/api/authorization', authorizationRouter);
// The scan router is mounted once. It used to be mounted three times (/api/scans, /api/scan and
// bare /api), which made every scan route reachable under several paths and let its login guard
// answer for unrelated /api paths.
app.use('/api/scans', scanRouter);
app.use('/api/findings', findingsRouter);
app.use('/api/reports', reportsRouter);
app.use('/api/threat-intel', threatIntelRouter);
app.use('/api/ai', aiChatRouter);

// Keepalive timer for persistent server process
setInterval(() => {}, 60000);

// Note: the early prototype endpoints POST /api/users (unauthenticated user creation,
// including ADMIN role) and the legacy POST /api/scans/start were removed.
// Users register via POST /api/auth/signup (always USER role); admins are created via
// POST /api/admin/create-admin (admin-only). Scans start via the scan router.

app.listen(port, () => {
  console.log('\n======================================================');
  console.log(`🚀 Vulnerability Scanner Server running on http://localhost:${port}`);
  console.log(`🔐 Admin Login Page: http://localhost:${port}/admin/login`);
  console.log(`📊 Admin Dashboard: http://localhost:${port}/admin/dashboard`);
  console.log(`👤 User Signup: http://localhost:${port}/signup.html`);
  console.log(`🔑 User Login: http://localhost:${port}/login.html`);
  console.log(`🩺 Database Health Check: http://localhost:${port}/api/health`);
  console.log('📦 Database Engine: SQLite (prisma/dev.db)');
  console.log('======================================================\n');
});
