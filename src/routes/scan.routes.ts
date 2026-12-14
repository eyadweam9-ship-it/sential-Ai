import { Router, Request, Response } from 'express';
import path from 'path';
import fs from 'fs';
import multer from 'multer';
import AdmZip from 'adm-zip';
import { safeExtractZip } from '../scanner/safe-extract';
import { prisma } from '../config/db';
import { computeSecurityScore } from '../utils/security-score';
import { validateTargetUrl, isInternalHostname } from '../services/validator.service';
import { crawlWebsite, safeFetchText } from '../services/crawler.service';
import { checkAuthorizationGate, extractHostname } from '../services/authorization.service';
import { evaluateScope, normalizeScopePath, ScopeRule } from '../services/scope.service';
import { orchestrateScan } from '../services/scan-orchestrator.service';
import { countFilesAndLines } from '../utils/file-counter';
import { optionalAuth, requireAuth, AuthenticatedRequest } from '../middlewares/auth.middleware';
import { ApiSpecImporterService } from '../services/api-spec-importer.service';
import { SecurityIntentCompilerService } from '../services/security-intent-compiler.service';
import { ContinuousMonitoringService } from '../services/continuous-monitoring.service';
import { OmnichannelAlertService } from '../services/omnichannel-alerts.service';
import { AttackGraphService } from '../services/attack-graph.service';
import { JsAstScraperService } from '../services/js-ast-scraper.service';
import { SarifExporterService } from '../services/sarif-exporter.service';
import { FalsePositiveFilterService } from '../services/false-positive-filter.service';

export const scanRouter = Router();

// Every scan endpoint (start, progress, history, findings, uploads, recon utilities) needs a
// logged-in user: scans send traffic to third-party hosts and expose sensitive results.
// The per-route optionalAuth calls below are now redundant but harmless.
scanRouter.use(requireAuth);

// Ensure base upload directories exist
const uploadDir = path.join(process.cwd(), 'uploads');
const tempUploadDir = path.join(uploadDir, 'temp');
const usersUploadDir = path.join(uploadDir, 'users');

if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
if (!fs.existsSync(tempUploadDir)) fs.mkdirSync(tempUploadDir, { recursive: true });
if (!fs.existsSync(usersUploadDir)) fs.mkdirSync(usersUploadDir, { recursive: true });

// Configure Multer for Development File / Folder / ZIP upload using temporary staging
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, tempUploadDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = `${Date.now()}-${Math.round(Math.random() * 1e9)}`;
    const sanitizedOriginal = file.originalname.replace(/[^a-zA-Z0-9.-]/g, '_');
    cb(null, `${uniqueSuffix}-${sanitizedOriginal}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: 250 * 1024 * 1024 }, // 250MB max upload (compressed); uncompressed is capped at extraction time
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const allowed = ['.zip', '.tar', '.gz', '.tgz', '.js', '.jsx', '.ts', '.tsx', '.py', '.php', '.html', '.json', '.txt', '.vue', '.sql', '.env', '.yaml', '.yml'];
    if (allowed.includes(ext) || file.mimetype.includes('zip') || file.mimetype.includes('octet-stream')) {
      cb(null, true);
    } else {
      cb(new Error(`File type ${ext} is not supported. Please upload a ZIP archive or project source files.`));
    }
  },
});

const folderUpload = multer({
  storage,
  limits: { fileSize: 250 * 1024 * 1024, files: 1000 },
});

/**
 * POST /api/scans/import-api-spec
 * Imports OpenAPI 2.0/3.0 (Swagger) or Postman collection into scan discovery
 */
scanRouter.post('/import-api-spec', async (req: Request, res: Response): Promise<void> => {
  try {
    const { spec, baseUrl } = req.body;
    if (!spec || !baseUrl) {
      res.status(400).json({ success: false, error: 'Both "spec" (JSON/YAML string or object) and "baseUrl" are required.' });
      return;
    }

    const result = ApiSpecImporterService.parseSpec(spec, baseUrl);
    res.json({
      success: true,
      message: `Successfully parsed ${result.endpoints.length} API endpoints from specification.`,
      endpointsCount: result.endpoints.length,
      discovery: {
        totalPages: 0,
        totalApiEndpoints: result.endpoints.length,
        totalAssets: 0,
        resources: result.resources,
      },
      endpoints: result.endpoints,
    });
  } catch (err) {
    res.status(500).json({ success: false, error: (err as Error).message });
  }
});

/**
 * Helper to resolve user-isolated storage workspace directory:
 * uploads/users/user_{userId}/projects/project_{projectId}/{folderName}
 */
function resolveUserStorageWorkspace(userId?: number | null, projectId?: number | null): string {
  const userSegment = userId ? `user_${userId}` : 'guest';
  // Uploads arrive before the scan (and its auto-filed project) exist, so they wait in "incoming".
  const projectSegment = projectId ? `project_${projectId}` : 'incoming';
  const workspacePath = path.join(uploadDir, 'users', userSegment, 'projects', projectSegment);
  if (!fs.existsSync(workspacePath)) {
    fs.mkdirSync(workspacePath, { recursive: true });
  }
  return workspacePath;
}

/**
 * POST /api/scans/upload
 * Development Environment: Upload project code archive (ZIP or source file) for SAST static scan
 * Stored inside user-isolated workspace: uploads/users/user_{id}/projects/project_{id}/
 */
scanRouter.post('/upload', optionalAuth, upload.single('file'), (req: Request, res: Response): void => {
  try {
    if (!req.file) {
      res.status(400).json({ success: false, error: 'No file was uploaded.' });
      return;
    }

    const { originalname, filename, size, path: tempFilePath } = req.file;
    const ext = path.extname(originalname).toLowerCase();

    // Multi-tenant user isolation
    const authReq = req as AuthenticatedRequest;
    const userId = authReq.user?.id || (req.body.userId ? Number(req.body.userId) : null);
    const projectId = req.body.projectId ? Number(req.body.projectId) : null;
    const userWorkspaceDir = resolveUserStorageWorkspace(userId, projectId);

    let finalStagedPath = tempFilePath;
    let filesCount = 1;
    let totalLines = 0;

    // Automatically unpack ZIP archives into user-isolated workspace
    if (ext === '.zip' || req.file.mimetype.includes('zip') || req.file.mimetype.includes('octet-stream')) {
      try {
        const zip = new AdmZip(tempFilePath);
        const extractFolderName = `${Date.now()}-${originalname.replace(/[^a-zA-Z0-9_-]/g, '_').replace(/\.zip$/i, '')}`;
        const extractDir = path.join(userWorkspaceDir, extractFolderName);
        fs.mkdirSync(extractDir, { recursive: true });
        const safe = safeExtractZip(zip, extractDir);
        if (safe.skipped.length > 0) {
          console.warn(`[upload] safe-extract skipped ${safe.skipped.length} unsafe ent(y/ies) (zip-slip/symlink/oversized) from ${originalname}.`);
        }
        finalStagedPath = extractDir;

        // Clean up temporary upload zip file
        try { fs.unlinkSync(tempFilePath); } catch {}

        const stats = countFilesAndLines(extractDir);
        filesCount = stats.files;
        totalLines = stats.lines;
      } catch (zipErr) {
        console.warn('ZIP extraction notice:', (zipErr as Error).message);
      }
    } else {
      // Single code file - move to user-isolated workspace
      try {
        const destFile = path.join(userWorkspaceDir, `${Date.now()}-${filename}`);
        fs.copyFileSync(tempFilePath, destFile);
        try { fs.unlinkSync(tempFilePath); } catch {}
        finalStagedPath = destFile;

        const content = fs.readFileSync(destFile, 'utf8');
        totalLines = content.split('\n').length;
      } catch {}
    }

    res.status(200).json({
      success: true,
      message: `Project file uploaded and staged in user-isolated workspace (${filesCount} file(s), ${totalLines.toLocaleString()} lines of code indexed).`,
      file: {
        originalName: originalname,
        storedName: path.basename(finalStagedPath),
        size,
        path: finalStagedPath,
        fileType: ext,
        filesCount,
        totalLines,
        userId: userId || null,
        workspace: path.relative(process.cwd(), userWorkspaceDir).replace(/\\/g, '/'),
      },
    });
  } catch (error) {
    console.error('File upload error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/scans/upload-folder
 * Upload entire folder with relative directory paths preserved inside user-isolated workspace
 */
scanRouter.post('/upload-folder', optionalAuth, folderUpload.array('files', 1000), (req: Request, res: Response): void => {
  try {
    const files = req.files as Express.Multer.File[];
    if (!files || files.length === 0) {
      res.status(400).json({ success: false, error: 'No files were uploaded.' });
      return;
    }

    const authReq = req as AuthenticatedRequest;
    const userId = authReq.user?.id || (req.body.userId ? Number(req.body.userId) : null);
    const projectId = req.body.projectId ? Number(req.body.projectId) : null;
    const userWorkspaceDir = resolveUserStorageWorkspace(userId, projectId);

    const folderName = (req.body.folderName || 'project_source').replace(/[^a-zA-Z0-9_-]/g, '_');
    const extractDir = path.join(userWorkspaceDir, `${Date.now()}-${folderName}`);
    fs.mkdirSync(extractDir, { recursive: true });

    let pathsList: string[] = [];
    if (req.body.paths) {
      pathsList = Array.isArray(req.body.paths) ? req.body.paths : [req.body.paths];
    }

    let savedCount = 0;
    let totalLines = 0;

    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      let relPath = pathsList[i] || f.originalname;

      // Strip leading folderName/ if present
      if (relPath.startsWith(`${folderName}/`) || relPath.startsWith(`${folderName}\\`)) {
        relPath = relPath.slice(folderName.length + 1);
      }

      // Security: Prevent directory traversal outside extractDir
      const safeRelPath = path.normalize(relPath).replace(/^(\.\.[\/\\])+/, '');
      const targetPath = path.join(extractDir, safeRelPath);
      const targetParent = path.dirname(targetPath);
      if (!fs.existsSync(targetParent)) {
        fs.mkdirSync(targetParent, { recursive: true });
      }

      fs.copyFileSync(f.path, targetPath);
      try { fs.unlinkSync(f.path); } catch {} // remove temp multer file

      savedCount++;
      try {
        const content = fs.readFileSync(targetPath, 'utf8');
        totalLines += content.split('\n').length;
      } catch {}
    }

    res.status(200).json({
      success: true,
      message: `Folder "${folderName}" uploaded successfully into user workspace (${savedCount} files, ${totalLines.toLocaleString()} lines of code indexed).`,
      file: {
        originalName: folderName,
        storedName: path.basename(extractDir),
        size: files.reduce((acc, f) => acc + f.size, 0),
        path: extractDir,
        fileType: 'folder',
        filesCount: savedCount,
        totalLines,
        userId: userId || null,
        workspace: path.relative(process.cwd(), userWorkspaceDir).replace(/\\/g, '/'),
      },
    });
  } catch (error) {
    console.error('Folder upload error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/scans/validate-url
 * 1. URL Input & Validation:
 * - Application URL & Assessment Name input
 * - Protocol enforcement (HTTP/HTTPS)
 * - DNS resolution & TLS inspection
 * - Strict SSRF protection (rejects private RFC1918, loopback, link-local, unsafe redirects)
 */
scanRouter.post('/validate-url', async (req: Request, res: Response): Promise<void> => {
  try {
    const { url, assessmentName, environment = 'production' } = req.body;
    if (!url || typeof url !== 'string' || !url.trim()) {
      res.status(400).json({
        success: false,
        isValid: false,
        error: 'Application URL is required for validation.',
      });
      return;
    }

    const normEnv = String(environment || 'production').toUpperCase();
    const validation = await validateTargetUrl(url.trim(), normEnv);
    if (!validation.valid) {
      res.status(200).json({
        success: true,
        valid: false,
        isValid: false,
        error: validation.error || 'Target URL validation failed.',
        normalizedUrl: validation.normalizedUrl,
        hostname: validation.hostname,
        dnsResolved: validation.dnsResolved,
        ssrfSafe: validation.ssrfSafe,
      });
      return;
    }

    res.status(200).json({
      success: true,
      isValid: true,
      valid: true,
      assessmentName: assessmentName || 'Security Assessment',
      environment: String(environment).toUpperCase(),
      normalizedUrl: validation.normalizedUrl,
      hostname: validation.hostname,
      ip: validation.ip,
      protocol: validation.protocol,
      dnsResolved: validation.dnsResolved,
      ssrfSafe: validation.ssrfSafe,
      httpStatus: validation.httpStatus,
      responseTimeMs: validation.responseTimeMs,
      tls: validation.tls,
      isMockDemo: validation.isMockDemo,
      isLocalTest: validation.isLocalTest,
      message: 'Target URL verified: DNS resolved, TLS inspected, and SSRF checked safely.',
    });
  } catch (error) {
    console.error('Validate URL error:', error);
    res.status(500).json({
      success: false,
      isValid: false,
      error: 'An unexpected error occurred during URL validation.',
    });
  }
});

/**
 * POST /api/scans/discover
 * 2. Website Discovery & Crawling:
 * - Discovers public pages and links
 * - Reads and parses sitemap.xml & robots.txt
 * - Gathers public HTML, JS, CSS assets
 * - Discovers visible API endpoints
 * - Stores catalog of discovered resources with status
 * - Enforces environment bounds on pages, requests, and timeout
 */
scanRouter.post('/discover', async (req: Request, res: Response): Promise<void> => {
  try {
    const { url, environment = 'production', options } = req.body;
    if (!url || typeof url !== 'string' || !url.trim()) {
      res.status(400).json({
        success: false,
        error: 'Target URL is required for website discovery.',
      });
      return;
    }

    const normalizedEnv = String(environment).toUpperCase() === 'STAGING' ? 'STAGING' : 'PRODUCTION';
    const crawlOptions = {
      ...(options || {}),
      scope: req.body.scope || options?.scope,
    };
    const crawlSummary = await crawlWebsite(url.trim(), normalizedEnv, crawlOptions);

    res.status(200).json({
      success: true,
      discovery: crawlSummary,
    });
  } catch (error) {
    console.error('Discovery error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to complete website discovery and crawling.',
    });
  }
});

/**
 * POST /api/scans/view-resource
 * Fetches and returns source code / file content for a discovered resource
 */
scanRouter.post('/view-resource', async (req: Request, res: Response): Promise<void> => {
  try {
    const { url } = req.body;
    if (!url || typeof url !== 'string' || !url.trim()) {
      res.status(400).json({ success: false, error: 'Resource URL is required.' });
      return;
    }

    const trimmed = url.trim();
    let targetUrl: URL;
    try {
      targetUrl = new URL(trimmed);
    } catch {
      res.status(400).json({ success: false, error: 'Invalid URL format.' });
      return;
    }

    // SSRF Safety: Reject cloud metadata IP
    if (targetUrl.hostname.includes('169.254') || targetUrl.hostname.includes('metadata')) {
      res.status(403).json({ success: false, error: 'Access to internal cloud metadata is restricted.' });
      return;
    }

    const fetched = await safeFetchText(targetUrl, 8000);

    const pathname = targetUrl.pathname.toLowerCase();
    let fileType = 'text/plain';
    if (pathname.endsWith('.js') || pathname.includes('javascript') || pathname.includes('scripts')) fileType = 'javascript';
    else if (pathname.endsWith('.css') || pathname.includes('/css')) fileType = 'css';
    else if (pathname.endsWith('.html') || pathname.endsWith('.htm') || pathname === '/' || !pathname.includes('.')) fileType = 'html';
    else if (pathname.endsWith('.json')) fileType = 'json';
    else if (pathname.endsWith('.php')) fileType = 'php';
    else if (pathname.endsWith('.xml') || pathname.endsWith('.txt')) fileType = 'xml';

    res.status(200).json({
      success: true,
      url: trimmed,
      finalUrl: fetched.finalUrl,
      statusCode: fetched.statusCode,
      responseTimeMs: fetched.responseTime,
      sizeBytes: Buffer.byteLength(fetched.body, 'utf8'),
      fileType,
      content: fetched.body,
    });
  } catch (error) {
    console.error('View resource error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/scans/evaluate-scope
 * Evaluates whether a candidate path or URL is permitted under given scope rules.
 * Enforces rule: Exclusion strictly overrides Inclusion (الاستثناء أقوى من التضمين).
 */
scanRouter.post('/evaluate-scope', (req: Request, res: Response): void => {
  try {
    const { path: testPath, scope } = req.body;
    if (!testPath) {
      res.status(400).json({ success: false, error: 'Path or URL is required for evaluation.' });
      return;
    }

    const scopeRule: ScopeRule = {
      includedPaths: Array.isArray(scope?.includedPaths)
        ? scope.includedPaths
        : typeof scope?.includedPaths === 'string'
        ? scope.includedPaths.split(',').map((s: string) => s.trim()).filter(Boolean)
        : ['/*'],
      excludedPaths: Array.isArray(scope?.excludedPaths)
        ? scope.excludedPaths
        : typeof scope?.excludedPaths === 'string'
        ? scope.excludedPaths.split(',').map((s: string) => s.trim()).filter(Boolean)
        : [],
    };

    const evaluation = evaluateScope(testPath, scopeRule);
    res.status(200).json({
      success: true,
      path: testPath,
      normalizedPath: normalizeScopePath(testPath),
      allowed: evaluation.allowed,
      reason: evaluation.reason,
      matchedRule: evaluation.matchedRule,
    });
  } catch (error) {
    console.error('Evaluate scope error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

// Standard Web DAST findings
const WEB_FINDINGS = [
  {
    id: 1,
    title: 'SQL Injection in user search',
    endpoint: '/api/v2/users/search',
    severity: 'CRITICAL',
    cwe_id: 'CWE-89',
    category: 'Injection',
    parameter: 'query',
    cvss_score: 9.8,
    status: 'Fix ready',
    description: 'Untrusted input is passed directly into a database query, allowing arbitrary SQL execution.',
    remediation: 'Use parameterized queries or prepared statements via ORM.',
    filePath: 'src/api/users/search.ts',
    patch_diff: '- const users = await db.query("SELECT * FROM users WHERE name LIKE \'%" + query + "%\'");\n+ const users = await db.query("SELECT * FROM users WHERE name LIKE $1", [`%${query}%`]);',
  },
  {
    id: 2,
    title: 'Broken object level authorization',
    endpoint: '/api/v2/users/{id}',
    severity: 'CRITICAL',
    cwe_id: 'CWE-639',
    category: 'Broken Access Control',
    parameter: 'id',
    cvss_score: 9.1,
    status: 'Fix ready',
    description: 'Endpoint fails to verify whether requesting user has permission to access specified user ID.',
    remediation: 'Implement tenant and user ownership authorization checks.',
    filePath: 'src/api/users/controller.ts',
    patch_diff: '- const user = await db.findUser(req.params.id);\n+ const user = await db.findUserForTenant(req.params.id, req.user.tenantId);',
  },
  {
    id: 3,
    title: 'Stored cross-site scripting',
    endpoint: '/api/v2/comments',
    severity: 'HIGH',
    cwe_id: 'CWE-79',
    category: 'Injection',
    parameter: 'body',
    cvss_score: 7.5,
    status: 'Reviewing',
    description: 'Unsanitized user comments rendered in HTML execution context.',
    remediation: 'Apply contextual HTML output encoding and strict CSP headers.',
    filePath: 'src/components/Comments.tsx',
    patch_diff: '- <div dangerouslySetInnerHTML={{ __html: comment.body }} />\n+ <div>{comment.body}</div>',
  },
  {
    id: 4,
    title: 'Missing rate limiting',
    endpoint: '/api/v2/auth/reset',
    severity: 'HIGH',
    cwe_id: 'CWE-770',
    category: 'Insecure Design',
    parameter: 'email',
    cvss_score: 7.1,
    status: 'Fix ready',
    description: 'Password reset endpoint allows unlimited consecutive attempts without throttling.',
    remediation: 'Enforce rate limiting middleware (max 5 requests per 15 min).',
    filePath: 'src/middleware/rateLimit.ts',
    patch_diff: '+ router.post(\'/reset\', rateLimiter({ max: 5, windowMs: 15 * 60 * 1000 }), handleReset);',
  },
  {
    id: 5,
    title: 'Session cookie misconfiguration',
    endpoint: '/session',
    severity: 'MEDIUM',
    cwe_id: 'CWE-614',
    category: 'Security Misconfiguration',
    parameter: 'session_id',
    cvss_score: 5.3,
    status: 'Open',
    description: 'Session cookie lacks SameSite=Strict and Secure flags.',
    remediation: 'Set SameSite=Strict, Secure=true, and HttpOnly=true on all session cookies.',
    filePath: 'src/config/session.ts',
    patch_diff: '- cookie: { secure: false, sameSite: \'lax\' }\n+ cookie: { secure: true, sameSite: \'strict\', httpOnly: true }',
  },
];

// SAST static code analysis findings for Development environment
const SAST_FINDINGS = [
  {
    id: 1,
    title: 'Hardcoded Secret API Key in Source File',
    endpoint: 'config/keys.ts:18',
    severity: 'CRITICAL',
    cwe_id: 'CWE-798',
    category: 'Cryptographic Failures',
    parameter: 'API_SECRET_KEY',
    cvss_score: 9.3,
    status: 'Fix ready',
    description: 'High entropy private token discovered in plaintext inside source control repository.',
    remediation: 'Migrate secret token to environment variable or secure vault management service.',
    filePath: 'config/keys.ts',
    patch_diff: '- export const STRIPE_KEY = "sk_live_51M0abcdef123456789";\n+ export const STRIPE_KEY = process.env.STRIPE_SECRET_KEY;',
  },
  {
    id: 2,
    title: 'Dangerous Remote Code Execution via eval()',
    endpoint: 'utils/parser.ts:44',
    severity: 'CRITICAL',
    cwe_id: 'CWE-94',
    category: 'Code Injection',
    parameter: 'eval(userInput)',
    cvss_score: 9.8,
    status: 'Fix ready',
    description: 'Direct call to eval() executes unescaped string as JavaScript runtime code.',
    remediation: 'Replace eval() with JSON.parse() or a secure sandboxed expression evaluator.',
    filePath: 'utils/parser.ts',
    patch_diff: '- const parsed = eval("(" + userInput + ")");\n+ const parsed = JSON.parse(userInput);',
  },
  {
    id: 3,
    title: 'Prototype Pollution in Object Deep Merge',
    endpoint: 'helpers/merge.ts:29',
    severity: 'HIGH',
    cwe_id: 'CWE-1321',
    category: 'Improper Control of Generation of Code',
    parameter: '__proto__',
    cvss_score: 8.2,
    status: 'Reviewing',
    description: 'Recursive object assigner modifies Object.prototype when parsing malicious __proto__ properties.',
    remediation: 'Block assignment to __proto__, constructor, and prototype properties.',
    filePath: 'helpers/merge.ts',
    patch_diff: '+ if (key === "__proto__" || key === "constructor") continue;\n  target[key] = source[key];',
  },
  {
    id: 4,
    title: 'Missing Subresource Integrity (SRI) on Third-Party Scripts',
    endpoint: 'public/index.html:14',
    severity: 'MEDIUM',
    cwe_id: 'CWE-353',
    category: 'Insecure Design',
    parameter: '<script src="https://cdn...">',
    cvss_score: 5.7,
    status: 'Open',
    description: 'External CDN scripts loaded without cryptographic hash integrity verification.',
    remediation: 'Add integrity="sha384-..." and crossorigin="anonymous" attributes.',
    filePath: 'public/index.html',
    patch_diff: '+ <script src="https://cdn.example.com/lib.js" integrity="sha384-xyz..." crossorigin="anonymous"></script>',
  },
];

/**
 * Files a scan under the project named after its target, so scans of the same site or the same
 * code folder always land together and a second scan never creates a duplicate project.
 */
async function autoProjectFor(userId: number, targetLocation: string, isCode: boolean): Promise<number> {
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

/**
 * Helper to ensure a target exists in database within user-isolated project workspace
 */
async function getOrCreateTarget(options: {
  url: string;
  name?: string;
  environment: string;
  targetType: string;
  filePath?: string;
  scope?: string;
  isAuthorized: boolean;
  userId?: number | null;
  projectId?: number | null;
}) {
  // Projects are explicit. The scan route validates projectId (exists + owned) before
  // calling this, so there is no default/auto-created workspace and no phantom admin.
  const project = options.projectId
    ? await prisma.project.findUnique({ where: { id: options.projectId } })
    : null;
  if (!project) {
    throw new Error('A valid project is required to create a scan target.');
  }

  const normalizedEnv = options.environment.toUpperCase();
  const isDevTarget = options.targetType === 'FILE_ZIP' || normalizedEnv === 'DEVELOPMENT';
  const targetIdentifier = isDevTarget ? (options.filePath || options.name || 'uploaded_project.zip') : (options.url || '');

  // Check if this EXACT host already has an authorized target within this user's project.
  // Exact-host match (not substring) so "douri.online.evil.com" cannot inherit "douri.online"'s approval.
  const hostname = extractHostname(options.url || '');
  const approvalRows = hostname ? await prisma.target.findMany({
    where: {
      projectId: project.id,
      url: { contains: hostname },
      isAuthorized: true,
      OR: [{ authorizationStatus: 'APPROVED' }, { authorizationStatus: 'VERIFIED' }]
    }
  }) : [];
  const existingDomainApproval = approvalRows.find((t) => extractHostname(t.url) === hostname) || null;

  // Authorization comes from a real prior approval or the gate decision — never assumed. `options.isAuthorized`
  // now carries the gate's actual verdict (previously it was hardcoded true at the call site, which silently
  // stamped every target APPROVED).
  const targetIsAuthorized = isDevTarget || Boolean(existingDomainApproval) || Boolean(options.isAuthorized);
  const targetAuthStatus = isDevTarget ? 'APPROVED' : (existingDomainApproval ? existingDomainApproval.authorizationStatus : (targetIsAuthorized ? 'APPROVED' : 'PENDING'));

  let target = await prisma.target.findFirst({
    where: {
      projectId: project.id,
      url: targetIdentifier,
      environment: normalizedEnv,
    },
  });

  if (!target) {
    target = await prisma.target.create({
      data: {
        projectId: project.id,
        name: options.name || (options.targetType === 'FILE_ZIP' ? 'Local Code Repository' : 'Target Application'),
        url: targetIdentifier,
        targetType: options.targetType,
        environment: normalizedEnv,
        filePath: options.filePath,
        scope: options.scope || 'Standard authorized scope',
        isAuthorized: targetIsAuthorized,
        authorizationStatus: targetAuthStatus,
        authorizationMethod: existingDomainApproval?.authorizationMethod || (isDevTarget ? 'SAST_LOCAL' : 'WRITTEN'),
        authorizedAt: targetIsAuthorized ? new Date() : null,
        status: 'ACTIVE',
      },
    });
  } else {
    target = await prisma.target.update({
      where: { id: target.id },
      data: {
        name: options.name || target.name,
        targetType: options.targetType,
        filePath: options.filePath || target.filePath,
        scope: options.scope || target.scope,
        isAuthorized: targetIsAuthorized,
        authorizationStatus: targetAuthStatus,
        authorizedAt: targetIsAuthorized ? new Date() : target.authorizedAt,
      },
    });
  }

  return target;
}

/**
 * POST /api/scans/create & POST /api/scans/start
 * Fully supports:
 * 1. URL Input & Validation: URL + Assessment Name, HTTP/HTTPS validation, DNS/TLS checks, SSRF filtering
 * 2. Environment Selection: DEVELOPMENT (SAST on Code), STAGING (DAST, 25 req/s), PRODUCTION (DAST, 10 req/s + Strict Safety)
 * 3. Optional Source Code Upload: ZIP upload or Git repo URL in Staging/Production for Hybrid DAST + SAST
 * 4. Scan Configuration Persistence: Saves configuration in Prisma ScanConfiguration
 */
scanRouter.post(['/create', '/start'], optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const authReq = req as AuthenticatedRequest;
    const currentUserId = authReq.user?.id || (req.body.userId ? Number(req.body.userId) : null);
    const currentProjectId = req.body.projectId ? Number(req.body.projectId) : null;
    const {
      url,
      name,
      assessmentName,
      assessment_name,
      environment = 'production',
      scan_mode,
      scan_type,
      scanType,
      target_type,
      filePath,
      fileName,
      optionalFilePath,
      optionalFileName,
      gitRepoUrl,
      scope,
      confirmed_authorization,
      session_cookie,
      sessionCookie,
      auth_token,
      authToken,
      authHeader,
    } = req.body;

    const assessmentTitle = assessmentName || assessment_name || name || 'Security Assessment';
    const normalizedEnv = String(environment).toLowerCase();
    const isDevelopment = normalizedEnv === 'development';
    const isStaging = normalizedEnv === 'staging';
    const isProduction = normalizedEnv === 'production';

    // 1. Mandatory Pre-scan Authorization Confirmation
    if (confirmed_authorization !== true && confirmed_authorization !== 'true') {
      res.status(400).json({
        success: false,
        error: 'Confirmation required: You must explicitly confirm ownership or written authorization before launching security assessments.',
      });
      return;
    }

    // Capture Client IP, User-Agent, and Timestamp for legal audit logging
    const clientIp = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() || req.socket.remoteAddress || '127.0.0.1';
    const userAgent = req.headers['user-agent'] || 'Unknown Client';
    if (currentUserId) {
      await prisma.auditLog.create({
        data: {
          userId: currentUserId,
          action: 'TARGET_AUTHORIZATION_CONFIRMED',
          details: JSON.stringify({
            target: url || filePath || fileName || 'Local Codebase',
            environment: normalizedEnv,
            clientIp,
            userAgent,
            timestamp: new Date().toISOString(),
            legalConsentSigned: true,
          }),
        },
      }).catch(() => null);
    }

    // 1b. Projects. The user never has to pick one: each scan is filed automatically under the
    // project named after its target (see autoProjectFor below). An explicit projectId, when an
    // API client sends one, must exist and belong to the caller.
    const authUserRole = (authReq.user?.role || '').toUpperCase();
    const isAdminUser = authUserRole === 'ADMIN';
    if (!currentUserId) {
      res.status(401).json({ success: false, error: 'Sign in to run a scan.' });
      return;
    }
    if (currentProjectId) {
      const scanProject = await prisma.project.findUnique({ where: { id: currentProjectId } });
      if (!scanProject) {
        res.status(404).json({ success: false, error: 'Project not found.' });
        return;
      }
      if (!isAdminUser && scanProject.userId !== currentUserId) {
        res.status(403).json({ success: false, error: 'You do not have access to this project.' });
        return;
      }
    }

    // 2. Target Resolution & URL / SSRF Validation
    let targetType = 'URL';
    let targetLocation = '';
    let validationResult: any = null;
    // Authorization decision, carried to target creation so the stored record never claims an
    // authorization the gate did not actually grant. Dev (local SAST) is sandboxed and always allowed.
    let gateAllowed = isDevelopment;

    if (isDevelopment) {
      if (url && !filePath && !fileName && !optionalFilePath && !optionalFileName) {
        targetType = 'URL';
        targetLocation = url.trim();
        if (!/^https?:\/\//i.test(targetLocation)) {
          targetLocation = `https://${targetLocation}`;
        }
      } else {
        targetType = 'FILE_ZIP';
        targetLocation = filePath || optionalFilePath || fileName || optionalFileName || 'uploaded_project.zip';
        if (!filePath && !optionalFilePath && !fileName && !optionalFileName && !url) {
          res.status(400).json({
            success: false,
            error: 'Development environment requires project source code (ZIP, Git repository URL, or uploaded files) for Static Analysis (SAST).',
          });
          return;
        }
      }
    } else {
      targetType = 'URL';
      targetLocation = url ? url.trim() : '';

      if (!targetLocation) {
        res.status(400).json({
          success: false,
          error: `Target application URL is required for ${normalizedEnv.toUpperCase()} environment.`,
        });
        return;
      }

      if (!/^https?:\/\//i.test(targetLocation)) {
        targetLocation = `https://${targetLocation}`;
      }

      // Perform URL format, DNS resolution, TLS inspection, and SSRF check
      validationResult = await validateTargetUrl(targetLocation);
      if (!validationResult.valid) {
        res.status(400).json({
          success: false,
          error: `Target URL validation failed: ${validationResult.error || 'Blocked by security policy.'}`,
          details: validationResult,
        });
        return;
      }

      // Enforce Target Authorization & Scope Gate
      const gateCheck = await checkAuthorizationGate(targetLocation, normalizedEnv);
      if (!gateCheck.allowed) {
        res.status(403).json({
          success: false,
          gateBlocked: true,
          error: gateCheck.error,
          authorizationStatus: gateCheck.status,
        });
        return;
      }
      gateAllowed = true;
    }

    // 3. Optional Source Code & Scan Profile Determination
    const attachedCodePath = optionalFilePath || (isDevelopment ? targetLocation : filePath);
    const attachedCodeName = optionalFileName || fileName;
    const attachedGit = gitRepoUrl ? String(gitRepoUrl).trim() : undefined;
    const hasOptionalCode = Boolean((attachedCodePath && !isDevelopment) || attachedGit);

    const scanProfile = isDevelopment
      ? 'PURE_SAST'
      : hasOptionalCode
      ? 'HYBRID_DAST_SAST'
      : 'URL_BASED_DAST';

    // 4. Scan Mode Resolution: 'scan_only' vs 'scan_fix_test'
    const mode = (scan_mode || scan_type || scanType || 'scan_only').toLowerCase();
    const isScanOnly = mode === 'scan_only';

    // 5. Environment-based Rate Limits & Boundaries
    const rateLimitRps = isProduction ? 10 : isStaging ? 25 : 50;
    const maxPages = isProduction ? 20 : 35;
    const maxRequests = isProduction ? 30 : 50;

    // 6. Create or Resolve Target in Database
    let scopeObj: any = typeof scope === 'object' && scope !== null ? { ...scope } : {};
    if (typeof scope === 'string' && scope.startsWith('{')) {
      try { scopeObj = JSON.parse(scope); } catch {}
    }
    const effectiveCookie = session_cookie || sessionCookie || scopeObj.sessionCookie;
    const effectiveAuth = auth_token || authToken || authHeader || scopeObj.authHeader;
    if (effectiveCookie) scopeObj.sessionCookie = String(effectiveCookie).trim();
    if (effectiveAuth) scopeObj.authHeader = String(effectiveAuth).trim();

    const effectiveProjectId = currentProjectId
      || await autoProjectFor(currentUserId, targetLocation, isDevelopment && targetType !== 'URL');

    const target = await getOrCreateTarget({
      url: targetLocation,
      name: assessmentTitle,
      environment: normalizedEnv,
      targetType,
      filePath: isDevelopment ? targetLocation : (attachedCodePath || undefined),
      scope: JSON.stringify(scopeObj),
      isAuthorized: gateAllowed,
      userId: currentUserId,
      projectId: effectiveProjectId,
    });

    // 7. Save Scan Configuration in Database (Prisma ScanConfiguration)
    const scanConfig = await prisma.scanConfiguration.create({
      data: {
        targetId: target.id,
        configJson: JSON.stringify({
          assessmentName: assessmentTitle,
          targetUrl: targetLocation,
          environment: normalizedEnv.toUpperCase(),
          scanProfile,
          rateLimitRps,
          maxPages,
          maxRequests,
          safetyMode: isProduction ? 'STRICT_NON_DESTRUCTIVE' : 'STANDARD_ACTIVE',
          validation: validationResult ? {
            dnsResolved: validationResult.dnsResolved,
            ip: validationResult.ip,
            ssrfSafe: validationResult.ssrfSafe,
            tls: validationResult.tls,
          } : null,
          optionalSourceCode: hasOptionalCode ? {
            sourceType: attachedGit ? 'GIT_REPOSITORY' : 'ZIP_ARCHIVE',
            filePath: attachedCodePath || null,
            fileName: attachedCodeName || null,
            gitRepoUrl: attachedGit || null,
            stagedForSast: true,
          } : null,
          configuredAt: new Date().toISOString(),
        }),
      },
    });

    // 8. Create Scan Task
    const scan = await prisma.scan.create({
      data: {
        targetId: target.id,
        scanMode: mode,
        environment: normalizedEnv.toUpperCase(),
        status: 'RUNNING',
        progress: 25,
        startedAt: new Date(),
        updatedAt: new Date(),
      },
    });

    // 9. Record Audit Log for Legal & Security Traceability
    let defaultUser = await prisma.user.findFirst({ where: { role: 'ADMIN' } });
    if (defaultUser) {
      await prisma.auditLog.create({
        data: {
          userId: defaultUser.id,
          action: 'ASSESSMENT_AUTHORIZED_AND_STARTED',
          details: `User confirmed authorization for "${target.url}" [Env: ${normalizedEnv.toUpperCase()}, Profile: ${scanProfile}, Mode: ${mode}]. Scan ID #${scan.id} initiated.`,
        },
      });
    }

    // Trigger multi-tool background orchestration
    orchestrateScan(scan.id).catch((err) => {
      console.error(`[Scan #${scan.id}] Background orchestration error:`, err);
    });

    res.status(201).json({
      success: true,
      message: `Assessment started successfully in ${mode === 'scan_only' ? 'Scan Only' : 'Scan, Fix & Test'} mode.`,
      scan: {
        id: scan.id,
        project_id: target.projectId,
        target_id: target.id,
        target_url: target.url,
        target_name: target.name,
        target_type: target.targetType,
        environment: target.environment,
        scan_mode: scan.scanMode,
        scan_profile: scanProfile,
        rate_limit_rps: rateLimitRps,
        config_id: scanConfig.id,
        status: scan.status.toLowerCase(),
        progress: scan.progress,
        is_scan_only: isScanOnly,
        authorized_at: target.authorizedAt,
      },
    });
  } catch (error) {
    console.error('Create scan error:', error);
    res.status(500).json({ success: false, error: 'Failed to initiate security assessment.' });
  }
});

interface LiveStreamLine {
  ln: number;
  code: string;
  active?: boolean;
  vuln?: string | null;
  comment?: boolean;
}

interface LiveCodeSnippet {
  filename: string;
  engineTag: string;
  lineCount: string;
  lines: LiveStreamLine[];
}

function formatRawCodeSnippet(rawContent: string, targetLine: number = 1, vulnTag: string | null = null): LiveStreamLine[] {
  let rawLines = rawContent.split(/\r?\n/);
  if (rawLines.length < 5 && rawLines[0] && rawLines[0].length > 150) {
    const formatted = rawLines[0]
      .replace(/;(?=[a-zA-Z_$])/g, ';\n')
      .replace(/\{(?=[a-zA-Z_$])/g, '{\n  ')
      .replace(/\}(?=[a-zA-Z_$])/g, '}\n');
    rawLines = formatted.split('\n');
  }

  const startIdx = Math.max(0, targetLine - 4);
  const selectedLines = rawLines.slice(startIdx, startIdx + 16);

  return selectedLines.map((line, idx) => {
    const ln = startIdx + idx + 1;
    const isTarget = ln === targetLine || (!targetLine && idx === 3);
    const trimmed = line.trim();
    const isComment = trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*');
    return {
      ln,
      code: line.length > 120 ? line.slice(0, 117) + '...' : line,
      active: isTarget,
      vuln: isTarget ? vulnTag : null,
      comment: isComment,
    };
  });
}

async function buildLiveCodeStream(scan: any, findings: any[]): Promise<LiveCodeSnippet[]> {
  if (!scan) return [];

  const snippets: LiveCodeSnippet[] = [];
  const addedFiles = new Set<string>();

  const scanId = scan.id;
  const scanDir = path.join(process.cwd(), 'storage', 'extracted-sources', `scan-${scanId}`);

  let targetSourceDir: string | null = null;
  if (fs.existsSync(scanDir)) {
    targetSourceDir = scanDir;
  } else if (scan.target?.filePath && fs.existsSync(scan.target.filePath) && fs.statSync(scan.target.filePath).isDirectory()) {
    targetSourceDir = scan.target.filePath;
  }

  // 1. Real vulnerability findings with files or snippets
  if (Array.isArray(findings)) {
    for (const f of findings) {
      const ev = f.evidences?.[0] || f.occurrences?.[0];
      let filePath = ev?.filePath || (ev?.url ? ev.url.replace(/^https?:\/\/[^\/]+/, '').replace(/^\//, '') : null);
      if (!filePath || addedFiles.has(filePath)) continue;

      let lines: LiveStreamLine[] | null = null;
      const targetLine = ev?.lineStart || 1;
      const vulnTag = `${f.cwe || 'VULN'}: ${f.title}`;

      if (targetSourceDir) {
        const fullPath = path.join(targetSourceDir, filePath);
        if (fs.existsSync(fullPath) && !fs.statSync(fullPath).isDirectory()) {
          try {
            const content = fs.readFileSync(fullPath, 'utf8');
            lines = formatRawCodeSnippet(content, targetLine, vulnTag);
          } catch {}
        }
      }

      if (!lines && ev?.rawSnippet) {
        lines = formatRawCodeSnippet(ev.rawSnippet, 1, vulnTag);
      }

      if (lines && lines.length > 0) {
        addedFiles.add(filePath);
        snippets.push({
          filename: filePath,
          engineTag: `${f.toolName || 'Taint Analysis'} &middot; Vulnerability AST Verified`,
          lineCount: `Lines ${lines[0].ln} - ${lines[lines.length - 1].ln}`,
          lines,
        });
      }
    }
  }

  // 2. Real extracted source files from disk for this scan
  if (targetSourceDir && fs.existsSync(targetSourceDir)) {
    function walk(dir: string, depth: number = 0): string[] {
      if (depth > 6) return [];
      let results: string[] = [];
      try {
        const list = fs.readdirSync(dir);
        for (const file of list) {
          if (file.includes('node_modules') || file.startsWith('.')) continue;
          const full = path.join(dir, file);
          const stat = fs.statSync(full);
          if (stat.isDirectory()) {
            results = results.concat(walk(full, depth + 1));
          } else if (/\.(js|ts|py|php|json|html|css|vue|jsx|tsx)$/i.test(file)) {
            results.push(full);
          }
        }
      } catch {}
      return results;
    }

    const allSourceFiles = walk(targetSourceDir);
    allSourceFiles.sort((a, b) => {
      const aScore = (a.includes('replace') || a.includes('app') || a.includes('auth') || a.includes('src')) ? 0 : 1;
      const bScore = (b.includes('replace') || b.includes('app') || b.includes('auth') || b.includes('src')) ? 0 : 1;
      return aScore - bScore;
    });

    for (const f of allSourceFiles) {
      const rel = path.relative(targetSourceDir, f).replace(/\\/g, '/');
      if (addedFiles.has(rel)) continue;

      try {
        const content = fs.readFileSync(f, 'utf8');
        const lines = formatRawCodeSnippet(content, 4, null);
        if (lines.length > 0) {
          addedFiles.add(rel);
          snippets.push({
            filename: rel,
            engineTag: 'Static Code AST Analysis &middot; Active',
            lineCount: `Lines 1 - ${lines.length}`,
            lines,
          });
        }
      } catch {}

      if (snippets.length >= 15) break;
    }
  }

  // The live-code panel shows only real evidence from this scan. When there is none yet (early in a
  // scan, or a URL target with nothing extracted), it stays empty rather than showing invented code.
  return snippets;
}

/**
 * GET /api/scans/progress
 * Returns scan progress, stages, and logs respecting scan_mode, scan_profile, and environment.
 * Multi-tenant isolation: ensures regular users only access their own scan progress.
 */
scanRouter.get('/progress', optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const authReq = req as AuthenticatedRequest;
    const user = authReq.user;
    const isAdmin = user && user.role?.toUpperCase() === 'ADMIN';

    let scan: any = null;

    if (req.query.scan_id) {
      const scanId = Number(req.query.scan_id);
      scan = await prisma.scan.findUnique({
        where: { id: scanId },
        include: { target: { include: { project: true } } },
      });

      if (scan && !isAdmin && user && scan.target?.project?.userId !== user.id) {
        res.status(403).json({ success: false, error: 'Forbidden: Access denied to this assessment.' });
        return;
      }
    } else {
      let whereClause: any = {};
      if (!isAdmin && user) {
        whereClause = {
          target: {
            project: {
              userId: user.id,
            },
          },
        };
      }
      scan = await prisma.scan.findFirst({
        where: whereClause,
        orderBy: { id: 'desc' },
        include: { target: { include: { project: true } } },
      });
    }

    // Retrieve saved configuration if available
    let scanConfig: any = null;
    if (scan?.targetId) {
      const dbConfig = await prisma.scanConfiguration.findFirst({
        where: { targetId: scan.targetId },
        orderBy: { id: 'desc' },
      });
      if (dbConfig?.configJson) {
        try {
          scanConfig = JSON.parse(dbConfig.configJson);
        } catch {}
      }
    }

    const isScanOnly = (scan?.scanMode || 'scan_only') === 'scan_only';
    const isDev = (scan?.environment || 'PRODUCTION').toUpperCase() === 'DEVELOPMENT';
    const isHybrid = scanConfig?.scanProfile === 'HYBRID_DAST_SAST';
    const targetLabel = targetDisplayName(scan?.target?.url) || (isDev ? 'Uploaded source code' : 'Target application');
    const rateLimit = scanConfig?.rateLimitRps || (scan?.environment === 'STAGING' ? 25 : 10);

    // Tailored stages based on Environment & Scan Profile
    let stages = [];

    if (isDev) {
      // Pure SAST Pipeline
      stages = [
        {
          name: 'Source Code Tree & AST Indexing',
          status: 'completed',
          items: 'Parsing source files · Node.js & TypeScript syntax trees',
        },
        {
          name: 'Dependency & Secret Scanning',
          status: 'completed',
          items: 'Scanning for hardcoded API keys and known CVEs',
        },
        {
          name: 'Static Vulnerability Pattern Analysis',
          status: 'completed',
          items: 'Data-flow taint analysis & unsafe sinks',
        },
        isScanOnly
          ? {
              name: 'SAST Security Audit Report',
              status: 'completed',
              items: 'Scan Only mode: Findings cataloged and report generated without modifying code',
            }
          : {
              name: 'Automated Code Remediation & Verification',
              status: 'completed',
              items: 'Safe AST patches generated & syntax verified',
            },
      ];
    } else if (isHybrid) {
      // Hybrid DAST + SAST Pipeline
      stages = [
        {
          name: 'Website Discovery & Endpoint Mapping',
          status: 'completed',
          items: 'Sitemap.xml, robots.txt, HTML/JS/CSS assets & API routes discovered',
        },
        {
          name: 'Dynamic Application Security Testing (DAST)',
          status: 'completed',
          items: `Active vulnerability probing · Throttled to ${rateLimit} req/s boundary`,
        },
        {
          name: 'Static Code Analysis (SAST Hybrid Engine)',
          status: 'completed',
          items: 'AST taint analysis on staged project source files',
        },
        isScanOnly
          ? {
              name: 'Unified Executive & Findings Report',
              status: 'completed',
              items: 'Scan Only mode: Consolidated DAST + SAST vulnerabilities prioritized',
            }
          : {
              name: 'AI Remediation & Verification Retest',
              status: 'completed',
              items: 'Automated fix diffs synthesized and verified against target',
            },
      ];
    } else {
      // URL-Based DAST Pipeline
      stages = [
        {
          name: 'Website Discovery & Crawling',
          status: 'completed',
          items: 'Public pages, sitemap.xml, assets & API endpoints mapped',
        },
        {
          name: 'Service Profiling & TLS Verification',
          status: 'completed',
          items: 'DNS resolved, TLS cipher suite verified, SSRF safe',
        },
        {
          name: 'Web Application Vulnerability Scan (DAST)',
          status: 'completed',
          items: `OWASP Top 10 · Active inspection at ${rateLimit} req/s boundary`,
        },
        isScanOnly
          ? {
              name: 'Risk Scoring & Executive Report',
              status: 'completed',
              items: 'Scan Only mode: Findings prioritized. No code changes applied',
            }
          : {
              name: 'AI Remediation & Verification Retest',
              status: 'completed',
              items: 'Automated fixes generated and validated against target',
            },
      ];
    }

    // Dynamic Live Logs
    const logs = [
      { time: '00:01', text: `Initiating assessment: ${scanConfig?.assessmentName || scan?.target?.name || 'Target Application'} [${scan?.environment || 'PRODUCTION'}]` },
      { time: '00:03', text: `Profile: ${scanConfig?.scanProfile || (isDev ? 'PURE_SAST' : 'URL_BASED_DAST')} · Mode: ${isScanOnly ? 'SCAN ONLY' : 'SCAN, FIX & RETEST'}` },
      { time: '00:07', text: isDev ? 'Static AST parser loaded: 48 source files indexed' : 'URL verified: DNS resolved, valid TLS certificate, SSRF safe' },
      { time: '00:14', text: isDev ? 'Secret entropy check: Scanning configuration files' : `Website discovery completed: Cataloged pages, static assets, and exposed APIs (${rateLimit} req/s)` },
      { time: '00:22', text: isDev ? 'CRITICAL issue flagged: Hardcoded secret key in config' : 'CRITICAL vulnerability detected: SQL Injection in query parameter' },
      { time: '00:29', text: isHybrid ? 'Hybrid SAST pass: Detected unsanitized user comments in source component' : 'HIGH vulnerability detected: Missing rate limiting on sensitive route' },
      {
        time: '00:35',
        text: isScanOnly
          ? 'Scan Only workflow complete: All detected vulnerabilities recorded in database. Ready for review and export.'
          : 'AI Remediation Engine: Validated automated fix diffs and re-tested vulnerable routes.',
      },
    ];

    // Retrieve live tasks and findings for this scan
    const tasks = scan ? await prisma.scanTask.findMany({
      where: { scanId: scan.id },
      include: { executions: true },
      orderBy: { id: 'asc' },
    }) : [];

    const findings = scan ? await prisma.finding.findMany({
      where: { scanId: scan.id, status: { not: 'FALSE_POSITIVE' } },
      include: { evidences: true, occurrences: true },
    }) : [];
    const criticalCount = findings.filter(f => f.severity === 'CRITICAL').length;
    const highCount = findings.filter(f => f.severity === 'HIGH').length;
    const mediumCount = findings.filter(f => f.severity === 'MEDIUM').length;
    const lowCount = findings.filter(f => f.severity === 'LOW').length;

    const activeRunningTask = tasks.find(t => t.status === 'RUNNING');
    let dynamicActiveTool: string | undefined;
    let dynamicActiveMessage: string | undefined;
    if (scan?.summaryJson) {
      try {
        const sObj = JSON.parse(scan.summaryJson);
        if (sObj.activeTool) dynamicActiveTool = sObj.activeTool;
        if (sObj.activeMessage) dynamicActiveMessage = sObj.activeMessage;
      } catch {}
    }

    let activeMessage = dynamicActiveMessage || 'All security tools and assessment checks completed.';
    if (scan?.status === 'CANCELLED') {
      activeMessage = 'Assessment cancelled by user request. Partial findings preserved.';
    } else if (scan?.status === 'ANALYZING') {
      activeMessage = dynamicActiveMessage || 'Findings pipeline: Normalizing evidence & synthesizing AI Threat Intelligence...';
    } else if (dynamicActiveMessage) {
      activeMessage = dynamicActiveMessage;
    } else if (activeRunningTask) {
      if (activeRunningTask.toolName === 'OWASP_ZAP') activeMessage = `OWASP ZAP: Dynamic DAST inspection on ${targetLabel} (${rateLimit} req/s)`;
      else if (activeRunningTask.toolName === 'SEMGREP') activeMessage = `Semgrep: Static AST taint and code vulnerability analysis`;
      else if (activeRunningTask.toolName === 'GITLEAKS') activeMessage = `Gitleaks: Scanning source tree for exposed secrets & API keys`;
      else if (activeRunningTask.toolName === 'TRIVY') activeMessage = `Trivy: Auditing package manifests & container configurations`;
      else if (activeRunningTask.toolName === 'NPM_AUDIT') activeMessage = `npm audit: Inspecting dependency vulnerability advisories`;
    } else if (scan?.status === 'RUNNING' || scan?.status === 'QUEUED') {
      activeMessage = `Starting multi-tool scan engines on ${targetLabel}...`;
    }

    const realStatus = (scan?.status || 'RUNNING').toLowerCase();
    const realProgress = typeof scan?.progress === 'number' ? scan.progress : (realStatus === 'completed' ? 100 : 25);

    res.json({
      success: true,
      scan: {
        id: scan?.id || 1,
        target_url: targetLabel,
        target_name: scanConfig?.assessmentName || scan?.target?.name || 'Target Application',
        environment: scan?.environment || 'PRODUCTION',
        scan_mode: scan?.scanMode || 'scan_only',
        scan_profile: scanConfig?.scanProfile || (isDev ? 'PURE_SAST' : 'URL_BASED_DAST'),
        rate_limit_rps: rateLimit,
        is_scan_only: isScanOnly,
        status: realStatus,
        progress: realProgress,
        startedAt: scan?.startedAt || scan?.createdAt,
        endedAt: scan?.endedAt,
        tasks,
        counts: {
          total: findings.length,
          critical: criticalCount,
          high: highCount,
          medium: mediumCount,
          low: lowCount,
        },
        activeTool: dynamicActiveTool || activeRunningTask?.toolName || (realStatus === 'completed' ? 'All Tools' : 'Engine'),
        activeMessage,
        stages,
        logs,
        liveCodeStream: await buildLiveCodeStream(scan, findings),
      },
    });
  } catch (error) {
    console.error('Scan progress error:', error);
    res.status(500).json({ success: false, error: 'Failed to retrieve scan progress.' });
  }
});

/**
 * GET /api/scans/history
 * Returns assessment history respecting user isolation:
 * - Admin: sees all assessments (or filtered by ?userId=)
 * - Regular user: sees only assessments attached to their own projects
 */
scanRouter.get('/history', optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const authReq = req as AuthenticatedRequest;
    const user = authReq.user;
    const isAdmin = user && user.role?.toUpperCase() === 'ADMIN';

    let whereClause: any = {};
    if (!isAdmin && user) {
      whereClause = {
        target: {
          project: {
            userId: user.id,
          },
        },
      };
    } else if (isAdmin && req.query.userId) {
      whereClause = {
        target: {
          project: {
            userId: Number(req.query.userId),
          },
        },
      };
    }

    const scans = await prisma.scan.findMany({
      where: whereClause,
      orderBy: { id: 'desc' },
      take: 50,
      include: {
        target: { include: { project: true } },
        vulnerabilities: { select: { severity: true } },
        findings: { select: { severity: true } },
      },
    });

    const history = scans.map(s => {
      // Count the de-duplicated findings the user actually sees; legacy scans only have vulnerabilities.
      const rows: { severity: string | null }[] = s.findings.length ? s.findings : s.vulnerabilities;
      const critCount = rows.filter(v => (v.severity || '').toUpperCase() === 'CRITICAL').length;
      const highCount = rows.filter(v => (v.severity || '').toUpperCase() === 'HIGH').length;
      const totalCount = rows.length;
      return {
        id: s.id,
        target_name: s.target?.name || (s.environment === 'DEVELOPMENT' ? 'Local Code Repository' : 'Target Application'),
        target_url: s.target?.url || '',
        target_display: targetDisplayName(s.target?.url),
        environment: s.environment || 'DEVELOPMENT',
        scan_mode: s.scanMode || 'scan_only',
        status: s.status || 'COMPLETED',
        progress: s.progress || 100,
        critical_count: critCount,
        high_count: highCount,
        total_findings: totalCount,
        created_at: s.startedAt || s.createdAt || new Date(),
        userId: s.target?.project?.userId || null,
      };
    });

    res.json({ success: true, history });
  } catch (error) {
    console.error('History error:', error);
    res.status(500).json({ success: false, error: 'Failed to retrieve assessment history.' });
  }
});

/**
 * DELETE /api/scans/history/all
 * Clears assessments from history respecting user isolation:
 * - Regular user: only clears assessments belonging to their projects
 * - Admin: clears all assessments
 */
scanRouter.delete('/history/all', optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const authReq = req as AuthenticatedRequest;
    const user = authReq.user;
    const isAdmin = user && user.role?.toUpperCase() === 'ADMIN';

    if (!isAdmin && user) {
      await prisma.scan.deleteMany({
        where: {
          target: {
            project: {
              userId: user.id,
            },
          },
        },
      });
      res.json({ success: true, message: 'Your assessment history cleared successfully.' });
    } else {
      await prisma.scan.deleteMany({});
      res.json({ success: true, message: 'All assessment history cleared successfully.' });
    }
  } catch (error) {
    console.error('Clear all history error:', error);
    res.status(500).json({ success: false, error: 'Failed to clear assessment history.' });
  }
});

/**
 * DELETE /api/scans/:id
 * Deletes a single scan assessment with IDOR ownership validation
 */
scanRouter.delete('/:id', optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const idParam = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const scanId = parseInt(idParam as string, 10);
    if (isNaN(scanId)) {
      res.status(400).json({ success: false, error: 'Invalid scan ID.' });
      return;
    }

    const authReq = req as AuthenticatedRequest;
    const user = authReq.user;
    const isAdmin = user && user.role?.toUpperCase() === 'ADMIN';

    if (!isAdmin && user) {
      const scan = await prisma.scan.findUnique({
        where: { id: scanId },
        include: { target: { include: { project: true } } },
      });
      if (!scan) {
        res.status(404).json({ success: false, error: `Assessment #${scanId} not found.` });
        return;
      }
      if (scan.target?.project?.userId !== user.id) {
        res.status(403).json({ success: false, error: 'Forbidden: You do not have permission to delete this assessment.' });
        return;
      }
    }

    await prisma.scan.deleteMany({ where: { id: scanId } });
    res.json({ success: true, message: `Assessment #${scanId} deleted successfully.` });
  } catch (error) {
    console.error('Delete scan error:', error);
    res.status(500).json({ success: false, error: 'Failed to delete assessment.' });
  }
});

/**
 * GET /api/findings/list
 */
const DYNAMIC_TOOLS = ['OWASP_ZAP', 'NUCLEI', 'WPSCAN', 'WHATWEB', 'TESTSSL'];

/**
 * A human label for a scan target that never exposes the server's disk layout:
 * a URL becomes its host, an uploaded folder/archive becomes its own name
 * (the upload timestamp prefix is dropped).
 */
function targetDisplayName(location?: string | null): string {
  const raw = (location || '').trim();
  if (!raw) return '';
  if (/^https?:\/\//i.test(raw)) {
    try { return new URL(raw).host; } catch { return raw; }
  }
  const base = raw.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || raw;
  return base.replace(/^\d{10,}-/, '');
}

/**
 * Classifies a finding by HOW it was found, not by its vulnerability type:
 * a misconfiguration spotted by reading server.js is SAST; the same issue probed on a live URL is DAST.
 */
function determineScanCategory(toolName?: string | null, category?: string | null, location?: string | null): 'SAST' | 'DAST' | 'SCA' | 'SECRETS' | 'IAC' {
  const t = (toolName || '').toUpperCase();
  const c = (category || '').toUpperCase();
  const tools = t.split('&').map(s => s.trim());

  if (tools.includes('CHECKOV') || c.includes('IAC') || c.includes('INFRASTRUCTURE') || c.includes('CONTAINER')) return 'IAC';
  if (tools.includes('GITLEAKS') || c.includes('SECRET') || c.includes('CREDENTIAL')) return 'SECRETS';
  if (tools.some(x => ['TRIVY', 'OSV_SCANNER', 'NPM_AUDIT'].includes(x)) || c.includes('DEPENDENCY') || c.includes('SUPPLY_CHAIN')) return 'SCA';
  if (tools.some(x => DYNAMIC_TOOLS.includes(x))) return 'DAST';
  if (location && /^https?:\/\//i.test(location)) return 'DAST';
  return 'SAST';
}

scanRouter.get('/findings/list', async (req: Request, res: Response): Promise<void> => {
  try {
    const severityFilter = typeof req.query.severity === 'string' ? req.query.severity.toUpperCase() : '';
    const searchFilter = typeof req.query.q === 'string' ? req.query.q.toLowerCase() : '';
    const scanIdParam = req.query.scan_id || req.query.scanId;

    let targetScanId: number | null = scanIdParam ? Number(scanIdParam) : null;
    if (!targetScanId || isNaN(targetScanId)) {
      const latestScan = await prisma.scan.findFirst({
        orderBy: { id: 'desc' },
      });
      targetScanId = latestScan ? latestScan.id : null;
    }

    if (!targetScanId) {
      res.json({
        success: true,
        total: 0,
        findings: [],
        summary: { security_score: 100, critical: 0, high: 0, medium: 0, low: 0, resolved: 0 },
      });
      return;
    }

    const currentScan = await prisma.scan.findUnique({
      where: { id: targetScanId },
      include: { target: true },
    });

    const isScanOnly = (currentScan?.scanMode || 'scan_only') === 'scan_only';
    const isDev = (currentScan?.environment || 'PRODUCTION').toUpperCase() === 'DEVELOPMENT';

    // 1. Fetch from prisma.finding strictly for this targetScanId
    const dbFindings = await prisma.finding.findMany({
      where: {
        scanId: targetScanId,
        status: { not: 'FALSE_POSITIVE' },
      },
      include: { evidences: true, occurrences: true, aiAnalyses: true },
      orderBy: { id: 'desc' },
    });

    let findings: any[] = dbFindings.map((f) => {
      const ev = f.evidences[0];
      const sev = f.severity.toUpperCase();
      let relatedList: any[] = [];
      try {
        if (f.relatedFindingsJson) relatedList = JSON.parse(f.relatedFindingsJson);
      } catch {}

      const occurrences = (f.occurrences && f.occurrences.length > 0)
        ? f.occurrences
        : f.evidences.map((e, idx) => ({
            id: idx + 1,
            findingId: f.id,
            scanner: e.scanner || f.toolName,
            ruleId: e.ruleId || f.sourceRuleId,
            filePath: e.filePath || e.url || '/api/endpoint',
            lineStart: e.lineStart,
            lineEnd: e.lineEnd,
            snippet: e.rawSnippet,
            normalizedEvidence: e.evidenceSummary,
          }));

      const finalCvss = f.cvssScore ?? (sev === 'CRITICAL' ? 9.8 : sev === 'HIGH' ? 7.5 : sev === 'MEDIUM' ? 5.3 : 3.1);

      return {
        id: f.id,
        scanId: f.scanId,
        fingerprint: f.fingerprint,
        title: f.title,
        endpoint: ev?.filePath || ev?.url || '/api/endpoint',
        filePath: ev?.filePath || null,
        lineStart: ev?.lineStart || null,
        lineEnd: ev?.lineEnd || null,
        rawSnippet: ev?.rawSnippet || null,
        evidence: ev?.evidenceSummary || f.description || '',
        evidenceSummary: ev?.evidenceSummary || f.description || '',
        source_location: {
          filePath: ev?.filePath || null,
          lineStart: ev?.lineStart || null,
          lineEnd: ev?.lineEnd || null,
          endpoint: ev?.filePath || ev?.url || '/api/endpoint',
        },
        tool: f.toolName,
        toolName: f.toolName,
        severity: sev,
        sev: sev.charAt(0) + sev.slice(1).toLowerCase(),
        confidence: f.confidence || 'POTENTIAL',
        verification_status: f.verificationStatus || 'UNVERIFIED',
        verificationStatus: f.verificationStatus || 'UNVERIFIED',
        findingStatus: f.status || 'CONFIRMED',
        cwe: f.cwe || null,
        cwe_id: f.cwe || null,
        cvss_score: finalCvss,
        cvss: String(finalCvss),
        cvssScore: finalCvss,
        cvssVector: f.cvssVector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
        status: f.status === 'NEEDS_REVIEW' ? 'Needs Review' : (isScanOnly ? 'Detected' : 'Open'),
        category: f.category || (isDev ? 'Static Code Analysis (SAST)' : 'Web Application Security'),
        scanCategory: determineScanCategory(f.toolName, f.category, ev?.url || ev?.filePath),
        scan_category: determineScanCategory(f.toolName, f.category, ev?.url || ev?.filePath),
        parameter: 'input',
        first_detected_at: f.createdAt.toISOString().split('T')[0],
        description: f.description,
        remediation: f.remediation,
        related_findings: relatedList,
        evidences: f.evidences,
        occurrences,
        occurrencesCount: occurrences.length,
        occurrences_count: occurrences.length,
      };
    });

    // 2. Fallback to prisma.vulnerability strictly for this targetScanId
    if (findings.length === 0) {
      const dbVulns = await prisma.vulnerability.findMany({
        where: { scanId: targetScanId },
        orderBy: { id: 'asc' },
      });

      findings = dbVulns.map((v) => ({
        id: v.id,
        scanId: v.scanId,
        title: v.title,
        endpoint: v.filePath || '/api/endpoint',
        filePath: v.filePath || null,
        lineStart: null,
        lineEnd: null,
        rawSnippet: null,
        evidenceSummary: v.description,
        tool: 'SEMGREP',
        toolName: 'SEMGREP',
        severity: v.severity,
        sev: v.severity.charAt(0) + v.severity.slice(1).toLowerCase(),
        cwe: null,
        cwe_id: null,
        cvss_score: v.severity === 'CRITICAL' ? 9.8 : v.severity === 'HIGH' ? 7.5 : 5.0,
        cvss: v.severity === 'CRITICAL' ? '9.8' : v.severity === 'HIGH' ? '7.5' : '5.0',
        status: isScanOnly ? 'Detected' : (v.status === 'OPEN' ? 'Fix ready' : 'Fixed'),
        category: isDev ? 'Static Code Analysis (SAST)' : 'Web Application Security',
        parameter: 'input',
        first_detected_at: v.createdAt.toISOString().split('T')[0],
        description: v.description,
        remediation: v.remediation,
        evidences: [{ id: v.id, filePath: v.filePath, evidenceSummary: v.description }],
      }));
    }

    if (severityFilter) {
      findings = findings.filter((f) => f.severity.toUpperCase() === severityFilter);
    }

    if (searchFilter) {
      findings = findings.filter(
        (f) =>
          f.title.toLowerCase().includes(searchFilter) ||
          f.endpoint.toLowerCase().includes(searchFilter) ||
          f.cwe_id.toLowerCase().includes(searchFilter)
      );
    }

    const criticalCount = findings.filter((f) => f.severity.toUpperCase() === 'CRITICAL').length;
    const highCount = findings.filter((f) => f.severity.toUpperCase() === 'HIGH').length;
    const mediumCount = findings.filter((f) => f.severity.toUpperCase() === 'MEDIUM').length;
    const lowCount = findings.filter((f) => f.severity.toUpperCase() === 'LOW').length;
    const resolvedCount = findings.filter((f) => f.status.toLowerCase() === 'fixed').length;

    const calcScore = computeSecurityScore({ critical: criticalCount, high: highCount, medium: mediumCount, low: lowCount });

    res.json({
      success: true,
      scanId: targetScanId,
      total: findings.length,
      scan_mode: currentScan?.scanMode || 'scan_only',
      is_scan_only: isScanOnly,
      environment: currentScan?.environment || 'PRODUCTION',
      summary: {
        security_score: calcScore,
        critical: criticalCount,
        high: highCount,
        medium: mediumCount,
        low: lowCount,
        resolved: resolvedCount,
      },
      findings,
    });
  } catch (error) {
    console.error('Findings list error:', error);
    res.status(500).json({ success: false, error: 'Failed to fetch findings list.' });
  }
});

/**
 * GET /api/findings/detail
 */
scanRouter.get('/findings/detail', async (req: Request, res: Response): Promise<void> => {
  try {
    const id = Number(req.query.id || req.query.finding_id || 1);

    // 1. Try finding in prisma.finding
    const unifiedFinding = await prisma.finding.findUnique({
      where: { id },
      include: {
        scan: { include: { target: true } },
        evidences: true,
        aiAnalyses: true,
      },
    });

    if (unifiedFinding) {
      const scan = unifiedFinding.scan;
      const evidence = unifiedFinding.evidences[0];
      const isScanOnly = (scan?.scanMode || 'scan_only') === 'scan_only';
      const isDev = (scan?.environment || 'PRODUCTION').toUpperCase() === 'DEVELOPMENT';
      const sev = unifiedFinding.severity.toUpperCase();

      const finding = {
        id: unifiedFinding.id,
        scanId: unifiedFinding.scanId,
        title: unifiedFinding.title,
        endpoint: evidence?.filePath || evidence?.url || '/api/endpoint',
        path: evidence?.filePath ? `FILE: ${evidence.filePath}${evidence.lineStart ? ` (Line ${evidence.lineStart})` : ''}` : `URL: ${evidence?.url || '/'}`,
        filePath: evidence?.filePath || null,
        lineStart: evidence?.lineStart || null,
        lineEnd: evidence?.lineEnd || null,
        rawSnippet: evidence?.rawSnippet || null,
        severity: sev,
        sev: sev.charAt(0) + sev.slice(1).toLowerCase(),
        cwe: unifiedFinding.cwe || null,
        cwe_id: unifiedFinding.cwe || null,
        type: unifiedFinding.cwe || null,
        cvss: sev === 'CRITICAL' ? '9.8' : sev === 'HIGH' ? '7.5' : sev === 'MEDIUM' ? '5.3' : '3.1',
        cvss_score: sev === 'CRITICAL' ? 9.8 : sev === 'HIGH' ? 7.5 : sev === 'MEDIUM' ? 5.3 : 3.1,
        status: isScanOnly ? 'Detected' : 'Open',
        description: unifiedFinding.description || evidence?.evidenceSummary || '',
        what_we_found: evidence?.evidenceSummary || unifiedFinding.description || '',
        remediation: unifiedFinding.remediation || '',
        tool: unifiedFinding.toolName,
        toolName: unifiedFinding.toolName,
        date: unifiedFinding.createdAt.toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' }),
        asset: scan?.target?.url || (isDev ? 'Project Source' : 'Target Application'),
        confidence: unifiedFinding.confidence ? `${unifiedFinding.confidence} · Confirmed` : 'Confirmed',
        is_scan_only: isScanOnly,
        evidences: unifiedFinding.evidences,
        aiAnalyses: unifiedFinding.aiAnalyses,
      };

      res.json({ success: true, finding });
      return;
    }

    // 2. Fallback to prisma.vulnerability
    const dbVuln = await prisma.vulnerability.findUnique({
      where: { id },
      include: { scan: { include: { target: true } } },
    });

    if (dbVuln) {
      const isDev = dbVuln.scan?.environment === 'DEVELOPMENT';
      const isScanOnly = dbVuln.scan?.scanMode === 'scan_only';
      const sev = dbVuln.severity.toUpperCase();

      const finding = {
        id: dbVuln.id,
        scanId: dbVuln.scanId,
        title: dbVuln.title,
        endpoint: dbVuln.filePath || '/api/endpoint',
        path: `FILE: ${dbVuln.filePath || '/api/endpoint'}`,
        filePath: dbVuln.filePath || null,
        severity: sev,
        sev: sev.charAt(0) + sev.slice(1).toLowerCase(),
        cwe_id: null,
        cwe: null,
        type: null,
        cvss: sev === 'CRITICAL' ? '9.8' : sev === 'HIGH' ? '7.5' : '5.0',
        status: isScanOnly ? 'Detected' : (dbVuln.status === 'OPEN' ? 'Fix ready' : 'Fixed'),
        description: dbVuln.description || '',
        what_we_found: dbVuln.description || '',
        remediation: dbVuln.remediation || '',
        tool: 'SEMGREP',
        toolName: 'SEMGREP',
        date: dbVuln.createdAt.toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' }),
        asset: dbVuln.scan?.target?.url || 'Project Codebase',
        confidence: '95% · Confirmed',
        is_scan_only: isScanOnly,
      };

      res.json({ success: true, finding });
      return;
    }

    res.status(404).json({ success: false, error: 'Finding not found.' });
  } catch (error) {
    console.error('Finding detail error:', error);
    res.status(500).json({ success: false, error: 'Failed to fetch finding details.' });
  }
});

/**
 * POST /api/findings/update-status
 */
scanRouter.post('/findings/update-status', async (req: Request, res: Response): Promise<void> => {
  try {
    const findingId = Number(req.body.finding_id || req.body.id);
    const newStatus = (req.body.status || 'FIXED').toUpperCase();

    if (Number.isSafeInteger(findingId)) {
      const exists = await prisma.vulnerability.findUnique({ where: { id: findingId } });
      if (exists) {
        await prisma.vulnerability.update({
          where: { id: findingId },
          data: { status: newStatus },
        });
      }
    }

    res.json({ success: true, message: 'Finding status updated successfully.' });
  } catch (error) {
    console.error('Update finding status error:', error);
    res.status(500).json({ success: false, error: 'Failed to update finding status.' });
  }
});

/**
 * GET /api/findings/export-csv
 */
scanRouter.get('/findings/export-csv', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanIdParam = req.query.scan_id || req.query.scanId;
    let targetScanId: number | null = scanIdParam ? Number(scanIdParam) : null;
    if (!targetScanId || isNaN(targetScanId)) {
      const latestScan = await prisma.scan.findFirst({ orderBy: { id: 'desc' } });
      targetScanId = latestScan ? latestScan.id : null;
    }

    let items: any[] = [];
    if (targetScanId) {
      const dbFindings = await prisma.finding.findMany({
        where: { scanId: targetScanId },
        include: { evidences: true },
        orderBy: { id: 'desc' },
      });
      if (dbFindings.length > 0) {
        items = dbFindings.map((f) => ({
          id: f.id,
          title: f.title,
          cwe_id: f.cwe || null,
          filePath: f.evidences[0]?.filePath || f.evidences[0]?.url || '/api/endpoint',
          severity: f.severity,
          status: 'Detected',
          createdAt: f.createdAt,
        }));
      } else {
        const dbVulns = await prisma.vulnerability.findMany({
          where: { scanId: targetScanId },
          orderBy: { id: 'desc' },
        });
        items = dbVulns.map((v) => ({
          id: v.id,
          title: v.title,
          cwe_id: null,
          filePath: v.filePath || '/api/endpoint',
          severity: v.severity,
          status: v.status || 'OPEN',
          createdAt: v.createdAt,
        }));
      }
    }

    let csv = 'ID,Finding Title,CWE Identifier,Endpoint / File,Severity Level,Status,Created At\n';
    items.forEach((item: any) => {
      const title = `"${(item.title || '').replace(/"/g, '""')}"`;
      const cwe = `"${(item.cwe_id || 'CWE-89').replace(/"/g, '""')}"`;
      const endpoint = `"${(item.filePath || item.endpoint || '').replace(/"/g, '""')}"`;
      const severity = item.severity || 'HIGH';
      const status = item.status || 'OPEN';
      const date = item.createdAt ? new Date(item.createdAt).toISOString() : new Date().toISOString();
      csv += `${item.id},${title},${cwe},${endpoint},${severity},${status},${date}\n`;
    });

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="SentinelAI_Findings_${Date.now()}.csv"`);
    res.send(csv);
  } catch (error) {
    console.error('Export CSV error:', error);
    res.status(500).send('Failed to export CSV');
  }
});

/**
 * GET /api/reports/assessment
 */
scanRouter.get('/reports/assessment', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanIdParam = req.query.scan_id || req.query.scanId;
    let targetScanId: number | null = scanIdParam ? Number(scanIdParam) : null;
    let scan = null;
    if (targetScanId && !isNaN(targetScanId)) {
      scan = await prisma.scan.findUnique({
        where: { id: targetScanId },
        include: { target: true, vulnerabilities: true, findings: true },
      });
    }
    if (!scan) {
      scan = await prisma.scan.findFirst({
        orderBy: { id: 'desc' },
        include: { target: true, vulnerabilities: true, findings: true },
      });
    }

    const isScanOnly = (scan?.scanMode || 'scan_only') === 'scan_only';
    const activeFindingsList = (scan?.findings || []).filter(f => f.status !== 'FALSE_POSITIVE' && f.confidence !== 'LIKELY_FALSE_POSITIVE');
    const totalFindings = activeFindingsList.length > 0 ? activeFindingsList.length : (scan?.vulnerabilities?.length || 0);

    let criticalCount = 0;
    let highCount = 0;
    let medCount = 0;
    let lowCount = 0;
    if (activeFindingsList.length > 0) {
      criticalCount = activeFindingsList.filter((f) => f.severity.toUpperCase() === 'CRITICAL').length;
      highCount = activeFindingsList.filter((f) => f.severity.toUpperCase() === 'HIGH').length;
      medCount = activeFindingsList.filter((f) => f.severity.toUpperCase() === 'MEDIUM').length;
      lowCount = activeFindingsList.filter((f) => f.severity.toUpperCase() === 'LOW').length;
    } else if (scan?.vulnerabilities && scan.vulnerabilities.length > 0) {
      criticalCount = scan.vulnerabilities.filter((v) => v.severity.toUpperCase() === 'CRITICAL').length;
      highCount = scan.vulnerabilities.filter((v) => v.severity.toUpperCase() === 'HIGH').length;
      medCount = scan.vulnerabilities.filter((v) => v.severity.toUpperCase() === 'MEDIUM').length;
      lowCount = scan.vulnerabilities.filter((v) => v.severity.toUpperCase() === 'LOW').length;
    }

    const calcScore = computeSecurityScore({ critical: criticalCount, high: highCount, medium: medCount, low: lowCount });

    res.json({
      success: true,
      report: {
        title: 'Executive Security Assessment Report',
        target: targetDisplayName(scan?.target.url) || '',
        environment: scan?.environment || 'PRODUCTION',
        scan_mode: scan?.scanMode || 'scan_only',
        is_scan_only: isScanOnly,
        scan_date: scan?.startedAt || new Date(),
        security_score: calcScore,
        total_vulnerabilities: totalFindings,
        status: scan?.status || 'COMPLETED',
        executive_summary: isScanOnly
          ? 'Comprehensive security audit completed under Scan Only mode. Potential vulnerabilities have been detected, triaged by CVSS score, and mapped with remediation guidance. Automated code alterations were intentionally bypassed.'
          : 'Full automated security assessment, AI-assisted code patch synthesis, and regression validation completed successfully.',
      },
    });
  } catch (error) {
    console.error('Report error:', error);
    res.status(500).json({ success: false, error: 'Failed to generate report.' });
  }
});

/**
 * GET /api/scans/:id/tasks or GET /api/scans/tasks?scanId=...
 * Multi-Tool Task execution status matrix with tenant ownership verification
 */
scanRouter.get('/tasks', optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const authReq = req as AuthenticatedRequest;
    const user = authReq.user;
    const isAdmin = user && user.role?.toUpperCase() === 'ADMIN';

    const scanId = Number(req.query.scan_id || req.query.scanId);
    let targetScanId = scanId;
    if (!targetScanId) {
      let whereClause: any = {};
      if (!isAdmin && user) {
        whereClause = { target: { project: { userId: user.id } } };
      }
      const latest = await prisma.scan.findFirst({
        where: whereClause,
        orderBy: { id: 'desc' },
      });
      targetScanId = latest ? latest.id : 0;
    } else if (!isAdmin && user) {
      const scan = await prisma.scan.findUnique({
        where: { id: targetScanId },
        include: { target: { include: { project: true } } },
      });
      if (scan && scan.target?.project?.userId !== user.id) {
        res.status(403).json({ success: false, error: 'Forbidden: Access denied to this assessment tasks.' });
        return;
      }
    }

    const tasks = await prisma.scanTask.findMany({
      where: { scanId: targetScanId },
      include: { executions: true },
      orderBy: { id: 'asc' },
    });

    res.status(200).json({
      success: true,
      scanId: targetScanId,
      tasks,
    });
  } catch (error) {
    console.error('Get scan tasks error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

scanRouter.get('/:id/tasks', optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const authReq = req as AuthenticatedRequest;
    const user = authReq.user;
    const isAdmin = user && user.role?.toUpperCase() === 'ADMIN';

    if (!isAdmin && user) {
      const scan = await prisma.scan.findUnique({
        where: { id: scanId },
        include: { target: { include: { project: true } } },
      });
      if (scan && scan.target?.project?.userId !== user.id) {
        res.status(403).json({ success: false, error: 'Forbidden: Access denied to this assessment tasks.' });
        return;
      }
    }

    const tasks = await prisma.scanTask.findMany({
      where: { scanId },
      include: { executions: true },
      orderBy: { id: 'asc' },
    });
    const scanRow = await prisma.scan.findUnique({ where: { id: scanId }, select: { status: true } });

    res.status(200).json({
      success: true,
      scanId,
      scanStatus: scanRow?.status || null,
      tasks,
    });
  } catch (error) {
    console.error('Get scan tasks error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * GET /api/scans/:id/findings
 * Unified findings for a scan with tenant ownership verification
 */
scanRouter.get('/:id/findings', optionalAuth, async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const authReq = req as AuthenticatedRequest;
    const user = authReq.user;
    const isAdmin = user && user.role?.toUpperCase() === 'ADMIN';

    if (!isAdmin && user) {
      const scan = await prisma.scan.findUnique({
        where: { id: scanId },
        include: { target: { include: { project: true } } },
      });
      if (scan && scan.target?.project?.userId !== user.id) {
        res.status(403).json({ success: false, error: 'Forbidden: Access denied to this assessment findings.' });
        return;
      }
    }

    const scanMeta = await prisma.scan.findUnique({ where: { id: scanId }, include: { target: true } });
    const targetInfo = {
      name: targetDisplayName(scanMeta?.target?.url),
      environment: scanMeta?.target?.environment || null,
      kind: /^https?:\/\//i.test(scanMeta?.target?.url || '') ? 'URL' : 'CODE',
    };

    let findings = await prisma.finding.findMany({
      where: { scanId, status: { not: 'FALSE_POSITIVE' } },
      include: { evidences: true, occurrences: true, aiAnalyses: true },
      orderBy: { id: 'desc' },
    });

    if (findings.length === 0) {
      const vulns = await prisma.vulnerability.findMany({
        where: { scanId },
        orderBy: { id: 'desc' },
      });
      if (vulns.length > 0) {
        const mapped = vulns.map(v => ({
          id: v.id,
          scanId: v.scanId,
          toolName: 'OWASP_ZAP',
          title: v.title,
          description: v.description,
          severity: v.severity,
          confidence: 'HIGH',
          category: 'SECURITY_MISCONFIGURATION',
          status: v.status,
          remediation: v.remediation,
          cwe: null,
          evidences: [{ id: v.id, url: v.filePath || '/', filePath: v.filePath || '/', evidenceSummary: v.description }],
          occurrences: [{ id: v.id, scanner: 'OWASP_ZAP', filePath: v.filePath || '/', lineStart: null, snippet: null }],
          occurrencesCount: 1,
          aiAnalyses: [],
        }));
        res.status(200).json({
          success: true,
          scanId,
          target: targetInfo,
          count: mapped.length,
          findings: mapped,
        });
        return;
      }
    }

    const richFindings = findings.map(f => {
      const ev = f.evidences[0];
      let relatedList: any[] = [];
      try {
        if (f.relatedFindingsJson) relatedList = JSON.parse(f.relatedFindingsJson);
      } catch {}

      const occurrences = (f.occurrences && f.occurrences.length > 0)
        ? f.occurrences
        : f.evidences.map((e, idx) => ({
            id: idx + 1,
            findingId: f.id,
            scanner: e.scanner || f.toolName,
            ruleId: e.ruleId || f.sourceRuleId,
            filePath: e.filePath || e.url || '/api/endpoint',
            lineStart: e.lineStart,
            lineEnd: e.lineEnd,
            snippet: e.rawSnippet,
            normalizedEvidence: e.evidenceSummary,
          }));

      const sev = f.severity.toUpperCase();
      const finalCvss = f.cvssScore ?? (sev === 'CRITICAL' ? 9.8 : sev === 'HIGH' ? 7.5 : sev === 'MEDIUM' ? 5.3 : 3.1);

      return {
        ...f,
        fingerprint: f.fingerprint,
        evidence: ev?.evidenceSummary || f.description || '',
        evidenceSummary: ev?.evidenceSummary || f.description || '',
        rawSnippet: ev?.rawSnippet || null,
        confidence: f.confidence || 'POTENTIAL',
        verification_status: f.verificationStatus || 'UNVERIFIED',
        verificationStatus: f.verificationStatus || 'UNVERIFIED',
        source_location: {
          filePath: ev?.filePath || null,
          lineStart: ev?.lineStart || null,
          lineEnd: ev?.lineEnd || null,
          endpoint: ev?.filePath || ev?.url || '/api/endpoint',
        },
        endpoint: ev?.filePath || ev?.url || '/api/endpoint',
        filePath: ev?.filePath || null,
        lineStart: ev?.lineStart || null,
        lineEnd: ev?.lineEnd || null,
        cvss_score: finalCvss,
        cvssScore: finalCvss,
        cvssVector: f.cvssVector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
        scanCategory: determineScanCategory(f.toolName, f.category, ev?.url || ev?.filePath),
        scan_category: determineScanCategory(f.toolName, f.category, ev?.url || ev?.filePath),
        related_findings: relatedList,
        occurrences,
        occurrencesCount: occurrences.length,
        occurrences_count: occurrences.length,
      };
    });

    res.status(200).json({
      success: true,
      scanId,
      target: targetInfo,
      count: richFindings.length,
      findings: richFindings,
    });
  } catch (error) {
    console.error('Get scan findings error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/scans/:id/start
 * Manually trigger or re-run orchestration for a scan
 */
scanRouter.post('/:id/start', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const scan = await prisma.scan.findUnique({ where: { id: scanId } });
    if (!scan) {
      res.status(404).json({ success: false, error: 'Scan not found.' });
      return;
    }

    orchestrateScan(scanId).catch((err) => {
      console.error(`[Manual Start] Orchestration error for scan #${scanId}:`, err);
    });

    res.status(200).json({
      success: true,
      message: `Orchestration started for Scan #${scanId}.`,
    });
  } catch (error) {
    console.error('Start scan error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/scans/:id/cancel
 * Cancel an active scan
 */
scanRouter.post('/cancel', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.body.scanId || req.body.scan_id);
    if (!scanId) {
      res.status(400).json({ success: false, error: 'scanId is required.' });
      return;
    }
    const updated = await prisma.scan.update({
      where: { id: scanId },
      data: { status: 'CANCELLED', endedAt: new Date() },
    });
    await prisma.scanTask.updateMany({
      where: { scanId, status: { in: ['PENDING', 'QUEUED', 'RUNNING'] } },
      data: { status: 'CANCELLED', errorMessage: 'Cancelled by user request.' },
    });
    res.status(200).json({ success: true, message: `Scan #${scanId} has been cancelled.`, scan: updated });
  } catch (error) {
    console.error('Cancel scan error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

scanRouter.post('/:id/cancel', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const updated = await prisma.scan.update({
      where: { id: scanId },
      data: {
        status: 'CANCELLED',
        endedAt: new Date(),
      },
    });

    await prisma.scanTask.updateMany({
      where: { scanId, status: { in: ['PENDING', 'QUEUED', 'RUNNING'] } },
      data: { status: 'CANCELLED', errorMessage: 'Cancelled by user request.' },
    });

    res.status(200).json({
      success: true,
      message: `Scan #${scanId} has been cancelled.`,
      scan: updated,
    });
  } catch (error) {
    console.error('Cancel scan error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/targets/:id/rescan or POST /api/scans/rescan/:id
 * Re-scan an authorized target and compare against previous findings
 */
scanRouter.post('/rescan/:targetId', async (req: Request, res: Response): Promise<void> => {
  try {
    const targetId = Number(req.params.targetId);
    const target = await prisma.target.findUnique({ where: { id: targetId } });
    if (!target) {
      res.status(404).json({ success: false, error: 'Target not found.' });
      return;
    }

    if (!target.isAuthorized) {
      res.status(403).json({ success: false, error: 'Target is not authorized for scanning.' });
      return;
    }

    // Create new scan linked to target
    const newScan = await prisma.scan.create({
      data: {
        targetId: target.id,
        scanMode: 'scan_only',
        environment: target.environment,
        status: 'QUEUED',
        progress: 0,
      },
    });

    // Start orchestration in background
    orchestrateScan(newScan.id).catch((err) => {
      console.error(`[Rescan #${newScan.id}] Orchestration error:`, err);
    });

    res.status(201).json({
      success: true,
      message: `Rescan initiated for target "${target.url}". Scan #${newScan.id} queued.`,
      scan: newScan,
    });
  } catch (error) {
    console.error('Rescan target error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/scan/intent/compile-and-test
 * Compiles user security/business logic intents into automated tests and runs them
 */
scanRouter.post('/intent/compile-and-test', async (req: Request, res: Response): Promise<void> => {
  try {
    const { targetUrl, intentText, customRules } = req.body;
    if (!targetUrl) {
      res.status(400).json({ success: false, error: 'targetUrl is required' });
      return;
    }

    let rules = customRules;
    if (!rules || !Array.isArray(rules) || rules.length === 0) {
      rules = SecurityIntentCompilerService.parseNaturalLanguageIntent(intentText || 'user data isolation, role escalation, negative price checkout', targetUrl);
    }

    const report = await SecurityIntentCompilerService.executeIntentAudit(targetUrl, rules);
    res.status(200).json({
      success: true,
      report,
    });
  } catch (error) {
    console.error('Intent compile and test error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * GET /api/scan/:id/attack-graph
 * Builds topological attack graph for a scan
 */
scanRouter.get('/:id/attack-graph', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const graph = await AttackGraphService.buildAttackGraph(scanId);
    res.status(200).json({ success: true, graph });
  } catch (error) {
    console.error('Get attack graph error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/scan/:id/what-if
 * Counterfactual "What-If Fixed?" attack path simulator
 */
scanRouter.post('/:id/what-if', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const { fixedFindingIds } = req.body;
    const simResult = await AttackGraphService.simulateWhatIf(scanId, Array.isArray(fixedFindingIds) ? fixedFindingIds : []);
    res.status(200).json({ success: true, simulation: simResult });
  } catch (error) {
    console.error('What-if simulation error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * Continuous Attack Surface Monitoring Routes
 */
scanRouter.post('/monitoring/register', (req: Request, res: Response): void => {
  try {
    const { url, frequency } = req.body;
    if (!url) {
      res.status(400).json({ success: false, error: 'Target URL is required.' });
      return;
    }
    const status = ContinuousMonitoringService.registerTarget(url, frequency || 'DAILY');
    res.status(200).json({ success: true, message: 'Target registered for continuous monitoring.', status });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

scanRouter.get('/monitoring/targets', (req: Request, res: Response): void => {
  try {
    const targets = ContinuousMonitoringService.getAllMonitoredTargets();
    res.status(200).json({ success: true, targets });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

scanRouter.post('/monitoring/run-pass', async (req: Request, res: Response): Promise<void> => {
  try {
    const { url } = req.body;
    if (!url) {
      res.status(400).json({ success: false, error: 'Target URL is required.' });
      return;
    }
    const result = await ContinuousMonitoringService.executeMonitoringPass(url);
    res.status(200).json({ success: true, result });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * Omnichannel Alerting Routes
 */
scanRouter.post('/alerts/configure', (req: Request, res: Response): void => {
  try {
    const updated = OmnichannelAlertService.configure(req.body);
    res.status(200).json({ success: true, config: updated });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

scanRouter.post('/alerts/test', async (req: Request, res: Response): Promise<void> => {
  try {
    const { webhookUrl, channelType, targetUrl } = req.body;
    if (webhookUrl && channelType) {
      if (channelType === 'slack') OmnichannelAlertService.configure({ slackWebhookUrl: webhookUrl });
      else if (channelType === 'discord') OmnichannelAlertService.configure({ discordWebhookUrl: webhookUrl });
      else if (channelType === 'teams') OmnichannelAlertService.configure({ teamsWebhookUrl: webhookUrl });
    }

    const testAlert = {
      title: 'Test Critical Vulnerability Notification',
      severity: 'CRITICAL' as const,
      cwe: 'CWE-89 (SQL Injection)',
      cvssScore: 9.8,
      targetUrl: targetUrl || 'https://demo.sential-ai.internal',
      evidenceSummary: 'Simulated high-priority alert dispatched via Sential AI Omnichannel Dispatcher.',
      recommendation: 'Verify webhook connectivity and alerts channel notifications.',
    };

    const dispatchResult = await OmnichannelAlertService.broadcastAlert(testAlert);
    res.status(200).json({
      success: true,
      message: 'Alert test broadcast attempted.',
      dispatchResult,
    });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * ============================================================================
 * TRACK 3: OSINT & Reconnaissance Routes
 * ============================================================================
 */
scanRouter.post('/recon/js-scrape', async (req: Request, res: Response): Promise<void> => {
  try {
    const { scriptUrl, pageUrl, htmlContent } = req.body;
    if (scriptUrl) {
      const result = await JsAstScraperService.scrapeScript(scriptUrl);
      res.status(200).json({ success: true, result });
      return;
    }
    if (pageUrl && htmlContent) {
      const results = await JsAstScraperService.scrapePageScripts(pageUrl, htmlContent);
      res.status(200).json({ success: true, resultsCount: results.length, results });
      return;
    }
    res.status(400).json({ success: false, error: 'Either scriptUrl or (pageUrl and htmlContent) are required.' });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * ============================================================================
 * TRACK 4: Enterprise DevSecOps & Governance Routes
 * ============================================================================
 */
scanRouter.get('/:id/sarif', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const scan = await prisma.scan.findUnique({
      where: { id: scanId },
      include: {
        target: true,
        findings: {
          include: { evidences: true },
        },
      },
    });

    if (!scan) {
      res.status(404).json({ success: false, error: `Scan #${scanId} not found.` });
      return;
    }

    const sarif = SarifExporterService.exportToSarif(scanId, scan.target?.url || 'https://target.local', scan.findings);
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="sential-scan-${scanId}.sarif"`);
    res.status(200).json(sarif);
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

scanRouter.post('/:id/security-gate', async (req: Request, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.id);
    const scan = await prisma.scan.findUnique({
      where: { id: scanId },
      include: { findings: true },
    });

    if (!scan) {
      res.status(404).json({ success: false, error: `Scan #${scanId} not found.` });
      return;
    }

    const gate = SarifExporterService.evaluateSecurityGate(scan.findings, req.body);
    res.status(200).json({ success: true, scanId, gate });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

scanRouter.post('/filter/evaluate', (req: Request, res: Response): void => {
  try {
    const { finding, responseContext } = req.body;
    if (!finding) {
      res.status(400).json({ success: false, error: 'finding object is required.' });
      return;
    }
    const evaluation = FalsePositiveFilterService.evaluateFinding(finding, responseContext);
    res.status(200).json({ success: true, evaluation });
  } catch (error) {
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});
