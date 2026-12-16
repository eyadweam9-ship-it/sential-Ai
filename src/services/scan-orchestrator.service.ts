import fs from 'fs';
import path from 'path';
import AdmZip from 'adm-zip';
import { safeExtractZip } from '../scanner/safe-extract';
import { prisma } from '../config/db';
import { planScanExecution } from './scan-planner.service';
import { getToolAdapter } from '../tools';
import { normalizeAndSaveFindings } from './findings-normalizer.service';
import { deduplicateScanFindings } from './findings-deduplication.service';
import { analyzeFindingWithAI, generateScanExecutiveSummary } from './ai-analysis.service';
import { generateScanReport } from './report.service';
import { extractSourcesFromTarget } from './source-extractor.service';
import { ToolInput } from '../tools/security-tool.interface';
import { classifyProjectFiles, ProjectClassificationReport } from './file-classifier.service';
import { AttackSurfaceService } from './attack-surface.service';
import { AIReasoningService } from './ai-reasoning.service';
import { AccessControlAuditorService } from './access-control-auditor.service';
import { TokenVerifierService } from './token-verifier.service';
import { GraphqlAuditorService } from './graphql-auditor.service';
import { JwtAuditorService } from './jwt-auditor.service';
import { SsrfAuditorService } from './ssrf-auditor.service';
import { PrototypePollutionAuditorService } from './prototype-pollution.service';
import { IdorAuditorService } from './idor-auditor.service';
import { FormFuzzerService } from './form-fuzzer.service';
import { SslCipherAuditorService } from './ssl-cipher-auditor.service';
import { SstiAuditorService } from './ssti-auditor.service';
import { LfiCmdAuditorService } from './lfi-cmd-auditor.service';
import { SqliAuditorService } from './sqli-auditor.service';
import { CloudLeakAuditorService } from './cloud-leak-auditor.service';
import { SecurityIntentCompilerService } from './security-intent-compiler.service';
import { ContinuousMonitoringService } from './continuous-monitoring.service';
import { OmnichannelAlertService } from './omnichannel-alerts.service';
import { reconTarget, ReconResult } from '../scanner/recon';
import { HttpGateway } from '../scanner/http-gateway';
import { LoginService } from './login.service';
import { auditIdor } from '../scanner/idor-auditor';
import { auditExposedFiles } from '../scanner/exposed-files-auditor';
import { auditResponseLeaks } from '../scanner/response-leak-auditor';
import { SupplyChainAuditorService } from './supply-chain-auditor.service';
import { correlateFindings } from './correlation.service';
import { diffAgainstPreviousScan } from './scan-diff.service';
import { cancellableSleep, cancelRunningScan, runCancellable, scanCancelled, throwIfCancelled } from '../scanner/cancellation';

export const activeScanState = new Map<number, { activeTool: string; activeMessage: string; progress: number }>();

async function updateScanProgress(scanId: number, progress: number, activeTool: string, activeMessage: string) {
  throwIfCancelled();
  activeScanState.set(scanId, { activeTool, activeMessage, progress });
  const saved = await prisma.scan.updateMany({
    where: { id: scanId, status: { not: 'CANCELLED' } },
    data: {
      progress,
      summaryJson: JSON.stringify({ activeTool, activeMessage }),
    },
  }).catch(() => null);
  // Cancelled through another server process: the database is the only place we can learn that.
  if (saved?.count === 0) cancelRunningScan(scanId);
  throwIfCancelled();
}

const sleep = cancellableSleep;

/** Closes a cancelled scan: what was found so far is kept, and nothing is left marked as running. */
async function finishCancelledScan(scanId: number): Promise<void> {
  await prisma.scanTask.updateMany({
    where: { scanId, status: { in: ['PENDING', 'QUEUED', 'RUNNING'] } },
    data: { status: 'CANCELLED', errorMessage: 'Cancelled by user request.', finishedAt: new Date() },
  });
  await prisma.scan.update({
    where: { id: scanId },
    data: { status: 'CANCELLED', endedAt: new Date() },
  });
  await deduplicateScanFindings(scanId);
  console.log(`[ScanOrchestrator] Scan #${scanId} stopped: cancelled by user.`);
}

/** Runs a scan to its end, or until cancelRunningScan(scanId) stops it. */
export function orchestrateScan(scanId: number): Promise<void> {
  return runCancellable(scanId, () => executeScan(scanId));
}

async function executeScan(scanId: number): Promise<void> {
  const scan = await prisma.scan.findUnique({
    where: { id: scanId },
    include: { target: true },
  });

  if (!scan) {
    throw new Error(`Scan #${scanId} does not exist.`);
  }

  try {
    // 1. Mark scan as RUNNING
    await prisma.scan.update({
      where: { id: scanId },
      data: {
        status: 'RUNNING',
        progress: 15,
        startedAt: new Date(),
        endedAt: null,
        finishedAt: null,
      },
    });
    throwIfCancelled();

    const target = scan.target;
    const isUrl = target.targetType === 'URL' || Boolean(target.url && target.url.startsWith('http'));
    let effectiveSourcePath = target.filePath || undefined;

    // Safety guard: Never scan SentinelAI's own backend source code tree ('src')
    if (effectiveSourcePath) {
      const normalized = path.normalize(effectiveSourcePath).replace(/\\/g, '/').toLowerCase();
      if (normalized === 'src' || normalized === './src' || normalized.startsWith('src/') || normalized.endsWith('/src')) {
        effectiveSourcePath = undefined;
      }
    }

    let hasSource = Boolean(effectiveSourcePath || target.targetType === 'FILE_ZIP' || !isUrl);

    // If source path points to a ZIP file, unpack it automatically so individual files and lines are exposed
    if (effectiveSourcePath && fs.existsSync(effectiveSourcePath)) {
      try {
        const stat = fs.statSync(effectiveSourcePath);
        if (!stat.isDirectory()) {
          const lower = effectiveSourcePath.toLowerCase();
          const isZip = lower.endsWith('.zip') || (() => {
            try {
              const buf = Buffer.alloc(4);
              const fd = fs.openSync(effectiveSourcePath, 'r');
              fs.readSync(fd, buf, 0, 4, 0);
              fs.closeSync(fd);
              return buf.toString('hex') === '504b0304';
            } catch {
              return false;
            }
          })();

          if (isZip) {
            const zip = new AdmZip(effectiveSourcePath);
            const extractDir = path.join(process.cwd(), 'uploads', 'extracted', `scan-${scanId}-${Date.now()}`);
            fs.mkdirSync(extractDir, { recursive: true });
            safeExtractZip(zip, extractDir);
            effectiveSourcePath = extractDir;
            hasSource = true;
          } else {
            hasSource = true;
          }
        } else {
          hasSource = true;
        }
      } catch (zipErr) {
        throwIfCancelled();
        console.warn('Orchestrator unpack notice:', (zipErr as Error).message);
      }
    }

    // 2. Proactive Source Extraction from Target URL (Git Cloner, Source Maps, .git, Backups & Client Scripts)
    if (isUrl && (!effectiveSourcePath || !hasSource)) {
      try {
        await updateScanProgress(
          scanId,
          10,
          'Source Extractor',
          `Probing & extracting source code from ${target.url} (Git/SourceMaps/Backups/Scripts)...`
        );
        const extractRes = await extractSourcesFromTarget(target.url, scanId);
        if (extractRes.extractedDir && extractRes.extractedFilesCount > 0) {
          effectiveSourcePath = extractRes.extractedDir;
          hasSource = true;
          console.log(`[ScanOrchestrator] Successfully extracted ${extractRes.extractedFilesCount} source files from target URL for SAST auditing.`);
        }
        if (extractRes.findings && extractRes.findings.length > 0) {
          await normalizeAndSaveFindings(scanId, 'RECON_DISCOVERY', extractRes.findings);
        }
      } catch (extractErr) {
        throwIfCancelled();
        console.warn('[ScanOrchestrator] Source extraction notice:', (extractErr as Error).message);
      }
    }

    // 3. Intelligent File Classification & Inventory Layer
    const isDev = (target.environment || '').toUpperCase() === 'DEVELOPMENT' || target.targetType === 'FILE_ZIP' || (!isUrl && hasSource);

    let classification: ProjectClassificationReport | null = null;
    let totalSourceFiles = 0;
    let totalSourceLines = 0;

    if (effectiveSourcePath && fs.existsSync(effectiveSourcePath)) {
      classification = await classifyProjectFiles(effectiveSourcePath);
      totalSourceFiles = classification.totalFilesIndexed;
      totalSourceLines = classification.totalLinesOfCode;
      console.log(`[ScanOrchestrator] Auditing ${totalSourceFiles} classified source files (${totalSourceLines.toLocaleString()} lines of code) in ${effectiveSourcePath}`);

      // Handle suspicious binaries or webshells discovered by the File Classifier
      if (classification.suspiciousFiles.length > 0) {
        for (const sus of classification.suspiciousFiles) {
          await normalizeAndSaveFindings(scanId, 'FILE_INSPECTOR', [{
            title: 'Potentially Malicious / Hidden Binary Artifact in Web Repository',
            severity: 'HIGH',
            confidence: 'CONFIRMED',
            category: 'MALICIOUS_ARTIFACT',
            sourceRuleId: 'file-inspector.hidden-executable',
            filePath: sus.path,
            evidenceSummary: sus.reason,
            remediation: 'Inspect and remove unexpected compiled binaries or camouflaged scripts from web assets.',
            cwe: 'CWE-506',
          }]);
        }
      }

      // Attack Surface Auto-Discovery & Route Matrix Audit
      try {
        await updateScanProgress(
          scanId,
          18,
          'Attack Surface Discovery',
          `Mapping route endpoints, protocols & security matrices across ${totalSourceFiles} files...`
        );
        const attackSurface = await AttackSurfaceService.analyze(effectiveSourcePath);
        if (attackSurface.findings.length > 0) {
          console.log(`[ScanOrchestrator] Attack surface discovery identified ${attackSurface.findings.length} findings across ${attackSurface.endpoints.length} routes.`);
          await normalizeAndSaveFindings(scanId, 'ATTACK_SURFACE_DISCOVERY', attackSurface.findings);
        }
      } catch (surfaceErr) {
        throwIfCancelled();
        console.warn('[ScanOrchestrator] Attack surface auto-discovery notice:', (surfaceErr as Error).message);
      }

      // Supply-chain hygiene (static, no network): typosquatting dependencies and end-of-life
      // container base images — weaknesses the CVE scanners (OSV/Trivy/npm audit) cannot match.
      try {
        throwIfCancelled();
        const supplyFindings = await SupplyChainAuditorService.analyze(effectiveSourcePath);
        if (supplyFindings.length > 0) {
          console.log(`[ScanOrchestrator] Supply-chain auditor flagged ${supplyFindings.length} dependency/image issues.`);
          await normalizeAndSaveFindings(scanId, 'SUPPLY_CHAIN_AUDITOR', supplyFindings);
        }
      } catch (supplyErr) {
        throwIfCancelled();
        console.warn('[ScanOrchestrator] Supply-chain auditor notice:', (supplyErr as Error).message);
      }
    }

    // 3. Parse Scope, Boundaries & Optional Authenticated Session Credentials
    let parsedScope = { includedPaths: ['/*'], excludedPaths: [] as string[] };
    let sessionCookie: string | undefined;
    let authHeader: string | undefined;
    let sessionCookieB: string | undefined;
    let authHeaderB: string | undefined;
    let openApiUrl: string | undefined;
    let scanIntents: any[] = [];
    let scanCoverage: ReconResult['coverage'] | null = null;

    try {
      if (target.scope) {
        const s = typeof target.scope === 'string' ? JSON.parse(target.scope) : target.scope;
        if (s.includedPaths) parsedScope.includedPaths = Array.isArray(s.includedPaths) ? s.includedPaths : [s.includedPaths];
        if (s.excludedPaths) parsedScope.excludedPaths = Array.isArray(s.excludedPaths) ? s.excludedPaths : [s.excludedPaths];
        if (s.sessionCookie) sessionCookie = String(s.sessionCookie).trim();
        if (s.authHeader) authHeader = String(s.authHeader).trim();
        if (s.sessionCookieB) sessionCookieB = String(s.sessionCookieB).trim();
        if (s.authHeaderB) authHeaderB = String(s.authHeaderB).trim();
        if (s.openApiUrl) openApiUrl = String(s.openApiUrl).trim();
        if (Array.isArray(s.intents)) scanIntents = s.intents;

        // Real form-based login replay: when the user gives login URL + credentials (and has not already
        // pasted a cookie), log in through the safe gateway and use the captured session for the scan.
        if (!sessionCookie && s.loginUrl && s.loginUsername && s.loginPassword) {
          try {
            const login = await LoginService.login({
              loginUrl: String(s.loginUrl).trim(),
              username: String(s.loginUsername),
              password: String(s.loginPassword),
              usernameField: s.loginUsernameField ? String(s.loginUsernameField).trim() : undefined,
              passwordField: s.loginPasswordField ? String(s.loginPasswordField).trim() : undefined,
              environment: target.environment.toUpperCase() as any,
              scope: parsedScope,
              rateLimitRps: target.environment.toUpperCase() === 'PRODUCTION' ? 10 : 25,
            });
            if (login.success && login.cookie) {
              sessionCookie = login.cookie;
              console.log(`[ScanOrchestrator] Auto-login succeeded: ${login.message}`);
            } else {
              console.warn(`[ScanOrchestrator] Auto-login did not establish a session: ${login.message}`);
            }
          } catch (loginErr) {
            throwIfCancelled();
            console.warn('[ScanOrchestrator] Auto-login error:', (loginErr as Error).message);
          }
        }
      }
    } catch {}

    // 5. Plan Tasks
    throwIfCancelled();
    let tasks = await prisma.scanTask.findMany({ where: { scanId } });
    if (tasks.length === 0 || (tasks.length > 0 && tasks.every(t => t.status === 'SKIPPED' || t.status === 'FAILED'))) {
      await prisma.scanTask.deleteMany({ where: { scanId } });
      await planScanExecution({
        scanId,
        targetType: target.targetType as any,
        environment: target.environment,
        hasUrl: isUrl && !isDev,
        hasSourceCode: hasSource,
      });
      tasks = await prisma.scanTask.findMany({ where: { scanId } });
    }

    // In Development Mode: Enforce strict bypassing of link/URL DAST tools
    if (isDev) {
      const dastTools = ['OWASP_ZAP', 'NUCLEI', 'WPSCAN', 'WHATWEB', 'TESTSSL', 'SQLMAP', 'DALFOX', 'FFUF'];
      await prisma.scanTask.updateMany({
        where: {
          scanId,
          toolName: { in: dastTools },
        },
        data: {
          status: 'SKIPPED',
          errorMessage: 'DAST tool skipped: Target is local source code (Development Mode). Live link inspection requires an active HTTP/HTTPS endpoint.',
        },
      });
    }

    const eligibleTasks = await prisma.scanTask.findMany({
      where: {
        scanId,
        status: { in: ['PENDING', 'QUEUED'] },
      },
    });

    const isProd = target.environment.toUpperCase() === 'PRODUCTION';
    const rateLimitRps = isProd ? 10 : 25;

    const toolInput: ToolInput = {
      scanId,
      targetId: target.id,
      targetUrl: target.url,
      targetType: target.targetType as any,
      environment: target.environment as any,
      sourcePath: effectiveSourcePath,
      scope: parsedScope,
      rateLimitRps,
      // This is a SAFETY NET, not a scan budget: tools run to their own natural completion and are only
      // killed if they genuinely hang. Each tool bounds its own work gracefully (e.g. ZAP stops a job and
      // still writes its report); this one hour only guards against a process that never returns.
      timeoutMs: 3_600_000,
      sessionCookie,
      authHeader,
      sessionCookieB,
      authHeaderB,
      openApiUrl,
      discoveredUrls: [],
    };

    // Helper to execute an individual security tool and record its execution & findings
    async function executeTool(toolName: string): Promise<boolean> {
      const task = eligibleTasks.find(t => t.toolName === toolName);
      if (!task) return false;
      if (scanCancelled()) return false;
      const adapter = getToolAdapter(toolName);
      if (!adapter) {
        await prisma.scanTask.update({
          where: { id: task.id },
          data: { status: 'FAILED', errorMessage: `No adapter found for ${toolName}` },
        });
        return false;
      }

      await prisma.scanTask.update({
        where: { id: task.id },
        data: { status: 'RUNNING', startedAt: new Date() },
      });

      try {
        const result = await adapter.run(toolInput);
        const finishedAt = new Date();

        await prisma.toolExecution.create({
          data: {
            scanTaskId: task.id,
            toolName: adapter.name,
            toolVersion: adapter.version,
            exitCode: result.exitCode,
            resultPath: result.resultPath || null,
            errorSummary: result.errorSummary || result.skippedReason || null,
            durationMs: result.durationMs,
          },
        });

        if (result.findings && result.findings.length > 0) {
          // Resource guard: never let a single tool flood the database with an
          // unbounded number of findings (a pathological or hostile output).
          const MAX_FINDINGS_PER_TOOL = 5000;
          let toSave = result.findings;
          if (toSave.length > MAX_FINDINGS_PER_TOOL) {
            console.warn(
              `[ScanOrchestrator] ${adapter.name} returned ${toSave.length} findings; capping at ${MAX_FINDINGS_PER_TOOL}.`
            );
            toSave = toSave.slice(0, MAX_FINDINGS_PER_TOOL);
          }
          await normalizeAndSaveFindings(scanId, adapter.name, toSave);
        }

        // Stopped part-way: whatever it had found is saved above, but the check did not finish.
        if (scanCancelled()) {
          await prisma.scanTask.update({
            where: { id: task.id },
            data: { status: 'CANCELLED', errorMessage: 'Cancelled by user request.', finishedAt },
          });
          return false;
        }

        // A tool that reported why it could not run (not installed, nothing to scan) is SKIPPED,
        // never COMPLETED. The report must not claim a check ran when it did not.
        if (result.skippedReason) {
          await prisma.scanTask.update({
            where: { id: task.id },
            data: { status: 'SKIPPED', errorMessage: result.skippedReason, finishedAt },
          });
          return false;
        }

        if (result.success) {
          await prisma.scanTask.update({
            where: { id: task.id },
            data: { status: 'COMPLETED', finishedAt },
          });
          return true;
        } else {
          await prisma.scanTask.update({
            where: { id: task.id },
            data: { status: 'FAILED', errorMessage: result.errorSummary || 'Tool exited with error', finishedAt },
          });
          return false;
        }
      } catch (err) {
        const cancelled = scanCancelled();
        await prisma.scanTask.update({
          where: { id: task.id },
          data: {
            status: cancelled ? 'CANCELLED' : 'FAILED',
            errorMessage: cancelled ? 'Cancelled by user request.' : (err as Error).message,
            finishedAt: new Date(),
          },
        });
        return false;
      }
    }

    // 6. Phased Execution
    if (isDev) {
      // PURE SAST (DEVELOPMENT SOURCE CODE SCAN):
      // Step A: Semgrep Static AST Pattern & Line-by-Line Scan
      await updateScanProgress(
        scanId,
        25,
        'Semgrep',
        `Semgrep: Indexing ${totalSourceFiles} source files (${totalSourceLines.toLocaleString()} lines) & inspecting AST syntax...`
      );
      await executeTool('SEMGREP');
      await sleep(1500);

      // Step B: CodeQL Inter-Procedural Taint Tracking
      await updateScanProgress(
        scanId,
        45,
        'CodeQL',
        `CodeQL: Tracing inter-procedural taint flows (Source -> Sanitizer -> Sink) across ${totalSourceFiles} files...`
      );
      await executeTool('CODEQL');
      await sleep(1500);

      // Step C: Gitleaks High-Entropy Secret Hunter
      await updateScanProgress(
        scanId,
        65,
        'Gitleaks',
        `Gitleaks: Scanning ${totalSourceLines.toLocaleString()} lines for exposed API keys, private tokens & credentials...`
      );
      await executeTool('GITLEAKS');
      await sleep(1500);

      // Step D: Checkov Infrastructure & Configuration Posture
      if (classification && classification.iacFiles.length === 0) {
        await prisma.scanTask.updateMany({
          where: { scanId, toolName: 'CHECKOV' },
          data: { status: 'SKIPPED', errorMessage: 'No IaC manifests (Dockerfile, Kubernetes, Terraform) detected in repository.' },
        });
      } else {
        await updateScanProgress(
          scanId,
          78,
          'Checkov',
          `Checkov: Auditing Dockerfiles, manifests, and container security postures...`
        );
        await executeTool('CHECKOV');
        await sleep(1200);
      }

      // Step E: Supply Chain & Dependencies (Trivy, OSV, npm audit)
      if (classification && classification.manifests.length === 0) {
        await prisma.scanTask.updateMany({
          where: { scanId, toolName: { in: ['TRIVY', 'OSV_SCANNER', 'NPM_AUDIT'] } },
          data: { status: 'SKIPPED', errorMessage: 'No dependency manifests found in repository.' },
        });
      } else {
        await updateScanProgress(
          scanId,
          88,
          'Trivy & OSV-Scanner',
          `Supply Chain: Verifying dependency manifests against Google OSV and National Vulnerability Databases...`
        );
        await Promise.all([
          executeTool('TRIVY'),
          executeTool('OSV_SCANNER'),
          executeTool('NPM_AUDIT'),
        ]);
        await sleep(1500);
      }
    } else {
      // DAST / HYBRID PIPELINE (STAGING / PRODUCTION URL SCAN):
      if (isUrl && target.url) {
        // Shared crawl: every auditor now works from the real pages, forms and parameters we
        // discover through the safe gateway, instead of only hitting the home page.
        let discoveredUrls: string[] = [];
        let discoveredHtml: string[] = [];
        // One safe gateway for the active injection auditors: it enforces scope, rate limits, the
        // production read-only rule and metadata/private-IP blocking on every probe they send.
        const auditGateway = new HttpGateway({
          baseUrl: target.url,
          environment: (target.environment || 'PRODUCTION').toUpperCase() as any,
          scope: parsedScope,
          rateLimitRps,
          credentials: { cookie: sessionCookie, authorization: authHeader },
          secondCredentials: { cookie: sessionCookieB, authorization: authHeaderB },
        });
        try {
          await updateScanProgress(scanId, 14, 'Site Discovery', `Crawling ${target.url} within scope and rate limits...`);
          const recon = await reconTarget(target.url, {
            environment: (target.environment || 'PRODUCTION').toUpperCase() as any,
            scope: parsedScope,
            sessionCookie,
            authHeader,
            // A user-supplied API description seeds the crawl so every documented endpoint is reached.
            seeds: openApiUrl ? [{ url: openApiUrl, source: 'API description' }] : undefined,
          });
          discoveredUrls = recon.urls;
          discoveredHtml = recon.htmlContents;
          scanCoverage = recon.coverage;
          // Hand the discovered map to the URL-driven real tools (Nuclei, ZAP) so they scan every
          // page we found, not just the home page.
          toolInput.discoveredUrls = recon.urls;
          toolInput.discoveredRequests = recon.apiRequests;
          // Let the fingerprinter reuse the home page the crawl already fetched.
          if (recon.homepage) toolInput.prefetchedHomepage = recon.homepage;
          console.log(`[ScanOrchestrator] Discovery: ${recon.coverage.pagesVisited} pages, ${recon.coverage.inputsFound} inputs, ${recon.coverage.apisFound} APIs, ${recon.coverage.requestsSent} requests sent.`);
        } catch (reconErr) {
          throwIfCancelled();
          console.warn('[ScanOrchestrator] Site discovery notice:', (reconErr as Error).message);
        }

        try {
          await updateScanProgress(
            scanId,
            16,
            'Access Control Auditor',
            `Probing unauthenticated admin consoles, bypass headers, and credential leaks on ${target.url}...`
          );
          throwIfCancelled();
          const accessAudit = await AccessControlAuditorService.audit(target.url, scanId, sessionCookie, authHeader);
          if (accessAudit.findings.length > 0) {
            console.log(`[ScanOrchestrator] Access Control Auditor identified ${accessAudit.findings.length} findings.`);
            await normalizeAndSaveFindings(scanId, 'ACCESS_CONTROL_AUDITOR', accessAudit.findings);
          }
        } catch (accessErr) {
          throwIfCancelled();
          console.warn('[ScanOrchestrator] Access control audit notice:', (accessErr as Error).message);
        }

        // Exposed-file probe (read-only GETs): IaC files, security.txt and config left in the web root.
        try {
          throwIfCancelled();
          const exposed = await auditExposedFiles(target.url, {
            environment: (target.environment || 'PRODUCTION').toUpperCase() as any,
            scope: parsedScope,
            rateLimitRps,
            credentials: { cookie: sessionCookie, authorization: authHeader },
          });
          if (exposed.findings.length > 0) {
            console.log(`[ScanOrchestrator] Exposed-file auditor flagged ${exposed.findings.length} of ${exposed.checked} probed paths.`);
            await normalizeAndSaveFindings(scanId, 'EXPOSED_FILES_AUDITOR', exposed.findings);
          }
        } catch (exposedErr) {
          throwIfCancelled();
          console.warn('[ScanOrchestrator] Exposed-file audit notice:', (exposedErr as Error).message);
        }

        // Sensitive-data-in-response probe (read-only GETs of discovered endpoints): password hashes
        // or whole user records returned to the client.
        try {
          throwIfCancelled();
          const leaks = await auditResponseLeaks(auditGateway, discoveredUrls);
          if (leaks.findings.length > 0) {
            console.log(`[ScanOrchestrator] Response-leak auditor flagged ${leaks.findings.length} of ${leaks.checked} probed endpoints.`);
            await normalizeAndSaveFindings(scanId, 'RESPONSE_LEAK_AUDITOR', leaks.findings);
          }
        } catch (leakErr) {
          throwIfCancelled();
          console.warn('[ScanOrchestrator] Response-leak audit notice:', (leakErr as Error).message);
        }

        // Horizontal access / IDOR: compare what a second logged-in user can read. Read-only (GET),
        // so it is safe on production. Runs only when a second session was supplied.
        if ((sessionCookieB || authHeaderB) && discoveredUrls.length) {
          try {
            await updateScanProgress(scanId, 18, 'Access Control Auditor', 'Comparing object access between two logged-in users (IDOR)...');
            const idor = await auditIdor(target.url, discoveredUrls, {
              environment: (target.environment || 'PRODUCTION').toUpperCase() as any,
              scope: parsedScope,
              credentials: { cookie: sessionCookie, authorization: authHeader },
              secondCredentials: { cookie: sessionCookieB, authorization: authHeaderB },
            });
            if (idor.findings.length > 0) {
              console.log(`[ScanOrchestrator] IDOR auditor flagged ${idor.findings.length} resources after checking ${idor.checked}.`);
              await normalizeAndSaveFindings(scanId, 'IDOR_AUDITOR', idor.findings);
            }
          } catch (idorErr) {
            throwIfCancelled();
            console.warn('[ScanOrchestrator] IDOR audit notice:', (idorErr as Error).message);
          }
        }

        // Modern Protocol & Advanced Attack Surface Auditor (GraphQL, JWT, SSRF, Prototype Pollution, IDOR)
        try {
          await updateScanProgress(
            scanId,
            19,
            'Modern Protocol Auditor',
            `Auditing GraphQL introspection, JWT posture, SSRF metadata, and Prototype Pollution...`
          );

          // 1. GraphQL Introspection & Depth
          throwIfCancelled();
          const gqlFindings = await GraphqlAuditorService.auditTarget(target.url, isProd);
          if (gqlFindings.length > 0) {
            await normalizeAndSaveFindings(scanId, 'GRAPHQL_AUDITOR', gqlFindings);
          }

          // 2. JWT Security & Weak Secrets
          const tokensToAudit: string[] = [];
          if (sessionCookie) tokensToAudit.push(sessionCookie);
          if (authHeader) tokensToAudit.push(authHeader);
          throwIfCancelled();
          const jwtFindings = await JwtAuditorService.auditTokens(tokensToAudit, target.url);
          if (jwtFindings.length > 0) {
            await normalizeAndSaveFindings(scanId, 'JWT_AUDITOR', jwtFindings);
          }

          // 3. SSRF & Cloud Metadata
          throwIfCancelled();
          const ssrfFindings = await SsrfAuditorService.auditEndpoint(target.url, 'url', isProd);
          if (ssrfFindings.length > 0) {
            await normalizeAndSaveFindings(scanId, 'SSRF_AUDITOR', ssrfFindings);
          }

          // 4. Prototype Pollution
          throwIfCancelled();
          const protoFindings = await PrototypePollutionAuditorService.auditEndpoint(target.url, isProd);
          if (protoFindings.length > 0) {
            await normalizeAndSaveFindings(scanId, 'PROTOTYPE_POLLUTION_AUDITOR', protoFindings);
          }

          // 5. Insecure Direct Object Reference (IDOR)
          throwIfCancelled();
          const idorFindings = await IdorAuditorService.auditEndpoint(target.url, sessionCookie, authHeader);
          if (idorFindings.length > 0) {
            await normalizeAndSaveFindings(scanId, 'IDOR_AUDITOR', idorFindings);
          }

          // 6. Active Form & Parameter XSS Fuzzer — only off production, since it submits forms and
          //    injects payloads. On live sites this is left to Nuclei/ZAP passive checks.
          if (!isProd) {
            try {
              throwIfCancelled();
              const formFindings = await FormFuzzerService.auditFormsAndParams(
                target.url,
                discoveredUrls,
                discoveredHtml,
                sessionCookie,
                authHeader,
                isProd,
                auditGateway
              );
              if (formFindings.length > 0) {
                await normalizeAndSaveFindings(scanId, 'FORM_XSS_FUZZER', formFindings);
              }
            } catch (formErr) {
              throwIfCancelled();
              console.warn('[ScanOrchestrator] Form fuzzer notice:', (formErr as Error).message);
            }
          }

          // 7. Direct SSL/TLS Raw Socket & Cipher Handshake
          try {
            throwIfCancelled();
            const sslFindings = await SslCipherAuditorService.auditSslTls(target.url);
            if (sslFindings.length > 0) {
              await normalizeAndSaveFindings(scanId, 'SSL_TLS_AUDITOR', sslFindings);
            }
          } catch (sslErr) {
            throwIfCancelled();
            console.warn('[ScanOrchestrator] SSL cipher auditor notice:', (sslErr as Error).message);
          }

          // 8. Server-Side Template Injection (SSTI) — injects payloads, so staging/dev only.
          if (!isProd) {
            try {
              throwIfCancelled();
              const sstiFindings = await SstiAuditorService.auditEndpoint(target.url, discoveredUrls, sessionCookie, authHeader, isProd, auditGateway);
              if (sstiFindings.length > 0) {
                await normalizeAndSaveFindings(scanId, 'SSTI_AUDITOR', sstiFindings);
              }
            } catch (sstiErr) {
              throwIfCancelled();
              console.warn('[ScanOrchestrator] SSTI auditor notice:', (sstiErr as Error).message);
            }
          }

          // 9. Local File Inclusion (LFI) & OS Command Injection — injects payloads, staging/dev only.
          if (!isProd) {
            try {
              throwIfCancelled();
              const lfiFindings = await LfiCmdAuditorService.auditEndpoint(target.url, discoveredUrls, sessionCookie, authHeader, isProd, auditGateway);
              if (lfiFindings.length > 0) {
                await normalizeAndSaveFindings(scanId, 'LFI_CMD_AUDITOR', lfiFindings);
              }
            } catch (lfiErr) {
              throwIfCancelled();
              console.warn('[ScanOrchestrator] LFI/CMD auditor notice:', (lfiErr as Error).message);
            }
          }

          // 9b. Active SQL Injection — error-based is a read-only single GET (safe on production);
          //     boolean-based blind runs only off production (handled inside the auditor).
          try {
            throwIfCancelled();
            const sqliFindings = await SqliAuditorService.auditEndpoint(target.url, discoveredUrls, sessionCookie, authHeader, isProd, auditGateway);
            if (sqliFindings.length > 0) {
              await normalizeAndSaveFindings(scanId, 'SQLI_AUDITOR', sqliFindings);
            }
          } catch (sqliErr) {
            throwIfCancelled();
            console.warn('[ScanOrchestrator] SQLi auditor notice:', (sqliErr as Error).message);
          }

          // 10. Cloud Storage Bucket Reconnaissance
          try {
            throwIfCancelled();
            const cloudFindings = await CloudLeakAuditorService.auditCloudBuckets(target.url, isProd);
            if (cloudFindings.length > 0) {
              await normalizeAndSaveFindings(scanId, 'CLOUD_LEAK_AUDITOR', cloudFindings);
            }
          } catch (cloudErr) {
            throwIfCancelled();
            console.warn('[ScanOrchestrator] Cloud leak auditor notice:', (cloudErr as Error).message);
          }

          // 11. Security Intent & Business Logic probes — these POST to guessed endpoints and treat any
          //     2xx as a violation, which produced false positives. Off production, and never auto-run
          //     with made-up default intents; it now runs only from an explicit per-scan intent list.
          if (!isProd && Array.isArray(scanIntents) && scanIntents.length > 0) {
            try {
              throwIfCancelled();
              const intentReport = await SecurityIntentCompilerService.executeIntentAudit(target.url, scanIntents);
              if (intentReport.findings.length > 0) {
                await normalizeAndSaveFindings(scanId, 'INTENT_COMPILER', intentReport.findings);
              }
            } catch (intentErr) {
              throwIfCancelled();
              console.warn('[ScanOrchestrator] Intent compiler notice:', (intentErr as Error).message);
            }
          }
        } catch (modernErr) {
          throwIfCancelled();
          console.warn('[ScanOrchestrator] Modern threat auditor notice:', (modernErr as Error).message);
        }
      }

      const phases = [
        ['OWASP_ZAP', 'NUCLEI'],
        ['WPSCAN', 'WHATWEB', 'TESTSSL'],
        // One at a time: run together, these three can overload a small target, and sqlmap then gives
        // up on parameters it would otherwise have proved injectable.
        ['SQLMAP'],
        ['DALFOX'],
        ['FFUF'],
        // Semgrep and CodeQL are both heavy and both run inside WSL1; launching them together
        // overruns its memory and wsl.exe aborts one of them (exit -1). Keep them one at a time.
        ['SEMGREP'],
        ['CODEQL'],
        ['GITLEAKS', 'TRIVY', 'OSV_SCANNER', 'CHECKOV', 'NPM_AUDIT'],
      ];

      let currentProg = 20;
      for (const group of phases) {
        const activeGroup = eligibleTasks.filter(t => group.includes(t.toolName));
        if (activeGroup.length > 0) {
          await updateScanProgress(
            scanId,
            currentProg,
            group.join(' & '),
            `Running ${group.join(', ')} inspection on ${target.url}...`
          );
          await Promise.all(activeGroup.map(t => executeTool(t.toolName)));
          currentProg += Math.floor(70 / phases.length);
          await sleep(1500);
        }
      }
    }

    // Step F: Deep Code Reasoning — AST + heuristic rules (with an optional LLM layer, see AIReasoningService)
    if (effectiveSourcePath && fs.existsSync(effectiveSourcePath)) {
      await updateScanProgress(
        scanId,
        91,
        'Deep Code Reasoning',
        'Running AST + heuristic reasoning for BOLA, race conditions and business-logic flaws (optional LLM layer if configured)...'
      );
      try {
        const aiReasoningFindings = await AIReasoningService.analyze(effectiveSourcePath);
        if (aiReasoningFindings.length > 0) {
          console.log(`[ScanOrchestrator] Deep Code Reasoning identified ${aiReasoningFindings.length} business logic & concurrency findings.`);
          await normalizeAndSaveFindings(scanId, 'DEEP_CODE_REASONING', aiReasoningFindings);
        }
      } catch (aiErr) {
        throwIfCancelled();
        console.warn('[ScanOrchestrator] AI reasoning layer notice:', (aiErr as Error).message);
      }
    }

    // 7. Findings Deduplication & Normalization
    await updateScanProgress(
      scanId,
      94,
      'Threat Intelligence',
      'Cross-tool correlation, deduplication & AI risk scoring...'
    );
    await prisma.scan.updateMany({
      where: { id: scanId, status: { not: 'CANCELLED' } },
      data: { status: 'ANALYZING' },
    });
    await deduplicateScanFindings(scanId);

    // Correlate code-level (SAST) findings with live (DAST) findings of the same weakness class:
    // a flaw proven in both places is confirmed, not guessed.
    let correlation = { correlatedPairs: 0, confirmedByCode: 0 };
    try {
      correlation = await correlateFindings(scanId);
      if (correlation.correlatedPairs > 0) {
        console.log(`[ScanOrchestrator] Correlation linked ${correlation.correlatedPairs} SAST/DAST pairs, confirmed ${correlation.confirmedByCode} live findings by code.`);
      }
    } catch (corrErr) {
      throwIfCancelled();
      console.warn('[ScanOrchestrator] Correlation notice:', (corrErr as Error).message);
    }

    // Compare against the previous scan of this target: what is new, fixed, still open.
    let scanDiff: Awaited<ReturnType<typeof diffAgainstPreviousScan>> | null = null;
    try {
      scanDiff = await diffAgainstPreviousScan(scanId);
    } catch (diffErr) {
      throwIfCancelled();
      console.warn('[ScanOrchestrator] Scan diff notice:', (diffErr as Error).message);
    }

    await sleep(1200);

    // 8. Live Token Verification & Threat Intelligence
    try {
      const secretFindings = await prisma.finding.findMany({
        where: {
          scanId,
          category: { in: ['HARDCODED_SECRET', 'SECRET', 'API_KEY', 'CREDENTIAL'] },
        },
        include: { evidences: true },
      });

      for (const sf of secretFindings) {
        const ev = sf.evidences[0];
        const rawText = (ev?.rawSnippet || '') + ' ' + (ev?.evidenceSummary || '');
        const tokenMatch = /(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{50,}|xox[bap]-[0-9a-zA-Z-]+|sk_live_[0-9a-zA-Z]{24})/i.exec(rawText);
        if (tokenMatch) {
          const verifyRes = await TokenVerifierService.verifyToken(tokenMatch[0]);
          if (verifyRes.isLive) {
            await prisma.finding.update({
              where: { id: sf.id },
              data: {
                severity: 'CRITICAL',
                confidence: 'CONFIRMED',
                verificationStatus: 'VERIFIED',
                remediation: `IMMEDIATE ACTION REQUIRED: ${verifyRes.verifiedIdentity}. Revoke this token immediately from the provider dashboard.`,
              },
            });
            console.log(`[ScanOrchestrator] 🚨 Live token verified active: ${verifyRes.tokenType} (${verifyRes.verifiedIdentity})`);
          }
        }
      }
    } catch (verErr) {
      throwIfCancelled();
      console.warn('[ScanOrchestrator] Token verification notice:', (verErr as Error).message);
    }

    const findings = await prisma.finding.findMany({ where: { scanId } });
    for (const f of findings.slice(0, 10)) {
      throwIfCancelled();
      await analyzeFindingWithAI(scanId, f.id).catch(() => null);
    }

    // 9. Generate Final Security Assessment Report
    throwIfCancelled();
    await generateScanReport(scanId);
    throwIfCancelled();

    // 9.1 Omnichannel Alerts Broadcast for Critical Findings
    try {
      const critFindings = findings.filter(f => f.severity === 'CRITICAL');
      for (const cf of critFindings.slice(0, 3)) {
        await OmnichannelAlertService.broadcastAlert({
          title: cf.title,
          severity: 'CRITICAL',
          cwe: cf.cwe || 'N/A',
          targetUrl: target.url,
          evidenceSummary: cf.description || 'Verified critical vulnerability during scan.',
          scanId,
        }).catch(() => {});
      }
    } catch (alertErr) {
      throwIfCancelled();
      console.warn('[ScanOrchestrator] Alert broadcast notice:', (alertErr as Error).message);
    }

    // 9.2 Continuous Monitoring Drift Update
    try {
      await ContinuousMonitoringService.executeMonitoringPass(target.url).catch(() => {});
    } catch {}

    // 10. Determine final Scan Status
    const allTasks = await prisma.scanTask.findMany({ where: { scanId } });
    const executedTasks = allTasks.filter(t => t.status !== 'SKIPPED');
    const hasFailures = executedTasks.some(t => t.status === 'FAILED' || t.status === 'TIMED_OUT');
    const hasSuccess = executedTasks.some(t => t.status === 'COMPLETED');

    let finalStatus = 'COMPLETED';
    if (!hasSuccess && hasFailures) {
      finalStatus = 'FAILED';
    } else if (hasFailures) {
      finalStatus = 'PARTIAL';
    }

    // Honest coverage statement: which tools ran, which were skipped and why, and what the crawl reached.
    const coverageSummary = {
      tools: allTasks.map(t => ({ tool: t.toolName, status: t.status, note: t.errorMessage || undefined })),
      discovery: scanCoverage,
      correlation,
      diff: scanDiff,
      completedAt: new Date().toISOString(),
    };

    // Conditional, so a cancel that arrives at the last moment is never overwritten.
    const finished = await prisma.scan.updateMany({
      where: { id: scanId, status: { not: 'CANCELLED' } },
      data: {
        status: finalStatus,
        progress: 100,
        finishedAt: new Date(),
        endedAt: new Date(),
        summaryJson: JSON.stringify({ coverage: coverageSummary }),
      },
    });

    activeScanState.delete(scanId);
    if (finished.count === 0) return await finishCancelledScan(scanId);
    console.log(`[ScanOrchestrator] Scan #${scanId} completed with status: ${finalStatus}. Total findings: ${findings.length}`);
  } catch (error) {
    activeScanState.delete(scanId);
    if (scanCancelled()) return await finishCancelledScan(scanId);
    console.error(`[ScanOrchestrator] Fatal error during scan #${scanId}:`, error);
    await prisma.scan.updateMany({
      where: { id: scanId, status: { not: 'CANCELLED' } },
      data: {
        status: 'FAILED',
        progress: 100,
        endedAt: new Date(),
      },
    });
  }
}
