import { Router, Response } from 'express';
import fs from 'fs';
import path from 'path';
import { prisma } from '../config/db';
import { generateScanReport } from '../services/report.service';
import { generateExecutiveReport, generateTechnicalReport } from '../services/dual-report.service';
import { PdfExportService } from '../services/pdf-export.service';
import { requireAuth, AuthenticatedRequest } from '../middlewares/auth.middleware';

export const reportsRouter = Router();

/** True (after sending 404) when the scan is missing or belongs to another user; admins see all. */
async function denyUnlessOwnsScan(req: AuthenticatedRequest, res: Response, scanId: number): Promise<boolean> {
  const user = req.user!;
  const isAdmin = (user.role || '').toUpperCase() === 'ADMIN';
  const found = Number.isSafeInteger(scanId) && scanId > 0
    ? await prisma.scan.findFirst({
        where: { id: scanId, ...(isAdmin ? {} : { target: { project: { userId: user.id } } }) },
        select: { id: true },
      })
    : null;
  if (!found) {
    res.status(404).json({ success: false, error: 'Scan not found.' });
    return true;
  }
  return false;
}

// Reports expose scan results: a logged-in user is required (Bearer header or ?token= for new-tab views)
reportsRouter.use(requireAuth);

/**
 * GET /api/reports/scan/:scanId
 * Get generated report data for a specific scan
 */
reportsRouter.get('/scan/:scanId', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.scanId);
    const user = req.user;
    const isAdmin = user && user.role && user.role.toUpperCase() === 'ADMIN';

    let report = await prisma.report.findFirst({
      where: { scanId },
      include: {
        scan: {
          include: {
            target: { include: { project: true } },
            tasks: { include: { executions: true } },
            findings: { include: { evidences: true, aiAnalyses: true } },
          },
        },
      },
    });

    if (!report) {
      // Generate on demand if scan exists
      const scanExists = await prisma.scan.findUnique({
        where: { id: scanId },
        include: { target: { include: { project: true } } },
      });
      if (!scanExists) {
        res.status(404).json({ success: false, error: `Scan #${scanId} not found.` });
        return;
      }

      // Check tenant ownership
      if (user && !isAdmin && scanExists.target?.project?.userId && scanExists.target.project.userId !== user.id) {
        res.status(403).json({ success: false, error: 'Access denied: You do not have permission to access reports for this scan.' });
        return;
      }

      const generated = await generateScanReport(scanId);
      report = await prisma.report.findFirst({
        where: { id: generated.reportId },
        include: {
          scan: {
            include: {
              target: { include: { project: true } },
              tasks: { include: { executions: true } },
              findings: { include: { evidences: true, aiAnalyses: true } },
            },
          },
        },
      });
    }

    if (report && user && !isAdmin && report.scan?.target?.project?.userId && report.scan.target.project.userId !== user.id) {
      res.status(403).json({ success: false, error: 'Access denied: You do not have permission to access reports for this scan.' });
      return;
    }

    res.status(200).json({
      success: true,
      report,
    });
  } catch (error) {
    console.error('Get report error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * POST /api/reports/export/:scanId
 * Generate or re-generate and export printable HTML/JSON report
 */
reportsRouter.post('/export/:scanId', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.scanId);
    const user = req.user;
    const isAdmin = user && user.role && user.role.toUpperCase() === 'ADMIN';

    const scan = await prisma.scan.findUnique({
      where: { id: scanId },
      include: { target: { include: { project: true } } },
    });

    if (!scan) {
      res.status(404).json({ success: false, error: `Scan #${scanId} not found.` });
      return;
    }

    if (user && !isAdmin && scan.target?.project?.userId && scan.target.project.userId !== user.id) {
      res.status(403).json({ success: false, error: 'Access denied: You do not have permission to export reports for this scan.' });
      return;
    }

    const reportData = await generateScanReport(scanId);

    res.status(200).json({
      success: true,
      message: 'Report generated and exported successfully.',
      reportId: reportData.reportId,
      htmlReportUrl: reportData.htmlReportPath,
      jsonReportUrl: reportData.jsonReportPath,
      summary: reportData.executiveSummary,
    });
  } catch (error) {
    console.error('Export report error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * GET /api/reports/download/:id
 * Direct file download for HTML or JSON report
 */
reportsRouter.get('/download/:id', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const reportId = Number(req.params.id);
    const user = req.user;
    const isAdmin = user && user.role && user.role.toUpperCase() === 'ADMIN';

    const report = await prisma.report.findUnique({
      where: { id: reportId },
      include: { scan: { include: { target: { include: { project: true } } } } },
    });

    if (!report || !report.storagePath || !fs.existsSync(report.storagePath)) {
      res.status(404).json({ success: false, error: 'Report file not found on disk.' });
      return;
    }

    if (user && !isAdmin && report.scan?.target?.project?.userId && report.scan.target.project.userId !== user.id) {
      res.status(403).json({ success: false, error: 'Access denied: You do not have permission to download this report.' });
      return;
    }

    res.download(report.storagePath);
  } catch (error) {
    console.error('Download report error:', error);
    res.status(500).json({ success: false, error: (error as Error).message });
  }
});

/**
 * GET /api/reports/scan/:scanId/view
 * View or print custom Executive or Technical report in Arabic or English
 */
reportsRouter.get('/scan/:scanId/view', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.scanId);
    const type = (req.query.type as string) === 'technical' ? 'technical' : 'executive';
    const lang = (req.query.lang as string) === 'ar' ? 'ar' : 'en';
    if (await denyUnlessOwnsScan(req, res, scanId)) return;

    const reportData = await generateScanReport(scanId);
    const html = type === 'technical'
      ? generateTechnicalReport(reportData, lang)
      : generateExecutiveReport(reportData, lang);

    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  } catch (error) {
    res.status(500).send(`<h3>Error generating report: ${(error as Error).message}</h3>`);
  }
});

/**
 * GET /api/reports/scan/:scanId/pdf
 * Render the Executive or Technical report (Arabic or English) to a real PDF with a headless browser
 * and stream it as a download. Falls back with a clear 503 if no Chromium browser is on the host.
 */
reportsRouter.get('/scan/:scanId/pdf', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const scanId = Number(req.params.scanId);
    const type = (req.query.type as string) === 'technical' ? 'technical' : 'executive';
    const lang = (req.query.lang as string) === 'ar' ? 'ar' : 'en';
    if (await denyUnlessOwnsScan(req, res, scanId)) return;

    if (!PdfExportService.isAvailable()) {
      res.status(503).json({
        success: false,
        error: 'PDF rendering needs Microsoft Edge or Google Chrome installed on the server. Use the HTML view and print to PDF from your browser instead.',
      });
      return;
    }

    const reportData = await generateScanReport(scanId);
    const html = type === 'technical'
      ? generateTechnicalReport(reportData, lang)
      : generateExecutiveReport(reportData, lang);

    const pdf = await PdfExportService.htmlToPdf(html);
    const filename = `Sential-Report-${scanId}-${type}-${lang}.pdf`;
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(pdf);
  } catch (error) {
    res.status(500).json({ success: false, error: `PDF export failed: ${(error as Error).message}` });
  }
});
