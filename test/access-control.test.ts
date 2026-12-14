// Access-control tests: login on the authorization gate, admin-only routes, and that one user
// cannot reach another user's scans, findings or reports. They run the real routers in-process
// against the project database and only read from it (every cross-user request is refused before
// any write happens).
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import express from 'express';
import jwt from 'jsonwebtoken';
import { AddressInfo } from 'net';
import { prisma } from '../src/config/db';
import { JWT_SECRET } from '../src/middlewares/auth.middleware';
import { adminRouter } from '../src/routes/admin.routes';
import { authorizationRouter } from '../src/routes/authorization.routes';
import { scanRouter } from '../src/routes/scan.routes';
import { findingsRouter } from '../src/routes/findings.routes';
import { reportsRouter } from '../src/routes/reports.routes';
import { txtRecordsMatch } from '../src/services/authorization.service';

// An id no real account uses: a stranger with a valid login and no scans.
const STRANGER_ID = 2_000_000_001;

function tokenFor(id: number, role: 'USER' | 'ADMIN') {
  return jwt.sign({ id, email: `test-${id}@example.invalid`, name: 'test', role }, JWT_SECRET, { expiresIn: '5m' });
}

let baseUrl = '';
let server: http.Server;

test.before(async () => {
  const app = express();
  app.use(express.json());
  app.use('/api/admin', adminRouter);
  app.use('/api/authorization', authorizationRouter);
  app.use('/api/scans', scanRouter);
  app.use('/api/findings', findingsRouter);
  app.use('/api/reports', reportsRouter);
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => resolve());
  });
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

test.after(async () => {
  server?.close();
  await prisma.$disconnect();
});

async function call(method: string, path: string, token?: string, body?: unknown) {
  const res = await fetch(baseUrl + path, {
    method,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return res.status;
}

test('DNS proof needs the exact server-issued token, not any TXT record that contains it', () => {
  const token = 'sential-verify=abc123';
  assert.equal(txtRecordsMatch([token], token), true);
  assert.equal(txtRecordsMatch(['v=spf1 include:_spf.example.com ~all', ` ${token} `], token), true);
  assert.equal(txtRecordsMatch(['v=spf1 include:_spf.example.com ~all'], token), false);
  assert.equal(txtRecordsMatch([`prefix ${token} suffix`], token), false); // contains, but is not it
  assert.equal(txtRecordsMatch(['sential-verify=abc'], token), false);
  assert.equal(txtRecordsMatch(['anything'], ''), false);
});

test('authorization routes need a login (only the blank letter template is public)', async () => {
  assert.equal(await call('POST', '/api/authorization/dns/challenge', undefined, { targetUrl: 'https://example.com' }), 401);
  assert.equal(await call('POST', '/api/authorization/dns/verify', undefined, { targetId: 1 }), 401);
  assert.equal(await call('POST', '/api/authorization/file/verify', undefined, { targetId: 1 }), 401);
  assert.equal(await call('GET', '/api/authorization/status/1'), 401);
  assert.equal(await call('POST', '/api/authorization/check-gate', undefined, { targetUrl: 'https://example.com' }), 401);
  assert.equal(await call('GET', '/api/authorization/template'), 200);
});

test('a regular user is refused admin and platform-wide routes', async () => {
  const user = tokenFor(STRANGER_ID, 'USER');
  assert.equal(await call('GET', '/api/admin/stats', user), 403);
  assert.equal(await call('GET', '/api/admin/users', user), 403);
  assert.equal(await call('GET', '/api/authorization/admin/list', user), 403);
  assert.equal(await call('POST', '/api/scans/alerts/configure', user, { slackWebhookUrl: 'https://example.invalid/hook' }), 403);
  assert.equal(await call('GET', '/api/scans/monitoring/targets', user), 403);
});

test("a user cannot read or act on another user's scan, finding or report", async (t) => {
  const finding = await prisma.finding.findFirst({
    where: { scan: { target: { project: { userId: { not: STRANGER_ID } } } } },
    select: { id: true, scanId: true, scan: { select: { targetId: true, target: { select: { project: { select: { userId: true } } } } } } },
    orderBy: { id: 'desc' },
  });
  if (!finding) {
    t.skip('the database has no owned findings to test against');
    return;
  }
  const scanId = finding.scanId;
  const stranger = tokenFor(STRANGER_ID, 'USER');

  // Reads
  assert.equal(await call('GET', `/api/scans/findings/detail?id=${finding.id}`, stranger), 404);
  assert.equal(await call('GET', `/api/scans/findings/list?scan_id=${scanId}`, stranger), 404);
  assert.equal(await call('GET', `/api/scans/${scanId}/attack-graph`, stranger), 404);
  assert.equal(await call('GET', `/api/scans/${scanId}/comparison`, stranger), 404);
  assert.equal(await call('GET', `/api/scans/${scanId}/sarif`, stranger), 404);
  assert.equal(await call('GET', `/api/reports/scan/${scanId}/view`, stranger), 404);
  assert.equal(await call('GET', `/api/findings/${finding.id}/patch`, stranger), 404);
  assert.equal(await call('GET', `/api/findings/${finding.id}/config-patch`, stranger), 404);

  // Writes: all refused before anything changes
  assert.equal(await call('POST', `/api/scans/findings/update-status`, stranger, { finding_id: finding.id, status: 'FIXED' }), 404);
  assert.equal(await call('POST', `/api/findings/${finding.id}/apply-fix`, stranger), 404);
  assert.equal(await call('POST', `/api/scans/${scanId}/what-if`, stranger, { fixedFindingIds: [] }), 404);
  assert.equal(await call('POST', `/api/scans/${scanId}/security-gate`, stranger, {}), 404);
  assert.equal(await call('POST', `/api/scans/cancel`, stranger, { scanId }), 404);
  assert.equal(await call('POST', `/api/scans/rescan/${finding.scan.targetId}`, stranger), 404);

  // With no scan id, the "latest scan" fallback must be the caller's own, never someone else's.
  assert.equal(await call('GET', '/api/scans/findings/list', stranger), 200);

  // The owner still gets through.
  const ownerId = finding.scan.target?.project?.userId;
  if (ownerId) {
    assert.equal(await call('GET', `/api/scans/${scanId}/attack-graph`, tokenFor(ownerId, 'USER')), 200);
    assert.equal(await call('GET', `/api/scans/${scanId}/comparison`, tokenFor(ownerId, 'USER')), 200);
  }
});

test('an unknown or missing finding id is not answered with someone else\'s finding', async () => {
  const stranger = tokenFor(STRANGER_ID, 'USER');
  assert.equal(await call('GET', '/api/scans/findings/detail', stranger), 400); // used to default to id=1
  assert.equal(await call('POST', '/api/scans/findings/update-status', stranger, { finding_id: 1, status: 'NOT_A_STATUS' }), 400);
});
