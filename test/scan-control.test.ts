// Cancelling a scan and re-scanning a target. These tests write, so they run against an empty
// throwaway database built from the Prisma schema, never against the project database.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import http from 'http';
import { execFileSync } from 'child_process';
import { DatabaseSync } from 'node:sqlite';
import { AddressInfo } from 'net';
import type { PrismaClient } from '@prisma/client';

const root = path.resolve(__dirname, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sential-scan-control-'));
const DAY = 24 * 60 * 60 * 1000;

let prisma: PrismaClient;
let server: http.Server;
let baseUrl = '';
let token = '';
let projectId = 0;
let userId = 0;
let runProcess: typeof import('../src/scanner/process-runner').runProcess;
let adapters: typeof import('../src/tools').TOOL_ADAPTERS;

test.before(async () => {
  const sql = execFileSync(process.execPath, [
    path.join(root, 'node_modules/prisma/build/index.js'), 'migrate', 'diff',
    '--from-empty', '--to-schema-datamodel', path.join(root, 'prisma/schema.prisma'), '--script',
  ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const file = path.join(tmp, 'test.db');
  const db = new DatabaseSync(file);
  db.exec(sql);
  db.close();

  // Must be set before the application modules are loaded; .env does not override it.
  process.env.DATABASE_URL = `file:${file.replace(/\\/g, '/')}`;
  prisma = require('../src/config/db').prisma;
  assert.equal(await prisma.user.count(), 0, 'the tests must run on the empty throwaway database');

  runProcess = require('../src/scanner/process-runner').runProcess;
  adapters = require('../src/tools').TOOL_ADAPTERS;
  const { JWT_SECRET } = require('../src/middlewares/auth.middleware');
  const user = await prisma.user.create({ data: { name: 'Owner', email: 'owner@example.invalid', passwordHash: 'x' } });
  userId = user.id;
  projectId = (await prisma.project.create({ data: { userId, name: 'P' } })).id;
  token = require('jsonwebtoken').sign({ id: user.id, email: user.email, name: user.name, role: 'USER' }, JWT_SECRET, { expiresIn: '5m' });

  const express = require('express');
  const app = express();
  app.use(express.json());
  app.use('/api/scans', require('../src/routes/scan.routes').scanRouter);
  await new Promise<void>((resolve) => { server = app.listen(0, '127.0.0.1', () => resolve()); });
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

test.after(async () => {
  server?.close();
  await prisma?.$disconnect();
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* SQLite may still hold the file */ }
});

async function post(route: string) {
  const res = await fetch(baseUrl + route, { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
  return { status: res.status, body: (await res.json()) as any };
}

async function until(check: () => unknown, what: string, ms = 20_000) {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 100))) if (await check()) return;
  assert.fail(`timed out waiting for: ${what}`);
}

function alive(pid: number) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

function target(data: Record<string, unknown>) {
  return prisma.target.create({
    data: { projectId, url: 'https://shop.example.invalid', environment: 'PRODUCTION', isAuthorized: true, authorizationStatus: 'VERIFIED', ...data } as any,
  });
}

test('cancel kills the running tool, starts no other tool, and the status stays CANCELLED', async () => {
  const source = path.join(tmp, 'project');
  fs.mkdirSync(source);
  fs.writeFileSync(path.join(source, 'index.js'), 'console.log("hello");\n');

  // The real orchestrator and the real process runner; only the scanner programs are replaced.
  const pidFile = path.join(tmp, 'tool.pid');
  const started: string[] = [];
  const original = { ...adapters };
  for (const name of Object.keys(adapters)) {
    adapters[name] = {
      name, version: 'test', supportedTargetTypes: ['FILE_ZIP'], isAvailable: async () => true,
      run: async () => {
        started.push(name);
        const r = await runProcess(process.execPath, ['-e', `require('fs').writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000)`], { timeoutMs: 60_000 });
        return { toolName: name, toolVersion: 'test', success: true, exitCode: r.exitCode ?? 1, durationMs: r.durationMs, findings: [] };
      },
    } as any;
  }

  try {
    const t = await target({ url: source, filePath: source, targetType: 'FILE_ZIP', environment: 'DEVELOPMENT' });
    const rescan = await post(`/api/scans/rescan/${t.id}`);
    assert.equal(rescan.status, 201);
    const scanId = rescan.body.scan.id;
    await until(() => fs.existsSync(pidFile) && fs.readFileSync(pidFile, 'utf8'), 'the tool to start');
    const pid = Number(fs.readFileSync(pidFile, 'utf8'));
    assert.equal(alive(pid), true);
    assert.equal((await post(`/api/scans/${scanId}/start`)).status, 409); // one run at a time

    assert.equal((await post(`/api/scans/${scanId}/cancel`)).status, 200);
    const { isScanRunning } = require('../src/scanner/cancellation');
    await until(() => !isScanRunning(scanId), 'the scan to stop');

    assert.equal(alive(pid), false, 'the tool process must be gone');
    assert.deepEqual(started, ['SEMGREP'], 'no tool may start after the cancel');
    const scan = await prisma.scan.findUniqueOrThrow({ where: { id: scanId }, include: { tasks: true } });
    assert.equal(scan.status, 'CANCELLED');
    assert.ok(scan.endedAt);
    assert.equal(scan.tasks.find((x) => x.toolName === 'SEMGREP')?.status, 'CANCELLED');
    assert.equal(scan.tasks.some((x) => ['PENDING', 'QUEUED', 'RUNNING', 'COMPLETED'].includes(x.status)), false);
    assert.equal((await post(`/api/scans/${scanId}/cancel`)).status, 200); // repeating it is harmless
  } finally {
    Object.assign(adapters, original);
  }
});

test('a finished scan cannot be turned into a cancelled one', async () => {
  const t = await target({});
  const scan = await prisma.scan.create({ data: { targetId: t.id, status: 'COMPLETED', progress: 100 } });
  assert.equal((await post(`/api/scans/${scan.id}/cancel`)).status, 409);
  assert.equal((await prisma.scan.findUniqueOrThrow({ where: { id: scan.id } })).status, 'COMPLETED');
});

test('the scanner gateway and tool processes refuse to start once the scan is cancelled', async () => {
  const { runCancellable, cancelRunningScan } = require('../src/scanner/cancellation');
  const { HttpGateway } = require('../src/scanner/http-gateway');
  let hits = 0;
  const site = http.createServer((_q, s) => { hits++; s.end('ok'); });
  await new Promise<void>((r) => site.listen(0, '127.0.0.1', () => r()));
  const url = `http://127.0.0.1:${(site.address() as AddressInfo).port}/`;
  await runCancellable(-1, async () => {
    const gw = new HttpGateway({ baseUrl: url, environment: 'STAGING' });
    assert.equal((await gw.request(url)).status, 200);
    cancelRunningScan(-1);
    assert.equal(await gw.tryRequest(url), null);
    assert.equal((await runProcess(process.execPath, ['-e', '0'], { timeoutMs: 5000 })).cancelled, true);
  });
  site.close();
  assert.equal(hits, 1);
});

test('rescan and manual start are refused when the 30-day authorization has expired', async () => {
  const t = await target({ url: 'https://expired.example.invalid', authorizedAt: new Date(Date.now() - 31 * DAY) });
  const old = await prisma.scan.create({ data: { targetId: t.id, status: 'COMPLETED' } });

  const rescan = await post(`/api/scans/rescan/${t.id}`);
  assert.equal(rescan.status, 403);
  assert.equal(rescan.body.authorizationStatus, 'EXPIRED');
  assert.equal((await post(`/api/scans/${old.id}/start`)).status, 403);
  assert.equal(await prisma.scan.count({ where: { targetId: t.id } }), 1, 'no scan may be created');
});

test('the authorization gate uses the most recent approval of a host', async () => {
  const { checkAuthorizationGate } = require('../src/services/authorization.service');
  const url = 'https://renewed.example.invalid';
  await target({ url, authorizedAt: new Date(Date.now() - 2 * DAY) }); // renewed on the older record
  await target({ url, environment: 'STAGING', authorizedAt: new Date(Date.now() - 40 * DAY) });
  const gate = await checkAuthorizationGate(url, 'PRODUCTION', userId);
  assert.equal(gate.allowed, true);
});

test('starting a new scan does not renew the authorization date', async () => {
  const { getOrCreateTarget } = require('../src/routes/scan.routes');
  const url = 'https://keepdate.example.invalid';
  const approved = new Date(Date.now() - 20 * DAY);
  await target({ url, authorizedAt: approved });
  for (const environment of ['PRODUCTION', 'STAGING']) {
    const t = await getOrCreateTarget({ url, environment, targetType: 'URL', isAuthorized: true, authorizedAt: approved, projectId });
    assert.equal(t.authorizedAt.getTime(), approved.getTime());
  }
});
