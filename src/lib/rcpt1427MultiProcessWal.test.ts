import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

/**
 * RCPT-1427: Independent OS-Process Contention + Hard Crash-Point Injection
 *            + Directory fsync + Authoritative External Reconciliation
 */

const WORKER_SCRIPT = `
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const [dir, nonceKey, crashAt] = process.argv.slice(2);
const lockDir = path.join(dir, 'nonces');
const effectsDir = path.join(dir, 'effects');
const walPath = path.join(dir, 'wal.ndjson');
fs.mkdirSync(lockDir, { recursive: true });
fs.mkdirSync(effectsDir, { recursive: true });

function trySyncDir(d) {
  try {
    const fd = fs.openSync(d, 'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch (e) {
    // Windows NTFS does not support fsync on directory handles (EPERM/EINVAL)
  }
}

function appendWal(entry) {
  const fd = fs.openSync(walPath, 'a');
  try {
    fs.writeSync(fd, JSON.stringify(entry) + '\\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  trySyncDir(dir);
}

const lockName = crypto.createHash('sha256').update(nonceKey).digest('hex') + '.lock';
const lockPath = path.join(lockDir, lockName);

// 1. Atomic exclusive nonce reservation across independent OS processes
let lockFd;
try {
  lockFd = fs.openSync(lockPath, 'wx');
  fs.writeSync(lockFd, String(process.pid) + ':' + nonceKey);
  fs.fsyncSync(lockFd);
  fs.closeSync(lockFd);
  trySyncDir(lockDir);
} catch (err) {
  if (err && err.code === 'EEXIST') {
    process.stdout.write(JSON.stringify({ status: 'REJECTED_EEXIST', pid: process.pid }));
    process.exit(10);
  }
  throw err;
}

if (crashAt === 'BEFORE_INTENT') process.exit(137);

// 2. Durable INTENT before external effect
appendWal({ nonceKey, state: 'INTENT', pid: process.pid });
if (crashAt === 'AFTER_INTENT') process.exit(137);

// 3. Real external side effect on disk
const effectPath = path.join(effectsDir, crypto.createHash('sha256').update(nonceKey).digest('hex') + '.done');
const efd = fs.openSync(effectPath, 'wx');
fs.writeSync(efd, String(process.pid));
fs.fsyncSync(efd);
fs.closeSync(efd);
trySyncDir(effectsDir);

if (crashAt === 'AFTER_EFFECT') process.exit(137);

// 4. Durable COMMITTED receipt
appendWal({ nonceKey, state: 'COMMITTED', pid: process.pid });
process.stdout.write(JSON.stringify({ status: 'COMMITTED', pid: process.pid }));
process.exit(0);
`;

function spawnWorker(workerFile: string, dir: string, nonceKey: string, crashAt = 'NONE') {
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [workerFile, dir, nonceKey, crashAt], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

function readWal(walPath: string): Array<{ nonceKey: string; state: string; pid: number }> {
  if (!fs.existsSync(walPath)) return [];
  return fs
    .readFileSync(walPath, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

function effectExists(dir: string, nonceKey: string): boolean {
  const name = crypto.createHash('sha256').update(nonceKey).digest('hex') + '.done';
  return fs.existsSync(path.join(dir, 'effects', name));
}

function reconcile(dir: string, nonceKey: string): 'RECONCILED_COMMITTED' | 'RECONCILED_ABORTED' {
  const walPath = path.join(dir, 'wal.ndjson');
  const outcome = effectExists(dir, nonceKey) ? 'RECONCILED_COMMITTED' : 'RECONCILED_ABORTED';
  const fd = fs.openSync(walPath, 'a');
  try {
    fs.writeSync(fd, JSON.stringify({ nonceKey, state: outcome, pid: process.pid }) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return outcome;
}

function setup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-wal-1427-'));
  const workerFile = path.join(dir, 'worker.cjs');
  fs.writeFileSync(workerFile, WORKER_SCRIPT, 'utf8');
  return { dir, workerFile };
}

test('RCPT-1427.1: 10 independent OS processes race same nonce -> exactly 1 commits, 9 rejected', async () => {
  const { dir, workerFile } = setup();
  try {
    const results = await Promise.all(
      Array.from({ length: 10 }, () => spawnWorker(workerFile, dir, 'mp-race-001', 'NONE'))
    );
    const winners = results.filter((r) => r.code === 0);
    const losers = results.filter((r) => r.code === 10);
    assert.equal(winners.length, 1, `Expected 1 winner, got ${winners.length}`);
    assert.equal(losers.length, 9, `Expected 9 EEXIST rejections, got ${losers.length}`);
    assert.equal(effectExists(dir, 'mp-race-001'), true);
    const entries = readWal(path.join(dir, 'wal.ndjson'));
    assert.equal(entries.filter((e) => e.state === 'COMMITTED').length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RCPT-1427.2: hard exit(137) crash-point injection at all 3 boundaries prevents replay', async () => {
  const { dir, workerFile } = setup();
  try {
    // 1. Crash BEFORE_INTENT
    const c1 = await spawnWorker(workerFile, dir, 'crash-before-intent', 'BEFORE_INTENT');
    assert.equal(c1.code, 137);
    assert.equal(effectExists(dir, 'crash-before-intent'), false);
    assert.equal((await spawnWorker(workerFile, dir, 'crash-before-intent')).code, 10);

    // 2. Crash AFTER_INTENT (before effect)
    const c2 = await spawnWorker(workerFile, dir, 'crash-after-intent', 'AFTER_INTENT');
    assert.equal(c2.code, 137);
    assert.equal(effectExists(dir, 'crash-after-intent'), false);
    assert.equal((await spawnWorker(workerFile, dir, 'crash-after-intent')).code, 10);

    // 3. Crash AFTER_EFFECT (before COMMITTED)
    const c3 = await spawnWorker(workerFile, dir, 'crash-after-effect', 'AFTER_EFFECT');
    assert.equal(c3.code, 137);
    assert.equal(effectExists(dir, 'crash-after-effect'), true);
    assert.equal((await spawnWorker(workerFile, dir, 'crash-after-effect')).code, 10);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RCPT-1427.3: authoritative reconciliation resolves indeterminate entries without replaying', async () => {
  const { dir, workerFile } = setup();
  try {
    await spawnWorker(workerFile, dir, 'recon-no-effect', 'AFTER_INTENT');
    await spawnWorker(workerFile, dir, 'recon-with-effect', 'AFTER_EFFECT');

    assert.equal(reconcile(dir, 'recon-no-effect'), 'RECONCILED_ABORTED');
    assert.equal(reconcile(dir, 'recon-with-effect'), 'RECONCILED_COMMITTED');

    const entries = readWal(path.join(dir, 'wal.ndjson'));
    assert.ok(entries.some((e) => e.nonceKey === 'recon-no-effect' && e.state === 'RECONCILED_ABORTED'));
    assert.ok(entries.some((e) => e.nonceKey === 'recon-with-effect' && e.state === 'RECONCILED_COMMITTED'));
    assert.equal(effectExists(dir, 'recon-no-effect'), false);
    assert.equal(effectExists(dir, 'recon-with-effect'), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
