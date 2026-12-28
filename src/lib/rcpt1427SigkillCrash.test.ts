import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

/**
 * RCPT-1427-SIGKILL: Cross-Process OS SIGKILL + Directory fsync + Torn-Line WAL Healing
 *
 * Extends RCPT-1427 with:
 *   - 60 randomized crash iterations driven by a deterministic seeded PRNG
 *   - Hybrid phase-kill harness: line-buffered stdout chunk parsing + 2-5 ms hold
 *     windows + 0-2 ms micro-jitter, plus unpaused natural-race iterations
 *   - Real asynchronous child.kill('SIGKILL') from parent process
 *   - Strict syncDir(): POSIX open+fsync throws on failure; Windows records
 *     explicit NTFS_DIR_FSYNC_NOOP_FALLBACK on EPERM/EINVAL/EBADF
 *   - Torn-line WAL healing (ftruncateSync + fsyncSync) prior to reconcile()
 *   - Direct filesystem state inspection (lock, WAL records, effect artifacts)
 */

type CrashPhase = 'PRE_LOCK' | 'POST_LOCK' | 'POST_INTENT' | 'POST_EFFECT';
type WalState = 'INTENT' | 'COMMITTED' | 'RECONCILED_COMMITTED' | 'RECONCILED_ABORTED';
type DirFsyncMode = 'POSIX_DIR_FSYNC_VERIFIED' | 'NTFS_DIR_FSYNC_NOOP_FALLBACK';
type DiskObservedState = 'PRE_LOCK' | 'POST_LOCK' | 'POST_INTENT' | 'POST_EFFECT' | 'COMPLETED';

interface WalEntry {
  seq: number;
  nonceKey: string;
  state: WalState;
  pid: number;
  prevHash: string;
  hash: string;
}

interface IterationPlan {
  index: number;
  nonceKey: string;
  mode: 'HELD_PHASE' | 'NATURAL_RACE';
  targetPhase: CrashPhase;
  holdMs: number;
  jitterMs: number;
  spawnKillDelayMs: number | null;
}

interface WorkerRunResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  observedPhases: string[];
  killAttempted: boolean;
}

const TOTAL_ITERATIONS = 60;
const BATCH_CONCURRENCY = 12;
const PHASES: readonly CrashPhase[] = ['PRE_LOCK', 'POST_LOCK', 'POST_INTENT', 'POST_EFFECT'];
const VALID_WAL_STATES = new Set<string>([
  'INTENT',
  'COMMITTED',
  'RECONCILED_COMMITTED',
  'RECONCILED_ABORTED',
]);
const GENESIS_HASH = '0'.repeat(64);

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function computeWalHash(
  seq: number,
  nonceKey: string,
  state: WalState,
  pid: number,
  prevHash: string
): string {
  return crypto
    .createHash('sha256')
    .update(`${seq}|${nonceKey}|${state}|${pid}|${prevHash}`)
    .digest('hex');
}

function nonceDigest(nonceKey: string): string {
  return crypto.createHash('sha256').update(nonceKey).digest('hex');
}

function lockPathFor(dir: string, nonceKey: string): string {
  return path.join(dir, 'nonces', `${nonceDigest(nonceKey)}.lock`);
}

function effectPathFor(dir: string, nonceKey: string): string {
  return path.join(dir, 'effects', `${nonceDigest(nonceKey)}.done`);
}

let printedWin32FallbackNotice = false;

function syncDir(dirPath: string): DirFsyncMode {
  if (process.platform !== 'win32') {
    const fd = fs.openSync(dirPath, 'r');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return 'POSIX_DIR_FSYNC_VERIFIED';
  }

  let fd: number | undefined;
  try {
    fd = fs.openSync(dirPath, 'r');
    fs.fsyncSync(fd);
    return 'POSIX_DIR_FSYNC_VERIFIED';
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'EPERM' || code === 'EINVAL' || code === 'EBADF') {
      if (!printedWin32FallbackNotice) {
        printedWin32FallbackNotice = true;
        process.stdout.write(
          `[rcpt1427-sigkill] dirFsyncMode=NTFS_DIR_FSYNC_NOOP_FALLBACK (win32 fsync on directory returned ${code})\n`
        );
      }
      return 'NTFS_DIR_FSYNC_NOOP_FALLBACK';
    }
    throw err;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close failure after handle error
      }
    }
  }
}

const WORKER_SCRIPT = `
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const [dir, nonceKey, holdPhase, holdMsRaw] = process.argv.slice(2);
const holdMs = Number(holdMsRaw || '0');
const lockDir = path.join(dir, 'nonces');
const effectsDir = path.join(dir, 'effects');
const walPath = path.join(dir, 'wal.ndjson');
fs.mkdirSync(lockDir, { recursive: true });
fs.mkdirSync(effectsDir, { recursive: true });

const GENESIS_HASH = '0'.repeat(64);
const VALID_STATES = new Set(['INTENT', 'COMMITTED', 'RECONCILED_COMMITTED', 'RECONCILED_ABORTED']);

function syncDir(d) {
  if (process.platform !== 'win32') {
    const fd = fs.openSync(d, 'r');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return;
  }
  let fd;
  try {
    fd = fs.openSync(d, 'r');
    fs.fsyncSync(fd);
  } catch (err) {
    const code = err && err.code;
    if (code === 'EPERM' || code === 'EINVAL' || code === 'EBADF') {
      return;
    }
    throw err;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch (_) {}
    }
  }
}

function readChainTail() {
  if (!fs.existsSync(walPath)) return { seq: 0, hash: GENESIS_HASH };
  const buf = fs.readFileSync(walPath);
  let offset = 0;
  let seq = 0;
  let prevHash = GENESIS_HASH;
  while (offset < buf.length) {
    const nl = buf.indexOf(0x0a, offset);
    if (nl === -1) break;
    const raw = buf.subarray(offset, nl).toString('utf8');
    if (!raw) break;
    let rec;
    try { rec = JSON.parse(raw); } catch (_) { break; }
    if (!rec || !VALID_STATES.has(rec.state)) break;
    if (rec.seq !== seq + 1 || rec.prevHash !== prevHash) break;
    const expected = crypto
      .createHash('sha256')
      .update(rec.seq + '|' + rec.nonceKey + '|' + rec.state + '|' + rec.pid + '|' + rec.prevHash)
      .digest('hex');
    if (rec.hash !== expected) break;
    seq = rec.seq;
    prevHash = rec.hash;
    offset = nl + 1;
  }
  return { seq, hash: prevHash };
}

let chainSeq = 0;
let chainHash = GENESIS_HASH;
if (fs.existsSync(walPath)) {
  const tail = readChainTail();
  chainSeq = tail.seq;
  chainHash = tail.hash;
}

function appendWal(state) {
  const seq = chainSeq + 1;
  const prevHash = chainHash;
  const hash = crypto
    .createHash('sha256')
    .update(seq + '|' + nonceKey + '|' + state + '|' + process.pid + '|' + prevHash)
    .digest('hex');
  const entry = { seq, nonceKey, state, pid: process.pid, prevHash, hash };
  const fd = fs.openSync(walPath, 'a');
  try {
    fs.writeSync(fd, JSON.stringify(entry) + '\\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  syncDir(dir);
  chainSeq = seq;
  chainHash = hash;
}

function emitPhase(phase, next) {
  process.stdout.write('PHASE:' + phase + '\\n');
  if (holdPhase === phase && holdMs > 0) {
    setTimeout(next, holdMs);
  } else {
    setImmediate(next);
  }
}

const digest = crypto.createHash('sha256').update(nonceKey).digest('hex');
const lockPath = path.join(lockDir, digest + '.lock');
const effectPath = path.join(effectsDir, digest + '.done');

emitPhase('PRE_LOCK', () => {
  let lockFd;
  try {
    lockFd = fs.openSync(lockPath, 'wx');
    try {
      fs.writeSync(lockFd, String(process.pid) + ':' + nonceKey + '\\n');
      fs.fsyncSync(lockFd);
    } finally {
      fs.closeSync(lockFd);
    }
    syncDir(lockDir);
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      process.stdout.write(JSON.stringify({ status: 'REJECTED_EEXIST', pid: process.pid }) + '\\n');
      process.exit(10);
    }
    throw err;
  }

  emitPhase('POST_LOCK', () => {
    appendWal('INTENT');
    emitPhase('POST_INTENT', () => {
      const efd = fs.openSync(effectPath, 'wx');
      try {
        fs.writeSync(efd, String(process.pid) + '\\n');
        fs.fsyncSync(efd);
      } finally {
        fs.closeSync(efd);
      }
      syncDir(effectsDir);

      emitPhase('POST_EFFECT', () => {
        appendWal('COMMITTED');
        process.stdout.write(JSON.stringify({ status: 'COMMITTED', pid: process.pid }) + '\\n');
        process.exit(0);
      });
    });
  });
});
`;

function parseAndValidateWalBuffer(buf: Buffer): {
  entries: WalEntry[];
  validEndOffset: number;
  lastSeq: number;
  lastHash: string;
} {
  let offset = 0;
  let validEndOffset = 0;
  let seq = 0;
  let prevHash = GENESIS_HASH;
  const entries: WalEntry[] = [];

  while (offset < buf.length) {
    const nlIdx = buf.indexOf(0x0a, offset);
    if (nlIdx === -1) {
      break;
    }
    const lineStr = buf.subarray(offset, nlIdx).toString('utf8');
    if (lineStr.length === 0) {
      break;
    }
    let rec: WalEntry;
    try {
      rec = JSON.parse(lineStr) as WalEntry;
    } catch {
      break;
    }
    if (
      !rec ||
      typeof rec.seq !== 'number' ||
      typeof rec.nonceKey !== 'string' ||
      typeof rec.state !== 'string' ||
      !VALID_WAL_STATES.has(rec.state) ||
      typeof rec.pid !== 'number' ||
      typeof rec.prevHash !== 'string' ||
      typeof rec.hash !== 'string'
    ) {
      break;
    }
    if (rec.seq !== seq + 1 || rec.prevHash !== prevHash) {
      break;
    }
    const expectedHash = computeWalHash(rec.seq, rec.nonceKey, rec.state, rec.pid, rec.prevHash);
    if (rec.hash !== expectedHash) {
      break;
    }
    entries.push(rec);
    seq = rec.seq;
    prevHash = rec.hash;
    validEndOffset = nlIdx + 1;
    offset = nlIdx + 1;
  }

  return { entries, validEndOffset, lastSeq: seq, lastHash: prevHash };
}

function healAndReadWal(walPath: string): {
  entries: WalEntry[];
  lastSeq: number;
  lastHash: string;
  truncatedBytes: number;
  dirFsyncMode: DirFsyncMode | null;
} {
  if (!fs.existsSync(walPath)) {
    return { entries: [], lastSeq: 0, lastHash: GENESIS_HASH, truncatedBytes: 0, dirFsyncMode: null };
  }
  const buf = fs.readFileSync(walPath);
  const parsed = parseAndValidateWalBuffer(buf);
  const truncatedBytes = buf.length - parsed.validEndOffset;
  let dirFsyncMode: DirFsyncMode | null = null;

  if (truncatedBytes > 0) {
    const fd = fs.openSync(walPath, 'r+');
    try {
      fs.ftruncateSync(fd, parsed.validEndOffset);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    dirFsyncMode = syncDir(path.dirname(walPath));
  }

  return {
    entries: parsed.entries,
    lastSeq: parsed.lastSeq,
    lastHash: parsed.lastHash,
    truncatedBytes,
    dirFsyncMode,
  };
}

function inspectDiskEffectsForNonce(dir: string, nonceKey: string): {
  effectPresent: boolean;
  effectFileCount: number;
} {
  const effectsDir = path.join(dir, 'effects');
  if (!fs.existsSync(effectsDir)) {
    return { effectPresent: false, effectFileCount: 0 };
  }
  const prefix = nonceDigest(nonceKey);
  const matching = fs.readdirSync(effectsDir).filter((name) => name.startsWith(prefix));
  const exactPath = effectPathFor(dir, nonceKey);
  return {
    effectPresent: fs.existsSync(exactPath),
    effectFileCount: matching.length,
  };
}

function reconcile(
  dir: string,
  nonceKey: string
): {
  outcome: 'COMMITTED' | 'RECONCILED_COMMITTED' | 'RECONCILED_ABORTED';
  truncatedBytes: number;
  appended: boolean;
  dirFsyncMode: DirFsyncMode | null;
} {
  const walPath = path.join(dir, 'wal.ndjson');
  const healed = healAndReadWal(walPath);
  const entriesForNonce = healed.entries.filter((e) => e.nonceKey === nonceKey);
  const hasIntent = entriesForNonce.some((e) => e.state === 'INTENT');
  const terminal = entriesForNonce.find(
    (e) =>
      e.state === 'COMMITTED' ||
      e.state === 'RECONCILED_COMMITTED' ||
      e.state === 'RECONCILED_ABORTED'
  );
  const { effectPresent } = inspectDiskEffectsForNonce(dir, nonceKey);

  if (terminal) {
    if (terminal.state === 'COMMITTED' || terminal.state === 'RECONCILED_COMMITTED') {
      assert.equal(hasIntent, true, `Commit without prior INTENT for ${nonceKey}`);
      assert.equal(effectPresent, true, `Commit without effect file for ${nonceKey}`);
    }
    return {
      outcome: terminal.state as 'COMMITTED' | 'RECONCILED_COMMITTED' | 'RECONCILED_ABORTED',
      truncatedBytes: healed.truncatedBytes,
      appended: false,
      dirFsyncMode: healed.dirFsyncMode,
    };
  }

  let outcome: 'RECONCILED_COMMITTED' | 'RECONCILED_ABORTED';
  if (effectPresent) {
    assert.equal(hasIntent, true, `Effect present without prior INTENT in WAL for ${nonceKey}`);
    outcome = 'RECONCILED_COMMITTED';
  } else {
    outcome = 'RECONCILED_ABORTED';
    const lockDir = path.join(dir, 'nonces');
    fs.mkdirSync(lockDir, { recursive: true });
    const lockPath = lockPathFor(dir, nonceKey);
    try {
      const lfd = fs.openSync(lockPath, 'wx');
      try {
        fs.writeSync(lfd, `RECONCILED_ABORTED:${process.pid}:${nonceKey}\n`);
        fs.fsyncSync(lfd);
      } finally {
        fs.closeSync(lfd);
      }
      syncDir(lockDir);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') {
        throw err;
      }
    }
  }

  const nextSeq = healed.lastSeq + 1;
  const nextHash = computeWalHash(nextSeq, nonceKey, outcome, process.pid, healed.lastHash);
  const rec: WalEntry = {
    seq: nextSeq,
    nonceKey,
    state: outcome,
    pid: process.pid,
    prevHash: healed.lastHash,
    hash: nextHash,
  };
  const fd = fs.openSync(walPath, 'a');
  try {
    fs.writeSync(fd, JSON.stringify(rec) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  const dirFsyncMode = syncDir(dir);

  return {
    outcome,
    truncatedBytes: healed.truncatedBytes,
    appended: true,
    dirFsyncMode,
  };
}

function spawnWorkerWithOptionalSigkill(
  workerFile: string,
  dir: string,
  nonceKey: string,
  plan?: {
    targetPhase: CrashPhase;
    holdPhase: CrashPhase | 'NONE';
    holdMs: number;
    jitterMs: number;
    spawnKillDelayMs: number | null;
  }
): Promise<WorkerRunResult> {
  return new Promise((resolve) => {
    const holdPhase = plan ? plan.holdPhase : 'NONE';
    const holdMs = plan ? plan.holdMs : 0;
    const child = spawn(
      process.execPath,
      [workerFile, dir, nonceKey, holdPhase, String(holdMs)],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    let stdout = '';
    let stderr = '';
    let lineBuffer = '';
    let closed = false;
    let killScheduled = false;
    let killAttempted = false;
    let killTimer: NodeJS.Timeout | undefined;
    const observedPhases: string[] = [];

    const triggerSigkill = () => {
      if (closed || killAttempted) return;
      killAttempted = true;
      child.kill('SIGKILL');
    };

    if (plan && plan.spawnKillDelayMs !== null) {
      killScheduled = true;
      killTimer = setTimeout(triggerSigkill, plan.spawnKillDelayMs);
    }

    child.stdout.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stdout += text;
      lineBuffer += text;
      const lines = lineBuffer.split('\n');
      lineBuffer = lines.pop() ?? '';

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith('PHASE:')) continue;
        const phase = line.slice('PHASE:'.length);
        observedPhases.push(phase);
        if (plan && !killScheduled && phase === plan.targetPhase) {
          killScheduled = true;
          if (plan.jitterMs <= 0) {
            triggerSigkill();
          } else {
            killTimer = setTimeout(triggerSigkill, plan.jitterMs);
          }
        }
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });

    child.on('close', (code, signal) => {
      closed = true;
      if (killTimer) clearTimeout(killTimer);
      resolve({ code, signal, stdout, stderr, observedPhases, killAttempted });
    });
  });
}

function buildIterationPlans(seed: number): IterationPlan[] {
  const rng = mulberry32(seed);
  const plans: IterationPlan[] = [];
  // 48 held-phase hybrid iterations + 12 unpaused natural-race iterations = 60
  const heldCount = 48;

  for (let i = 0; i < TOTAL_ITERATIONS; i++) {
    const isHeld = i < heldCount;
    // Guarantee balanced sampling across all 4 phases while preserving PRNG selection
    const phaseIdx = i < 40 ? i % PHASES.length : Math.floor(rng() * PHASES.length);
    const targetPhase = PHASES[phaseIdx];

    if (isHeld) {
      const holdMs = 2 + Math.floor(rng() * 4); // 2..5 ms
      const jitterMs = Math.floor(rng() * 3); // 0..2 ms
      plans.push({
        index: i,
        nonceKey: `sigkill-nonce-${String(i).padStart(2, '0')}-${Math.floor(rng() * 1e9).toString(16)}`,
        mode: 'HELD_PHASE',
        targetPhase,
        holdMs,
        jitterMs,
        spawnKillDelayMs: null,
      });
    } else {
      const useSpawnTimer = rng() < 0.5;
      plans.push({
        index: i,
        nonceKey: `sigkill-race-${String(i).padStart(2, '0')}-${Math.floor(rng() * 1e9).toString(16)}`,
        mode: 'NATURAL_RACE',
        targetPhase,
        holdMs: 0,
        jitterMs: Math.floor(rng() * 3), // 0..2 ms
        spawnKillDelayMs: useSpawnTimer ? 1 + Math.floor(rng() * 4) : null,
      });
    }
  }

  // Deterministic Fisher-Yates shuffle so held and natural-race iterations interleave
  for (let i = plans.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = plans[i];
    plans[i] = plans[j];
    plans[j] = tmp;
  }

  return plans;
}

test('RCPT-1427-SIGKILL.1: 60 randomized OS SIGKILL crash iterations with disk verification, reconciliation, and zero-replay retry', async () => {
  const seed = Number(process.env.RCPT1427_SEED ?? 0x56454b31) >>> 0;
  const plans = buildIterationPlans(seed);
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-wal-1427-sigkill-'));
  const workerFile = path.join(rootDir, 'worker.cjs');
  fs.writeFileSync(workerFile, WORKER_SCRIPT, 'utf8');

  const startMs = Date.now();
  const phasePlanCounts: Record<CrashPhase, number> = {
    PRE_LOCK: 0,
    POST_LOCK: 0,
    POST_INTENT: 0,
    POST_EFFECT: 0,
  };
  const diskStateCounts: Record<DiskObservedState, number> = {
    PRE_LOCK: 0,
    POST_LOCK: 0,
    POST_INTENT: 0,
    POST_EFFECT: 0,
    COMPLETED: 0,
  };
  const exitOutcomes = {
    sigkill: 0,
    earlyCleanZero: 0,
    earlyRejectedTen: 0,
  };
  let duplicateEffects = 0;
  let orphanCommits = 0;
  let tornWalHeals = 0;
  let observedDirFsyncMode: DirFsyncMode =
    process.platform === 'win32' ? 'NTFS_DIR_FSYNC_NOOP_FALLBACK' : 'POSIX_DIR_FSYNC_VERIFIED';

  try {
    const runSingleIteration = async (plan: IterationPlan) => {
      const iterDir = path.join(rootDir, `iter-${String(plan.index).padStart(2, '0')}`);
      fs.mkdirSync(iterDir, { recursive: true });
      phasePlanCounts[plan.targetPhase] += 1;

      const firstRun = await spawnWorkerWithOptionalSigkill(workerFile, iterDir, plan.nonceKey, {
        targetPhase: plan.targetPhase,
        holdPhase: plan.mode === 'HELD_PHASE' ? plan.targetPhase : 'NONE',
        holdMs: plan.holdMs,
        jitterMs: plan.jitterMs,
        spawnKillDelayMs: plan.spawnKillDelayMs,
      });

      // Handle both OS SIGKILL (code === null, signal === 'SIGKILL') and early clean/rejected exit (0 / 10)
      if (firstRun.signal === 'SIGKILL') {
        assert.equal(firstRun.code, null);
        exitOutcomes.sigkill += 1;
      } else if (firstRun.code === 0) {
        exitOutcomes.earlyCleanZero += 1;
      } else if (firstRun.code === 10) {
        exitOutcomes.earlyRejectedTen += 1;
      } else {
        assert.fail(
          `Unexpected worker exit on iter ${plan.index}: code=${firstRun.code} signal=${firstRun.signal} stderr=${firstRun.stderr}`
        );
      }

      // Direct filesystem state inspection (never trust stdout markers alone)
      const walPath = path.join(iterDir, 'wal.ndjson');
      const lockPresent = fs.existsSync(lockPathFor(iterDir, plan.nonceKey));
      const { effectPresent, effectFileCount } = inspectDiskEffectsForNonce(iterDir, plan.nonceKey);
      if (effectFileCount > 1) {
        duplicateEffects += 1;
      }
      assert.ok(effectFileCount <= 1, `Duplicate effect files on disk for ${plan.nonceKey}`);

      const rawWalBuf = fs.existsSync(walPath) ? fs.readFileSync(walPath) : Buffer.alloc(0);
      const preHealParsed = parseAndValidateWalBuffer(rawWalBuf);
      const entriesBefore = preHealParsed.entries.filter((e) => e.nonceKey === plan.nonceKey);
      const hasIntentBefore = entriesBefore.some((e) => e.state === 'INTENT');
      const hasCommittedBefore = entriesBefore.some((e) => e.state === 'COMMITTED');

      if (hasCommittedBefore && !hasIntentBefore) {
        orphanCommits += 1;
      }
      assert.ok(
        !(hasCommittedBefore && !hasIntentBefore),
        `Orphan COMMITTED without prior INTENT for ${plan.nonceKey}`
      );
      assert.ok(
        !(effectPresent && !hasIntentBefore),
        `Effect on disk without prior INTENT for ${plan.nonceKey}`
      );
      assert.ok(
        !(hasIntentBefore && !lockPresent),
        `INTENT on disk without lock file for ${plan.nonceKey}`
      );

      let diskState: DiskObservedState;
      if (!lockPresent && !hasIntentBefore && !effectPresent && !hasCommittedBefore) {
        diskState = 'PRE_LOCK';
      } else if (lockPresent && !hasIntentBefore && !effectPresent && !hasCommittedBefore) {
        diskState = 'POST_LOCK';
      } else if (lockPresent && hasIntentBefore && !effectPresent && !hasCommittedBefore) {
        diskState = 'POST_INTENT';
      } else if (lockPresent && hasIntentBefore && effectPresent && !hasCommittedBefore) {
        diskState = 'POST_EFFECT';
      } else {
        assert.equal(lockPresent && hasIntentBefore && effectPresent && hasCommittedBefore, true);
        diskState = 'COMPLETED';
      }
      diskStateCounts[diskState] += 1;

      // Reconcile (includes torn-line WAL healing before appending reconciliation record)
      const rec = reconcile(iterDir, plan.nonceKey);
      if (rec.truncatedBytes > 0) tornWalHeals += 1;
      if (rec.dirFsyncMode) observedDirFsyncMode = rec.dirFsyncMode;

      // Verify healed WAL on disk is 100% newline-terminated, valid JSON, and hash-chain intact
      const postHealBuf = fs.readFileSync(walPath);
      assert.equal(
        postHealBuf.length > 0 && postHealBuf[postHealBuf.length - 1] === 0x0a,
        true,
        'Healed WAL must end with newline'
      );
      const postHealParsed = parseAndValidateWalBuffer(postHealBuf);
      assert.equal(
        postHealParsed.validEndOffset,
        postHealBuf.length,
        'Every byte in reconciled WAL must form valid chained JSON lines'
      );

      // Fresh-process retry on crashed nonce MUST NEVER execute a second effect
      const retryRun = await spawnWorkerWithOptionalSigkill(workerFile, iterDir, plan.nonceKey);
      assert.equal(
        retryRun.code,
        10,
        `Retry after reconciliation must reject via EEXIST (code 10), got code=${retryRun.code} signal=${retryRun.signal} stderr=${retryRun.stderr}`
      );

      // Re-verify disk state after retry
      const postRetryEffects = inspectDiskEffectsForNonce(iterDir, plan.nonceKey);
      assert.equal(
        postRetryEffects.effectPresent,
        effectPresent,
        `Retry altered effect presence for ${plan.nonceKey}`
      );
      if (postRetryEffects.effectFileCount > 1) {
        duplicateEffects += 1;
      }
      assert.ok(postRetryEffects.effectFileCount <= 1);

      const finalWalBuf = fs.readFileSync(walPath);
      const finalWal = parseAndValidateWalBuffer(finalWalBuf);
      assert.equal(finalWal.validEndOffset, finalWalBuf.length);
      const finalEntries = finalWal.entries.filter((e) => e.nonceKey === plan.nonceKey);
      const finalIntentIdx = finalEntries.findIndex((e) => e.state === 'INTENT');
      const finalCommits = finalEntries.filter(
        (e) => e.state === 'COMMITTED' || e.state === 'RECONCILED_COMMITTED'
      );
      if (finalCommits.length > 0) {
        const firstCommitIdx = finalEntries.findIndex(
          (e) => e.state === 'COMMITTED' || e.state === 'RECONCILED_COMMITTED'
        );
        if (finalIntentIdx === -1 || finalIntentIdx > firstCommitIdx) {
          orphanCommits += 1;
        }
        assert.ok(finalIntentIdx !== -1 && finalIntentIdx < firstCommitIdx);
      }
      assert.ok(finalCommits.length <= 1, `Expected <= 1 commit for ${plan.nonceKey}`);
    };

    for (let offset = 0; offset < plans.length; offset += BATCH_CONCURRENCY) {
      const batch = plans.slice(offset, offset + BATCH_CONCURRENCY);
      await Promise.all(batch.map((plan) => runSingleIteration(plan)));
    }

    // Trigger syncDir once directly so dirFsyncMode is always verified on current OS
    observedDirFsyncMode = syncDir(rootDir);

    const preEffectObserved =
      diskStateCounts.PRE_LOCK + diskStateCounts.POST_LOCK + diskStateCounts.POST_INTENT;
    const postEffectObserved = diskStateCounts.POST_EFFECT;

    assert.equal(duplicateEffects, 0, 'Expected 0 duplicate effects across all 60 iterations');
    assert.equal(orphanCommits, 0, 'Expected 0 orphan commits without prior INTENT');
    assert.ok(
      preEffectObserved > 0,
      `Expected > 0 pre-effect crash paths observed on disk, got ${preEffectObserved}`
    );
    assert.ok(
      postEffectObserved > 0,
      `Expected > 0 post-effect crash paths observed on disk, got ${postEffectObserved}`
    );
    assert.ok(
      exitOutcomes.sigkill > 0,
      `Expected > 0 real OS SIGKILL terminations, got ${exitOutcomes.sigkill}`
    );

    const durationMs = Date.now() - startMs;
    const summary = {
      suite: 'RCPT-1427-SIGKILL',
      platform: process.platform,
      seed: `0x${seed.toString(16).padStart(8, '0')}`,
      iterations: TOTAL_ITERATIONS,
      dirFsyncMode: observedDirFsyncMode,
      phasePlanCounts,
      diskStateCounts,
      exitOutcomes,
      tornWalHeals,
      duplicateEffects,
      orphanCommits,
      durationMs,
    };
    process.stdout.write(`${JSON.stringify(summary)}\n`);
  } finally {
    fs.rmSync(rootDir, { recursive: true, force: true });
  }
});

test('RCPT-1427-SIGKILL.2: torn-line WAL healing truncates unterminated and corrupt trailing fragments before reconcile()', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-wal-1427-torn-'));
  const workerFile = path.join(dir, 'worker.cjs');
  fs.writeFileSync(workerFile, WORKER_SCRIPT, 'utf8');

  try {
    // Case A: INTENT + effect on disk + unterminated torn trailing line -> heal -> RECONCILED_COMMITTED
    const nonceA = 'torn-unterminated-after-effect';
    const walPathA = path.join(dir, 'case-a', 'wal.ndjson');
    const dirA = path.join(dir, 'case-a');
    fs.mkdirSync(path.join(dirA, 'nonces'), { recursive: true });
    fs.mkdirSync(path.join(dirA, 'effects'), { recursive: true });

    const lockFdA = fs.openSync(lockPathFor(dirA, nonceA), 'wx');
    fs.writeSync(lockFdA, `${process.pid}:${nonceA}\n`);
    fs.closeSync(lockFdA);

    const intentHashA = computeWalHash(1, nonceA, 'INTENT', process.pid, GENESIS_HASH);
    const intentLineA =
      JSON.stringify({
        seq: 1,
        nonceKey: nonceA,
        state: 'INTENT',
        pid: process.pid,
        prevHash: GENESIS_HASH,
        hash: intentHashA,
      }) + '\n';
    const validEndA = Buffer.byteLength(intentLineA, 'utf8');
    fs.writeFileSync(walPathA, intentLineA + '{"seq":2,"nonceKey":"torn-unterminated', 'utf8');

    const efdA = fs.openSync(effectPathFor(dirA, nonceA), 'wx');
    fs.writeSync(efdA, `${process.pid}\n`);
    fs.closeSync(efdA);

    const recA = reconcile(dirA, nonceA);
    assert.equal(recA.outcome, 'RECONCILED_COMMITTED');
    assert.ok(recA.truncatedBytes > 0, 'Expected torn unterminated bytes to be truncated');

    const healedTextA = fs.readFileSync(walPathA, 'utf8');
    const linesA = healedTextA.split('\n').filter(Boolean);
    assert.equal(linesA.length, 2);
    assert.equal(JSON.parse(linesA[0]).state, 'INTENT');
    assert.equal(JSON.parse(linesA[1]).state, 'RECONCILED_COMMITTED');
    assert.equal(parseAndValidateWalBuffer(fs.readFileSync(walPathA)).validEndOffset, Buffer.byteLength(healedTextA, 'utf8'));
    assert.ok(validEndA < Buffer.byteLength(healedTextA, 'utf8'));

    const retryA = await spawnWorkerWithOptionalSigkill(workerFile, dirA, nonceA);
    assert.equal(retryA.code, 10);

    // Case B: INTENT (no effect) + corrupt \n-terminated trailing line -> heal -> RECONCILED_ABORTED
    const nonceB = 'torn-corrupt-newline-no-effect';
    const dirB = path.join(dir, 'case-b');
    const walPathB = path.join(dirB, 'wal.ndjson');
    fs.mkdirSync(path.join(dirB, 'nonces'), { recursive: true });
    fs.mkdirSync(path.join(dirB, 'effects'), { recursive: true });

    const lockFdB = fs.openSync(lockPathFor(dirB, nonceB), 'wx');
    fs.writeSync(lockFdB, `${process.pid}:${nonceB}\n`);
    fs.closeSync(lockFdB);

    const intentHashB = computeWalHash(1, nonceB, 'INTENT', process.pid, GENESIS_HASH);
    const intentLineB =
      JSON.stringify({
        seq: 1,
        nonceKey: nonceB,
        state: 'INTENT',
        pid: process.pid,
        prevHash: GENESIS_HASH,
        hash: intentHashB,
      }) + '\n';
    fs.writeFileSync(walPathB, intentLineB + '{"seq":2,CORRUPT_FRAGMENT\n', 'utf8');

    const recB = reconcile(dirB, nonceB);
    assert.equal(recB.outcome, 'RECONCILED_ABORTED');
    assert.ok(recB.truncatedBytes > 0, 'Expected corrupt newline-terminated fragment to be truncated');

    const linesB = fs.readFileSync(walPathB, 'utf8').split('\n').filter(Boolean);
    assert.equal(linesB.length, 2);
    assert.equal(JSON.parse(linesB[0]).state, 'INTENT');
    assert.equal(JSON.parse(linesB[1]).state, 'RECONCILED_ABORTED');

    const retryB = await spawnWorkerWithOptionalSigkill(workerFile, dirB, nonceB);
    assert.equal(retryB.code, 10);
    assert.equal(inspectDiskEffectsForNonce(dirB, nonceB).effectPresent, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RCPT-1427-SIGKILL.3: syncDir enforces real dir fsync on POSIX and explicit NTFS_DIR_FSYNC_NOOP_FALLBACK on Windows', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-wal-1427-syncdir-'));
  try {
    const mode = syncDir(dir);
    if (process.platform === 'win32') {
      assert.equal(mode, 'NTFS_DIR_FSYNC_NOOP_FALLBACK');
    } else {
      assert.equal(mode, 'POSIX_DIR_FSYNC_VERIFIED');
    }

    // Missing directory must throw (never swallow ENOENT on any OS)
    assert.throws(() => syncDir(path.join(dir, 'does-not-exist')), /ENOENT/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
