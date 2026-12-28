import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * RCPT-1426: Durable File-Backed Atomic WAL Finality
 *
 * Closes the in-memory gap from RCPT-1425:
 *   - Atomic nonce reservation via O_CREAT | O_EXCL ('wx' lock file on disk)
 *   - Durable fsync'd INTENT record BEFORE external effect executes
 *   - Durable fsync'd COMMITTED record AFTER external effect completes
 *   - Full 64-hex-char SHA-256 hash chain
 *   - Fresh-instance recovery straight from disk (zero shared in-memory state)
 */

interface WalLine {
  seq: number;
  nonceKey: string;
  state: 'INTENT' | 'COMMITTED';
  prevHash: string;
  hash: string;
}

class DurableFileWal {
  readonly #dir: string;
  readonly #walPath: string;
  readonly #lockDir: string;
  #lastHash = '0'.repeat(64);
  #seq = 0;

  constructor(dir: string) {
    this.#dir = dir;
    this.#walPath = path.join(dir, 'wal.ndjson');
    this.#lockDir = path.join(dir, 'nonces');
    fs.mkdirSync(this.#lockDir, { recursive: true });
    if (fs.existsSync(this.#walPath)) {
      const recovered = DurableFileWal.recoverFromDisk(this.#walPath);
      this.#lastHash = recovered.lastHash;
      this.#seq = recovered.lastSeq;
    }
  }

  private lockPathFor(nonceKey: string): string {
    const safe = crypto.createHash('sha256').update(nonceKey).digest('hex');
    return path.join(this.#lockDir, `${safe}.lock`);
  }

  private appendDurable(nonceKey: string, state: 'INTENT' | 'COMMITTED'): WalLine {
    const seq = this.#seq + 1;
    const hash = crypto
      .createHash('sha256')
      .update(`${seq}|${nonceKey}|${state}|${this.#lastHash}`)
      .digest('hex');
    const line: WalLine = { seq, nonceKey, state, prevHash: this.#lastHash, hash };
    const fd = fs.openSync(this.#walPath, 'a');
    try {
      fs.writeSync(fd, JSON.stringify(line) + '\n');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    this.#seq = seq;
    this.#lastHash = hash;
    return line;
  }

  public execute(
    nonceKey: string,
    effectFn: () => void,
    opts?: { simulateCrashAfterEffect?: boolean }
  ): { ok: boolean; reason: string; seq?: number } {
    // 1. Atomic exclusive nonce reservation (O_CREAT | O_EXCL) — immune to races
    const lockPath = this.lockPathFor(nonceKey);
    let lockFd: number;
    try {
      lockFd = fs.openSync(lockPath, 'wx');
      fs.writeSync(lockFd, nonceKey);
      fs.fsyncSync(lockFd);
      fs.closeSync(lockFd);
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EEXIST') {
        return { ok: false, reason: 'DENY_ATOMIC_NONCE_ALREADY_RESERVED' };
      }
      throw err;
    }

    // 2. Durable fsync INTENT before effect
    const intent = this.appendDurable(nonceKey, 'INTENT');

    // 3. Execute external effect
    effectFn();

    // 4. Optional crash window: effect ran, COMMITTED never written
    if (opts?.simulateCrashAfterEffect) {
      throw new Error('SIMULATED_PROCESS_EXIT_AFTER_EFFECT');
    }

    // 5. Durable fsync COMMITTED after effect
    this.appendDurable(nonceKey, 'COMMITTED');
    return { ok: true, reason: 'ALLOW_DURABLY_COMMITTED', seq: intent.seq };
  }

  public static recoverFromDisk(walPath: string): {
    committed: string[];
    indeterminate: string[];
    lastHash: string;
    lastSeq: number;
  } {
    const raw = fs.readFileSync(walPath, 'utf8');
    const lines = raw.split('\n').filter(Boolean);
    const openIntents = new Set<string>();
    const committed: string[] = [];
    let prev = '0'.repeat(64);
    let seq = 0;

    for (const lineStr of lines) {
      let rec: WalLine;
      try {
        rec = JSON.parse(lineStr) as WalLine;
      } catch {
        break; // Stop at torn trailing line
      }
      if (rec.prevHash !== prev || rec.seq !== seq + 1) break;
      const expected = crypto
        .createHash('sha256')
        .update(`${rec.seq}|${rec.nonceKey}|${rec.state}|${rec.prevHash}`)
        .digest('hex');
      if (rec.hash !== expected) break;

      if (rec.state === 'INTENT') openIntents.add(rec.nonceKey);
      if (rec.state === 'COMMITTED') {
        openIntents.delete(rec.nonceKey);
        committed.push(rec.nonceKey);
      }
      prev = rec.hash;
      seq = rec.seq;
    }

    return { committed, indeterminate: [...openIntents], lastHash: prev, lastSeq: seq };
  }

  public get walFilePath(): string {
    return this.#walPath;
  }
}

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-wal-1426-'));
}

test('RCPT-1426.1: O_CREAT|O_EXCL atomic reservation allows exactly 1 of 20 duplicate attempts', () => {
  const dir = makeTempDir();
  try {
    const wal = new DurableFileWal(dir);
    let effects = 0;
    const results = Array.from({ length: 20 }, () =>
      wal.execute('tx-race-001', () => {
        effects += 1;
      })
    );
    assert.equal(results.filter((r) => r.ok).length, 1);
    assert.equal(results.filter((r) => r.reason === 'DENY_ATOMIC_NONCE_ALREADY_RESERVED').length, 19);
    assert.equal(effects, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RCPT-1426.2: fresh-instance recovery from disk blocks retry after crash-after-effect', () => {
  const dir = makeTempDir();
  try {
    let effects = 0;
    const wal1 = new DurableFileWal(dir);
    assert.throws(
      () => wal1.execute('tx-crash-002', () => { effects += 1; }, { simulateCrashAfterEffect: true }),
      /SIMULATED_PROCESS_EXIT_AFTER_EFFECT/
    );
    assert.equal(effects, 1);

    // Brand-new instance simulating process restart (no shared memory)
    const wal2 = new DurableFileWal(dir);
    const recovered = DurableFileWal.recoverFromDisk(wal2.walFilePath);
    assert.deepEqual(recovered.indeterminate, ['tx-crash-002']);
    assert.deepEqual(recovered.committed, []);

    const retry = wal2.execute('tx-crash-002', () => { effects += 1; });
    assert.equal(retry.ok, false);
    assert.equal(retry.reason, 'DENY_ATOMIC_NONCE_ALREADY_RESERVED');
    assert.equal(effects, 1, 'Restart retry must NOT duplicate effect');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RCPT-1426.3: full 64-hex SHA-256 chain verifies committed records and ignores torn trailing line', () => {
  const dir = makeTempDir();
  try {
    const wal = new DurableFileWal(dir);
    assert.equal(wal.execute('tx-ok-1', () => {}).ok, true);
    assert.equal(wal.execute('tx-ok-2', () => {}).ok, true);

    // Append a torn trailing JSON line simulating mid-write power loss
    fs.appendFileSync(wal.walFilePath, '{"seq":3,"nonceKey":"tx-torn\n');

    const recovered = DurableFileWal.recoverFromDisk(wal.walFilePath);
    assert.deepEqual(recovered.committed, ['tx-ok-1', 'tx-ok-2']);
    assert.deepEqual(recovered.indeterminate, []);
    assert.equal(recovered.lastHash.length, 64);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
