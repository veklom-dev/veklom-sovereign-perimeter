import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

/**
 * RCPT-1425: Atomic WAL + Nonce Replay + Full Effect Binding + Crash Recovery
 *
 * Each requirement is an isolated, independently named test case:
 *   1. Lease replay protection (100-request identical-nonce burst -> 0.0% dupes)
 *   2. Full cryptographic effect binding (op, resource, params bound in HMAC)
 *   3. Crash-after-execution window (WAL INTENT blocks blind retry -> 0.0% dupes)
 *   4. WAL write failure (R-1425-G1: abort before effect)
 *   5. WAL buffer backpressure (R-1425-G2: >90% full -> BUSY_BACKPRESSURE)
 */

const SECRET = 'rcpt-1425-wal-secret';

interface BoundLease {
  leaseId: string;
  nonce: string;
  epoch: number;
  expiresAtMs: number;
  operation: string;
  resourceId: string;
  paramsDigest: string;
  signature: string;
}

type WalState = 'INTENT' | 'COMMITTED';

interface WalEntry {
  nonceKey: string;
  state: WalState;
  prevHash: string;
  hash: string;
}

function canonicalPayload(l: Omit<BoundLease, 'signature'>): string {
  return `${l.leaseId}|${l.nonce}|${l.epoch}|${l.expiresAtMs}|${l.operation}|${l.resourceId}|${l.paramsDigest}`;
}

function makeSignedLease(overrides: Partial<Omit<BoundLease, 'signature'>> = {}): BoundLease {
  const body = {
    leaseId: 'lease-wal-1',
    nonce: 'nonce-0001',
    epoch: 10,
    expiresAtMs: 2_000_000,
    operation: 'TREASURY_TRANSFER',
    resourceId: 'vault://primary',
    paramsDigest: crypto.createHash('sha256').update('{"amount":100}').digest('hex'),
    ...overrides,
  };
  const signature = crypto.createHmac('sha256', SECRET).update(canonicalPayload(body)).digest('hex');
  return { ...body, signature };
}

class AtomicWalExecutor {
  #capacity: number;
  #wal: WalEntry[] = [];
  #seenNonces = new Set<string>();
  #lastHash = '0'.repeat(64);
  public effectsExecuted = 0;

  constructor(capacity = 100) {
    this.#capacity = capacity;
  }

  public execute(
    lease: BoundLease,
    nowMs: number,
    activeEpoch: number,
    effectFn: () => void,
    opts?: { simulateLogWriteFailure?: boolean; simulateCrashAfterEffect?: boolean }
  ): { ok: boolean; reason: string } {
    // 1. WAL buffer capacity backpressure (R-1425-G2)
    if (this.#wal.length / this.#capacity > 0.9) {
      return { ok: false, reason: 'DENY_WAL_BACKPRESSURE' };
    }

    // 2. Full effect-bound HMAC verification
    const expectedSig = crypto
      .createHmac('sha256', SECRET)
      .update(canonicalPayload(lease))
      .digest('hex');
    const a = Buffer.from(expectedSig, 'hex');
    const b = Buffer.from(lease.signature, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { ok: false, reason: 'DENY_INVALID_EFFECT_BINDING' };
    }

    // 3. Epoch & expiration
    if (lease.epoch < activeEpoch) return { ok: false, reason: 'DENY_REVOKED_EPOCH' };
    if (nowMs >= lease.expiresAtMs) return { ok: false, reason: 'DENY_EXPIRED_LEASE' };

    // 4. Nonce replay check (R-1425-G3)
    const nonceKey = `${lease.leaseId}:${lease.nonce}`;
    if (this.#seenNonces.has(nonceKey)) {
      return { ok: false, reason: 'DENY_REPLAY_NONCE' };
    }

    // 5. Write-Ahead Log INTENT BEFORE effect (R-1425-G1)
    if (opts?.simulateLogWriteFailure) {
      return { ok: false, reason: 'DENY_WAL_WRITE_FAILED' };
    }

    const intentHash = crypto
      .createHash('sha256')
      .update(`INTENT|${nonceKey}|${this.#lastHash}`)
      .digest('hex');
    this.#wal.push({ nonceKey, state: 'INTENT', prevHash: this.#lastHash, hash: intentHash });
    this.#seenNonces.add(nonceKey);
    this.#lastHash = intentHash;

    // 6. Execute external effect
    effectFn();
    this.effectsExecuted += 1;

    // 7. Simulated process crash right after effect, before COMMIT
    if (opts?.simulateCrashAfterEffect) {
      throw new Error('SIMULATED_CRASH_AFTER_EFFECT_BEFORE_COMMIT');
    }

    // 8. Commit receipt
    const commitHash = crypto
      .createHash('sha256')
      .update(`COMMITTED|${nonceKey}|${this.#lastHash}`)
      .digest('hex');
    this.#wal.push({ nonceKey, state: 'COMMITTED', prevHash: this.#lastHash, hash: commitHash });
    this.#lastHash = commitHash;
    return { ok: true, reason: 'ALLOW_COMMITTED' };
  }

  public getWalSnapshot(): WalEntry[] {
    return this.#wal.map((e) => ({ ...e }));
  }

  public static recover(snapshot: WalEntry[]): { committed: string[]; indeterminate: string[] } {
    const committed: string[] = [];
    const seenIntent = new Set<string>();
    for (const e of snapshot) {
      if (e.state === 'INTENT') seenIntent.add(e.nonceKey);
      if (e.state === 'COMMITTED') {
        seenIntent.delete(e.nonceKey);
        committed.push(e.nonceKey);
      }
    }
    return { committed, indeterminate: [...seenIntent] };
  }
}

test('A. Lease replay protection: 100-request identical-nonce burst executes exactly once (0.0% dupes)', async () => {
  const exec = new AtomicWalExecutor(100);
  const lease = makeSignedLease({ nonce: 'burst-01' });

  const results = await Promise.all(
    Array.from({ length: 100 }, () => Promise.resolve(exec.execute(lease, 1_000_000, 10, () => {})))
  );

  const allowed = results.filter((r) => r.ok).length;
  const rejected = results.filter((r) => r.reason === 'DENY_REPLAY_NONCE').length;
  assert.equal(allowed, 1);
  assert.equal(rejected, 99);
  assert.equal(exec.effectsExecuted, 1);
});

test('B. Effect binding: mutating operation, resource, or params invalidates signature', () => {
  const exec = new AtomicWalExecutor(100);
  const valid = makeSignedLease({ nonce: 'bind-01' });

  assert.equal(
    exec.execute({ ...valid, operation: 'DELETE_ALL' }, 1_000_000, 10, () => {}).reason,
    'DENY_INVALID_EFFECT_BINDING'
  );
  assert.equal(
    exec.execute({ ...valid, resourceId: 'vault://other' }, 1_000_000, 10, () => {}).reason,
    'DENY_INVALID_EFFECT_BINDING'
  );
  assert.equal(
    exec.execute({ ...valid, paramsDigest: 'f'.repeat(64) }, 1_000_000, 10, () => {}).reason,
    'DENY_INVALID_EFFECT_BINDING'
  );
  assert.equal(exec.effectsExecuted, 0);
});

test('C. Crash after execution: WAL INTENT prevents blind retry and duplicate effect', () => {
  const exec = new AtomicWalExecutor(100);
  const lease = makeSignedLease({ nonce: 'crash-01' });

  assert.throws(
    () => exec.execute(lease, 1_000_000, 10, () => {}, { simulateCrashAfterEffect: true }),
    /SIMULATED_CRASH_AFTER_EFFECT_BEFORE_COMMIT/
  );
  assert.equal(exec.effectsExecuted, 1, 'External effect already ran once before crash');

  // Recovery identifies the uncommitted INTENT record
  const rec = AtomicWalExecutor.recover(exec.getWalSnapshot());
  assert.deepEqual(rec.indeterminate, ['lease-wal-1:crash-01']);

  // Retrying the same nonce MUST be blocked so duplicate execution stays 0.0%
  const retry = exec.execute(lease, 1_000_000, 10, () => {});
  assert.equal(retry.ok, false);
  assert.equal(retry.reason, 'DENY_REPLAY_NONCE');
  assert.equal(exec.effectsExecuted, 1);
});

test('D. WAL write failure (R-1425-G1): aborts before external effect executes', () => {
  const exec = new AtomicWalExecutor(100);
  const lease = makeSignedLease({ nonce: 'fail-01' });
  const res = exec.execute(lease, 1_000_000, 10, () => {}, { simulateLogWriteFailure: true });
  assert.equal(res.ok, false);
  assert.equal(res.reason, 'DENY_WAL_WRITE_FAILED');
  assert.equal(exec.effectsExecuted, 0);
});

test('E. WAL backpressure (R-1425-G2): rejects requests when buffer exceeds 90% capacity', () => {
  const exec = new AtomicWalExecutor(10); // 10-entry capacity -> 5 committed ops = 10 entries
  for (let i = 0; i < 5; i++) {
    const res = exec.execute(makeSignedLease({ nonce: `fill-${i}` }), 1_000_000, 10, () => {});
    assert.equal(res.ok, true);
  }
  const blocked = exec.execute(makeSignedLease({ nonce: 'overflow' }), 1_000_000, 10, () => {});
  assert.equal(blocked.ok, false);
  assert.equal(blocked.reason, 'DENY_WAL_BACKPRESSURE');
  assert.equal(exec.effectsExecuted, 5);
});
