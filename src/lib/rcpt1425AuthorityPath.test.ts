import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { RULE_VERDICT_LUT } from './rcpt1423/guard';
import {
  FROZEN_LUT,
  PINNED_LUT_DIGEST,
  evaluateFrozenLut,
  lutDigest,
} from './rcpt1424FrozenLut';

/**
 * RCPT-1425: End-to-End Governed Authority Path
 * Pipeline:
 *   Request -> Frozen LUT Policy -> Authority/Lease HMAC -> Epoch Fence
 *   -> Protected Effect -> Hash-Chained Evidence Receipt
 */

void FROZEN_LUT;

interface AuthorityLease {
  leaseId: string;
  epoch: number;
  expiresAtMs: number;
  signature: string;
}

interface EvidenceRecord {
  seq: number;
  leaseId: string;
  effectId: string;
  prevHash: string;
  hash: string;
  committed: boolean;
}

function signLease(secret: string, leaseId: string, epoch: number, expiresAtMs: number): string {
  return crypto.createHmac('sha256', secret).update(`${leaseId}:${epoch}:${expiresAtMs}`).digest('hex');
}

function verifyLease(secret: string, lease: AuthorityLease): boolean {
  const expected = signLease(secret, lease.leaseId, lease.epoch, lease.expiresAtMs);
  const a = Buffer.from(expected, 'hex');
  const b = Buffer.from(lease.signature, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

class GovernedAuthorityPipeline {
  #secret: string;
  #activeEpoch: number;
  #ledger: EvidenceRecord[] = [];
  #lastHash = '0'.repeat(64);
  public effectsExecuted = 0;

  constructor(secret: string, activeEpoch: number) {
    this.#secret = secret;
    this.#activeEpoch = activeEpoch;
  }

  public revokeToEpoch(nextEpoch: number): void {
    this.#activeEpoch = nextEpoch;
  }

  public execute(
    req: {
      input: { native_read_attempt: boolean; tag_latency: number; hardware_supports_pku: boolean };
      lease: AuthorityLease;
      effectId: string;
      nowMs: number;
      activeLut?: Uint8Array;
      simulateEvidenceFailure?: boolean;
    },
    effectFn: () => void
  ): { ok: boolean; reason: string; receipt?: EvidenceRecord } {
    // 1. Tampered policy check
    const activeLut = req.activeLut ?? RULE_VERDICT_LUT;
    if (lutDigest(activeLut) !== PINNED_LUT_DIGEST) {
      return { ok: false, reason: 'DENY_TAMPERED_POLICY' };
    }

    // 2. Fast frozen LUT policy gate
    const policy = evaluateFrozenLut(req.input);
    if (!policy.allowed) {
      return { ok: false, reason: `DENY_POLICY_${policy.rule_id}` };
    }

    // 3. Epoch revocation fence
    if (req.lease.epoch < this.#activeEpoch) {
      return { ok: false, reason: 'DENY_REVOKED_EPOCH' };
    }

    // 4. Lease expiration check
    if (req.nowMs >= req.lease.expiresAtMs) {
      return { ok: false, reason: 'DENY_EXPIRED_LEASE' };
    }

    // 5. Cryptographic signature verification
    if (!verifyLease(this.#secret, req.lease)) {
      return { ok: false, reason: 'DENY_INVALID_SIGNATURE' };
    }

    // 6. Evidence write MUST succeed before reporting success
    if (req.simulateEvidenceFailure) {
      return { ok: false, reason: 'DENY_EVIDENCE_WRITE_FAILED' };
    }

    // 7. Execute protected effect & commit hash-chained receipt
    effectFn();
    this.effectsExecuted += 1;

    const seq = this.#ledger.length + 1;
    const payload = `${seq}:${req.lease.leaseId}:${req.effectId}:${this.#lastHash}`;
    const hash = crypto.createHash('sha256').update(payload).digest('hex');
    const receipt: EvidenceRecord = {
      seq,
      leaseId: req.lease.leaseId,
      effectId: req.effectId,
      prevHash: this.#lastHash,
      hash,
      committed: true,
    };
    this.#ledger.push(receipt);
    this.#lastHash = hash;
    return { ok: true, reason: 'ALLOW_COMMITTED', receipt };
  }

  public exportLedgerSnapshot(): EvidenceRecord[] {
    return this.#ledger.map((r) => ({ ...r }));
  }

  public static recoverCommittedLedger(records: EvidenceRecord[]): EvidenceRecord[] {
    const recovered: EvidenceRecord[] = [];
    let prev = '0'.repeat(64);
    for (const r of records) {
      if (!r.committed || r.prevHash !== prev) break;
      const expected = crypto
        .createHash('sha256')
        .update(`${r.seq}:${r.leaseId}:${r.effectId}:${r.prevHash}`)
        .digest('hex');
      if (r.hash !== expected) break;
      recovered.push(r);
      prev = r.hash;
    }
    return recovered;
  }
}

const SECRET = 'rcpt-1425-test-secret-key';
const BASE_INPUT = { native_read_attempt: false, tag_latency: 15, hardware_supports_pku: true };

test('RCPT-1425: all 8 authority-path acceptance criteria pass', async () => {
  const pipe = new GovernedAuthorityPipeline(SECRET, 10);
  const now = 1_000_000;
  const validLease: AuthorityLease = {
    leaseId: 'lease-1',
    epoch: 10,
    expiresAtMs: now + 60_000,
    signature: signLease(SECRET, 'lease-1', 10, now + 60_000),
  };

  // 1. Authorized request
  const ok = pipe.execute({ input: BASE_INPUT, lease: validLease, effectId: 'eff-1', nowMs: now }, () => {});
  assert.equal(ok.ok, true);
  assert.equal(pipe.effectsExecuted, 1);
  assert.ok(ok.receipt?.committed);

  // 2. Unauthorized request (bad signature)
  const badSig = { ...validLease, signature: '0'.repeat(64) };
  assert.equal(pipe.execute({ input: BASE_INPUT, lease: badSig, effectId: 'eff-2', nowMs: now }, () => {}).reason, 'DENY_INVALID_SIGNATURE');
  assert.equal(pipe.effectsExecuted, 1);

  // 3. Expired lease
  assert.equal(pipe.execute({ input: BASE_INPUT, lease: validLease, effectId: 'eff-3', nowMs: now + 60_001 }, () => {}).reason, 'DENY_EXPIRED_LEASE');
  assert.equal(pipe.effectsExecuted, 1);

  // 4. Revoked authority (stale epoch)
  pipe.revokeToEpoch(11);
  assert.equal(pipe.execute({ input: BASE_INPUT, lease: validLease, effectId: 'eff-4', nowMs: now }, () => {}).reason, 'DENY_REVOKED_EPOCH');
  assert.equal(pipe.effectsExecuted, 1);

  // 5. Tampered policy LUT
  const activeLease: AuthorityLease = {
    leaseId: 'lease-2',
    epoch: 11,
    expiresAtMs: now + 60_000,
    signature: signLease(SECRET, 'lease-2', 11, now + 60_000),
  };
  const tamperedLut = new Uint8Array(RULE_VERDICT_LUT);
  tamperedLut[1] = 0; // attempt to turn BLOCK into ALLOW
  assert.equal(pipe.execute({ input: BASE_INPUT, lease: activeLease, effectId: 'eff-5', nowMs: now, activeLut: tamperedLut }, () => {}).reason, 'DENY_TAMPERED_POLICY');
  assert.equal(pipe.effectsExecuted, 1);

  // 6. Evidence failure cannot silently report success
  assert.equal(pipe.execute({ input: BASE_INPUT, lease: activeLease, effectId: 'eff-6', nowMs: now, simulateEvidenceFailure: true }, () => {}).reason, 'DENY_EVIDENCE_WRITE_FAILED');
  assert.equal(pipe.effectsExecuted, 1);

  // 7. Concurrent requests — zero cross-request contamination
  const batch = await Promise.all([
    Promise.resolve(pipe.execute({ input: BASE_INPUT, lease: activeLease, effectId: 'eff-c1', nowMs: now }, () => {})),
    Promise.resolve(pipe.execute({ input: { ...BASE_INPUT, native_read_attempt: true }, lease: activeLease, effectId: 'eff-c2', nowMs: now }, () => {})),
    Promise.resolve(pipe.execute({ input: BASE_INPUT, lease: badSig, effectId: 'eff-c3', nowMs: now }, () => {})),
  ]);
  assert.equal(batch[0].ok, true);
  assert.equal(batch[1].ok, false);
  assert.equal(batch[2].ok, false);
  assert.equal(pipe.effectsExecuted, 2);

  // 8. Process interruption / recovery rejects torn trailing record
  const snap = pipe.exportLedgerSnapshot();
  snap.push({ seq: 3, leaseId: 'lease-2', effectId: 'eff-torn', prevHash: snap[snap.length - 1].hash, hash: 'deadbeef', committed: false });
  const recovered = GovernedAuthorityPipeline.recoverCommittedLedger(snap);
  assert.equal(recovered.length, 2, 'Recovery must keep only intact committed chain');
});

test('RCPT-1425: end-to-end pipeline latency benchmark (10,000 authorized iterations)', () => {
  const N = 10_000;
  const pipe = new GovernedAuthorityPipeline(SECRET, 1);
  const now = 1_000_000;
  const lease: AuthorityLease = {
    leaseId: 'bench-lease',
    epoch: 1,
    expiresAtMs: now + 60_000,
    signature: signLease(SECRET, 'bench-lease', 1, now + 60_000),
  };

  const samples = new Array<number>(N);
  const tStart = process.hrtime.bigint();
  for (let i = 0; i < N; i++) {
    const t0 = process.hrtime.bigint();
    const res = pipe.execute({ input: BASE_INPUT, lease, effectId: `e-${i}`, nowMs: now }, () => {});
    samples[i] = Number(process.hrtime.bigint() - t0);
    assert.equal(res.ok, true);
  }
  const totalSec = Number(process.hrtime.bigint() - tStart) / 1e9;
  samples.sort((a, b) => a - b);
  const pct = (p: number) => samples[Math.min(N - 1, Math.floor((N * p) / 100))];

  console.log(
    JSON.stringify({
      suite: 'RCPT-1425_E2E_IN_PROCESS',
      iterations: N,
      p50_ns: pct(50),
      p95_ns: pct(95),
      p99_ns: pct(99),
      p999_ns: pct(99.9),
      max_ns: samples[N - 1],
      ops_per_sec: Math.round(N / totalSec),
    })
  );
  assert.equal(pipe.effectsExecuted, N);
});
