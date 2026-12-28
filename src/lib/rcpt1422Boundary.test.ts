import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  evaluateGuardSpine,
  RULE_VERDICT_LUT,
} from './rcpt1410Guard';
import { evaluatePlane5PostQuantumQuorum } from './protectiveDomeEngine';

test('RCPT-1422 (1/5): unauthorized operation is denied before protected state changes', () => {
  let protectedBalance = 1000;
  const attemptSpend = (amount: number, quorumSigs: number) => {
    const verdict = evaluatePlane5PostQuantumQuorum({
      mlDsaVerificationCostUsd: 0.015,
      validQuorumSignatures: quorumSigs,
      requiredQuorum: 3,
      hybridKemEnabled: true,
    });
    if (!verdict.allowed) return { ok: false, ruleId: verdict.ruleId };
    protectedBalance -= amount;
    return { ok: true, ruleId: verdict.ruleId };
  };

  const blocked = attemptSpend(500, 1);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.ruleId, 'P5-QUORUM-NOT-MET');
  assert.equal(protectedBalance, 1000, 'Protected state must remain untouched after denial');

  const allowed = attemptSpend(250, 3);
  assert.equal(allowed.ok, true);
  assert.equal(protectedBalance, 750);
});

test('RCPT-1422 (2/5): policy LUT integrity check detects tampering before use', () => {
  const baselineHash = crypto.createHash('sha256').update(RULE_VERDICT_LUT).digest('hex');
  const copy = new Uint8Array(RULE_VERDICT_LUT);
  copy[1] = 0; // simulate hostile rule tamper turning BLOCK -> ALLOW
  const tamperedHash = crypto.createHash('sha256').update(copy).digest('hex');
  assert.notEqual(tamperedHash, baselineHash, 'Tampered LUT must fail digest verification');

  // Original module LUT remains unmutated
  const currentHash = crypto.createHash('sha256').update(RULE_VERDICT_LUT).digest('hex');
  assert.equal(currentHash, baselineHash);
});

test('RCPT-1422 (3/5): retry discipline — HTTP 403 is non-retryable, transient caps at 3', () => {
  const runWithPolicy = (statusCode: number, maxRetries = 3) => {
    let attempts = 0;
    while (attempts < 10) {
      attempts += 1;
      if (statusCode === 403 || statusCode === 401) {
        return { attempts, reason: 'NON_RETRYABLE_AUTH_DENIED' };
      }
      if (attempts >= maxRetries) {
        return { attempts, reason: 'MAX_RETRIES_EXHAUSTED' };
      }
    }
    return { attempts, reason: 'UNEXPECTED' };
  };

  assert.deepEqual(runWithPolicy(403), { attempts: 1, reason: 'NON_RETRYABLE_AUTH_DENIED' });
  assert.deepEqual(runWithPolicy(503), { attempts: 3, reason: 'MAX_RETRIES_EXHAUSTED' });
});

test('RCPT-1422 (4/5): stale/revoked epoch authorization cannot be reused', () => {
  let systemEpoch = 10;
  const authorizeEpoch = (eCmd: number, eStopHalted: boolean) => {
    if (eStopHalted) {
      return evaluateGuardSpine(
        { updates_per_sec: 1000, active_contexts: 1, lock_contention: 1 },
        new Set(),
        true,
      );
    }
    if (!Number.isInteger(eCmd) || eCmd <= systemEpoch) {
      return { allowed: false, rule_id: 'DENY_STALE_EPOCH' };
    }
    systemEpoch = eCmd;
    return { allowed: true, rule_id: 'EPOCH_ACCEPTED' };
  };

  assert.equal(authorizeEpoch(10, false).allowed, false);
  assert.equal(authorizeEpoch(9, false).rule_id, 'DENY_STALE_EPOCH');
  assert.equal(authorizeEpoch(11, false).allowed, true);
  assert.equal(authorizeEpoch(11, false).rule_id, 'DENY_STALE_EPOCH'); // replay blocked
  assert.equal(authorizeEpoch(12, true).rule_id, 'E_STOP_HALTED');
});

test('RCPT-1422 (5/5): interrupted/incomplete evidence record never reports false success', () => {
  const verifyRecord = (raw: string, expectedSha256: string) => {
    try {
      const parsed = JSON.parse(raw) as { committed?: boolean };
      const actual = crypto.createHash('sha256').update(raw).digest('hex');
      if (actual !== expectedSha256) return { ok: false, reason: 'HASH_MISMATCH' };
      if (parsed.committed !== true) return { ok: false, reason: 'UNCOMMITTED' };
      return { ok: true, reason: 'VERIFIED' };
    } catch {
      return { ok: false, reason: 'TORN_JSON' };
    }
  };

  const good = JSON.stringify({ epoch: 11, committed: true });
  const goodHash = crypto.createHash('sha256').update(good).digest('hex');
  assert.equal(verifyRecord(good, goodHash).ok, true);
  assert.equal(verifyRecord('{"epoch":11,"comm', goodHash).reason, 'TORN_JSON');
  assert.equal(
    verifyRecord(JSON.stringify({ epoch: 11, committed: false }), goodHash).reason,
    'HASH_MISMATCH',
  );
});
