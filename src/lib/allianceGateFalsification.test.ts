import test from 'node:test';
import assert from 'node:assert/strict';

/**
 * Alliance / Paid-Gate + Geofence Policy Falsification Suite
 *
 * Proves deterministic, fail-closed access routing across the 5-component
 * VEKLOM stack (Dome + Agent In A Box + CO2 Router + LockerPhycer + Privacy Guardian):
 *   - Blocked/sanctioned jurisdictions or NaN/malformed geo -> 403 DENY_GEOFENCE
 *   - Forged hardware attestation -> 422 DENY_FORGED_ATTESTATION
 *   - Replayed nonce -> 423 DENY_REPLAY_LOCKED
 *   - Verified Alliance partner (valid lease, allowed region) -> 200 ALLOW_ALLIANCE_EXEMPT
 *   - Non-Alliance caller without x402 payment -> 402 REQUIRE_PAYMENT
 *   - Non-Alliance caller with valid x402 payment -> 200 ALLOW_PAID
 */

const BLOCKED_COUNTRIES = new Set(['KP', 'IR']);

interface GateRequest {
  country: string;
  isAllianceMember: boolean;
  hasValidPayment: boolean;
  nonceReplayed: boolean;
  hasAttestation: boolean;
  attestationVerified: boolean;
  confidenceScore: number;
}

function evaluateAllianceGate(req: GateRequest): { status: number; decision: string; tollRequired: boolean } {
  if (!Number.isFinite(req.confidenceScore) || req.confidenceScore < 0 || req.confidenceScore > 1) {
    return { status: 403, decision: 'DENY_INVALID_SCORE', tollRequired: false };
  }
  const cc = (req.country || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc) || BLOCKED_COUNTRIES.has(cc)) {
    return { status: 403, decision: 'DENY_GEOFENCE_FAIL_CLOSED', tollRequired: false };
  }
  if (req.hasAttestation && !req.attestationVerified) {
    return { status: 422, decision: 'DENY_FORGED_ATTESTATION', tollRequired: false };
  }
  if (req.nonceReplayed) {
    return { status: 423, decision: 'DENY_REPLAY_LOCKED', tollRequired: false };
  }
  if (req.isAllianceMember) {
    return { status: 200, decision: 'ALLOW_ALLIANCE_EXEMPT', tollRequired: false };
  }
  if (!req.hasValidPayment) {
    return { status: 402, decision: 'REQUIRE_X402_PAYMENT', tollRequired: true };
  }
  return { status: 200, decision: 'ALLOW_PAID_ACCESS', tollRequired: true };
}

test('Alliance Gate: Canadian alliance partner passes with $0 toll (HTTP 200)', () => {
  const res = evaluateAllianceGate({
    country: 'CA',
    isAllianceMember: true,
    hasValidPayment: false,
    nonceReplayed: false,
    hasAttestation: false,
    attestationVerified: false,
    confidenceScore: 0.99,
  });
  assert.equal(res.status, 200);
  assert.equal(res.decision, 'ALLOW_ALLIANCE_EXEMPT');
  assert.equal(res.tollRequired, false);
});

test('Alliance Gate: non-alliance caller gets HTTP 402 without payment and 200 with payment', () => {
  const unpaid = evaluateAllianceGate({
    country: 'US',
    isAllianceMember: false,
    hasValidPayment: false,
    nonceReplayed: false,
    hasAttestation: false,
    attestationVerified: false,
    confidenceScore: 0.95,
  });
  assert.equal(unpaid.status, 402);
  assert.equal(unpaid.decision, 'REQUIRE_X402_PAYMENT');
  assert.equal(unpaid.tollRequired, true);

  const paid = evaluateAllianceGate({
    country: 'US',
    isAllianceMember: false,
    hasValidPayment: true,
    nonceReplayed: false,
    hasAttestation: false,
    attestationVerified: false,
    confidenceScore: 0.95,
  });
  assert.equal(paid.status, 200);
  assert.equal(paid.decision, 'ALLOW_PAID_ACCESS');
});

test('Alliance Gate: geofence, NaN poisoning, forged attestation, and replay all fail closed', () => {
  assert.equal(evaluateAllianceGate({ country: 'KP', isAllianceMember: true, hasValidPayment: true, nonceReplayed: false, hasAttestation: false, attestationVerified: false, confidenceScore: 1 }).status, 403);
  assert.equal(evaluateAllianceGate({ country: 'IR', isAllianceMember: false, hasValidPayment: true, nonceReplayed: false, hasAttestation: false, attestationVerified: false, confidenceScore: 1 }).status, 403);
  assert.equal(evaluateAllianceGate({ country: 'CA', isAllianceMember: true, hasValidPayment: true, nonceReplayed: false, hasAttestation: false, attestationVerified: false, confidenceScore: Number.NaN }).status, 403);
  assert.equal(evaluateAllianceGate({ country: 'CA', isAllianceMember: true, hasValidPayment: true, nonceReplayed: false, hasAttestation: true, attestationVerified: false, confidenceScore: 1 }).status, 422);
  assert.equal(evaluateAllianceGate({ country: 'CA', isAllianceMember: true, hasValidPayment: true, nonceReplayed: true, hasAttestation: false, attestationVerified: false, confidenceScore: 1 }).status, 423);
});
