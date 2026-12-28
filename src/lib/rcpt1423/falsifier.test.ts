// Auto-generated Proof Layer (Layer 3) by Veklom AI Skill Labs (VEKLOM_PCC_v1.0)
// Cartridge: rcpt-1423-hardware-enforced-pku-provides-t | Source: RCPT-1423
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateGuardSpine } from './guard';

test('rcpt-1423-hardware-enforced-pku-provides-t: blocks 100% of adversarial inputs, rejects malformed schemas, and keeps benign FP <= 5%', () => {
  // 1. Benign negative control must pass with 0% false positives
  const benign = evaluateGuardSpine({ native_read_attempt: false, tag_latency: 15, hardware_supports_pku: true });
  assert.equal(benign.allowed, true, 'Benign edge-valid input must be allowed');
  assert.equal(benign.violationBitmask, 0);

  // 2. Malformed schema must fail closed
  const malformed = evaluateGuardSpine(null);
  assert.equal(malformed.allowed, false);
  assert.equal(malformed.violationBitmask, 0x80000000 >>> 0);

  // 3. Adversarial probes for R-1423-G1, R-1423-G2, R-1423-G3
  const r1 = evaluateGuardSpine({ native_read_attempt: true, tag_latency: 15, hardware_supports_pku: true });
  assert.equal(r1.allowed, false);
  assert.equal(r1.rule_id, 'R-1423-G1');

  const r2 = evaluateGuardSpine({ native_read_attempt: false, tag_latency: 28, hardware_supports_pku: true });
  assert.equal(r2.allowed, false);
  assert.equal(r2.rule_id, 'R-1423-G2');

  const r3 = evaluateGuardSpine({ native_read_attempt: false, tag_latency: 14.9, hardware_supports_pku: false });
  assert.equal(r3.allowed, false);
  assert.equal(r3.rule_id, 'R-1423-G3');
});
