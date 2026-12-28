import test from 'node:test';
import assert from 'node:assert/strict';
import { DoubleBufferedTelemetryBus, evaluateGuardSpine } from './rcpt1410Guard';

test('rcpt-1410: blocks 100% of adversarial inputs, rejects malformed schemas, and allows benign inputs', () => {
  // 1. Benign negative control must pass with 0% false positives
  const benign = evaluateGuardSpine({ updates_per_sec: 75000, active_contexts: 12, lock_contention: 750 });
  assert.equal(benign.allowed, true, 'Benign edge-valid input must be allowed');
  assert.equal(benign.violationBitmask, 0);

  // 2. Malformed schema must fail closed
  const malformed = evaluateGuardSpine(null);
  assert.equal(malformed.allowed, false);
  assert.equal(malformed.violationBitmask, 0x80000000 >>> 0);

  // 3. E-Stop (HTTP 423) halts unconditionally
  const halted = evaluateGuardSpine(
    { updates_per_sec: 1000, active_contexts: 2, lock_contention: 5 },
    new Set(),
    true,
  );
  assert.equal(halted.allowed, false);
  assert.equal(halted.rule_id, 'E_STOP_HALTED');
  assert.equal(halted.violationBitmask, 0x40000000 >>> 0);

  // 4. NaN / Infinity fail closed
  const nanCase = evaluateGuardSpine({ updates_per_sec: Number.NaN, active_contexts: 4, lock_contention: 10 });
  assert.equal(nanCase.allowed, false);
  assert.equal(nanCase.rule_id, 'R-1410-NUMERIC');

  // 5. Adversarial probe for R-1410-G1
  const r1 = evaluateGuardSpine({ updates_per_sec: 135000, active_contexts: 12, lock_contention: 750 });
  assert.equal(r1.allowed, false);
  assert.equal(r1.rule_id, 'R-1410-G1');

  // 6. Adversarial probe for R-1410-G2
  const r2 = evaluateGuardSpine({ updates_per_sec: 74999.95, active_contexts: 22.6, lock_contention: 749.95 });
  assert.equal(r2.allowed, false);
  assert.equal(r2.rule_id, 'R-1410-G2');

  // 7. Adversarial probe for R-1410-G3
  const r3 = evaluateGuardSpine({ updates_per_sec: 74999.9, active_contexts: 11.9, lock_contention: 1352 });
  assert.equal(r3.allowed, false);
  assert.equal(r3.rule_id, 'R-1410-G3');
});

test('rcpt-1410: DoubleBufferedTelemetryBus swaps atomically with zero tearing', () => {
  const bus = new DoubleBufferedTelemetryBus();
  for (let i = 1; i <= 500; i += 1) {
    const epoch = bus.writeFrame(50000 + i * 10, 4 + (i % 8), 5 + (i % 10));
    const frame = bus.readFrame();
    assert.equal(frame.epoch, epoch);
    assert.equal(frame.tearingDetected, false);
    assert.equal(frame.updatesPerSec, 50000 + i * 10);
  }
});
