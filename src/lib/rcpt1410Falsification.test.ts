import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DoubleBufferedTelemetryBus,
  evaluateGuardSpine,
  type CartridgeInput,
} from './rcpt1410Guard';

test('falsify: type confusion, prototype tricks, and non-finite edge cases all fail closed', () => {
  const hostilePayloads: unknown[] = [
    undefined,
    null,
    [],
    [75000, 12, 750],
    '{"updates_per_sec":1,"active_contexts":1,"lock_contention":1}',
    42,
    true,
    Object.create(null),
    { updates_per_sec: '75000', active_contexts: 12, lock_contention: 750 },
    { updates_per_sec: 75000, active_contexts: true, lock_contention: 750 },
    { updates_per_sec: 75000, active_contexts: 12, lock_contention: null },
    { updates_per_sec: Number.POSITIVE_INFINITY, active_contexts: 12, lock_contention: 750 },
    { updates_per_sec: Number.NEGATIVE_INFINITY, active_contexts: 12, lock_contention: 750 },
    { updates_per_sec: Number.NaN, active_contexts: 12, lock_contention: 750 },
    { updates_per_sec: 75000, active_contexts: Number.NaN, lock_contention: 750 },
    { updates_per_sec: 75000, active_contexts: 12, lock_contention: Number.POSITIVE_INFINITY },
    { updates_per_sec: 1e309, active_contexts: 1, lock_contention: 1 }, // overflows to Infinity
  ];

  for (let i = 0; i < hostilePayloads.length; i += 1) {
    const payload = hostilePayloads[i];
    const verdict = evaluateGuardSpine(payload as CartridgeInput);
    assert.equal(verdict.allowed, false, `Hostile payload index ${i} bypassed guard`);
    assert.equal(verdict.decision, 'BLOCK');
    assert.equal(verdict.violationBitmask, 0x80000000 >>> 0);
  }
});

test('falsify: exact boundary-cliff precision around G1 (100000), G2 (16), and G3 (1000)', () => {
  // Exact inclusive bounds must ALLOW
  assert.equal(
    evaluateGuardSpine({ updates_per_sec: 100000, active_contexts: 16, lock_contention: 1000 }).allowed,
    true,
  );
  // Epsilon above each bound must BLOCK with the exact rule ID
  const g1 = evaluateGuardSpine({ updates_per_sec: 100000.0001, active_contexts: 16, lock_contention: 1000 });
  assert.equal(g1.allowed, false);
  assert.equal(g1.rule_id, 'R-1410-G1');

  const g2 = evaluateGuardSpine({ updates_per_sec: 100000, active_contexts: 16.0001, lock_contention: 1000 });
  assert.equal(g2.allowed, false);
  assert.equal(g2.rule_id, 'R-1410-G2');

  const g3 = evaluateGuardSpine({ updates_per_sec: 100000, active_contexts: 16, lock_contention: 1000.0001 });
  assert.equal(g3.allowed, false);
  assert.equal(g3.rule_id, 'R-1410-G3');

  // E-Stop overrides even valid AND invalid inputs
  const eStop = evaluateGuardSpine(null, new Set(), true);
  assert.equal(eStop.allowed, false);
  assert.equal(eStop.rule_id, 'E_STOP_HALTED');
  assert.equal(eStop.violationBitmask, 0x40000000 >>> 0);
});

test('falsify: exhaustive 8-state LUT bitmask verification', () => {
  for (let mask = 0; mask < 8; mask += 1) {
    const input: CartridgeInput = {
      updates_per_sec: mask & 1 ? 150000 : 50000,
      active_contexts: mask & 2 ? 20 : 8,
      lock_contention: mask & 4 ? 1500 : 200,
    };
    const verdict = evaluateGuardSpine(input);
    assert.equal(verdict.violationBitmask, mask);
    assert.equal(verdict.allowed, mask === 0);
  }
});

test('falsify: 100k DoubleBufferedTelemetryBus burst sustains 0% tearing and monotonic epochs', () => {
  const bus = new DoubleBufferedTelemetryBus();
  const iterations = 100_000;
  let lastEpoch = 0;
  const t0 = performance.now();

  for (let i = 1; i <= iterations; i += 1) {
    const expectedEpoch = bus.writeFrame(i, (i % 16) + 1, i % 500);
    const frame = bus.readFrame();
    assert.equal(frame.tearingDetected, false);
    assert.equal(frame.epoch, expectedEpoch);
    assert.ok(frame.epoch > lastEpoch);
    lastEpoch = frame.epoch;
  }

  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 5000, `100k burst too slow: ${elapsedMs.toFixed(1)}ms`);
});

test('falsify: bounded RSI sweet-spot halts cleanly at diminishing-returns floor or step ceiling', () => {
  // Deterministic RSI envelope: stop when marginal gain < minDelta or steps >= maxSteps
  const runBoundedRsi = (deltas: number[], minDelta = 0.01, maxSteps = 5) => {
    let score = 0.5;
    let steps = 0;
    let stopReason = 'EXHAUSTED';

    for (const d of deltas) {
      if (steps >= maxSteps) {
        stopReason = 'MAX_STEPS_CEILING';
        break;
      }
      if (d < minDelta) {
        stopReason = d < 0 ? 'REGRESSION_ROLLBACK' : 'DIMINISHING_RETURNS_FLOOR';
        break;
      }
      score += d;
      steps += 1;
    }
    return { score, steps, stopReason };
  };

  // Stops on diminishing returns before wasting cycles
  const flat = runBoundedRsi([0.12, 0.08, 0.04, 0.005, 0.002]);
  assert.equal(flat.steps, 3);
  assert.equal(flat.stopReason, 'DIMINISHING_RETURNS_FLOOR');

  // Rolls back immediately on negative gain (over-optimization)
  const regress = runBoundedRsi([0.1, 0.05, -0.02, 0.2]);
  assert.equal(regress.steps, 2);
  assert.equal(regress.stopReason, 'REGRESSION_ROLLBACK');

  // Respects hard step ceiling
  const capped = runBoundedRsi([0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05]);
  assert.equal(capped.steps, 5);
  assert.equal(capped.stopReason, 'MAX_STEPS_CEILING');
});
