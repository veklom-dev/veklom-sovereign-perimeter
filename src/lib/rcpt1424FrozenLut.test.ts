import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RULE_VERDICT_LUT,
  RULE_INDEX_LUT,
  RULE_BITMASK_LUT,
  evaluateGuardSpine,
  type CartridgeInput,
} from './rcpt1423/guard';
import {
  FROZEN_ALLOW,
  FROZEN_BLOCK,
  FROZEN_SCHEMA_INVALID,
  FROZEN_FIELD_SCHEMA_INVALID,
  FROZEN_NUMERIC_INVALID,
  FROZEN_LUT,
  PINNED_LUT_DIGEST,
  evaluateFrozenLut,
  lutDigest,
  verifyLutIntegrity,
} from './rcpt1424FrozenLut';

test('RCPT-1424-B: FROZEN_ALLOW, FROZEN_BLOCK, and FROZEN_LUT are deeply frozen', () => {
  assert.equal(Object.isFrozen(FROZEN_ALLOW), true);
  assert.equal(Object.isFrozen(FROZEN_ALLOW.triggeredRuleIds), true);
  assert.equal(Object.isFrozen(FROZEN_BLOCK), true);
  assert.equal(Object.isFrozen(FROZEN_LUT), true);
  assert.equal(FROZEN_LUT.length, 8);

  const sampleBlock = FROZEN_BLOCK('R-TEST', 0x05);
  assert.equal(Object.isFrozen(sampleBlock), true);
  assert.equal(Object.isFrozen(sampleBlock.triggeredRuleIds), true);

  for (let i = 0; i < FROZEN_LUT.length; i += 1) {
    const entry = FROZEN_LUT[i];
    assert.equal(Object.isFrozen(entry), true, `FROZEN_LUT[${i}] must be frozen`);
    assert.equal(
      Object.isFrozen(entry.triggeredRuleIds),
      true,
      `FROZEN_LUT[${i}].triggeredRuleIds must be frozen`
    );
  }

  // Attempting to mutate frozen structures must fail in strict mode
  assert.throws(() => {
    (FROZEN_LUT as unknown as unknown[])[0] = null;
  }, TypeError);
  assert.throws(() => {
    (FROZEN_LUT[0] as unknown as { allowed: boolean }).allowed = false;
  }, TypeError);
  assert.throws(() => {
    (FROZEN_LUT[1].triggeredRuleIds as unknown as string[]).push('TAMPER');
  }, TypeError);
});

test('RCPT-1424-B: evaluateFrozenLut matches evaluateGuardSpine across all 8 states', () => {
  const nativeFlags = [false, true] as const;
  const latencies = [15, 20, 25] as const; // <= 20 vs > 20
  const pkuFlags = [true, false] as const;

  let combos = 0;
  for (const native_read_attempt of nativeFlags) {
    for (const tag_latency of latencies) {
      for (const hardware_supports_pku of pkuFlags) {
        const input: CartridgeInput = {
          native_read_attempt,
          tag_latency,
          hardware_supports_pku,
        };
        const spine = evaluateGuardSpine(input);
        const frozen = evaluateFrozenLut(input);

        assert.equal(frozen.allowed, spine.allowed);
        assert.equal(frozen.decision, spine.decision);
        assert.equal(frozen.rule_id, spine.rule_id);
        assert.equal(frozen.violationBitmask, spine.violationBitmask);
        assert.equal(frozen.bitmask, spine.violationBitmask);
        assert.deepEqual(frozen.triggeredRuleIds, spine.triggeredRuleIds);
        combos += 1;
      }
    }
  }
  assert.equal(combos, 12);
});

test('RCPT-1424-B: differential fail-closed parity on boundary latencies, non-finite numbers, and malformed inputs', () => {
  for (const v of [FROZEN_SCHEMA_INVALID, FROZEN_FIELD_SCHEMA_INVALID, FROZEN_NUMERIC_INVALID]) {
    assert.equal(Object.isFrozen(v), true);
    assert.equal(Object.isFrozen(v.triggeredRuleIds), true);
    assert.equal(v.allowed, false);
  }

  const latencies = [0, 19, 20, 20.000001, 21, -1, -0, NaN, Infinity, -Infinity] as const;
  const nativeFlags = [false, true] as const;
  const pkuFlags = [true, false] as const;

  let tested = 0;
  for (const native_read_attempt of nativeFlags) {
    for (const hardware_supports_pku of pkuFlags) {
      for (const tag_latency of latencies) {
        const input: CartridgeInput = {
          native_read_attempt,
          tag_latency,
          hardware_supports_pku,
        };
        const spine = evaluateGuardSpine(input);
        const frozen = evaluateFrozenLut(input);

        assert.equal(frozen.allowed, spine.allowed, `allowed mismatch for latency=${String(tag_latency)}`);
        assert.equal(frozen.decision, spine.decision);
        assert.equal(frozen.rule_id, spine.rule_id, `rule_id mismatch for latency=${String(tag_latency)}`);
        assert.equal(frozen.violationBitmask, spine.violationBitmask);
        assert.equal(frozen.bitmask, spine.violationBitmask);
        assert.deepEqual(frozen.triggeredRuleIds, spine.triggeredRuleIds);
        tested += 1;
      }
    }
  }
  assert.equal(tested, 40);

  const malformedInputs: unknown[] = [
    null,
    undefined,
    [],
    'invalid',
    42,
    { native_read_attempt: 'false', tag_latency: 10, hardware_supports_pku: true },
    { native_read_attempt: 0, tag_latency: 10, hardware_supports_pku: true },
    { native_read_attempt: false, tag_latency: '10', hardware_supports_pku: true },
    { native_read_attempt: false, tag_latency: null, hardware_supports_pku: true },
    { native_read_attempt: false, tag_latency: 10, hardware_supports_pku: 'true' },
    { native_read_attempt: false, tag_latency: 10, hardware_supports_pku: 1 },
  ];

  for (const bad of malformedInputs) {
    const spine = evaluateGuardSpine(bad as CartridgeInput | null | undefined);
    const frozen = evaluateFrozenLut(bad as CartridgeInput | null | undefined);
    assert.equal(frozen.allowed, false);
    assert.equal(frozen.allowed, spine.allowed);
    assert.equal(frozen.decision, spine.decision);
    assert.equal(frozen.rule_id, spine.rule_id);
    assert.equal(frozen.violationBitmask, spine.violationBitmask);
    assert.equal(frozen.bitmask, spine.violationBitmask);
    assert.deepEqual(frozen.triggeredRuleIds, spine.triggeredRuleIds);
  }
});

test('RCPT-1424-B: verifyLutIntegrity covers all 3 mutable TypedArray LUTs', () => {
  assert.equal(verifyLutIntegrity(), true);
  assert.equal(
    lutDigest(RULE_VERDICT_LUT, RULE_INDEX_LUT, RULE_BITMASK_LUT),
    PINNED_LUT_DIGEST
  );

  // Documented JS/V8 TypedArray behavior: non-empty TypedArrays cannot be frozen by Object.freeze
  assert.throws(() => Object.freeze(RULE_VERDICT_LUT), TypeError);
  assert.throws(() => Object.freeze(RULE_INDEX_LUT), TypeError);
  assert.throws(() => Object.freeze(RULE_BITMASK_LUT), TypeError);

  // Because backing buffers remain mutable, verifyLutIntegrity() before trusted use is mandatory.
  // Single-bit mutation in RULE_VERDICT_LUT must fail integrity verification.
  const origVerdict = RULE_VERDICT_LUT[1];
  try {
    RULE_VERDICT_LUT[1] = origVerdict ^ 1;
    assert.equal(verifyLutIntegrity(), false, 'Mutation in RULE_VERDICT_LUT must be detected');
  } finally {
    RULE_VERDICT_LUT[1] = origVerdict;
  }
  assert.equal(verifyLutIntegrity(), true);

  // Single-bit mutation in RULE_INDEX_LUT must fail integrity verification.
  const origIndex = RULE_INDEX_LUT[1];
  try {
    RULE_INDEX_LUT[1] = origIndex ^ 1;
    assert.equal(verifyLutIntegrity(), false, 'Mutation in RULE_INDEX_LUT must be detected');
  } finally {
    RULE_INDEX_LUT[1] = origIndex;
  }
  assert.equal(verifyLutIntegrity(), true);

  // Single-bit mutation in RULE_BITMASK_LUT must fail integrity verification.
  const origBitmask = RULE_BITMASK_LUT[1];
  try {
    RULE_BITMASK_LUT[1] = (origBitmask ^ 1) >>> 0;
    assert.equal(verifyLutIntegrity(), false, 'Mutation in RULE_BITMASK_LUT must be detected');
  } finally {
    RULE_BITMASK_LUT[1] = origBitmask;
  }
  assert.equal(verifyLutIntegrity(), true);
});

test('RCPT-1424-B: 100,000-iteration constant-time frozen LUT benchmark', () => {
  assert.equal(verifyLutIntegrity(), true);

  const states: CartridgeInput[] = [
    { native_read_attempt: false, tag_latency: 15, hardware_supports_pku: true },
    { native_read_attempt: true, tag_latency: 15, hardware_supports_pku: true },
    { native_read_attempt: false, tag_latency: 25, hardware_supports_pku: true },
    { native_read_attempt: true, tag_latency: 25, hardware_supports_pku: true },
    { native_read_attempt: false, tag_latency: 15, hardware_supports_pku: false },
    { native_read_attempt: true, tag_latency: 15, hardware_supports_pku: false },
    { native_read_attempt: false, tag_latency: 25, hardware_supports_pku: false },
    { native_read_attempt: true, tag_latency: 25, hardware_supports_pku: false },
  ];

  // Warmup
  let sink = 0;
  for (let i = 0; i < 5_000; i += 1) {
    sink ^= evaluateFrozenLut(states[i & 7]).violationBitmask;
  }

  const N = 100_000;
  const samples = new Array<number>(N);
  const tStart = process.hrtime.bigint();
  for (let i = 0; i < N; i += 1) {
    const input = states[i & 7];
    const t0 = process.hrtime.bigint();
    const verdict = evaluateFrozenLut(input);
    const dt = Number(process.hrtime.bigint() - t0);
    samples[i] = dt;
    sink ^= verdict.violationBitmask;
  }
  const totalSec = Number(process.hrtime.bigint() - tStart) / 1e9;
  assert.ok(Number.isInteger(sink));

  samples.sort((a, b) => a - b);
  const pct = (p: number) => samples[Math.min(N - 1, Math.floor((N * p) / 100))];

  console.log(
    JSON.stringify({
      suite: 'RCPT-1424-B_FROZEN_LUT',
      iterations: N,
      p50_ns: pct(50),
      p95_ns: pct(95),
      p99_ns: pct(99),
      p999_ns: pct(99.9),
      max_ns: samples[N - 1],
      ops_per_sec: Math.round(N / totalSec),
    })
  );
});
