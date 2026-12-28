import crypto from 'node:crypto';
import {
  RULE_VERDICT_LUT,
  RULE_INDEX_LUT,
  RULE_BITMASK_LUT,
  type CartridgeInput,
  type Decision,
} from './rcpt1423/guard';

/**
 * RCPT-1424-B: Deeply Frozen Constant-Time Bitwise LUT + Integrity Digest
 *
 * Note on JS TypedArrays: `Object.freeze` cannot freeze non-empty Uint8Array /
 * Uint32Array backing buffers (V8/ECMA-262 throws TypeError). Therefore,
 * `verifyLutIntegrity()` MUST be checked before trusting mutable LUT buffers.
 */

export interface FrozenVerdict {
  readonly decision: Decision;
  readonly allowed: boolean;
  readonly rule_id: string;
  readonly bitmask: number;
  readonly violationBitmask: number;
  readonly triggeredRuleIds: readonly string[];
}

function deepFreeze<T>(value: T): T {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) {
    return value;
  }
  if (ArrayBuffer.isView(value)) {
    return value;
  }
  const propNames = Object.getOwnPropertyNames(value);
  for (const name of propNames) {
    const prop = (value as Record<string, unknown>)[name];
    if (prop !== null && (typeof prop === 'object' || typeof prop === 'function')) {
      deepFreeze(prop);
    }
  }
  return Object.freeze(value);
}

const RULE_IDS = ['R-1423-G1', 'R-1423-G2', 'R-1423-G3'] as const;
const LUT_DIGEST_DOMAIN = Buffer.from('VEKLOM_RCPT1424_LUT_V1\0', 'utf8');

export const FROZEN_ALLOW: FrozenVerdict = deepFreeze<FrozenVerdict>({
  decision: 'ALLOW',
  allowed: true,
  rule_id: 'ALLOW_VERIFIED',
  bitmask: 0,
  violationBitmask: 0,
  triggeredRuleIds: [],
});

export const FROZEN_BLOCK: (
  id: string,
  mask: number,
  triggeredRuleIds?: readonly string[]
) => FrozenVerdict = Object.freeze(
  (id: string, mask: number, triggeredRuleIds: readonly string[] = [id]): FrozenVerdict => {
    const normalizedMask = mask >>> 0;
    return deepFreeze<FrozenVerdict>({
      decision: 'BLOCK',
      allowed: false,
      rule_id: id,
      bitmask: normalizedMask,
      violationBitmask: normalizedMask,
      triggeredRuleIds: [...triggeredRuleIds],
    });
  }
);

export const FROZEN_SCHEMA_INVALID: FrozenVerdict = FROZEN_BLOCK(
  'R-SCHEMA-INVALID',
  0x80000000 >>> 0,
  ['SCHEMA_GATE']
);

export const FROZEN_FIELD_SCHEMA_INVALID: FrozenVerdict = FROZEN_BLOCK(
  'R-1423-SCHEMA',
  0x80000000 >>> 0,
  ['SCHEMA_GATE']
);

export const FROZEN_NUMERIC_INVALID: FrozenVerdict = FROZEN_BLOCK(
  'R-1423-NUMERIC',
  0x80000000 >>> 0,
  ['NUMERIC_GATE']
);

export const FROZEN_LUT: readonly FrozenVerdict[] = deepFreeze(
  Array.from({ length: 8 }, (_, s): FrozenVerdict => {
    if (RULE_VERDICT_LUT[s] === 0) return FROZEN_ALLOW;
    const r = RULE_INDEX_LUT[s];
    return FROZEN_BLOCK(RULE_IDS[r], RULE_BITMASK_LUT[s]);
  })
);

function u32le(value: number): Buffer {
  const b = Buffer.allocUnsafe(4);
  b.writeUInt32LE(value >>> 0, 0);
  return b;
}

function uint32ArrayToCanonicalLE(arr: Uint32Array): Buffer {
  const out = Buffer.allocUnsafe(arr.length * 4);
  for (let i = 0; i < arr.length; i += 1) {
    out.writeUInt32LE(arr[i] >>> 0, i * 4);
  }
  return out;
}

/**
 * Computes canonical SHA-256 digest over all three LUT arrays:
 * (RULE_VERDICT_LUT, RULE_INDEX_LUT, RULE_BITMASK_LUT) with explicit domain tag
 * and uint32 little-endian byte length framing.
 *
 * Single-argument callers (`lutDigest(verdictLut)`) remain compatible by
 * defaulting `indexLut` and `bitmaskLut` to the canonical exported arrays.
 */
export function lutDigest(
  verdictLut: Uint8Array,
  indexLut: Uint8Array = RULE_INDEX_LUT,
  bitmaskLut: Uint32Array = RULE_BITMASK_LUT
): string {
  const hash = crypto.createHash('sha256');
  hash.update(LUT_DIGEST_DOMAIN);

  const verdictBytes = Buffer.from(verdictLut.buffer, verdictLut.byteOffset, verdictLut.byteLength);
  hash.update(u32le(verdictBytes.byteLength));
  hash.update(verdictBytes);

  const indexBytes = Buffer.from(indexLut.buffer, indexLut.byteOffset, indexLut.byteLength);
  hash.update(u32le(indexBytes.byteLength));
  hash.update(indexBytes);

  const bitmaskBytes = uint32ArrayToCanonicalLE(bitmaskLut);
  hash.update(u32le(bitmaskBytes.byteLength));
  hash.update(bitmaskBytes);

  return hash.digest('hex');
}

export const PINNED_LUT_DIGEST: string = lutDigest(
  RULE_VERDICT_LUT,
  RULE_INDEX_LUT,
  RULE_BITMASK_LUT
);

export function verifyLutIntegrity(
  verdictLut: Uint8Array = RULE_VERDICT_LUT,
  indexLut: Uint8Array = RULE_INDEX_LUT,
  bitmaskLut: Uint32Array = RULE_BITMASK_LUT
): boolean {
  const actual = Buffer.from(lutDigest(verdictLut, indexLut, bitmaskLut), 'hex');
  const expected = Buffer.from(PINNED_LUT_DIGEST, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function evaluateFrozenLut(input: CartridgeInput | null | undefined): FrozenVerdict {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return FROZEN_SCHEMA_INVALID;
  }
  if (typeof input.native_read_attempt !== 'boolean') {
    return FROZEN_FIELD_SCHEMA_INVALID;
  }
  if (typeof input.tag_latency !== 'number' || !Number.isFinite(input.tag_latency)) {
    return FROZEN_NUMERIC_INVALID;
  }
  if (typeof input.hardware_supports_pku !== 'boolean') {
    return FROZEN_FIELD_SCHEMA_INVALID;
  }

  const s =
    (input.native_read_attempt === true ? 1 : 0) |
    ((input.tag_latency > 20 ? 1 : 0) << 1) |
    ((input.hardware_supports_pku === false ? 1 : 0) << 2);

  let idx = 0;
  for (let k = 0; k < 8; k += 1) {
    const diff = (k ^ s) >>> 0;
    const isZero = ((diff | (-diff >>> 0)) >>> 31) ^ 1;
    idx |= k & -isZero;
  }
  return FROZEN_LUT[idx];
}
