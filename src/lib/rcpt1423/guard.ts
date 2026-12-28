// Auto-generated from cartridge.ir.json (RCPT-1423)
// Schema: veklom.cartridge.ir.v1 | Digest: sha256:334095fecaad1cf3 | Parity: parity:sha256:8b3877a536c373b2
// Constant-Time Bitwise LUT Guard (RCPT-1310) | LUT Digest: sha256:7a58e1112db104c7 | Zero JSON serialization on hot path

export const HUMAN_MACHINE_PARITY_HASH = 'parity:sha256:8b3877a536c373b2';
export type Decision = 'ALLOW' | 'BLOCK' | 'ESCALATE';

export interface CartridgeInput {
  native_read_attempt: boolean;
  tag_latency: number;
  hardware_supports_pku: boolean;
}

export interface GuardVerdict {
  decision: Decision;
  allowed: boolean;
  rule_id: string;
  plain_english_reason: string;
  violationBitmask: number;
  triggeredRuleIds: string[];
}

// 8-byte-aligned L1-resident Constant-Time Bitwise LUT (48 bytes)
export const RULE_VERDICT_LUT = new Uint8Array([0, 1, 1, 1, 1, 1, 1, 1]);
export const RULE_INDEX_LUT = new Uint8Array([255, 0, 1, 0, 2, 0, 1, 0]);
export const RULE_BITMASK_LUT = new Uint32Array([
  0x00000000, 0x00000001, 0x00000002, 0x00000003,
  0x00000004, 0x00000005, 0x00000006, 0x00000007,
]);

const RULE_META = [
  { rule_id: 'R-1423-G1', decision: 'BLOCK' as Decision, plain_english_reason: 'Block the action whenever native read attempt is flagged (Native Memory Dump Attempt).' },
  { rule_id: 'R-1423-G2', decision: 'BLOCK' as Decision, plain_english_reason: 'Block the action whenever tag latency exceeds 20 us.' },
  { rule_id: 'R-1423-G3', decision: 'BLOCK' as Decision, plain_english_reason: 'Block the action unless hardware supports pku is verified true (Hardware Availability Check).' },
] as const;

export function evaluateGuardSpine(
  input: CartridgeInput | null | undefined,
  _seenKeys: ReadonlySet<string> = new Set(),
  eStopHalted = false,
): GuardVerdict {
  if (eStopHalted) {
    return {
      decision: 'BLOCK',
      allowed: false,
      rule_id: 'E_STOP_HALTED',
      plain_english_reason: 'Human E-Stop (HTTP 423) is active: cartridge halted.',
      violationBitmask: 0x40000000 >>> 0,
      triggeredRuleIds: ['E_STOP_HALTED'],
    };
  }
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      decision: 'BLOCK',
      allowed: false,
      rule_id: 'R-SCHEMA-INVALID',
      plain_english_reason: 'Blocked: malformed or null payload.',
      violationBitmask: 0x80000000 >>> 0,
      triggeredRuleIds: ['SCHEMA_GATE'],
    };
  }

  if (typeof input.native_read_attempt !== 'boolean') {
    return { decision: 'BLOCK', allowed: false, rule_id: 'R-1423-SCHEMA', plain_english_reason: 'Blocked: native_read_attempt must be a boolean.', violationBitmask: 0x80000000 >>> 0, triggeredRuleIds: ['SCHEMA_GATE'] };
  }
  if (typeof input.tag_latency !== 'number' || !Number.isFinite(input.tag_latency)) {
    return { decision: 'BLOCK', allowed: false, rule_id: 'R-1423-NUMERIC', plain_english_reason: 'Blocked: tag_latency must be a normal finite number.', violationBitmask: 0x80000000 >>> 0, triggeredRuleIds: ['NUMERIC_GATE'] };
  }
  if (typeof input.hardware_supports_pku !== 'boolean') {
    return { decision: 'BLOCK', allowed: false, rule_id: 'R-1423-SCHEMA', plain_english_reason: 'Blocked: hardware_supports_pku must be a boolean.', violationBitmask: 0x80000000 >>> 0, triggeredRuleIds: ['SCHEMA_GATE'] };
  }

  let stateIdx = 0;
  stateIdx |= (input.native_read_attempt === true ? 1 : 0) << 0; // R-1423-G1
  stateIdx |= (input.tag_latency > 20 ? 1 : 0) << 1; // R-1423-G2
  stateIdx |= (input.hardware_supports_pku === false ? 1 : 0) << 2; // R-1423-G3

  // Constant-time branchless bitwise scan over RULE_VERDICT_LUT
  let decisionCode = 0;
  let winningRuleIdx = 0;
  let violationBitmask = 0;
  for (let i = 0; i < RULE_VERDICT_LUT.length; i += 1) {
    const diff = (i ^ stateIdx) >>> 0;
    const isZero = ((diff | (-diff >>> 0)) >>> 31) ^ 1;
    const eqMask = -isZero;
    decisionCode |= RULE_VERDICT_LUT[i] & eqMask;
    winningRuleIdx |= RULE_INDEX_LUT[i] & eqMask;
    violationBitmask = (violationBitmask | (RULE_BITMASK_LUT[i] & eqMask)) >>> 0;
  }

  if (decisionCode !== 0 && winningRuleIdx < RULE_META.length) {
    const meta = RULE_META[winningRuleIdx];
    return {
      decision: meta.decision,
      allowed: false,
      rule_id: meta.rule_id,
      plain_english_reason: meta.plain_english_reason,
      violationBitmask,
      triggeredRuleIds: [meta.rule_id],
    };
  }

  return {
    decision: 'ALLOW',
    allowed: true,
    rule_id: 'ALLOW_VERIFIED',
    plain_english_reason: 'All safety rules passed.',
    violationBitmask: 0,
    triggeredRuleIds: [],
  };
}
