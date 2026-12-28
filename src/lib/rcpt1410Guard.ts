// Auto-generated & integrated from cartridge.ir.json (RCPT-1410)
// Schema: veklom.cartridge.ir.v1 | Digest: sha256:36665f28b571c2f6 | Parity: parity:sha256:0b6bd284f1191550
// Constant-Time Bitwise LUT Guard (RCPT-1310) | LUT Digest: sha256:ecab99fff1c4c65f | Zero JSON serialization on hot path

export const RCPT_1410_META = {
  cartridgeId: 'rcpt-1410-atomic-double-buffered-sharedarr',
  sourceReceiptId: 'RCPT-1410',
  epoch: 1410,
  rfc8785Digest: 'sha256:36665f28b571c2f6',
  parityHash: 'parity:sha256:0b6bd284f1191550',
  lutDigest: 'sha256:ecab99fff1c4c65f',
  vcsScore: 0.719,
  status: 'FALSIFIED_KEEP' as const,
} as const;

export const HUMAN_MACHINE_PARITY_HASH = 'parity:sha256:0b6bd284f1191550';
export type Decision = 'ALLOW' | 'BLOCK' | 'ESCALATE';

export interface CartridgeInput {
  updates_per_sec: number;
  active_contexts: number;
  lock_contention: number;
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
  {
    rule_id: 'R-1410-G1',
    decision: 'BLOCK' as Decision,
    plain_english_reason: 'Block the action whenever updates per sec exceeds 100000.',
  },
  {
    rule_id: 'R-1410-G2',
    decision: 'BLOCK' as Decision,
    plain_english_reason: 'Block the action whenever active contexts exceeds 16.',
  },
  {
    rule_id: 'R-1410-G3',
    decision: 'BLOCK' as Decision,
    plain_english_reason: 'Block the action whenever lock contention exceeds 1000 us.',
  },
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

  if (typeof input.updates_per_sec !== 'number' || !Number.isFinite(input.updates_per_sec)) {
    return {
      decision: 'BLOCK',
      allowed: false,
      rule_id: 'R-1410-NUMERIC',
      plain_english_reason: 'Blocked: updates_per_sec must be a normal finite number.',
      violationBitmask: 0x80000000 >>> 0,
      triggeredRuleIds: ['NUMERIC_GATE'],
    };
  }
  if (typeof input.active_contexts !== 'number' || !Number.isFinite(input.active_contexts)) {
    return {
      decision: 'BLOCK',
      allowed: false,
      rule_id: 'R-1410-NUMERIC',
      plain_english_reason: 'Blocked: active_contexts must be a normal finite number.',
      violationBitmask: 0x80000000 >>> 0,
      triggeredRuleIds: ['NUMERIC_GATE'],
    };
  }
  if (typeof input.lock_contention !== 'number' || !Number.isFinite(input.lock_contention)) {
    return {
      decision: 'BLOCK',
      allowed: false,
      rule_id: 'R-1410-NUMERIC',
      plain_english_reason: 'Blocked: lock_contention must be a normal finite number.',
      violationBitmask: 0x80000000 >>> 0,
      triggeredRuleIds: ['NUMERIC_GATE'],
    };
  }

  let stateIdx = 0;
  stateIdx |= (input.updates_per_sec > 100000 ? 1 : 0) << 0; // R-1410-G1
  stateIdx |= (input.active_contexts > 16 ? 1 : 0) << 1; // R-1410-G2
  stateIdx |= (input.lock_contention > 1000 ? 1 : 0) << 2; // R-1410-G3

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

/**
 * SPSC Double-Buffered Telemetry Ring (RCPT-1410).
 * Uses SharedArrayBuffer + Atomics when cross-origin isolated,
 * falling back cleanly to a plain ArrayBuffer in non-isolated environments.
 */
export interface DoubleBufferTelemetryFrame {
  epoch: number;
  updatesPerSec: number;
  activeContexts: number;
  lockContentionUs: number;
  tearingDetected: boolean;
  sharedMemoryActive: boolean;
}

export class DoubleBufferedTelemetryBus {
  private readonly shared: boolean;
  private readonly ctrlBuffer: SharedArrayBuffer | ArrayBuffer;
  private readonly ctrl: Int32Array;
  private readonly dataBuffer: SharedArrayBuffer | ArrayBuffer;
  private readonly slots: Float32Array;

  // Control layout: [0] = activeReadSlot (0 or 1), [1] = sequenceEpoch
  // Data layout: 2 slots * 4 floats = [updatesPerSec, activeContexts, lockContentionUs, reserved]
  constructor() {
    this.shared = typeof SharedArrayBuffer !== 'undefined';
    this.ctrlBuffer = this.shared ? new SharedArrayBuffer(16) : new ArrayBuffer(16);
    this.ctrl = new Int32Array(this.ctrlBuffer);
    this.dataBuffer = this.shared ? new SharedArrayBuffer(32) : new ArrayBuffer(32);
    this.slots = new Float32Array(this.dataBuffer);
  }

  get isSharedMemoryActive(): boolean {
    return this.shared;
  }

  writeFrame(updatesPerSec: number, activeContexts: number, lockContentionUs: number): number {
    const currentRead = this.shared ? Atomics.load(this.ctrl, 0) : this.ctrl[0];
    const writeSlot = currentRead ^ 1;
    const base = writeSlot * 4;

    this.slots[base] = updatesPerSec;
    this.slots[base + 1] = activeContexts;
    this.slots[base + 2] = lockContentionUs;

    const nextEpoch = (this.shared ? Atomics.load(this.ctrl, 1) : this.ctrl[1]) + 1;
    this.slots[base + 3] = nextEpoch;

    if (this.shared) {
      Atomics.store(this.ctrl, 1, nextEpoch);
      Atomics.store(this.ctrl, 0, writeSlot);
    } else {
      this.ctrl[1] = nextEpoch;
      this.ctrl[0] = writeSlot;
    }
    return nextEpoch;
  }

  readFrame(): DoubleBufferTelemetryFrame {
    const readSlot = this.shared ? Atomics.load(this.ctrl, 0) : this.ctrl[0];
    const epochBefore = this.shared ? Atomics.load(this.ctrl, 1) : this.ctrl[1];
    const base = readSlot * 4;
    const updatesPerSec = this.slots[base];
    const activeContexts = this.slots[base + 1];
    const lockContentionUs = this.slots[base + 2];
    const slotEpoch = this.slots[base + 3];
    const epochAfter = this.shared ? Atomics.load(this.ctrl, 1) : this.ctrl[1];

    return {
      epoch: epochAfter,
      updatesPerSec,
      activeContexts,
      lockContentionUs,
      tearingDetected: epochBefore !== epochAfter || (epochAfter > 0 && slotEpoch !== epochAfter),
      sharedMemoryActive: this.shared,
    };
  }
}
