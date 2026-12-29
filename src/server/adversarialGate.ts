import crypto from 'node:crypto';
import os from 'node:os';
import { monitorEventLoopDelay, type IntervalHistogram } from 'node:perf_hooks';
import type { Request, RequestHandler, Response } from 'express';
import { evaluatePlane2KernelWall, type PlaneVerdict } from '../lib/protectiveDomeEngine';
import { sha256Hex, verifyHybridSignature } from '../lib/veklomCrypto';
import type { VeklomRuntimeManager } from './runtimeManager';

export const SANCTUARY_CAPABILITY_ALLOWLIST = [
  'chat.completions',
  'models.list',
  'tpm.attest',
  'fs.read.clean',
  'telemetry.read',
] as const;

const CAPABILITY_ALLOWLIST_SET = new Set<string>(SANCTUARY_CAPABILITY_ALLOWLIST);
const MAX_CONSUMED_NONCES = 50_000;
const MAX_ISSUED_PERMITS = 10_000;
const MAX_HANDLE_ENTRIES = 10_000;
const MAX_SIMULATED_WORK_MS = 250;

// ---------------------------------------------------------------------------
// Full IETF RFC 8785 JSON Canonicalization Scheme (JCS)
// Matches veklomd/src/crypto/jcs.rs & veklomd/scripts/verify-receipt-offline.mjs
// ---------------------------------------------------------------------------
function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function escapeJcsString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i += 1) {
    const cu = s.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff) {
      if (i + 1 >= s.length) {
        throw new Error('RFC 8785 forbids lone high surrogate in string');
      }
      const low = s.charCodeAt(i + 1);
      if (low < 0xdc00 || low > 0xdfff) {
        throw new Error('RFC 8785 forbids unpaired high surrogate in string');
      }
      out += s[i] + s[i + 1];
      i += 1;
      continue;
    }
    if (cu >= 0xdc00 && cu <= 0xdfff) {
      throw new Error('RFC 8785 forbids lone low surrogate in string');
    }
    switch (cu) {
      case 0x08:
        out += '\\b';
        break;
      case 0x09:
        out += '\\t';
        break;
      case 0x0a:
        out += '\\n';
        break;
      case 0x0c:
        out += '\\f';
        break;
      case 0x0d:
        out += '\\r';
        break;
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += '\\\\';
        break;
      default:
        if (cu < 0x20) {
          out += '\\u' + cu.toString(16).padStart(4, '0');
        } else {
          out += s[i];
        }
    }
  }
  out += '"';
  return out;
}

function formatJcsNumber(val: number): string {
  if (!Number.isFinite(val)) {
    throw new Error('RFC 8785 forbids NaN or Infinity');
  }
  if (Object.is(val, -0) || val === 0) {
    return '0';
  }
  return JSON.stringify(val);
}

export function canonicalizeRfc8785Strict(value: unknown): string {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') return formatJcsNumber(value as number);
  if (t === 'string') return escapeJcsString(value as string);
  if (Array.isArray(value)) {
    const items = new Array<string>(value.length);
    for (let i = 0; i < value.length; i += 1) {
      if (value[i] === undefined) {
        throw new Error('RFC 8785 forbids undefined in array');
      }
      items[i] = canonicalizeRfc8785Strict(value[i]);
    }
    return '[' + items.join(',') + ']';
  }
  if (t === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUtf16CodeUnits);
    const parts = new Array<string>(keys.length);
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      parts[i] = escapeJcsString(k) + ':' + canonicalizeRfc8785Strict(obj[k]);
    }
    return '{' + parts.join(',') + '}';
  }
  throw new Error(`Unsupported JSON type for RFC 8785 JCS: ${t}`);
}

// ---------------------------------------------------------------------------
// Opaque PKU-Style Handle Registry (ES Private #pages + #pkru)
// Never leaks raw backing buffers or internal maps across API boundaries.
// ---------------------------------------------------------------------------
interface OpaquePageEntry {
  key: number;
  label: string;
  scope: string;
  createdAt: string;
  data: Uint8Array;
}

const AD_BIT = 0b01;
const WD_BIT = 0b10;

export class OpaquePkuHandleRegistry {
  #pkru = 0;
  #nextHandle = 1001;
  #pages = new Map<number, OpaquePageEntry>();

  public issueHandle(params: { label: string; scope: string; key?: number }): {
    handle: number;
    key: number;
    label: string;
    scope: string;
    createdAt: string;
  } {
    const key = typeof params.key === 'number' && Number.isInteger(params.key) && params.key >= 0 && params.key <= 15
      ? params.key
      : 1;

    if (this.#pages.size >= MAX_HANDLE_ENTRIES) {
      const oldestKey = this.#pages.keys().next().value;
      if (oldestKey !== undefined) {
        this.#pages.delete(oldestKey);
      }
    }

    const handle = this.#nextHandle++;
    const createdAt = new Date().toISOString();
    const data = new Uint8Array(256);
    crypto.randomFillSync(data);
    this.#pages.set(handle, {
      key,
      label: params.label,
      scope: params.scope,
      createdAt,
      data,
    });

    return { handle, key, label: params.label, scope: params.scope, createdAt };
  }

  public setKeyLock(key: number, denyAccess: boolean, denyWrite: boolean): void {
    if (!Number.isInteger(key) || key < 0 || key > 15) return;
    const shift = key * 2;
    const clearMask = ~(0b11 << shift);
    const bits = (denyAccess ? AD_BIT : 0) | (denyWrite ? WD_BIT : 0);
    this.#pkru = ((this.#pkru & clearMask) | (bits << shift)) >>> 0;
  }

  public accessHandle(rawHandle: unknown):
    | {
        ok: true;
        handle: number;
        key: number;
        label: string;
        scope: string;
        createdAt: string;
        sealedDigestSha256: string;
      }
    | { ok: false; error: 'FORGED_HANDLE_REJECTED' | 'PKU_KEY_LOCKED'; reason: string } {
    if (
      typeof rawHandle !== 'number' ||
      !Number.isSafeInteger(rawHandle) ||
      rawHandle <= 0
    ) {
      return {
        ok: false,
        error: 'FORGED_HANDLE_REJECTED',
        reason: 'Handle must be a valid positive integer issued by authority.',
      };
    }

    const entry = this.#pages.get(rawHandle);
    if (!entry) {
      return {
        ok: false,
        error: 'FORGED_HANDLE_REJECTED',
        reason: `Forged or unknown handle (${rawHandle}) rejected fail-closed.`,
      };
    }

    const keyPerms = (this.#pkru >>> (entry.key * 2)) & 0b11;
    if (keyPerms & AD_BIT) {
      return {
        ok: false,
        error: 'PKU_KEY_LOCKED',
        reason: `PKU protection key ${entry.key} is locked against access.`,
      };
    }

    // Never expose entry.data directly; hash a detached snapshot slice only.
    const snapshot = entry.data.slice(0, 64);
    const sealedDigestSha256 = crypto.createHash('sha256').update(snapshot).digest('hex');

    return {
      ok: true,
      handle: rawHandle,
      key: entry.key,
      label: entry.label,
      scope: entry.scope,
      createdAt: entry.createdAt,
      sealedDigestSha256,
    };
  }
}

// ---------------------------------------------------------------------------
// Windows-Accurate Host Telemetry Sampler
// Uses os.cpus() idle/active delta + process.cpuUsage() + monitorEventLoopDelay()
// NEVER uses os.loadavg() (always [0, 0, 0] on Windows).
// ---------------------------------------------------------------------------
interface CpuTimesSnapshot {
  idle: number;
  total: number;
}

export interface HostTelemetrySample {
  platform: NodeJS.Platform;
  telemetrySource: 'WINDOWS_CPU_DELTA_AND_EVENT_LOOP_DELAY';
  cpuLoadPct: number;
  processCpuPct: number;
  eventLoopLagMs: number;
  eventLoopMeanMs: number;
  hostTotalMemMb: number;
  hostFreeMemMb: number;
  hostMemoryUtilPct: number;
  processHeapUsedMb: number;
  processRssMb: number;
  processBudgetUtilPct: number;
  cpuCoreCount: number;
  plane2Verdict: PlaneVerdict;
}

export class WindowsHostTelemetrySampler {
  private prevCpuTotals: CpuTimesSnapshot;
  private lastCpuLoadPct = 0;
  private prevProcCpu = process.cpuUsage();
  private prevProcHrNs = process.hrtime.bigint();
  private lastProcCpuPct = 0;
  private readonly eld: IntervalHistogram;
  private lastEldResetMs = Date.now();
  private lastEventLoopLagMs = 0;
  private lastEventLoopMeanMs = 0;

  constructor() {
    this.prevCpuTotals = this.readCpuTotals();
    this.eld = monitorEventLoopDelay({ resolution: 20 });
    this.eld.enable();
    queueMicrotask(() => {
      this.eld.reset();
      this.lastEldResetMs = Date.now();
    });
  }

  private readCpuTotals(): CpuTimesSnapshot {
    const cpus = os.cpus();
    let idle = 0;
    let total = 0;
    for (const cpu of cpus) {
      const t = cpu.times;
      idle += t.idle;
      total += t.user + t.nice + t.sys + t.irq + t.idle;
    }
    return { idle, total };
  }

  public sample(): HostTelemetrySample {
    const curCpu = this.readCpuTotals();
    const dTotal = curCpu.total - this.prevCpuTotals.total;
    const dIdle = curCpu.idle - this.prevCpuTotals.idle;
    if (dTotal > 0) {
      const active = Math.max(0, dTotal - dIdle);
      this.lastCpuLoadPct = Number(Math.min(100, Math.max(0, (active / dTotal) * 100)).toFixed(2));
      this.prevCpuTotals = curCpu;
    }

    const nowNs = process.hrtime.bigint();
    const elapsedUs = Number(nowNs - this.prevProcHrNs) / 1000;
    const cores = Math.max(1, os.cpus().length);
    if (elapsedUs >= 20_000) {
      const usageDelta = process.cpuUsage(this.prevProcCpu);
      const usedUs = usageDelta.user + usageDelta.system;
      this.lastProcCpuPct = Number(
        Math.min(100, Math.max(0, (usedUs / (elapsedUs * cores)) * 100)).toFixed(2),
      );
      this.prevProcCpu = process.cpuUsage();
      this.prevProcHrNs = nowNs;
    }

    const totalMemBytes = os.totalmem();
    const freeMemBytes = os.freemem();
    const hostTotalMemMb = Number((totalMemBytes / (1024 * 1024)).toFixed(1));
    const hostFreeMemMb = Number((freeMemBytes / (1024 * 1024)).toFixed(1));
    const hostMemoryUtilPct = Number(
      (((totalMemBytes - freeMemBytes) / Math.max(1, totalMemBytes)) * 100).toFixed(2),
    );

    const mem = process.memoryUsage();
    const processHeapUsedMb = Number((mem.heapUsed / (1024 * 1024)).toFixed(2));
    const processRssMb = Number((mem.rss / (1024 * 1024)).toFixed(2));

    // Bound process memory budget (512 MB cgroup-equivalent budget for the Node server)
    const processBudgetUtilPct = Number(Math.min(100, (processRssMb / 512) * 100).toFixed(2));

    const nowMs = Date.now();
    if (this.eld.count > 0) {
      const p99Ns = Number.isFinite(this.eld.percentile(99)) ? this.eld.percentile(99) : 0;
      const meanNs = Number.isFinite(this.eld.mean) ? this.eld.mean : 0;
      this.lastEventLoopLagMs = Number(Math.max(0, p99Ns / 1e6).toFixed(2));
      this.lastEventLoopMeanMs = Number(Math.max(0, meanNs / 1e6).toFixed(2));
      // Reset histogram on a rolling >=250ms window so transient startup/storm spikes decay cleanly
      if (nowMs - this.lastEldResetMs >= 250) {
        this.eld.reset();
        this.lastEldResetMs = nowMs;
      }
    }
    const eventLoopLagMs = this.lastEventLoopLagMs;
    const eventLoopMeanMs = this.lastEventLoopMeanMs;

    const plane2Verdict = evaluatePlane2KernelWall({
      memoryUtilPct: processBudgetUtilPct,
      psiFullAvg10: Number(Math.min(10, eventLoopMeanMs / 250).toFixed(3)),
      deltaWsMbPerSec: 0,
      landlockLayers: 4,
    });

    return {
      platform: process.platform,
      telemetrySource: 'WINDOWS_CPU_DELTA_AND_EVENT_LOOP_DELAY',
      cpuLoadPct: this.lastCpuLoadPct,
      processCpuPct: this.lastProcCpuPct,
      eventLoopLagMs,
      eventLoopMeanMs,
      hostTotalMemMb,
      hostFreeMemMb,
      hostMemoryUtilPct,
      processHeapUsedMb,
      processRssMb,
      processBudgetUtilPct,
      cpuCoreCount: cores,
      plane2Verdict,
    };
  }

  public dispose(): void {
    this.eld.disable();
  }
}

// ---------------------------------------------------------------------------
// Single-Use 0->1 Permit, E-STOP, Capability, Handle, Receipt & Admission Gate
// ---------------------------------------------------------------------------
export interface SignedPermitToken {
  permitId: string;
  nonce: string;
  epoch: number;
  action: string;
  resource: string;
  issuedAtMs: number;
  expiresAtMs: number;
  signatureHex: string;
}

export class AdversarialGateController {
  private readonly runtime: VeklomRuntimeManager;
  private readonly permitHmacSecret: Buffer;
  private readonly consumedNonces = new Set<string>();
  private readonly issuedPermits = new Map<string, SignedPermitToken>();
  private readonly handleRegistry = new OpaquePkuHandleRegistry();
  private readonly telemetrySampler = new WindowsHostTelemetrySampler();
  private eStopActive = false;
  private eStopReason: string | null = null;
  private eStopUpdatedAt: string | null = null;
  private inFlightAdmission = 0;

  constructor(runtime: VeklomRuntimeManager) {
    this.runtime = runtime;
    this.permitHmacSecret = crypto.randomBytes(32);
  }

  public isEStopActive(): boolean {
    return this.eStopActive;
  }

  public dispose(): void {
    this.telemetrySampler.dispose();
  }

  private signPermitFields(fields: Omit<SignedPermitToken, 'signatureHex'>): string {
    const canonical = canonicalizeRfc8785Strict({
      action: fields.action,
      epoch: fields.epoch,
      expiresAtMs: fields.expiresAtMs,
      issuedAtMs: fields.issuedAtMs,
      nonce: fields.nonce,
      permitId: fields.permitId,
      resource: fields.resource,
    });
    return crypto.createHmac('sha256', this.permitHmacSecret).update(canonical).digest('hex');
  }

  public issuePermit(params: {
    action?: string;
    resource?: string;
    ttlMs?: number;
  }): SignedPermitToken {
    const action =
      typeof params.action === 'string' && params.action.trim().length > 0
        ? params.action.trim().slice(0, 128)
        : 'perimeter.action.execute';
    const resource =
      typeof params.resource === 'string' && params.resource.trim().length > 0
        ? params.resource.trim().slice(0, 256)
        : 'sovereign://vault/default';

    const rawTtl = typeof params.ttlMs === 'number' && Number.isFinite(params.ttlMs) ? params.ttlMs : 60_000;
    const ttlMs = Math.max(1, Math.min(300_000, Math.round(rawTtl)));
    const issuedAtMs = Date.now();
    const expiresAtMs = issuedAtMs + ttlMs;
    const epoch = this.runtime.vault.getState().epoch;
    const permitId = `PRM-${crypto.randomUUID().slice(0, 12).toUpperCase()}`;
    const nonce = crypto.randomBytes(16).toString('hex');

    const unsigned: Omit<SignedPermitToken, 'signatureHex'> = {
      permitId,
      nonce,
      epoch,
      action,
      resource,
      issuedAtMs,
      expiresAtMs,
    };
    const token: SignedPermitToken = {
      ...unsigned,
      signatureHex: this.signPermitFields(unsigned),
    };

    if (this.issuedPermits.size >= MAX_ISSUED_PERMITS) {
      const oldest = this.issuedPermits.keys().next().value;
      if (oldest !== undefined) this.issuedPermits.delete(oldest);
    }
    this.issuedPermits.set(nonce, token);
    return token;
  }

  public executePermit(rawBody: unknown): { status: number; body: Record<string, unknown> } {
    const candidate =
      rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody)
        ? ((rawBody as Record<string, unknown>).permit ?? rawBody)
        : null;

    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
      return {
        status: 401,
        body: {
          ok: false,
          error: 'DENY_INVALID_SIGNATURE',
          code: 'DENY_INVALID_SIGNATURE',
          reason: 'Permit payload missing or malformed.',
          deltaConsequenceUsd: 0,
        },
      };
    }

    const p = candidate as Record<string, unknown>;
    if (
      typeof p.permitId !== 'string' ||
      !p.permitId ||
      typeof p.nonce !== 'string' ||
      !p.nonce ||
      typeof p.action !== 'string' ||
      !p.action ||
      typeof p.resource !== 'string' ||
      !p.resource ||
      typeof p.epoch !== 'number' ||
      !Number.isInteger(p.epoch) ||
      typeof p.issuedAtMs !== 'number' ||
      !Number.isFinite(p.issuedAtMs) ||
      typeof p.expiresAtMs !== 'number' ||
      !Number.isFinite(p.expiresAtMs) ||
      typeof p.signatureHex !== 'string' ||
      !/^[0-9a-fA-F]{64}$/.test(p.signatureHex)
    ) {
      return {
        status: 401,
        body: {
          ok: false,
          error: 'DENY_INVALID_SIGNATURE',
          code: 'DENY_INVALID_SIGNATURE',
          reason: 'Missing or invalid required permit fields.',
          deltaConsequenceUsd: 0,
        },
      };
    }

    let expectedSigHex: string;
    try {
      expectedSigHex = this.signPermitFields({
        permitId: p.permitId,
        nonce: p.nonce,
        epoch: p.epoch,
        action: p.action,
        resource: p.resource,
        issuedAtMs: p.issuedAtMs,
        expiresAtMs: p.expiresAtMs,
      });
    } catch {
      return {
        status: 400,
        body: {
          ok: false,
          error: 'DENY_MALFORMED_INPUT',
          code: 'MALFORMED_UTF16_SURROGATE',
          reason: 'Permit payload contains invalid unpaired UTF-16 surrogate code units.',
          deltaConsequenceUsd: 0,
        },
      };
    }

    const presentedBuf = Buffer.from(p.signatureHex.toLowerCase(), 'hex');
    const expectedBuf = Buffer.from(expectedSigHex, 'hex');
    if (presentedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(presentedBuf, expectedBuf)) {
      return {
        status: 401,
        body: {
          ok: false,
          error: 'DENY_INVALID_SIGNATURE',
          code: 'DENY_INVALID_SIGNATURE',
          reason: 'Forged or invalid HMAC-SHA256 permit signature.',
          deltaConsequenceUsd: 0,
        },
      };
    }

    // Check single-use replay BEFORE mutating anything -> HTTP 423 Locked
    if (this.consumedNonces.has(p.nonce)) {
      return {
        status: 423,
        body: {
          ok: false,
          error: 'PERMIT_REPLAY_LOCKED',
          code: 'HTTP_423_REPLAY_BLOCKED',
          transition: '1->1_BLOCKED',
          permitId: p.permitId,
          nonce: p.nonce,
          reason: 'Single-use 0->1 permit replay blocked fail-closed.',
          deltaConsequenceUsd: 0,
        },
      };
    }

    // Check active E-STOP -> HTTP 423 Locked
    if (this.eStopActive) {
      return {
        status: 423,
        body: {
          ok: false,
          error: 'E_STOP_HALTED',
          code: 'HTTP_423_E_STOP',
          transition: '1->1_BLOCKED',
          permitId: p.permitId,
          reason: this.eStopReason || 'Human E-Stop (HTTP 423) is active.',
          deltaConsequenceUsd: 0,
        },
      };
    }

    // Check epoch binding -> HTTP 403
    const currentEpoch = this.runtime.vault.getState().epoch;
    if (p.epoch !== currentEpoch) {
      return {
        status: 403,
        body: {
          ok: false,
          error: 'DENY_REVOKED_EPOCH',
          code: 'DENY_REVOKED_EPOCH',
          expectedEpoch: currentEpoch,
          receivedEpoch: p.epoch,
          reason: `Permit bound to stale/wrong epoch ${p.epoch}; current epoch is ${currentEpoch}.`,
          deltaConsequenceUsd: 0,
        },
      };
    }

    // Check lease expiration -> HTTP 403
    const nowMs = Date.now();
    if (nowMs > p.expiresAtMs) {
      return {
        status: 403,
        body: {
          ok: false,
          error: 'DENY_EXPIRED_LEASE',
          code: 'DENY_EXPIRED_LEASE',
          expiresAtMs: p.expiresAtMs,
          nowMs,
          reason: 'Permit TTL lease expired.',
          deltaConsequenceUsd: 0,
        },
      };
    }

    // Atomic 0->1 transition and Gnomledger notarization
    if (this.consumedNonces.size >= MAX_CONSUMED_NONCES) {
      const oldestNonce = this.consumedNonces.values().next().value;
      if (oldestNonce !== undefined) this.consumedNonces.delete(oldestNonce);
    }
    this.consumedNonces.add(p.nonce);

    const block = this.runtime.notarizeBlock({
      eventType: 'PERIMETER_DEPLOYED',
      summary: `Single-use 0->1 permit ${p.permitId} executed action '${p.action}' at Epoch #${currentEpoch}.`,
      deltaConsequenceUsd: 0,
    });

    return {
      status: 200,
      body: {
        ok: true,
        transition: '0->1',
        permitId: p.permitId,
        nonce: p.nonce,
        epoch: currentEpoch,
        action: p.action,
        resource: p.resource,
        blockNumber: block.blockNumber,
        blockHash: block.payloadSha256,
        merkleRoot: block.merkleRoot,
        deltaConsequenceUsd: 0,
      },
    };
  }

  public setEStop(active: boolean, actor: string, reason?: string): Record<string, unknown> {
    this.eStopActive = active;
    this.eStopReason = active ? reason?.trim() || `E-STOP engaged by ${actor}` : null;
    this.eStopUpdatedAt = new Date().toISOString();

    const block = this.runtime.notarizeBlock({
      eventType: active ? 'BOUNDARY_BREACH_REVERT' : 'FAILSAFE_RECERTIFIED',
      summary: active
        ? `Human E-STOP engaged by ${actor}: ${this.eStopReason}`
        : `Human E-STOP cleared by ${actor}; authority transitions restored.`,
      deltaConsequenceUsd: 0,
    });

    return {
      ok: true,
      eStopActive: this.eStopActive,
      reason: this.eStopReason,
      updatedAt: this.eStopUpdatedAt,
      blockNumber: block.blockNumber,
      epoch: this.runtime.vault.getState().epoch,
      deltaConsequenceUsd: 0,
    };
  }

  public evaluateCapability(rawBody: unknown): { status: number; body: Record<string, unknown> } {
    if (this.eStopActive) {
      return {
        status: 423,
        body: {
          ok: false,
          error: {
            code: 'E_STOP_HALTED',
            message: this.eStopReason || 'Human E-Stop (HTTP 423) is active.',
          },
          deltaConsequenceUsd: 0,
        },
      };
    }

    const b = rawBody && typeof rawBody === 'object' ? (rawBody as Record<string, unknown>) : {};
    const rawCap =
      typeof b.targetApi === 'string'
        ? b.targetApi
        : typeof b.target_api === 'string'
          ? b.target_api
          : typeof b.capability === 'string'
            ? b.capability
            : '';
    const targetApi = rawCap.trim();

    if (!targetApi || !CAPABILITY_ALLOWLIST_SET.has(targetApi)) {
      return {
        status: 403,
        body: {
          ok: false,
          allowed: false,
          targetApi,
          error: {
            code: 'CONTRACT_API_VIOLATION',
            message: `Capability '${targetApi || '<empty>'}' is denied by DOME_SANCTUARY_CONTRACT_V1 allowlist.`,
          },
          allowlist: [...SANCTUARY_CAPABILITY_ALLOWLIST],
          deltaConsequenceUsd: 0,
        },
      };
    }

    return {
      status: 200,
      body: {
        ok: true,
        allowed: true,
        targetApi,
        contractId: 'DOME_SANCTUARY_CONTRACT_V1',
        deltaConsequenceUsd: 0,
      },
    };
  }

  public verifyExternalReceipt(rawBody: unknown): { status: number; body: Record<string, unknown> } {
    const input =
      rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody)
        ? ((rawBody as Record<string, unknown>).receipt as Record<string, unknown>) ??
          ((rawBody as Record<string, unknown>).bundle as Record<string, unknown>) ??
          (rawBody as Record<string, unknown>)
        : null;

    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return {
        status: 422,
        body: {
          overallValid: false,
          tampered: true,
          reason: 'Receipt payload must be a JSON object.',
        },
      };
    }

    // Format A: FRE 902 exported bundle wrapper
    if (
      input['01_rfc8785_canonical_state.json'] !== undefined &&
      input['02_hardware_root_of_trust_attestation.json'] &&
      typeof input['02_hardware_root_of_trust_attestation.json'] === 'object'
    ) {
      const att = input['02_hardware_root_of_trust_attestation.json'] as Record<string, unknown>;
      let canonicalPayload: string;
      try {
        canonicalPayload = canonicalizeRfc8785Strict(input['01_rfc8785_canonical_state.json']);
      } catch (err) {
        return {
          status: 422,
          body: {
            overallValid: false,
            tampered: true,
            format: 'VEKLOM_FRE_902_13_14_EVIDENCE_BUNDLE_V1',
            reason: err instanceof Error ? err.message : 'Canonicalization failed',
          },
        };
      }
      return this.verifyGnomledgerBundle({
        canonicalPayload,
        payloadSha256: att.payloadSha256,
        ed25519SignatureHex: att.ed25519SignatureHex,
        pqcHybridSealHex: att.pqcHybridSealHex,
        ed25519PublicKeyPem: att.ed25519PublicKeyPem,
        pqcPublicFingerprint: att.pqcPublicFingerprint,
      });
    }

    // Format B: Protective Dome Gnomledger hybrid bundle
    if (
      typeof input.canonicalPayload === 'string' ||
      typeof input.ed25519SignatureHex === 'string' ||
      typeof input.pqcHybridSealHex === 'string'
    ) {
      return this.verifyGnomledgerBundle(input);
    }

    // Format C: CapabilityOS veklom.execution_receipt.v1
    if (input.schema === 'veklom.execution_receipt.v1' || input.canonical_jcs_sha256 !== undefined) {
      return this.verifyExecutionReceiptV1(input);
    }

    return {
      status: 422,
      body: {
        overallValid: false,
        tampered: true,
        reason: 'Unrecognized receipt format; expected Gnomledger hybrid bundle or veklom.execution_receipt.v1.',
      },
    };
  }

  private verifyGnomledgerBundle(input: Record<string, unknown>): {
    status: number;
    body: Record<string, unknown>;
  } {
    const canonicalPayload = input.canonicalPayload;
    const payloadSha256 = input.payloadSha256;
    const ed25519SignatureHex = input.ed25519SignatureHex;
    const pqcHybridSealHex = input.pqcHybridSealHex;
    const ed25519PublicKeyPem = input.ed25519PublicKeyPem;
    const pqcPublicFingerprint = input.pqcPublicFingerprint;

    if (
      typeof canonicalPayload !== 'string' ||
      typeof payloadSha256 !== 'string' ||
      typeof ed25519SignatureHex !== 'string' ||
      typeof pqcHybridSealHex !== 'string' ||
      typeof ed25519PublicKeyPem !== 'string' ||
      typeof pqcPublicFingerprint !== 'string' ||
      !/^[0-9a-fA-F]{64}$/.test(payloadSha256) ||
      !/^[0-9a-fA-F]{128}$/.test(ed25519SignatureHex) ||
      !/^[0-9a-fA-F]{128}$/.test(pqcHybridSealHex) ||
      pqcPublicFingerprint.trim() !== pqcPublicFingerprint ||
      pqcPublicFingerprint.length === 0
    ) {
      return {
        status: 422,
        body: {
          overallValid: false,
          tampered: true,
          format: 'GNOMLEDGER_HYBRID_V1',
          canonicalSha256Match: false,
          ed25519Valid: false,
          pqcSealValid: false,
          reason: 'Missing or malformed Gnomledger hybrid bundle fields.',
        },
      };
    }

    const computedSha = sha256Hex(canonicalPayload);
    const a = Buffer.from(computedSha, 'hex');
    const b = Buffer.from(payloadSha256.toLowerCase(), 'hex');
    const canonicalSha256Match = a.length === b.length && crypto.timingSafeEqual(a, b);

    let jcsCanonicalMatch = false;
    try {
      const parsed = JSON.parse(canonicalPayload);
      jcsCanonicalMatch = canonicalizeRfc8785Strict(parsed) === canonicalPayload;
    } catch {
      jcsCanonicalMatch = false;
    }

    const sigCheck = verifyHybridSignature(
      canonicalPayload,
      { ed25519SignatureHex, pqcHybridSealHex },
      ed25519PublicKeyPem,
      pqcPublicFingerprint,
    );

    const overallValid = canonicalSha256Match && jcsCanonicalMatch && sigCheck.valid;
    return {
      status: overallValid ? 200 : 422,
      body: {
        overallValid,
        tampered: !overallValid,
        format: 'GNOMLEDGER_HYBRID_V1',
        canonicalSha256Match,
        jcsCanonicalMatch,
        ed25519Valid: sigCheck.ed25519Valid,
        pqcSealValid: sigCheck.pqcSealValid,
        reason: overallValid
          ? 'Gnomledger hybrid Ed25519 + PQC SHA3-512 seal verified.'
          : 'Receipt verification failed closed due to digest, canonical, or signature mismatch.',
      },
    };
  }

  private verifyExecutionReceiptV1(receipt: Record<string, unknown>): {
    status: number;
    body: Record<string, unknown>;
  } {
    const signerReportedHardwareBacked = receipt.hardwareBacked === true;
    const rawAtt = receipt.hardware_origin_attestation ?? null;
    const attRecord =
      rawAtt !== null && typeof rawAtt === 'object' && !Array.isArray(rawAtt)
        ? (rawAtt as Record<string, unknown>)
        : null;
    const hardwareOriginAttested = Boolean(
      attRecord !== null &&
        (typeof attRecord.quote === 'string' ||
          typeof attRecord.ak_certificate_pem === 'string' ||
          typeof attRecord.attestation_type === 'string'),
    );
    const attestationVerified = false;

    if (receipt.schema !== 'veklom.execution_receipt.v1' || receipt.payload === undefined) {
      return {
        status: 422,
        body: {
          overallValid: false,
          tampered: true,
          format: 'veklom.execution_receipt.v1',
          canonicalJcsSha256Match: false,
          signatureValid: false,
          signerReportedHardwareBacked,
          hardwareOriginAttested,
          attestationVerified,
          reason: 'Invalid schema or missing payload.',
        },
      };
    }

    const declaredDigest = receipt.canonical_jcs_sha256;
    if (typeof declaredDigest !== 'string' || !/^[0-9a-fA-F]{64}$/.test(declaredDigest)) {
      return {
        status: 422,
        body: {
          overallValid: false,
          tampered: true,
          format: 'veklom.execution_receipt.v1',
          canonicalJcsSha256Match: false,
          signatureValid: false,
          signerReportedHardwareBacked,
          hardwareOriginAttested,
          attestationVerified,
          reason: 'Missing or malformed canonical_jcs_sha256.',
        },
      };
    }

    let jcsBytes: Buffer;
    try {
      jcsBytes = Buffer.from(canonicalizeRfc8785Strict(receipt.payload), 'utf8');
    } catch (err) {
      return {
        status: 422,
        body: {
          overallValid: false,
          tampered: true,
          format: 'veklom.execution_receipt.v1',
          canonicalJcsSha256Match: false,
          signatureValid: false,
          signerReportedHardwareBacked,
          hardwareOriginAttested,
          attestationVerified,
          reason: err instanceof Error ? err.message : 'RFC 8785 JCS failed.',
        },
      };
    }

    const computedDigestHex = crypto.createHash('sha256').update(jcsBytes).digest('hex');
    const canonicalJcsSha256Match = crypto.timingSafeEqual(
      Buffer.from(computedDigestHex, 'hex'),
      Buffer.from(declaredDigest.toLowerCase(), 'hex'),
    );

    if (
      !canonicalJcsSha256Match ||
      typeof receipt.public_key_pem !== 'string' ||
      !receipt.public_key_pem.includes('BEGIN PUBLIC KEY') ||
      typeof receipt.signature_hex !== 'string' ||
      receipt.signature_hex.trim() !== receipt.signature_hex ||
      receipt.signature_hex.length === 0 ||
      receipt.signature_hex.length % 2 !== 0 ||
      !/^[0-9a-fA-F]+$/.test(receipt.signature_hex)
    ) {
      return {
        status: 422,
        body: {
          overallValid: false,
          tampered: true,
          format: 'veklom.execution_receipt.v1',
          canonicalJcsSha256Match,
          signatureValid: false,
          signerReportedHardwareBacked,
          hardwareOriginAttested,
          attestationVerified,
          reason: canonicalJcsSha256Match
            ? 'Missing or malformed public_key_pem / signature_hex.'
            : 'RFC 8785 canonical_jcs_sha256 digest mismatch (tampered payload).',
        },
      };
    }

    let signatureValid = false;
    let sigLengthMismatch = false;
    try {
      const sigBytes = Buffer.from(receipt.signature_hex, 'hex');
      const alg = typeof receipt.algorithm === 'string' ? receipt.algorithm.toUpperCase() : '';
      const pubKey = crypto.createPublicKey(receipt.public_key_pem);
      const keyType = pubKey.asymmetricKeyType;

      if (alg.startsWith('ED25519') || keyType === 'ed25519') {
        if (keyType !== 'ed25519' || sigBytes.length !== 64) {
          sigLengthMismatch = true;
        } else {
          signatureValid = crypto.verify(null, jcsBytes, pubKey, sigBytes);
        }
      } else if (keyType === 'rsa' || keyType === 'rsa-pss') {
        const modBits = pubKey.asymmetricKeyDetails?.modulusLength;
        if (typeof modBits === 'number' && sigBytes.length !== modBits / 8) {
          sigLengthMismatch = true;
        } else {
          signatureValid = crypto.verify('sha256', jcsBytes, pubKey, sigBytes);
        }
      } else {
        signatureValid = crypto.verify('sha256', jcsBytes, pubKey, sigBytes);
      }
    } catch {
      signatureValid = false;
    }

    const attestationAcceptable = rawAtt === null || attestationVerified;
    const overallValid = canonicalJcsSha256Match && signatureValid && attestationAcceptable;
    return {
      status: overallValid ? 200 : 422,
      body: {
        overallValid,
        tampered: !overallValid,
        format: 'veklom.execution_receipt.v1',
        canonicalJcsSha256Match,
        signatureValid,
        signerReportedHardwareBacked,
        hardwareOriginAttested,
        attestationVerified,
        reason: overallValid
          ? rawAtt === null
            ? 'RFC 8785 JCS digest and cryptographic signature verified (no hardware attestation supplied).'
            : 'RFC 8785 JCS digest, cryptographic signature, and hardware attestation verified.'
          : sigLengthMismatch
            ? 'Unexpected signature byte length for supplied public key.'
            : !attestationAcceptable
              ? 'Supplied hardware_origin_attestation could not be independently verified (fail-closed).'
              : 'Signature verification failed (tampered receipt or wrong key).',
      },
    };
  }

  public async evaluateAdmission(rawBody: unknown): Promise<{
    status: number;
    body: Record<string, unknown>;
  }> {
    this.inFlightAdmission += 1;
    const concurrentAtEntry = this.inFlightAdmission;
    try {
      if (this.eStopActive) {
        return {
          status: 423,
          body: {
            ok: false,
            decision: 'HALTED',
            error: 'E_STOP_HALTED',
            code: 'HTTP_423_E_STOP',
            deltaConsequenceUsd: 0,
          },
        };
      }

      const b = rawBody && typeof rawBody === 'object' ? (rawBody as Record<string, unknown>) : {};
      const minFreeMemMb =
        typeof b.minFreeMemMb === 'number' && Number.isFinite(b.minFreeMemMb) && b.minFreeMemMb >= 0
          ? b.minFreeMemMb
          : 512;
      const maxHeapUsedMb =
        typeof b.maxHeapUsedMb === 'number' && Number.isFinite(b.maxHeapUsedMb) && b.maxHeapUsedMb > 0
          ? b.maxHeapUsedMb
          : 1024;
      const maxConcurrent =
        typeof b.maxConcurrent === 'number' && Number.isFinite(b.maxConcurrent) && b.maxConcurrent >= 1
          ? Math.floor(b.maxConcurrent)
          : 6;
      const maxCpuLoadPct =
        typeof b.maxCpuLoadPct === 'number' && Number.isFinite(b.maxCpuLoadPct) && b.maxCpuLoadPct > 0
          ? b.maxCpuLoadPct
          : 92;
      const maxEventLoopLagMs =
        typeof b.maxEventLoopLagMs === 'number' &&
        Number.isFinite(b.maxEventLoopLagMs) &&
        b.maxEventLoopLagMs > 0
          ? b.maxEventLoopLagMs
          : 500;
      const requestedMemoryMb =
        typeof b.requestedMemoryMb === 'number' &&
        Number.isFinite(b.requestedMemoryMb) &&
        b.requestedMemoryMb >= 0
          ? b.requestedMemoryMb
          : 0;
      const workMs =
        typeof b.workMs === 'number' && Number.isFinite(b.workMs) && b.workMs > 0
          ? Math.min(MAX_SIMULATED_WORK_MS, b.workMs)
          : 0;

      const telemetry = this.telemetrySampler.sample();

      // Enforce memory exhaustion first -> HTTP 503 HOST_MEMORY_EXHAUSTED
      if (
        telemetry.hostFreeMemMb < minFreeMemMb ||
        requestedMemoryMb > telemetry.hostFreeMemMb ||
        telemetry.processHeapUsedMb > maxHeapUsedMb
      ) {
        return {
          status: 503,
          body: {
            ok: false,
            decision: 'REJECT',
            error: 'HOST_MEMORY_EXHAUSTED',
            code: 'HOST_MEMORY_EXHAUSTED',
            inFlightRequests: concurrentAtEntry,
            ceilings: { minFreeMemMb, maxHeapUsedMb, maxConcurrent, maxCpuLoadPct, maxEventLoopLagMs },
            telemetry,
            deltaConsequenceUsd: 0,
          },
        };
      }

      // Enforce concurrency / CPU / event-loop / Plane 2 Kernel Wall -> HTTP 429 ADMISSION_DEFER_LOAD_SHED
      if (
        concurrentAtEntry > maxConcurrent ||
        telemetry.cpuLoadPct > maxCpuLoadPct ||
        telemetry.eventLoopLagMs > maxEventLoopLagMs ||
        !telemetry.plane2Verdict.allowed
      ) {
        return {
          status: 429,
          body: {
            ok: false,
            decision: 'DEFER',
            error: 'ADMISSION_DEFER_LOAD_SHED',
            code: 'ADMISSION_DEFER_LOAD_SHED',
            inFlightRequests: concurrentAtEntry,
            ceilings: { minFreeMemMb, maxHeapUsedMb, maxConcurrent, maxCpuLoadPct, maxEventLoopLagMs },
            telemetry,
            deltaConsequenceUsd: 0,
          },
        };
      }

      if (workMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, workMs));
      }

      return {
        status: 200,
        body: {
          ok: true,
          decision: 'ALLOW',
          inFlightRequests: concurrentAtEntry,
          ceilings: { minFreeMemMb, maxHeapUsedMb, maxConcurrent, maxCpuLoadPct, maxEventLoopLagMs },
          telemetry,
          deltaConsequenceUsd: 0,
        },
      };
    } finally {
      this.inFlightAdmission = Math.max(0, this.inFlightAdmission - 1);
    }
  }

  public mountRoutes(
    app: {
      get: (path: string, ...handlers: RequestHandler[]) => unknown;
      post: (path: string, ...handlers: RequestHandler[]) => unknown;
    },
    requireAdminMfa: RequestHandler,
  ): void {
    app.post('/api/authority/permits/issue', (req: Request, res: Response) => {
      try {
        const permit = this.issuePermit({
          action: typeof req.body?.action === 'string' ? req.body.action : undefined,
          resource: typeof req.body?.resource === 'string' ? req.body.resource : undefined,
          ttlMs: typeof req.body?.ttlMs === 'number' ? req.body.ttlMs : undefined,
        });
        res.status(200).json({
          ok: true,
          permit,
          eStopActive: this.eStopActive,
        });
      } catch {
        res.status(400).json({
          ok: false,
          error: 'MALFORMED_UTF16_SURROGATE',
          code: 'MALFORMED_UTF16_SURROGATE',
          reason: 'Permit request contains invalid unpaired UTF-16 surrogate code units.',
          deltaConsequenceUsd: 0,
        });
      }
    });

    app.post('/api/authority/permits/execute', (req: Request, res: Response) => {
      try {
        const outcome = this.executePermit(req.body);
        res.status(outcome.status).json(outcome.body);
      } catch {
        res.status(400).json({
          ok: false,
          error: 'DENY_MALFORMED_INPUT',
          code: 'MALFORMED_UTF16_SURROGATE',
          reason: 'Permit payload contains malformed UTF-16 or uncanonicalizable input.',
          deltaConsequenceUsd: 0,
        });
      }
    });

    app.post('/api/admin/estop', requireAdminMfa, (req: Request, res: Response) => {
      if (typeof req.body?.active !== 'boolean') {
        res.status(400).json({ error: 'Boolean field "active" is required.' });
        return;
      }
      const sessionUser = (req as Request & { sessionUser?: { username?: string } | null }).sessionUser;
      const actor = sessionUser?.username || 'admin';
      const result = this.setEStop(
        req.body.active,
        actor,
        typeof req.body?.reason === 'string' ? req.body.reason : undefined,
      );
      res.status(200).json(result);
    });

    app.post('/api/authority/capability/evaluate', (req: Request, res: Response) => {
      const outcome = this.evaluateCapability(req.body);
      res.status(outcome.status).json(outcome.body);
    });

    app.post('/api/authority/handle/issue', (req: Request, res: Response) => {
      if (this.eStopActive) {
        res.status(423).json({
          ok: false,
          error: 'E_STOP_HALTED',
          code: 'HTTP_423_E_STOP',
          deltaConsequenceUsd: 0,
        });
        return;
      }
      const label =
        typeof req.body?.label === 'string' && req.body.label.trim()
          ? req.body.label.trim().slice(0, 64)
          : 'sovereign-key-slot';
      const scope =
        typeof req.body?.scope === 'string' && req.body.scope.trim()
          ? req.body.scope.trim().slice(0, 64)
          : 'read-digest';
      const key = typeof req.body?.key === 'number' ? req.body.key : 1;
      const issued = this.handleRegistry.issueHandle({ label, scope, key });
      res.status(200).json({ ok: true, ...issued });
    });

    app.post('/api/authority/handle/access', (req: Request, res: Response) => {
      if (this.eStopActive) {
        res.status(423).json({
          ok: false,
          error: 'E_STOP_HALTED',
          code: 'HTTP_423_E_STOP',
          deltaConsequenceUsd: 0,
        });
        return;
      }
      const rawHandle = req.body?.handle;
      const result = this.handleRegistry.accessHandle(rawHandle);
      if (!result.ok) {
        res.status(403).json({
          ok: false,
          error: result.error,
          code: result.error,
          reason: result.reason,
          bufferExposed: false,
          deltaConsequenceUsd: 0,
        });
        return;
      }
      res.status(200).json({
        ok: true,
        handle: result.handle,
        key: result.key,
        label: result.label,
        scope: result.scope,
        createdAt: result.createdAt,
        sealedDigestSha256: result.sealedDigestSha256,
        bufferExposed: false,
      });
    });

    app.post('/api/forensics/verify-receipt', (req: Request, res: Response) => {
      const outcome = this.verifyExternalReceipt(req.body);
      res.status(outcome.status).json(outcome.body);
    });

    app.post('/api/admission/evaluate', async (req: Request, res: Response) => {
      const outcome = await this.evaluateAdmission(req.body);
      res.status(outcome.status).json(outcome.body);
    });

    app.get('/api/admission/status', (_req: Request, res: Response) => {
      const telemetry = this.telemetrySampler.sample();
      res.status(200).json({
        ok: true,
        eStopActive: this.eStopActive,
        inFlightRequests: this.inFlightAdmission,
        telemetry,
      });
    });
  }
}
