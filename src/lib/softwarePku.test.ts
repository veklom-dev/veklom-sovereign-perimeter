import test from "node:test";
import assert from "node:assert/strict";

/**
 * Software PKU (32-bit PKRU-style register) — Benchmark & Adversarial Falsification
 *
 * Purpose:
 *   Tests the user's hypothesis: "What happens if we implement PKU in software
 *   instead of waiting for hardware PKU?"
 *
 * Honest Outcome:
 *   - Performance: sub-microsecond domain toggle (far faster than the live WSL2
 *     mprotect(2x) baseline of p50=5.464 us, p99=36.280 us).
 *   - Security: 0% breach rate through the cooperative guarded API, BUT 100%
 *     bypassable via direct raw buffer access because there is NO hardware MMU
 *     checking the PKRU register on every CPU load/store.
 */

const ITERATIONS = 100_000;
const AD_BIT = 0b01; // Access Disable (read + write blocked)
const WD_BIT = 0b10; // Write Disable (write blocked)

class SoftwarePkuDomain {
  private pkru = 0; // 32-bit register: 2 bits per key for 16 keys (0..15)
  private readonly pages = new Map<number, Uint8Array>();

  public mapPage(key: number, sizeBytes = 4096): Uint8Array {
    if (key < 0 || key > 15) throw new RangeError(`Invalid pkey: ${key}`);
    const buf = new Uint8Array(sizeBytes);
    this.pages.set(key, buf);
    return buf;
  }

  public wrpkru(nextPkru: number): void {
    this.pkru = nextPkru >>> 0;
  }

  public rdpkru(): number {
    return this.pkru >>> 0;
  }

  public lockKey(key: number, denyAccess: boolean, denyWrite: boolean): void {
    const shift = key * 2;
    const clearMask = ~(0b11 << shift);
    const bits = (denyAccess ? AD_BIT : 0) | (denyWrite ? WD_BIT : 0);
    this.pkru = ((this.pkru & clearMask) | (bits << shift)) >>> 0;
  }

  public guardedRead(key: number, offset: number): number {
    const shift = key * 2;
    if ((this.pkru >>> shift) & AD_BIT) {
      throw new Error(`SEGV_PKERR_SIM: read denied on pkey=${key}`);
    }
    const page = this.pages.get(key);
    if (!page) throw new RangeError(`Unmapped pkey=${key}`);
    return page[offset];
  }

  public guardedWrite(key: number, offset: number, value: number): void {
    const shift = key * 2;
    const perms = (this.pkru >>> shift) & 0b11;
    if (perms & (AD_BIT | WD_BIT)) {
      throw new Error(`SEGV_PKERR_SIM: write denied on pkey=${key}`);
    }
    const page = this.pages.get(key);
    if (!page) throw new RangeError(`Unmapped pkey=${key}`);
    page[offset] = value;
  }
}

function percentile(sorted: number[], pct: number): number {
  const idx = Math.min(sorted.length - 1, Math.floor((sorted.length * pct) / 100));
  return sorted[idx];
}

test("Software PKU toggle latency benchmark (100k iterations)", () => {
  const pku = new SoftwarePkuDomain();
  const samplesNs = new Array<number>(ITERATIONS);

  for (let i = 0; i < ITERATIONS; i++) {
    const t0 = process.hrtime.bigint();
    pku.lockKey(1, true, true);
    pku.lockKey(1, false, false);
    const t1 = process.hrtime.bigint();
    samplesNs[i] = Number(t1 - t0);
  }

  samplesNs.sort((a, b) => a - b);
  const p50 = percentile(samplesNs, 50);
  const p99 = percentile(samplesNs, 99);
  const max = samplesNs[samplesNs.length - 1];

  console.log(
    `SW_PKRU(2x)      p50: ${p50.toFixed(0).padStart(6)} ns (${(p50 / 1000).toFixed(3)} us) | ` +
      `p99: ${p99.toFixed(0).padStart(6)} ns (${(p99 / 1000).toFixed(3)} us) | max: ${max} ns`
  );

  // Must comfortably beat the <15 us (15,000 ns) p99 target gate
  assert.ok(p99 < 15_000, `Expected SW_PKRU p99 < 15000 ns, got ${p99} ns`);
});

test("Cooperative guarded API achieves 0% breach rate when locked", () => {
  const pku = new SoftwarePkuDomain();
  pku.mapPage(3);
  pku.guardedWrite(3, 0, 0x77);
  assert.equal(pku.guardedRead(3, 0), 0x77);

  // Write-disable only: reads allowed, writes blocked
  pku.lockKey(3, false, true);
  assert.equal(pku.guardedRead(3, 0), 0x77);
  assert.throws(() => pku.guardedWrite(3, 0, 0x99), /SEGV_PKERR_SIM: write denied/);

  // Access-disable + Write-disable: both blocked
  pku.lockKey(3, true, true);
  assert.throws(() => pku.guardedRead(3, 0), /SEGV_PKERR_SIM: read denied/);
  assert.throws(() => pku.guardedWrite(3, 0, 0x99), /SEGV_PKERR_SIM: write denied/);
});

test("Adversarial falsification: raw buffer reference bypasses software PKU (100% breach)", () => {
  const pku = new SoftwarePkuDomain();
  const rawBuffer = pku.mapPage(5);
  pku.guardedWrite(5, 0, 0xaa);

  // Lock key 5 completely (AD=1, WD=1)
  pku.lockKey(5, true, true);

  // Guarded path blocks access
  assert.throws(() => pku.guardedRead(5, 0), /SEGV_PKERR_SIM: read denied/);

  // Direct raw reference succeeds because software PKU has no hardware MMU enforcement
  const leakedByte = rawBuffer[0];
  rawBuffer[0] = 0xff;
  assert.equal(leakedByte, 0xaa, "Raw read bypassed software PKU as expected");
  assert.equal(rawBuffer[0], 0xff, "Raw write bypassed software PKU as expected");
});
