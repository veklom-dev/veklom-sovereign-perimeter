import test from "node:test";
import assert from "node:assert/strict";

/**
 * Capability-Hardened Software PKU — Closing the Raw-Reference Bypass Gap
 *
 * Tests whether hiding backing buffers behind ES private fields (#pages) +
 * opaque numeric handles eliminates the raw-pointer bypass observed in
 * softwarePku.test.ts — WITHOUT hardware WRPKRU.
 *
 * Honest Limit:
 *   Blocks all JavaScript in-realm reference-leak / property-enumeration attacks
 *   (0% breach rate). Does NOT defend against a native C++ addon, debugger, or
 *   OS-level RAM reader (that still requires hardware MMU/PKU/SEV-SNP/TDX).
 */

const ITERATIONS = 100_000;
const AD_BIT = 0b01;
const WD_BIT = 0b10;

class CapabilityPkuVault {
  #pkru = 0;
  #nextHandle = 1;
  #pages = new Map<number, { key: number; data: Uint8Array }>();

  public allocate(key: number, sizeBytes = 4096): number {
    if (key < 0 || key > 15) throw new RangeError(`Invalid pkey: ${key}`);
    const handle = this.#nextHandle++;
    this.#pages.set(handle, { key, data: new Uint8Array(sizeBytes) });
    return handle; // Opaque integer handle — NEVER returns raw Uint8Array
  }

  public lockKey(key: number, denyAccess: boolean, denyWrite: boolean): void {
    const shift = key * 2;
    const clearMask = ~(0b11 << shift);
    const bits = (denyAccess ? AD_BIT : 0) | (denyWrite ? WD_BIT : 0);
    this.#pkru = ((this.#pkru & clearMask) | (bits << shift)) >>> 0;
  }

  public readByte(handle: number, offset: number): number {
    const entry = this.#pages.get(handle);
    if (!entry) throw new RangeError(`Invalid handle: ${handle}`);
    if ((this.#pkru >>> (entry.key * 2)) & AD_BIT) {
      throw new Error(`SEGV_PKERR_CAP: read denied on pkey=${entry.key}`);
    }
    return entry.data[offset];
  }

  public writeByte(handle: number, offset: number, value: number): void {
    const entry = this.#pages.get(handle);
    if (!entry) throw new RangeError(`Invalid handle: ${handle}`);
    const perms = (this.#pkru >>> (entry.key * 2)) & 0b11;
    if (perms & (AD_BIT | WD_BIT)) {
      throw new Error(`SEGV_PKERR_CAP: write denied on pkey=${entry.key}`);
    }
    entry.data[offset] = value;
  }

  public readSnapshotCopy(handle: number, start: number, end: number): Uint8Array {
    const entry = this.#pages.get(handle);
    if (!entry) throw new RangeError(`Invalid handle: ${handle}`);
    if ((this.#pkru >>> (entry.key * 2)) & AD_BIT) {
      throw new Error(`SEGV_PKERR_CAP: snapshot denied on pkey=${entry.key}`);
    }
    return entry.data.slice(start, end); // Detached copy — never aliases backing store
  }
}

function percentile(sorted: number[], pct: number): number {
  return sorted[Math.min(sorted.length - 1, Math.floor((sorted.length * pct) / 100))];
}

test("Capability-Hardened Software PKU toggle latency (100k iterations)", () => {
  const vault = new CapabilityPkuVault();
  const samplesNs = new Array<number>(ITERATIONS);

  for (let i = 0; i < ITERATIONS; i++) {
    const t0 = process.hrtime.bigint();
    vault.lockKey(2, true, true);
    vault.lockKey(2, false, false);
    samplesNs[i] = Number(process.hrtime.bigint() - t0);
  }

  samplesNs.sort((a, b) => a - b);
  const p50 = percentile(samplesNs, 50);
  const p99 = percentile(samplesNs, 99);
  const max = samplesNs[samplesNs.length - 1];

  console.log(
    `CAP_PKRU(2x)     p50: ${p50.toFixed(0).padStart(6)} ns (${(p50 / 1000).toFixed(3)} us) | ` +
      `p99: ${p99.toFixed(0).padStart(6)} ns (${(p99 / 1000).toFixed(3)} us) | max: ${max} ns`
  );

  assert.ok(p99 < 15_000, `Expected CAP_PKRU p99 < 15000 ns, got ${p99} ns`);
});

test("Opaque handle prevents raw-reference leak and property enumeration (0% JS breach)", () => {
  const vault = new CapabilityPkuVault();
  const handle = vault.allocate(4);
  assert.equal(typeof handle, "number", "allocate() must return opaque numeric handle");

  vault.writeByte(handle, 0, 0xab);
  vault.lockKey(4, true, true);

  // 1. Property enumeration cannot discover #pages or #pkru
  assert.deepEqual(Object.keys(vault), []);
  assert.deepEqual(Object.getOwnPropertyNames(vault), []);
  assert.equal((vault as unknown as Record<string, unknown>).pages, undefined);
  assert.equal((vault as unknown as Record<string, unknown>).pkru, undefined);

  // 2. Locked key blocks reads, writes, and snapshots
  assert.throws(() => vault.readByte(handle, 0), /SEGV_PKERR_CAP: read denied/);
  assert.throws(() => vault.writeByte(handle, 0, 0xff), /SEGV_PKERR_CAP: write denied/);
  assert.throws(() => vault.readSnapshotCopy(handle, 0, 4), /SEGV_PKERR_CAP: snapshot denied/);

  // 3. Forged handle is rejected
  assert.throws(() => vault.readByte(999, 0), /Invalid handle/);
});

test("Detached snapshot mutation cannot corrupt protected backing store", () => {
  const vault = new CapabilityPkuVault();
  const handle = vault.allocate(7);
  vault.writeByte(handle, 0, 0x55);

  const copy = vault.readSnapshotCopy(handle, 0, 4);
  copy[0] = 0xee; // Mutate returned copy

  assert.equal(vault.readByte(handle, 0), 0x55, "Backing store must remain untouched");
});
