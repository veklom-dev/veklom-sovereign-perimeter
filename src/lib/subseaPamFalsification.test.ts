import test from "node:test";
import assert from "node:assert/strict";

/**
 * Independent Falsification Suite — Subsea Dual-Use PAM / FOH+PZT / Three-Tier Partition
 *
 * Scope:
 *   Pure mathematical and fail-closed policy-boundary verification of the
 *   physics and architecture constraints cited in the dual-use subsea PAM synthesis.
 *   Does NOT certify physical hydrophone pressure ratings, real acoustic SNR,
 *   real AUV power draw, or hardware PKU latency.
 */

// 1. Mellen (1952) seawater thermal noise floor (dB re 1 uPa^2/Hz)
function mellenThermalNoiseDb(freqKhz: number): number {
  if (!Number.isFinite(freqKhz) || freqKhz <= 0) {
    throw new RangeError(`Invalid frequency: ${freqKhz}`);
  }
  return -15 + 20 * Math.log10(freqKhz);
}

// 2. Acoustic intensity reduction fraction from delta dB
function intensityReductionFromDb(deltaDb: number): number {
  if (!Number.isFinite(deltaDb) || deltaDb < 0) {
    throw new RangeError(`Invalid deltaDb: ${deltaDb}`);
  }
  return 1 - Math.pow(10, -deltaDb / 10);
}

// 3. Passive-vs-Active acoustic emission interlock
type OperatingMode =
  | "STRICT_PASSIVE_QUIET_CORRIDOR"
  | "PASSIVE_WITH_OWTT_IUSBL"
  | "ACTIVE_NAVIGATION";

type AcousticAction =
  | "PASSIVE_HYDROPHONE_RX"
  | "PASSIVE_SOO_TDOA"
  | "ACTIVE_USBL_PING"
  | "ACTIVE_LBL_PING"
  | "ACTIVE_DVL_BOTTOM_LOCK";

function checkAcousticEmissionGate(
  mode: OperatingMode,
  action: AcousticAction
): { allowed: boolean; reason: string } {
  if (action === "PASSIVE_HYDROPHONE_RX" || action === "PASSIVE_SOO_TDOA") {
    return { allowed: true, reason: "ALLOW_PASSIVE_RX" };
  }
  if (mode === "STRICT_PASSIVE_QUIET_CORRIDOR") {
    return { allowed: false, reason: "DENY_ACTIVE_TX_IN_QUIET_CORRIDOR" };
  }
  if (mode === "PASSIVE_WITH_OWTT_IUSBL") {
    return { allowed: false, reason: "DENY_ACTIVE_TX_USE_OWTT_ONLY" };
  }
  return { allowed: true, reason: "ALLOW_ACTIVE_TX_APPROVED_MODE" };
}

// 4. Three-tier KV-cache bandwidth gate
type ComputeTier = "AUV_EDGE_FPGA_PZT" | "COASTAL_FOH_PZT_STATION" | "SHORE_GPU_NPU_HUB";

function checkKvCacheTransport(
  tier: ComputeTier,
  contextTokens: number,
  kvMiBAt4k: number
): { allowed: boolean; requiredMiB: number; reason: string } {
  const requiredMiB = (contextTokens / 4096) * kvMiBAt4k;
  if (tier === "AUV_EDGE_FPGA_PZT") {
    return { allowed: false, requiredMiB, reason: "DENY_RAW_KV_OVER_SUBSEA_ACOUSTIC_LINK" };
  }
  if (tier === "COASTAL_FOH_PZT_STATION" && requiredMiB > 64) {
    return { allowed: false, requiredMiB, reason: "DENY_KV_EXCEEDS_COASTAL_RELAY_BUDGET" };
  }
  return { allowed: true, requiredMiB, reason: "ALLOW_LOCAL_HIGH_BANDWIDTH_TIER" };
}

// 5. Dual-band FOH + PZT frequency coverage check
interface SensorBand {
  name: string;
  minHz: number;
  maxHz: number;
}

function coversBand(sensors: SensorBand[], targetMinHz: number, targetMaxHz: number): boolean {
  const sorted = [...sensors].sort((a, b) => a.minHz - b.minHz);
  let coveredUpTo = targetMinHz;
  for (const s of sorted) {
    if (s.minHz <= coveredUpTo && s.maxHz > coveredUpTo) {
      coveredUpTo = s.maxHz;
    }
    if (coveredUpTo >= targetMaxHz) return true;
  }
  return false;
}

test("Mellen thermal noise floor matches reference values at 20, 30, 50, and 60 kHz", () => {
  const expected: Array<[number, number]> = [
    [20, 11.02],
    [30, 14.54],
    [50, 18.98],
    [60, 20.56],
  ];
  for (const [fKhz, refDb] of expected) {
    const actual = mellenThermalNoiseDb(fKhz);
    assert.ok(
      Math.abs(actual - refDb) < 0.01,
      `Expected ~${refDb} dB at ${fKhz} kHz, got ${actual.toFixed(4)} dB`
    );
  }
  assert.throws(() => mellenThermalNoiseDb(0), RangeError);
  assert.throws(() => mellenThermalNoiseDb(NaN), RangeError);
});

test("dB-to-intensity reduction verifies 50% at 3.0 dB and >=55% requires >=3.5 dB", () => {
  const at3 = intensityReductionFromDb(3.0);
  const at3_5 = intensityReductionFromDb(3.5);
  assert.ok(at3 >= 0.498 && at3 <= 0.502, `Expected ~50% at 3.0 dB, got ${(at3 * 100).toFixed(2)}%`);
  assert.ok(at3_5 >= 0.55, `Expected >=55% at 3.5 dB, got ${(at3_5 * 100).toFixed(2)}%`);
  assert.ok(intensityReductionFromDb(3.4) < 0.55, "3.4 dB should still be strictly below 55%");
});

test("Passive-vs-Active interlock blocks active USBL/LBL/DVL emission in quiet corridors", () => {
  const activeActions: AcousticAction[] = [
    "ACTIVE_USBL_PING",
    "ACTIVE_LBL_PING",
    "ACTIVE_DVL_BOTTOM_LOCK",
  ];
  for (const action of activeActions) {
    const r1 = checkAcousticEmissionGate("STRICT_PASSIVE_QUIET_CORRIDOR", action);
    assert.equal(r1.allowed, false);
    assert.equal(r1.reason, "DENY_ACTIVE_TX_IN_QUIET_CORRIDOR");

    const r2 = checkAcousticEmissionGate("PASSIVE_WITH_OWTT_IUSBL", action);
    assert.equal(r2.allowed, false);
    assert.equal(r2.reason, "DENY_ACTIVE_TX_USE_OWTT_ONLY");

    const r3 = checkAcousticEmissionGate("ACTIVE_NAVIGATION", action);
    assert.equal(r3.allowed, true);
  }

  assert.equal(checkAcousticEmissionGate("STRICT_PASSIVE_QUIET_CORRIDOR", "PASSIVE_HYDROPHONE_RX").allowed, true);
  assert.equal(checkAcousticEmissionGate("STRICT_PASSIVE_QUIET_CORRIDOR", "PASSIVE_SOO_TDOA").allowed, true);
});

test("Three-tier KV-cache gate rejects raw 4K BF16 KV cache (224-512 MiB) on subsea edge tier", () => {
  assert.equal(checkKvCacheTransport("AUV_EDGE_FPGA_PZT", 4096, 224).allowed, false);
  assert.equal(checkKvCacheTransport("AUV_EDGE_FPGA_PZT", 4096, 512).allowed, false);
  assert.equal(checkKvCacheTransport("COASTAL_FOH_PZT_STATION", 4096, 224).allowed, false);
  assert.equal(checkKvCacheTransport("SHORE_GPU_NPU_HUB", 4096, 512).allowed, true);
});

test("Dual-band FOH + PZT closes the 45-80 kHz echolocation gap left by FOH alone", () => {
  const foh: SensorBand = { name: "FOH-40MPa", minHz: 10, maxHz: 15_000 };
  const pzt: SensorBand = { name: "PZT-Broadband", minHz: 15_000, maxHz: 100_000 };

  assert.equal(coversBand([foh], 45_000, 80_000), false, "FOH alone must NOT cover 45-80 kHz");
  assert.equal(coversBand([foh, pzt], 10, 100_000), true, "FOH+PZT must cover 10 Hz to 100 kHz");
  assert.equal(coversBand([foh, pzt], 45_000, 80_000), true, "FOH+PZT must cover 45-80 kHz");
});
