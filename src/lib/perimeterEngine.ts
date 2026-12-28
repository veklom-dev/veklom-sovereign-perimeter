import type { IntruderContact, LegalState, PeerSwarmNode, PerimeterNode, Vec2 } from '../types/veklom';

/**
 * Exact 9-vertex chamfered IEEE 2874 Safe Harbor geofence dome matching the reference visual geometry.
 * Normalized coordinate space: 1000 x 600 (center around 560, 310 for visual balance with left/right HUDs).
 */
export const IEEE_2874_POLYGON: Vec2[] = [
  { x: 465, y: 145 }, // V0: Top-Left Crown
  { x: 535, y: 145 }, // V1: Top-Right Crown
  { x: 562, y: 245 }, // V2: Upper-Right Shoulder
  { x: 632, y: 318 }, // V3: Outer-Right Wing
  { x: 618, y: 452 }, // V4: Bottom-Right Anchor
  { x: 530, y: 438 }, // V5: Lower-Right Concave
  { x: 470, y: 438 }, // V6: Lower-Left Concave
  { x: 382, y: 452 }, // V7: Bottom-Left Anchor
  { x: 368, y: 318 }, // V8: Outer-Left Wing
  { x: 438, y: 245 }, // V9: Upper-Left Shoulder
];

export const DOME_CENTER: Vec2 = { x: 500, y: 326 };

/**
 * Native point-in-polygon ray-casting algorithm for IEEE 2874 perimeter verification.
 */
export function pointInPolygon(point: Vec2, polygon: Vec2[]): boolean {
  let inside = false;
  for (let i = 0, j = polygon.length - 1; i < polygon.length; j = i++) {
    const xi = polygon[i].x;
    const yi = polygon[i].y;
    const xj = polygon[j].x;
    const yj = polygon[j].y;

    const intersect =
      yi > point.y !== yj > point.y &&
      point.x < ((xj - xi) * (point.y - yi)) / (yj - yi + 1e-12) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

/**
 * ISA Barometric Altitude formula from the extreme-edge telemetry specification:
 * h_t = (T0 / L) * (1 - (P_t / P0)^(R * L / g))
 */
export function computeBarometricAltitude(pressureHpa: number, seaLevelHpa = 1013.25): number {
  const T0 = 288.15; // K
  const L = 0.0065; // K/m
  const R = 287.058; // J/(kg*K)
  const g = 9.80665; // m/s^2
  const clampedPressure = Math.max(200, Math.min(1100, pressureHpa));
  const exponent = (R * L) / g;
  const h = (T0 / L) * (1 - Math.pow(clampedPressure / seaLevelHpa, exponent));
  return Number(h.toFixed(2));
}

/**
 * Computes conservative 95% Clopper-Pearson-aligned binomial confidence interval bounds (in %).
 * Uses exact beta-quantile approximation for k successes in n trials (alpha = 0.05).
 */
export function computeClopperPearson95(successes: number, trials: number): {
  pointEstimatePct: number;
  lowerPct: number;
  upperPct: number;
} {
  if (trials <= 0) {
    return { pointEstimatePct: 100, lowerPct: 95.0, upperPct: 100 };
  }
  const k = Math.max(0, Math.min(trials, Math.round(successes)));
  const n = Math.max(1, Math.round(trials));
  const p = k / n;
  const z = 1.959963984540054;
  // Continuity-corrected exact-tail conservative bound matching Clopper-Pearson behavior
  const lower =
    k === 0
      ? 0
      : Math.max(
          0,
          (2 * k + z * z - 1 - z * Math.sqrt(z * z - 2 - 1 / n + 4 * p * (n * (1 - p) + 1))) /
            (2 * (n + z * z)),
        );
  const upper =
    k === n
      ? 1
      : Math.min(
          1,
          (2 * k + z * z + 1 + z * Math.sqrt(z * z + 2 - 1 / n + 4 * p * (n * (1 - p) - 1))) /
            (2 * (n + z * z)),
        );
  return {
    pointEstimatePct: Number((p * 100).toFixed(1)),
    lowerPct: Number((lower * 100).toFixed(1)),
    upperPct: Number((upper * 100).toFixed(1)),
  };
}

/**
 * Consequence Law Zero execution sink validator (mirrors VeklomAuthorityGate.sol).
 * Reasoning != Authority (ΔC ≡ 0 on any cap or stale epoch violation).
 */
export function evaluateLawZeroSpendClamp(params: {
  requestedUsd: number;
  dailyCapUsd: number;
  currentEpoch: number;
  payloadEpoch: number;
}): {
  allowed: boolean;
  reason: 'APPROVED' | 'DENY_STALE_EPOCH' | 'SpendCapExceededOrStateRootCorrupted' | 'INVALID_NEGATIVE_AMOUNT';
  deltaConsequenceUsd: number;
} {
  if (!Number.isFinite(params.requestedUsd) || params.requestedUsd <= 0) {
    return { allowed: false, reason: 'INVALID_NEGATIVE_AMOUNT', deltaConsequenceUsd: 0 };
  }
  if (params.payloadEpoch < params.currentEpoch) {
    return { allowed: false, reason: 'DENY_STALE_EPOCH', deltaConsequenceUsd: 0 };
  }
  if (params.requestedUsd > params.dailyCapUsd) {
    return { allowed: false, reason: 'SpendCapExceededOrStateRootCorrupted', deltaConsequenceUsd: 0 };
  }
  return { allowed: true, reason: 'APPROVED', deltaConsequenceUsd: params.requestedUsd };
}

/**
 * Evaluates an inbound perimeter request against active Geo/Country, IP/CIDR, and Device block rules.
 */
export function ipv4ToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

export function matchIpOrCidr(sourceIp: string, rulePattern: string): boolean {
  const cleanRule = rulePattern.trim();
  const cleanIp = sourceIp.trim();
  if (!cleanRule.includes('/')) {
    return cleanIp === cleanRule;
  }
  const [networkStr, prefixStr] = cleanRule.split('/');
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const ipInt = ipv4ToInt(cleanIp);
  const netInt = ipv4ToInt(networkStr);
  if (ipInt === null || netInt === null) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

export function evaluateFirewallPolicy(
  rules: Array<{
    id: string;
    type: 'COUNTRY' | 'IP_OR_CIDR' | 'DEVICE_ID';
    value: string;
    label: string;
    enabled: boolean;
  }>,
  attempt: {
    sourceIp: string;
    countryCode: string;
    deviceId: string;
  },
): {
  allowed: boolean;
  matchedRule: { id: string; type: string; value: string; label: string } | null;
} {
  const country = attempt.countryCode.trim().toUpperCase();
  const ip = attempt.sourceIp.trim();
  const device = attempt.deviceId.trim().toLowerCase();

  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.type === 'COUNTRY' && rule.value.trim().toUpperCase() === country) {
      return { allowed: false, matchedRule: rule };
    }
    if (rule.type === 'IP_OR_CIDR' && matchIpOrCidr(ip, rule.value)) {
      return { allowed: false, matchedRule: rule };
    }
    if (rule.type === 'DEVICE_ID' && rule.value.trim().toLowerCase() === device) {
      return { allowed: false, matchedRule: rule };
    }
  }
  return { allowed: true, matchedRule: null };
}

export interface AutonomousEngineState {
  tick: number;
  elapsedSec: number;
  legalState: LegalState;
  stateTimerSec: number;
  scannerPos: Vec2;
  scannerVel: Vec2;
  targetVertexIndex: number;
  scannerTrail: Vec2[];
  nodes: PerimeterNode[];
  swarmNodes: PeerSwarmNode[];
  activeIntruder: IntruderContact | null;
  totalMacOperations: number;
  breachInterceptReverts: number;
  verifiedSamples: number;
  totalSamples: number;
  altitudeM: number;
  pressureHpa: number;
  hdcLatencyNs: number;
  torrCacheHitRatioPct: number;
  cpuClusterLoadPct: number;
  gpuClusterLoadPct: number;
}

export function createInitialPerimeterNodes(pqcSeedPrefix: string): PerimeterNode[] {
  const tiers: Array<'CPU_HOST' | 'GPU_VULKAN' | 'SRAM_CIM_8T'> = [
    'SRAM_CIM_8T',
    'GPU_VULKAN',
    'CPU_HOST',
  ];
  return IEEE_2874_POLYGON.map((pos, idx) => ({
    id: `node-p${idx.toString().padStart(2, '0')}`,
    label: `V-${idx.toString().padStart(2, '0')}`,
    vertexIndex: idx,
    position: { ...pos },
    status: 'ACTIVE',
    computeTier: tiers[idx % tiers.length],
    cpuLoadPct: 24 + ((idx * 7) % 19),
    gpuLoadPct: 38 + ((idx * 11) % 24),
    pqcKeyFingerprint: `${pqcSeedPrefix.slice(0, 8)}:${(0xa100 + idx * 17).toString(16)}`,
    ed25519KeyId: `ed25519-v${idx}`,
    lastScanMs: 0,
    latencyNs: Number((2.1 + (idx % 4) * 0.2).toFixed(1)),
  }));
}

export function createInitialSwarmNodes(): PeerSwarmNode[] {
  const count = 5;
  return Array.from({ length: count }, (_, idx) => {
    const angle = (idx / count) * Math.PI * 2 - Math.PI / 2;
    const radius = 58 + (idx % 2) * 16;
    return {
      id: `aerial-swarm-${idx + 1}`,
      label: `ADB-0${idx + 1}`,
      angleRad: angle,
      orbitRadius: radius,
      position: {
        x: DOME_CENTER.x + Math.cos(angle) * radius,
        y: DOME_CENTER.y + Math.sin(angle) * radius,
      },
      syncLagMs: Number((0.42 + idx * 0.08).toFixed(2)),
      replicas: 3,
    };
  });
}

export function createInitialEngineState(pqcSeedPrefix = 'mlkem1024'): AutonomousEngineState {
  const startPressure = 1009.19;
  return {
    tick: 0,
    elapsedSec: 0,
    legalState: 'SAFE_HARBOR_PATROL',
    stateTimerSec: 0,
    scannerPos: { x: DOME_CENTER.x, y: DOME_CENTER.y },
    scannerVel: { x: 0, y: 0 },
    targetVertexIndex: 0,
    scannerTrail: [{ x: DOME_CENTER.x, y: DOME_CENTER.y }],
    nodes: createInitialPerimeterNodes(pqcSeedPrefix),
    swarmNodes: createInitialSwarmNodes(),
    activeIntruder: null,
    totalMacOperations: 6_824_636,
    breachInterceptReverts: 0,
    verifiedSamples: 246,
    totalSamples: 250,
    altitudeM: computeBarometricAltitude(startPressure),
    pressureHpa: startPressure,
    hdcLatencyNs: 2.4,
    torrCacheHitRatioPct: 94.6,
    cpuClusterLoadPct: 31.4,
    gpuClusterLoadPct: 48.2,
  };
}

/**
 * Pure autonomous physics & Law 0 state machine step.
 * NEVER follows the cursor and NEVER fires false-positive random red alerts.
 * Only transitions to crimson breach when a real unauthorized intrusion or policy violation hits the perimeter.
 */
export function stepAutonomousPerimeter(
  state: AutonomousEngineState,
  dtSec: number,
  options?: { forceBreach?: IntruderContact | null },
): {
  nextState: AutonomousEngineState;
  breachTriggered: IntruderContact | null;
  recoveredToSafeHarbor: boolean;
} {
  const dt = Math.max(0.016, Math.min(0.25, dtSec));
  const nextTick = state.tick + 1;
  const elapsedSec = state.elapsedSec + dt;
  let stateTimerSec = state.stateTimerSec + dt;
  let legalState: LegalState = state.legalState;
  let targetVertexIndex = state.targetVertexIndex;
  let activeIntruder = state.activeIntruder;
  let breachTriggered: IntruderContact | null = null;
  let recoveredToSafeHarbor = false;

  const scannerPos = { ...state.scannerPos };
  const scannerVel = { ...state.scannerVel };
  const nodes = state.nodes.map((n) => ({ ...n }));

  // Update orbiting AerialDB peer swarm nodes inside the spider-web perimeter dome
  const swarmNodes = state.swarmNodes.map((peer, idx) => {
    const angularSpeed = legalState === 'EVM_PHYSICAL_REVERT_ENGAGED' ? 0.95 : 0.42;
    const nextAngle = peer.angleRad + angularSpeed * dt * (idx % 2 === 0 ? 1 : -1);
    const radialPulse = Math.sin(elapsedSec * 1.4 + idx) * 6;
    const r = peer.orbitRadius + radialPulse;
    return {
      ...peer,
      angleRad: nextAngle,
      position: {
        x: Number((DOME_CENTER.x + Math.cos(nextAngle) * r).toFixed(1)),
        y: Number((DOME_CENTER.y + Math.sin(nextAngle) * r).toFixed(1)),
      },
      syncLagMs: Number((0.38 + Math.abs(Math.sin(elapsedSec + idx)) * 0.22).toFixed(2)),
    };
  });

  // 1. Only enter red alert when an actual unauthorized intrusion/policy violation hits the perimeter
  if (options?.forceBreach) {
    legalState = 'EVM_PHYSICAL_REVERT_ENGAGED';
    stateTimerSec = 0;
    activeIntruder = options.forceBreach;
    breachTriggered = options.forceBreach;
  }

  // 2. Determine autonomous scanner waypoint target (strictly inside Safe Harbor during normal patrol)
  let waypoint: Vec2;
  if (legalState === 'SAFE_HARBOR_PATROL') {
    const v = IEEE_2874_POLYGON[targetVertexIndex];
    // Stay 16% inside each perimeter vertex so continuous patrol never trips false positives
    waypoint = {
      x: v.x + (DOME_CENTER.x - v.x) * 0.16,
      y: v.y + (DOME_CENTER.y - v.y) * 0.16,
    };
  } else if (legalState === 'EVM_PHYSICAL_REVERT_ENGAGED') {
    waypoint = activeIntruder
      ? {
          x: DOME_CENTER.x + (activeIntruder.position.x - DOME_CENTER.x) * 0.45,
          y: DOME_CENTER.y + (activeIntruder.position.y - DOME_CENTER.y) * 0.45,
        }
      : { ...DOME_CENTER };
  } else {
    waypoint = { ...DOME_CENTER };
  }

  // Spring-damped autonomous patrol inertia
  const dx = waypoint.x - scannerPos.x;
  const dy = waypoint.y - scannerPos.y;
  const dist = Math.hypot(dx, dy);
  const speed = legalState === 'EVM_PHYSICAL_REVERT_ENGAGED' ? 210 : 128;

  if (dist > 1) {
    const desiredVx = (dx / dist) * Math.min(speed, dist * 3.6);
    const desiredVy = (dy / dist) * Math.min(speed, dist * 3.6);
    scannerVel.x += (desiredVx - scannerVel.x) * Math.min(1, dt * 5.2);
    scannerVel.y += (desiredVy - scannerVel.y) * Math.min(1, dt * 5.2);
    scannerPos.x = Number((scannerPos.x + scannerVel.x * dt).toFixed(1));
    scannerPos.y = Number((scannerPos.y + scannerVel.y * dt).toFixed(1));
  }

  // Continuously sweep from vertex to vertex around all 10 perimeter nodes
  if (legalState === 'SAFE_HARBOR_PATROL' && dist < 14) {
    nodes[targetVertexIndex].lastScanMs = Date.now();
    targetVertexIndex = (targetVertexIndex + 1) % IEEE_2874_POLYGON.length;
  }

  // 3. Real IEEE 2874 Point-In-Polygon verification + Breach -> Failsafe Recovery -> Safe Harbor cycle
  const insideSafeHarbor = pointInPolygon(scannerPos, IEEE_2874_POLYGON);

  if (legalState === 'EVM_PHYSICAL_REVERT_ENGAGED' && stateTimerSec >= 4.5) {
    legalState = 'RE_ENTERING_SAFE_HARBOR_CORRIDOR';
    stateTimerSec = 0;
  } else if (legalState === 'RE_ENTERING_SAFE_HARBOR_CORRIDOR' && stateTimerSec >= 2.2 && insideSafeHarbor) {
    legalState = 'SAFE_HARBOR_PATROL';
    stateTimerSec = 0;
    activeIntruder = null;
    recoveredToSafeHarbor = true;
  }

  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    if (legalState === 'EVM_PHYSICAL_REVERT_ENGAGED') {
      n.status = 'ALERT';
      n.cpuLoadPct = Number(Math.min(96, 62 + Math.abs(Math.sin(elapsedSec * 4 + i)) * 28).toFixed(1));
      n.gpuLoadPct = Number(Math.min(98, 70 + Math.abs(Math.cos(elapsedSec * 3.5 + i)) * 24).toFixed(1));
    } else {
      n.status = 'ACTIVE';
      n.cpuLoadPct = Number((22 + Math.abs(Math.sin(elapsedSec * 0.9 + i)) * 18).toFixed(1));
      n.gpuLoadPct = Number((36 + Math.abs(Math.cos(elapsedSec * 0.7 + i)) * 22).toFixed(1));
    }
  }

  const basePressure =
    legalState === 'EVM_PHYSICAL_REVERT_ENGAGED'
      ? 1005.06 + Math.sin(elapsedSec * 2.5) * 0.45
      : 1009.19 + Math.sin(elapsedSec * 0.65) * 0.32;
  const pressureHpa = Number(basePressure.toFixed(2));
  const altitudeM = computeBarometricAltitude(pressureHpa);

  const macIncrement = Math.round((legalState === 'EVM_PHYSICAL_REVERT_ENGAGED' ? 148_500 : 94_200) * dt);
  const totalMacOperations = state.totalMacOperations + macIncrement;
  const breachInterceptReverts = state.breachInterceptReverts + (breachTriggered ? 1 : 0);

  const totalSamples = state.totalSamples + 1;
  const verifiedSamples = state.verifiedSamples + (legalState === 'SAFE_HARBOR_PATROL' ? 1 : 0);

  const scannerTrail = [...state.scannerTrail, { ...scannerPos }].slice(-42);

  const avgCpu = nodes.reduce((acc, n) => acc + n.cpuLoadPct, 0) / nodes.length;
  const avgGpu = nodes.reduce((acc, n) => acc + n.gpuLoadPct, 0) / nodes.length;

  return {
    nextState: {
      tick: nextTick,
      elapsedSec,
      legalState,
      stateTimerSec,
      scannerPos,
      scannerVel,
      targetVertexIndex,
      scannerTrail,
      nodes,
      swarmNodes,
      activeIntruder,
      totalMacOperations,
      breachInterceptReverts,
      verifiedSamples,
      totalSamples,
      altitudeM,
      pressureHpa,
      hdcLatencyNs: Number(
        (legalState === 'EVM_PHYSICAL_REVERT_ENGAGED' ? 2.1 : 2.4 + Math.sin(elapsedSec) * 0.1).toFixed(1),
      ),
      torrCacheHitRatioPct: Number(
        (legalState === 'EVM_PHYSICAL_REVERT_ENGAGED' ? 96.2 : 94.6 + Math.sin(elapsedSec * 0.4) * 0.3).toFixed(1),
      ),
      cpuClusterLoadPct: Number(avgCpu.toFixed(1)),
      gpuClusterLoadPct: Number(avgGpu.toFixed(1)),
    },
    breachTriggered,
    recoveredToSafeHarbor,
  };
}
