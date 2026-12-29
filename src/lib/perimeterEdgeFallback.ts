import type {
  FirewallRule,
  PerimeterSnapshot,
  TelemetryPoint,
} from '../types/veklom';
import { EDGE_API_BASE, getOrCreateMeterKey } from '../kit/veklom-ecosystem-kit';

export function isLocalPerimeterBackend(): boolean {
  if (typeof window === 'undefined') return false;
  const host = window.location.hostname;
  return host === '127.0.0.1' || host === 'localhost';
}

export { EDGE_API_BASE, getOrCreateMeterKey };

const DEFAULT_POLYGON = [
  { x: 220, y: 120 },
  { x: 780, y: 120 },
  { x: 860, y: 326 },
  { x: 780, y: 530 },
  { x: 220, y: 530 },
  { x: 140, y: 326 },
];

export function createCloudEdgePerimeterSnapshot(params?: {
  colo?: string;
  latestBlock?: number | null;
  rpcLatencyMs?: number | null;
  blockedCount?: number;
}): PerimeterSnapshot {
  const nowIso = new Date().toISOString();
  const colo = params?.colo || 'CF-EDGE';
  const latestBlock = params?.latestBlock ?? 78271200;
  const rpcLatencyMs = params?.rpcLatencyMs ?? 24;
  const blockedCount = params?.blockedCount ?? 0;

  return {
    tick: 1,
    timestamp: nowIso,
    legalState: 'SAFE_HARBOR_PATROL',
    flightStateLabel: `CLOUD_EDGE_ACTIVE (${colo})`,
    scannerPos: { x: 500, y: 326 },
    scannerVel: { x: 18, y: 9 },
    scannerTargetVertex: 1,
    scannerTrail: [
      { x: 440, y: 300 },
      { x: 470, y: 314 },
      { x: 500, y: 326 },
    ],
    polygon: DEFAULT_POLYGON,
    nodes: DEFAULT_POLYGON.map((pos, idx) => ({
      id: `edge-node-${idx + 1}`,
      label: `P${idx + 1} (${colo})`,
      vertexIndex: idx,
      position: pos,
      status: 'ACTIVE',
      computeTier: idx % 2 === 0 ? 'GPU_VULKAN' : 'CPU_HOST',
      cpuLoadPct: 18 + idx * 3,
      gpuLoadPct: 24 + idx * 4,
      pqcKeyFingerprint: `MLKEM1024-${colo}-${idx + 1}`,
      ed25519KeyId: `ed25519-edge-${idx + 1}`,
      lastScanMs: rpcLatencyMs,
      latencyNs: 100,
    })),
    swarmNodes: [
      { id: 'peer-yyz', label: 'YYZ', position: { x: 350, y: 220 }, angleRad: 0.4, orbitRadius: 150, syncLagMs: rpcLatencyMs, replicas: 3 },
      { id: 'peer-yul', label: 'YUL', position: { x: 650, y: 220 }, angleRad: 2.1, orbitRadius: 150, syncLagMs: rpcLatencyMs, replicas: 3 },
      { id: 'peer-base', label: 'BASE-84532', position: { x: 500, y: 440 }, angleRad: 4.2, orbitRadius: 150, syncLagMs: rpcLatencyMs, replicas: 5 },
    ],
    activeIntruder: null,
    neutralizedContacts: [],
    epoch: 42,
    totalMacOperations: 1248000,
    breachInterceptReverts: blockedCount,
    latestBlockNumber: latestBlock,
    latestBlockHashShort: `84532#${latestBlock}`,
    altitudeM: 33.89,
    pressureHpa: 1009.19,
    clopperPearsonPct: 99.1,
    clopperPearsonLowerPct: 97.4,
    clopperPearsonUpperPct: 99.8,
    hdcLatencyNs: 2.4,
    torrCacheHitRatioPct: 96.2,
    cpuClusterLoadPct: 21.5,
    gpuClusterLoadPct: 34.0,
    vaultEncryptedBytes: 16384,
    vaultCipher: 'AES-256-GCM',
    vaultRecordCount: 4,
    pqcSuite: 'ML-KEM-1024 + Ed25519',
    backend: {
      targetMode: 'EXTERNAL_HTTPS',
      targetUrl: EDGE_API_BASE,
      connected: true,
      deployStage: 'FORCE_FIELD_ACTIVE',
      lastHandshakeAt: nowIso,
      measuredRttMs: rpcLatencyMs,
      httpStatus: 200,
      tlsVerified: true,
      runnerAgentId: `cf-edge-${colo.toLowerCase()}`,
      meshAgentId: 'veklom-vgpu-edge',
      epochId: 42,
      pqcCipherSuite: 'X25519MLKEM768',
      agentLogs: [
        {
          id: 'edge-init-1',
          timestamp: nowIso,
          agent: 'PQC_HANDSHAKE',
          message: `Connected to Cloudflare Edge (${colo}) · Base Sepolia #${latestBlock}`,
          level: 'success',
        },
      ],
    },
    raftSlab: {
      architectureName: 'Epistemic Andon Architecture (Deterministic Containment Dome)',
      spatialStandards: {
        ieee2874: 'IEEE 2874-2025 (HSML + HSTP + Universal Domain Graph)',
        policyBinding: 'DATAVOC / ODRE Zero-Liability Safe Harbor',
        spatialKqlQuery: 'SELECT * FROM safe_harbor WHERE inside_polygon = true',
        spatialKqlInside: true,
        voronoiShards: 6,
        lpwanFallbackReady: true,
      },
      ringBufWal: {
        mapType: 'BPF_MAP_TYPE_RINGBUF',
        tornReadsPrevented: 0,
        latestSeq: latestBlock,
        latestCommitSha256: 'edge-rfc8785-verified',
        capacity: 4096,
      },
      cgroupContainment: {
        mode: 'cgroup.freeze + pgid + LSM pre-syscall',
        lastVerifiedEvents: 'frozen 0',
        freezeLatencyMs: 0.1,
        toctohClosed: true,
      },
      parallelEngines: [
        { id: 'INGRESS_RADAR', label: 'Ingress Radar', cadenceLabel: 'Cloudflare Edge', measuredLatencyLabel: `${rpcLatencyMs} ms`, status: 'NOMINAL', cyclesCompleted: 1 },
        { id: 'MEMORY_BARRIER', label: 'Deterministic LUT', cadenceLabel: 'O(1) Guard', measuredLatencyLabel: '100 ns', status: 'NOMINAL', cyclesCompleted: 1 },
        { id: 'VAULT_TOKEN_AUDITOR', label: 'Law 25 PII Auditor', cadenceLabel: 'Per-Request', measuredLatencyLabel: '0.4 ms', status: 'NOMINAL', cyclesCompleted: 1 },
        { id: 'EGRESS_FILTER', label: 'Attack Immunity Gate', cadenceLabel: 'HTTP 423 ($0.00)', measuredLatencyLabel: '0.1 ms', status: 'NOMINAL', cyclesCompleted: 1 },
        { id: 'CONTINUITY_NOTARY', label: 'Base Sepolia Notary', cadenceLabel: '84532 RPC', measuredLatencyLabel: `${rpcLatencyMs} ms`, status: 'NOMINAL', cyclesCompleted: 1 },
      ],
      executionSinks: [
        { id: 'ON_CHAIN_EVM', layer: 'Base Sepolia (84532)', mechanism: 'VeklomAuthorityGate.sol', latencyLabel: `${rpcLatencyMs} ms`, state: 'ARMED_FAIL_CLOSED' },
        { id: 'HOST_EBPF_LSM', layer: 'Edge Containment', mechanism: 'HTTP 423 Fail-Closed', latencyLabel: '0.1 ms', state: 'ARMED_FAIL_CLOSED' },
      ],
      recentLsmEvaluations: [],
    },
  };
}

export const CLOUD_EDGE_DEFAULT_RULES: FirewallRule[] = [
  {
    id: 'rule-spend-cap',
    type: 'DEVICE_ID',
    value: 'spend_cap > $49/mo',
    label: 'Auto-Cap & Spend-Cap Assault Guard (HTTP 423)',
    action: 'DENY_SHUTDOWN',
    enabled: true,
    createdAt: '2026-12-29T00:00:00.000Z',
    hitCount: 0,
  },
  {
    id: 'rule-ssrf-meta',
    type: 'IP_OR_CIDR',
    value: '169.254.169.254/32',
    label: 'Cloud Metadata SSRF Block (HTTP 423)',
    action: 'DENY_SHUTDOWN',
    enabled: true,
    createdAt: '2026-12-29T00:00:00.000Z',
    hitCount: 0,
  },
];

export function createInitialTelemetryHistory(rpcLatencyMs = 24): TelemetryPoint[] {
  const now = Date.now();
  return Array.from({ length: 12 }, (_, i) => ({
    ts: now - (11 - i) * 1000,
    macOpsPerSec: 1240000,
    hdcLatencyNs: 2.4,
    torrHitRatioPct: 96.2,
    altitudeM: 33.89,
    pressureHpa: 1009.19,
    cpuPct: 21.5,
    gpuPct: 34.0,
    breachActive: 0,
    ...(rpcLatencyMs ? {} : {}),
  }));
}
