export type LegalState =
  | 'SAFE_HARBOR_PATROL'
  | 'EVM_PHYSICAL_REVERT_ENGAGED'
  | 'RE_ENTERING_SAFE_HARBOR_CORRIDOR';

export type UserRole = 'ADMIN' | 'OPERATOR' | 'AUDITOR';

export type AgentDeployStage =
  | 'IDLE'
  | 'CONNECTING_BACKEND'
  | 'RUNNER_DEPLOYING_NODES'
  | 'MESH_SEALING_DOME'
  | 'FORCE_FIELD_ACTIVE';

export interface Vec2 {
  x: number;
  y: number;
}

export interface PerimeterNode {
  id: string;
  label: string;
  vertexIndex: number;
  position: Vec2;
  status: 'UNPROVISIONED' | 'DEPLOYING' | 'ACTIVE' | 'ALERT' | 'QUARANTINED';
  computeTier: 'CPU_HOST' | 'GPU_VULKAN' | 'SRAM_CIM_8T';
  cpuLoadPct: number;
  gpuLoadPct: number;
  pqcKeyFingerprint: string;
  ed25519KeyId: string;
  lastScanMs: number;
  latencyNs: number;
}

export interface PeerSwarmNode {
  id: string;
  label: string;
  position: Vec2;
  angleRad: number;
  orbitRadius: number;
  syncLagMs: number;
  replicas: number;
}

export interface IntruderContact {
  id: string;
  sourceIp: string;
  deviceId: string;
  vectorType:
    | 'PERIMETER_CROSSING'
    | 'SPEND_CAP_ASSAULT'
    | 'OPTICAL_SPOOF_REPLAY'
    | 'UNAUTHORIZED_SOCKET'
    | 'SPATIAL_DRIFT_WIND_SHEAR';
  position: Vec2;
  detectedAt: string;
  actionTaken: 'SHIELD_CLAMP_OFFLINE' | 'EVM_HARD_REVERT' | 'KERNEL_SIGKILL';
  lossUsd: number;
  requestedUsd?: number;
  dailyCapUsd?: number;
  blockNumber: number;
}

export interface GnomledgerBlock {
  blockNumber: number;
  timestamp: string;
  epoch: number;
  eventType:
    | 'PERIMETER_DEPLOYED'
    | 'BOUNDARY_BREACH_REVERT'
    | 'EPOCH_ROTATED'
    | 'FAILSAFE_RECERTIFIED'
    | 'SPEND_CAP_CLAMP';
  legalState: LegalState;
  summary: string;
  imuPos: Vec2;
  altitudeM: number;
  pressureHpa: number;
  clopperPearsonLowerPct: number;
  clopperPearsonUpperPct: number;
  deltaConsequenceUsd: number;
  intruder?: IntruderContact;
  canonicalPayload: string;
  payloadSha256: string;
  previousHash: string;
  merkleRoot: string;
  ed25519SignatureHex: string;
  pqcHybridSealHex: string;
  pqcAlgorithm: string;
  fre902Compliant: boolean;
}

export interface PagerDutyAlertRecord {
  id: string;
  timestamp: string;
  severity: 'critical' | 'error' | 'warning';
  summary: string;
  dedupKey: string;
  deliveryMode: 'LIVE_PAGERDUTY_V2' | 'SOVEREIGN_LOCAL_QUEUE';
  httpStatus: number;
  acknowledged: boolean;
  blockNumber: number;
}

export interface BackendConnectionState {
  targetMode: 'SOVEREIGN_LOCAL' | 'EXTERNAL_HTTPS';
  targetUrl: string;
  connected: boolean;
  deployStage: AgentDeployStage;
  lastHandshakeAt: string | null;
  measuredRttMs: number | null;
  httpStatus: number | null;
  tlsVerified: boolean;
  runnerAgentId: string;
  meshAgentId: string;
  epochId: number;
  pqcCipherSuite: string;
  agentLogs: Array<{
    id: string;
    timestamp: string;
    agent: 'RUNNER_AGENT' | 'MESH_AGENT' | 'LAW_ZERO_SINK' | 'PQC_HANDSHAKE';
    message: string;
    level: 'info' | 'success' | 'warn' | 'critical';
  }>;
}

export interface TelemetryPoint {
  ts: number;
  macOpsPerSec: number;
  hdcLatencyNs: number;
  torrHitRatioPct: number;
  altitudeM: number;
  pressureHpa: number;
  cpuPct: number;
  gpuPct: number;
  breachActive: number;
}

export interface PerimeterSnapshot {
  tick: number;
  timestamp: string;
  legalState: LegalState;
  flightStateLabel: string;
  scannerPos: Vec2;
  scannerVel: Vec2;
  scannerTargetVertex: number;
  scannerTrail: Vec2[];
  polygon: Vec2[];
  nodes: PerimeterNode[];
  swarmNodes: PeerSwarmNode[];
  activeIntruder: IntruderContact | null;
  neutralizedContacts: IntruderContact[];
  epoch: number;
  totalMacOperations: number;
  breachInterceptReverts: number;
  latestBlockNumber: number;
  latestBlockHashShort: string;
  altitudeM: number;
  pressureHpa: number;
  clopperPearsonPct: number;
  clopperPearsonLowerPct: number;
  clopperPearsonUpperPct: number;
  hdcLatencyNs: number;
  torrCacheHitRatioPct: number;
  cpuClusterLoadPct: number;
  gpuClusterLoadPct: number;
  vaultEncryptedBytes: number;
  vaultCipher: 'AES-256-GCM';
  vaultRecordCount: number;
  pqcSuite: string;
  backend: BackendConnectionState;
  raftSlab: RaftSlabTelemetry;
}

export interface BackgroundEngineStatus {
  id:
    | 'INGRESS_RADAR'
    | 'MEMORY_BARRIER'
    | 'VAULT_TOKEN_AUDITOR'
    | 'EGRESS_FILTER'
    | 'CONTINUITY_NOTARY';
  label: string;
  cadenceLabel: string;
  measuredLatencyLabel: string;
  status: 'NOMINAL' | 'INTERCEPTING';
  cyclesCompleted: number;
}

export interface LawZeroExecutionSink {
  id: 'ON_CHAIN_EVM' | 'VIRTUAL_DB' | 'HOST_EBPF_LSM' | 'WEB_SAB_WORKER' | 'PHYSICAL_STO';
  layer: string;
  mechanism: string;
  latencyLabel: string;
  state: 'ARMED_FAIL_CLOSED' | 'CLAMP_ENGAGED';
}

export interface RingBufCheckpoint {
  seq: number;
  timestamp: string;
  committed: boolean;
  legalState: LegalState;
  epoch: number;
  spatialKqlInside: boolean;
  commitSha256: string;
}

export interface LsmEffectEvaluation {
  id: string;
  timestamp: string;
  rawInput: string;
  allowed: boolean;
  bypassedLexicalRadar: boolean;
  caughtAtStage: 'INGRESS_RADAR' | 'KERNEL_LSM_RESOLVED' | 'CLEARED';
  resolvedBinary: string | null;
  resolvedPath: string | null;
  resolvedSocket: string | null;
  deobfuscatedText: string;
  reason: string;
  cgroupFreeze: {
    enforced: boolean;
    mechanism: 'LSM_PRE_SYSCALL_DENY + CGROUP_FREEZE';
    targetPgid: number;
    cgroupEventsState: 'frozen 1' | 'frozen 0';
    freezeLatencyMs: number;
    sigstopBypassedRisk: 'ELIMINATED_NO_TOCTOH';
  };
  httpStatus: number;
  blockNumber?: number;
}

export interface RaftSlabTelemetry {
  architectureName: 'Epistemic Andon Architecture (Deterministic Containment Dome)';
  spatialStandards: {
    ieee2874: 'IEEE 2874-2025 (HSML + HSTP + Universal Domain Graph)';
    policyBinding: 'DATAVOC / ODRE Zero-Liability Safe Harbor';
    spatialKqlQuery: string;
    spatialKqlInside: boolean;
    voronoiShards: number;
    lpwanFallbackReady: boolean;
  };
  ringBufWal: {
    mapType: 'BPF_MAP_TYPE_RINGBUF';
    tornReadsPrevented: number;
    latestSeq: number;
    latestCommitSha256: string;
    capacity: number;
  };
  cgroupContainment: {
    mode: 'cgroup.freeze + pgid + LSM pre-syscall';
    lastVerifiedEvents: 'frozen 1' | 'frozen 0';
    freezeLatencyMs: number;
    toctohClosed: boolean;
  };
  parallelEngines: BackgroundEngineStatus[];
  executionSinks: LawZeroExecutionSink[];
  recentLsmEvaluations: LsmEffectEvaluation[];
}

export interface AuthSessionInfo {
  authenticated: boolean;
  adminClaimed: boolean;
  envAdminConfigured: boolean;
  user: {
    id: string;
    username: string;
    role: UserRole;
    mfaVerified: boolean;
    mfaEnabled: boolean;
  } | null;
}

export type FirewallRuleType = 'COUNTRY' | 'IP_OR_CIDR' | 'DEVICE_ID';

export interface FirewallRule {
  id: string;
  type: FirewallRuleType;
  value: string;
  label: string;
  action: 'DENY_SHUTDOWN';
  enabled: boolean;
  createdAt: string;
  hitCount: number;
}

export interface AccessAttemptRecord {
  id: string;
  timestamp: string;
  sourceIp: string;
  countryCode: string;
  deviceId: string;
  resourcePath: string;
  decision: 'ALLOWED' | 'BLOCKED_SHUTDOWN';
  matchedRuleId?: string;
  matchedRuleLabel?: string;
  httpStatus: number;
  blockNumber?: number;
}

export type WidgetSizeMode = 'full' | 'compact' | 'mini';

