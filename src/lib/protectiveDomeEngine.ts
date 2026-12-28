/**
 * 5-Plane Protective Dome Deterministic Policy & Verification Engine
 * Synthesizes Planes 1–5 of the Protective Dome Blueprint into pure,
 * fail-closed, finite-checked functions with zero mock/random behavior.
 */

export type GateAction = 'ALLOW' | 'CHALLENGE' | 'LOG' | 'BLOCK' | 'ESCALATE';

export interface PlaneVerdict {
  plane: 1 | 2 | 3 | 4 | 5;
  action: GateAction;
  allowed: boolean;
  ruleId: string;
  reason: string;
}

// ---------------------------------------------------------------------------
// Plane 1: Outer Perimeter Coherence & Sovereign Routing
// ---------------------------------------------------------------------------
export interface Plane1Input {
  anonymizerScore: number; // 0..99 (MaxMind confidence)
  rpkiValid: boolean;
  rmpCoordX: number;
  rmpCoordY: number;
  rmpAltitudeM: number;
}

export function evaluatePlane1OuterDome(input: Plane1Input): PlaneVerdict {
  if (
    !Number.isFinite(input.anonymizerScore) ||
    !Number.isFinite(input.rmpCoordX) ||
    !Number.isFinite(input.rmpCoordY) ||
    !Number.isFinite(input.rmpAltitudeM)
  ) {
    return {
      plane: 1,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P1-NON-FINITE',
      reason: 'IEEE-754 NaN/Infinity payload dropped with zero ACK (< 50 us RMP gate).',
    };
  }
  if (!input.rpkiValid) {
    return {
      plane: 1,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P1-RPKI-ROV-DROP',
      reason: 'Invalid RPKI Route Origin Authorization rejected in strict ROV drop mode.',
    };
  }
  if (input.anonymizerScore >= 51) {
    return {
      plane: 1,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P1-ANONYMIZER-BLOCK',
      reason: `MaxMind anonymizer score ${input.anonymizerScore} in block range (51-99).`,
    };
  }
  if (input.anonymizerScore >= 31) {
    return {
      plane: 1,
      action: 'CHALLENGE',
      allowed: false,
      ruleId: 'P1-ANONYMIZER-CHALLENGE',
      reason: `MaxMind anonymizer score ${input.anonymizerScore} requires FIDO2 / Privacy Pass attestation.`,
    };
  }
  return {
    plane: 1,
    action: input.anonymizerScore >= 1 ? 'LOG' : 'ALLOW',
    allowed: true,
    ruleId: 'P1-ALLOW',
    reason: 'Outer coherence, RPKI ROV, and RMP coordinates verified.',
  };
}

// ---------------------------------------------------------------------------
// Plane 2: Kernel Wall (cgroups v2 23%/68% QoS + Landlock <= 16 layers)
// ---------------------------------------------------------------------------
export interface Plane2Input {
  memoryUtilPct: number; // 0..100
  psiFullAvg10: number; // %
  deltaWsMbPerSec: number;
  landlockLayers: number;
}

export const CGROUPS_MEMORY_LOW_PCT = 23;
export const CGROUPS_MEMORY_HIGH_PCT = 68;
export const LANDLOCK_MAX_LAYERS = 16;

export function evaluatePlane2KernelWall(input: Plane2Input): PlaneVerdict {
  if (
    !Number.isFinite(input.memoryUtilPct) ||
    !Number.isFinite(input.psiFullAvg10) ||
    !Number.isFinite(input.deltaWsMbPerSec) ||
    !Number.isFinite(input.landlockLayers)
  ) {
    return {
      plane: 2,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P2-NON-FINITE',
      reason: 'Malformed kernel telemetry rejected (fail-closed).',
    };
  }
  if (input.landlockLayers > LANDLOCK_MAX_LAYERS || input.landlockLayers < 0) {
    return {
      plane: 2,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P2-LANDLOCK-E2BIG',
      reason: `Landlock ruleset stack (${input.landlockLayers}) exceeds kernel cap of ${LANDLOCK_MAX_LAYERS} (E2BIG).`,
    };
  }
  if (input.memoryUtilPct >= CGROUPS_MEMORY_HIGH_PCT) {
    return {
      plane: 2,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P2-CGROUP-MEM-HIGH',
      reason: `Memory utilization ${input.memoryUtilPct}% crossed ${CGROUPS_MEMORY_HIGH_PCT}% high watermark; reclaim/freeze triggered.`,
    };
  }
  if (input.psiFullAvg10 > 0.8 || input.deltaWsMbPerSec > 2.3) {
    return {
      plane: 2,
      action: 'ESCALATE',
      allowed: false,
      ruleId: 'P2-PSI-OOM-WARNING',
      reason: 'Early OOM phase-transition signature detected (PSI > 0.8% or dWS/dt > 2.3 MB/s).',
    };
  }
  return {
    plane: 2,
    action: 'ALLOW',
    allowed: true,
    ruleId: 'P2-ALLOW',
    reason: 'Kernel QoS (23%/68%), PSI pressure, and Landlock stack within bounds.',
  };
}

// ---------------------------------------------------------------------------
// Plane 3: MicroVM & Hardware TEE (IETF RATS RFC 9334)
// ---------------------------------------------------------------------------
export interface Plane3Input {
  tcbVersion: number;
  minRequiredTcbVersion: number;
  biosMemoryRoutingLocked: boolean;
  freshNonceVerified: boolean;
  egressTargetIp: string;
}

export function evaluatePlane3TeeIsolation(input: Plane3Input): PlaneVerdict {
  if (input.egressTargetIp === '169.254.169.254' || input.egressTargetIp.startsWith('169.254.')) {
    return {
      plane: 3,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P3-IMDS-BLOCKED',
      reason: 'Host-mediated egress proxy blocked link-local metadata endpoint (169.254.169.254).',
    };
  }
  if (!input.freshNonceVerified) {
    return {
      plane: 3,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P3-RATS-STALE-NONCE',
      reason: 'IETF RATS (RFC 9334) attestation rejected: stale or missing freshness nonce.',
    };
  }
  if (!input.biosMemoryRoutingLocked) {
    return {
      plane: 3,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P3-BIOS-UNLOCKED-MIOR',
      reason: 'Unlocked BIOS memory routing rejected (CVE-2026-0462 Mior mitigation).',
    };
  }
  if (
    !Number.isFinite(input.tcbVersion) ||
    !Number.isFinite(input.minRequiredTcbVersion) ||
    input.tcbVersion < input.minRequiredTcbVersion
  ) {
    return {
      plane: 3,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P3-TCB-FLOOR',
      reason: `Host TCB (${input.tcbVersion}) below minimum verified floor (${input.minRequiredTcbVersion}).`,
    };
  }
  return {
    plane: 3,
    action: 'ALLOW',
    allowed: true,
    ruleId: 'P3-ALLOW',
    reason: 'IETF RATS TCB baseline, nonce freshness, and MicroVM egress chokepoint verified.',
  };
}

// ---------------------------------------------------------------------------
// Plane 4: Physical Air-Gap & EMSEC
// ---------------------------------------------------------------------------
export function computeSlotShieldingEffectivenessDb(wavelengthM: number, slotApertureM: number): number {
  if (!Number.isFinite(wavelengthM) || !Number.isFinite(slotApertureM) || wavelengthM <= 0 || slotApertureM <= 0) {
    return 0;
  }
  return 20 * Math.log10(wavelengthM / (2 * slotApertureM));
}

export interface Plane4Input {
  topology: 'ONE_WAY_DIODE' | 'OPPOSING_DIODES_BACK_TO_BACK' | 'ACCREDITED_CDS' | 'COLD_AIR_GAP';
  attenuationDb: number;
  stoResponseMs: number;
}

export function evaluatePlane4PhysicalEmsec(input: Plane4Input): PlaneVerdict {
  if (input.topology === 'OPPOSING_DIODES_BACK_TO_BACK') {
    return {
      plane: 4,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P4-OPPOSING-DIODES-ANTIPATTERN',
      reason: 'Opposing back-to-back optical diodes are prohibited; use an accredited Cross-Domain Solution (CDS).',
    };
  }
  if (!Number.isFinite(input.attenuationDb) || input.attenuationDb < 100) {
    return {
      plane: 4,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P4-EMSEC-BELOW-SDIP27A',
      reason: `Shielding attenuation ${input.attenuationDb} dB is below NATO SDIP-27 Level A (> 100 dB).`,
    };
  }
  if (!Number.isFinite(input.stoResponseMs) || input.stoResponseMs >= 2.0) {
    return {
      plane: 4,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P4-STO-LATENCY-CAP',
      reason: `Dual STO1/STO2 cut latency (${input.stoResponseMs} ms) exceeds 2.0 ms physical safety bound.`,
    };
  }
  return {
    plane: 4,
    action: 'ALLOW',
    allowed: true,
    ruleId: 'P4-ALLOW',
    reason: 'Optical/physical isolation, SDIP-27 Level A (> 100 dB), and STO1/STO2 latency verified.',
  };
}

// ---------------------------------------------------------------------------
// Plane 5: Post-Quantum Final Key & Sovereign Alliance Quorum
// ---------------------------------------------------------------------------
export interface Plane5Input {
  mlDsaVerificationCostUsd: number;
  validQuorumSignatures: number;
  requiredQuorum: number; // e.g., 3 for 3-of-N or 8 for 8-of-N
  hybridKemEnabled: boolean;
}

export function evaluatePlane5PostQuantumQuorum(input: Plane5Input): PlaneVerdict {
  if (!input.hybridKemEnabled) {
    return {
      plane: 5,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P5-ORIGIN-GAP-CLASSICAL',
      reason: 'Classical-only TLS handshake rejected; X25519MLKEM768 (RFC 10024) required.',
    };
  }
  if (!Number.isFinite(input.mlDsaVerificationCostUsd) || input.mlDsaVerificationCostUsd > 0.02) {
    return {
      plane: 5,
      action: 'ESCALATE',
      allowed: false,
      ruleId: 'P5-L2-GAS-BUDGET',
      reason: `Base L2 ML-DSA-44 verification cost ($${input.mlDsaVerificationCostUsd}) exceeds $0.02 gate.`,
    };
  }
  if (
    !Number.isFinite(input.validQuorumSignatures) ||
    !Number.isFinite(input.requiredQuorum) ||
    input.requiredQuorum < 3 ||
    input.validQuorumSignatures < input.requiredQuorum
  ) {
    return {
      plane: 5,
      action: 'BLOCK',
      allowed: false,
      ruleId: 'P5-QUORUM-NOT-MET',
      reason: `Quorum not met (${input.validQuorumSignatures}/${input.requiredQuorum}); unilateral override prohibited (min 3-of-N).`,
    };
  }
  return {
    plane: 5,
    action: 'ALLOW',
    allowed: true,
    ruleId: 'P5-ALLOW',
    reason: 'Post-quantum transport, Base L2 ML-DSA-44 gas gate, and multi-party quorum verified.',
  };
}
