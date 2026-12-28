import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeSlotShieldingEffectivenessDb,
  evaluatePlane1OuterDome,
  evaluatePlane2KernelWall,
  evaluatePlane3TeeIsolation,
  evaluatePlane4PhysicalEmsec,
  evaluatePlane5PostQuantumQuorum,
} from './protectiveDomeEngine';

test('Plane 1: Outer coherence, RPKI ROV drop mode, and IEEE-754 finite gating', () => {
  assert.equal(
    evaluatePlane1OuterDome({ anonymizerScore: 0, rpkiValid: true, rmpCoordX: 1, rmpCoordY: 2, rmpAltitudeM: 100 }).allowed,
    true,
  );
  assert.equal(
    evaluatePlane1OuterDome({ anonymizerScore: 40, rpkiValid: true, rmpCoordX: 1, rmpCoordY: 2, rmpAltitudeM: 100 }).action,
    'CHALLENGE',
  );
  assert.equal(
    evaluatePlane1OuterDome({ anonymizerScore: 75, rpkiValid: true, rmpCoordX: 1, rmpCoordY: 2, rmpAltitudeM: 100 }).ruleId,
    'P1-ANONYMIZER-BLOCK',
  );
  assert.equal(
    evaluatePlane1OuterDome({ anonymizerScore: 0, rpkiValid: false, rmpCoordX: 1, rmpCoordY: 2, rmpAltitudeM: 100 }).ruleId,
    'P1-RPKI-ROV-DROP',
  );
  assert.equal(
    evaluatePlane1OuterDome({ anonymizerScore: 0, rpkiValid: true, rmpCoordX: Number.NaN, rmpCoordY: 0, rmpAltitudeM: 0 }).ruleId,
    'P1-NON-FINITE',
  );
});

test('Plane 2: cgroups v2 23%/68% QoS, PSI OOM warning, and Landlock <= 16 layers', () => {
  assert.equal(
    evaluatePlane2KernelWall({ memoryUtilPct: 45, psiFullAvg10: 0.2, deltaWsMbPerSec: 0.5, landlockLayers: 8 }).allowed,
    true,
  );
  assert.equal(
    evaluatePlane2KernelWall({ memoryUtilPct: 68, psiFullAvg10: 0.2, deltaWsMbPerSec: 0.5, landlockLayers: 8 }).ruleId,
    'P2-CGROUP-MEM-HIGH',
  );
  assert.equal(
    evaluatePlane2KernelWall({ memoryUtilPct: 50, psiFullAvg10: 0.9, deltaWsMbPerSec: 0.5, landlockLayers: 8 }).ruleId,
    'P2-PSI-OOM-WARNING',
  );
  assert.equal(
    evaluatePlane2KernelWall({ memoryUtilPct: 50, psiFullAvg10: 0.1, deltaWsMbPerSec: 0.5, landlockLayers: 17 }).ruleId,
    'P2-LANDLOCK-E2BIG',
  );
});

test('Plane 3: IETF RATS RFC 9334 TCB floor, Mior BIOS lock, and IMDS egress block', () => {
  assert.equal(
    evaluatePlane3TeeIsolation({
      tcbVersion: 12,
      minRequiredTcbVersion: 10,
      biosMemoryRoutingLocked: true,
      freshNonceVerified: true,
      egressTargetIp: '203.0.113.10',
    }).allowed,
    true,
  );
  assert.equal(
    evaluatePlane3TeeIsolation({
      tcbVersion: 12,
      minRequiredTcbVersion: 10,
      biosMemoryRoutingLocked: true,
      freshNonceVerified: true,
      egressTargetIp: '169.254.169.254',
    }).ruleId,
    'P3-IMDS-BLOCKED',
  );
  assert.equal(
    evaluatePlane3TeeIsolation({
      tcbVersion: 12,
      minRequiredTcbVersion: 10,
      biosMemoryRoutingLocked: false,
      freshNonceVerified: true,
      egressTargetIp: '203.0.113.10',
    }).ruleId,
    'P3-BIOS-UNLOCKED-MIOR',
  );
  assert.equal(
    evaluatePlane3TeeIsolation({
      tcbVersion: 9,
      minRequiredTcbVersion: 10,
      biosMemoryRoutingLocked: true,
      freshNonceVerified: true,
      egressTargetIp: '203.0.113.10',
    }).ruleId,
    'P3-TCB-FLOOR',
  );
});

test('Plane 4: Optical diodes, opposing-diode anti-pattern, SDIP-27 A, and STO1/STO2 latency', () => {
  assert.equal(
    evaluatePlane4PhysicalEmsec({ topology: 'ONE_WAY_DIODE', attenuationDb: 105, stoResponseMs: 1.4 }).allowed,
    true,
  );
  assert.equal(
    evaluatePlane4PhysicalEmsec({ topology: 'OPPOSING_DIODES_BACK_TO_BACK', attenuationDb: 105, stoResponseMs: 1.4 }).ruleId,
    'P4-OPPOSING-DIODES-ANTIPATTERN',
  );
  assert.equal(
    evaluatePlane4PhysicalEmsec({ topology: 'COLD_AIR_GAP', attenuationDb: 80, stoResponseMs: 1.4 }).ruleId,
    'P4-EMSEC-BELOW-SDIP27A',
  );
  assert.equal(
    evaluatePlane4PhysicalEmsec({ topology: 'ACCREDITED_CDS', attenuationDb: 110, stoResponseMs: 2.5 }).ruleId,
    'P4-STO-LATENCY-CAP',
  );
  // SE = 20 * log10(lambda / 2d)
  const se = computeSlotShieldingEffectivenessDb(2.0, 0.01);
  assert.equal(Math.round(se), 40);
});

test('Plane 5: X25519MLKEM768 origin gap, Base L2 gas gate, and 3-of-N quorum', () => {
  assert.equal(
    evaluatePlane5PostQuantumQuorum({
      mlDsaVerificationCostUsd: 0.015,
      validQuorumSignatures: 3,
      requiredQuorum: 3,
      hybridKemEnabled: true,
    }).allowed,
    true,
  );
  assert.equal(
    evaluatePlane5PostQuantumQuorum({
      mlDsaVerificationCostUsd: 0.015,
      validQuorumSignatures: 3,
      requiredQuorum: 3,
      hybridKemEnabled: false,
    }).ruleId,
    'P5-ORIGIN-GAP-CLASSICAL',
  );
  assert.equal(
    evaluatePlane5PostQuantumQuorum({
      mlDsaVerificationCostUsd: 0.05,
      validQuorumSignatures: 3,
      requiredQuorum: 3,
      hybridKemEnabled: true,
    }).ruleId,
    'P5-L2-GAS-BUDGET',
  );
  assert.equal(
    evaluatePlane5PostQuantumQuorum({
      mlDsaVerificationCostUsd: 0.015,
      validQuorumSignatures: 2,
      requiredQuorum: 3,
      hybridKemEnabled: true,
    }).ruleId,
    'P5-QUORUM-NOT-MET',
  );
});
