/**
 * Veklom Protective Dome CLI (Canonical Contract Wrapper)
 * Wraps the exact same deterministic functions used by the UI and test suite:
 * - evaluateGuardSpine (RCPT-1410 Constant-Time LUT)
 * - evaluatePlane1OuterDome .. evaluatePlane5PostQuantumQuorum
 *
 * Exit codes:
 *   0 = PASS / ALLOW
 *   1 = BLOCK / ESCALATE / CHALLENGE (fail-closed)
 *   2 = Usage / argument error
 */

import { evaluateGuardSpine, RCPT_1410_META } from '../lib/rcpt1410Guard';
import {
  evaluatePlane1OuterDome,
  evaluatePlane2KernelWall,
  evaluatePlane3TeeIsolation,
  evaluatePlane4PhysicalEmsec,
  evaluatePlane5PostQuantumQuorum,
} from '../lib/protectiveDomeEngine';
import { evaluateWindowsHostPosture } from '../lib/windowsNativeAdapter';

const args = process.argv.slice(2);
const jsonMode = args.includes('--json');
const command = args.find((a) => !a.startsWith('--')) ?? 'help';

function emit(payload: unknown, exitCode: number): never {
  if (jsonMode) {
    console.log(JSON.stringify(payload, null, 2));
  } else if (typeof payload === 'string') {
    console.log(payload);
  } else {
    console.log(JSON.stringify(payload, null, 2));
  }
  process.exit(exitCode);
}

switch (command) {
  case 'status': {
    const status = {
      service: 'veklom-sovereign-perimeter',
      receipt: RCPT_1410_META.sourceReceiptId,
      epoch: RCPT_1410_META.epoch,
      digest: RCPT_1410_META.rfc8785Digest,
      parityHash: RCPT_1410_META.parityHash,
      status: RCPT_1410_META.status,
      planes: {
        plane1: 'LOGIC_VERIFIED',
        plane2: 'LOGIC_VERIFIED / KERNEL_GATED',
        plane3: 'LOGIC_VERIFIED / HARDWARE_GATED',
        plane4: 'LOGIC_VERIFIED / LAB_GATED',
        plane5: 'CRYPTO_UNIT_VERIFIED / CHAIN_GATED',
      },
    };
    emit(
      jsonMode
        ? status
        : `Veklom Protective Dome · ${status.receipt} (Epoch ${status.epoch}) · ${status.status}\nDigest: ${status.digest}\nSee ASSURANCE_SCORECARD.md for plane-by-plane verification gates.`,
      0,
    );
  }

  case 'verify': {
    const p1 = evaluatePlane1OuterDome({
      anonymizerScore: 0,
      rpkiValid: true,
      rmpCoordX: 1,
      rmpCoordY: 2,
      rmpAltitudeM: 100,
    });
    const p2 = evaluatePlane2KernelWall({
      memoryUtilPct: 45,
      psiFullAvg10: 0.2,
      deltaWsMbPerSec: 0.5,
      landlockLayers: 8,
    });
    const p3 = evaluatePlane3TeeIsolation({
      tcbVersion: 12,
      minRequiredTcbVersion: 10,
      biosMemoryRoutingLocked: true,
      freshNonceVerified: true,
      egressTargetIp: '203.0.113.10',
    });
    const p4 = evaluatePlane4PhysicalEmsec({
      topology: 'ONE_WAY_DIODE',
      attenuationDb: 105,
      stoResponseMs: 1.4,
    });
    const p5 = evaluatePlane5PostQuantumQuorum({
      mlDsaVerificationCostUsd: 0.015,
      validQuorumSignatures: 3,
      requiredQuorum: 3,
      hybridKemEnabled: true,
    });
    const lut = evaluateGuardSpine({
      updates_per_sec: 75000,
      active_contexts: 12,
      lock_contention: 750,
    });

    const results = { p1, p2, p3, p4, p5, rcpt1410: lut };
    const allAllowed = p1.allowed && p2.allowed && p3.allowed && p4.allowed && p5.allowed && lut.allowed;

    if (jsonMode) {
      emit({ ok: allAllowed, results }, allAllowed ? 0 : 1);
    }

    const lines = [
      `Plane 1: ${p1.allowed ? 'ALLOW' : 'BLOCK'} (${p1.ruleId})`,
      `Plane 2: ${p2.allowed ? 'ALLOW' : 'BLOCK'} (${p2.ruleId})`,
      `Plane 3: ${p3.allowed ? 'ALLOW' : 'BLOCK'} (${p3.ruleId})`,
      `Plane 4: ${p4.allowed ? 'ALLOW' : 'BLOCK'} (${p4.ruleId})`,
      `Plane 5: ${p5.allowed ? 'ALLOW' : 'BLOCK'} (${p5.ruleId})`,
      `RCPT-1410 LUT: ${lut.allowed ? 'ALLOW' : 'BLOCK'} (${lut.rule_id})`,
    ];
    emit(lines.join('\n'), allAllowed ? 0 : 1);
  }

  case 'windows-check': {
    const posture = evaluateWindowsHostPosture({
      vbsEnabled: true,
      hvciEnabled: true,
      enclaveDebuggable: false,
      pointerValidatedOutsideVtl1: true,
      acgEnabled: true,
      cigEnabled: true,
      cetShadowStackEnabled: true,
      win32kLockdownEnabled: true,
      etwTiDirectToVtl1: true,
      wfpPolicyInVtl1: true,
      secureBootEnabled: true,
      tpmPcrBound: true,
    });
    if (jsonMode) {
      emit(posture, posture.allowed ? 0 : 1);
    }
    emit(
      `Windows Native Posture (baseline profile): ${posture.decision}\n${posture.summary}`,
      posture.allowed ? 0 : 1,
    );
  }

  case 'help': {
    emit(
      [
        'Veklom Protective Dome CLI',
        'Usage: tsx src/cli/domeCli.ts <command> [--json]',
        '',
        'Commands:',
        '  status         Show receipt digest, epoch, and plane assurance labels',
        '  verify         Run deterministic baseline verification across Planes 1-5 and RCPT-1410',
        '  windows-check  Evaluate the Windows VTL 1 / TPM 2.0 posture baseline',
        '  help           Show this help message',
      ].join('\n'),
      0,
    );
  }

  default: {
    emit(`Unknown command: ${command}. Run with "help" for usage.`, 2);
  }
}
