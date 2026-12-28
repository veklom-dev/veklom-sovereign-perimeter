/**
 * Thin Windows-Native Adapter for the 5-Plane Protective Dome.
 * Evaluates Windows VBS Enclave, process mitigation, ETW-TI, WFP, offline TPM 2.0,
 * and Azure IP Co-Sell readiness invariants — without duplicating the core engine.
 *
 * NOTE: This module validates reported host posture deterministically in software.
 * Live VTL 1 enclave loading (enclaveapi.h / vertdll.dll) and Ring 0 WFP callouts
 * require native C++/Rust Windows binaries signed by trusted roots.
 */

export interface WindowsHostPosture {
  vbsEnabled: boolean;
  hvciEnabled: boolean;
  enclaveDebuggable: boolean;
  pointerValidatedOutsideVtl1: boolean;
  acgEnabled: boolean;
  cigEnabled: boolean;
  cetShadowStackEnabled: boolean;
  win32kLockdownEnabled: boolean;
  etwTiDirectToVtl1: boolean;
  wfpPolicyInVtl1: boolean;
  secureBootEnabled: boolean;
  tpmPcrBound: boolean;
}

export interface WindowsPostureVerdict {
  allowed: boolean;
  decision: 'ALLOW' | 'BLOCK';
  failedChecks: string[];
  summary: string;
}

export function evaluateWindowsHostPosture(posture: WindowsHostPosture): WindowsPostureVerdict {
  const failedChecks: string[] = [];

  if (!posture.vbsEnabled) failedChecks.push('VBS_DISABLED');
  if (!posture.hvciEnabled) failedChecks.push('HVCI_DISABLED');
  if (posture.enclaveDebuggable) failedChecks.push('ENCLAVE_DEBUG_FLAG_FORBIDDEN');
  if (!posture.pointerValidatedOutsideVtl1) failedChecks.push('VTL1_POINTER_RANGE_UNCHECKED');
  if (!posture.acgEnabled) failedChecks.push('ACG_MISSING');
  if (!posture.cigEnabled) failedChecks.push('CIG_MISSING');
  if (!posture.cetShadowStackEnabled) failedChecks.push('CET_SHADOW_STACK_MISSING');
  if (!posture.win32kLockdownEnabled) failedChecks.push('WIN32K_LOCKDOWN_MISSING');
  if (!posture.etwTiDirectToVtl1) failedChecks.push('ETW_TI_NOT_ISOLATED_IN_VTL1');
  if (!posture.wfpPolicyInVtl1) failedChecks.push('WFP_POLICY_EXPOSED_IN_VTL0');
  if (!posture.secureBootEnabled) failedChecks.push('SECURE_BOOT_DISABLED');
  if (!posture.tpmPcrBound) failedChecks.push('TPM_PCR_UNBOUND');

  const allowed = failedChecks.length === 0;
  return {
    allowed,
    decision: allowed ? 'ALLOW' : 'BLOCK',
    failedChecks,
    summary: allowed
      ? 'Windows VTL 1 enclave posture, process mitigations, ETW-TI/WFP isolation, and offline TPM 2.0 root-of-trust verified.'
      : `Windows posture failed closed (${failedChecks.length} check(s)): ${failedChecks.join(', ')}`,
  };
}

export interface AzureCoSellReadiness {
  qualified: boolean;
  trailing12mAcrUsd: number;
  nativeInfraSharePct: number;
  gaps: string[];
}

export function evaluateAzureIpCoSellReadiness(
  trailing12mAcrUsd: number,
  nativeInfraSharePct: number,
): AzureCoSellReadiness {
  const gaps: string[] = [];
  if (!Number.isFinite(trailing12mAcrUsd) || trailing12mAcrUsd < 100_000) {
    gaps.push('ACR_BELOW_100K_USD');
  }
  if (!Number.isFinite(nativeInfraSharePct) || nativeInfraSharePct <= 50) {
    gaps.push('NATIVE_INFRA_SHARE_NOT_OVER_50_PCT');
  }
  return {
    qualified: gaps.length === 0,
    trailing12mAcrUsd,
    nativeInfraSharePct,
    gaps,
  };
}
