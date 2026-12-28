import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateAzureIpCoSellReadiness,
  evaluateWindowsHostPosture,
  type WindowsHostPosture,
} from './windowsNativeAdapter';

const HARDENED_WINDOWS_HOST: WindowsHostPosture = {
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
};

test('windowsNativeAdapter: allows fully hardened VTL 1 / TPM 2.0 host posture', () => {
  const res = evaluateWindowsHostPosture(HARDENED_WINDOWS_HOST);
  assert.equal(res.allowed, true);
  assert.equal(res.decision, 'ALLOW');
  assert.equal(res.failedChecks.length, 0);
});

test('windowsNativeAdapter: blocks debuggable enclave, unchecked VTL1 pointer, and missing mitigations', () => {
  const res = evaluateWindowsHostPosture({
    ...HARDENED_WINDOWS_HOST,
    enclaveDebuggable: true,
    pointerValidatedOutsideVtl1: false,
    etwTiDirectToVtl1: false,
    tpmPcrBound: false,
  });
  assert.equal(res.allowed, false);
  assert.equal(res.decision, 'BLOCK');
  assert.deepEqual(res.failedChecks, [
    'ENCLAVE_DEBUG_FLAG_FORBIDDEN',
    'VTL1_POINTER_RANGE_UNCHECKED',
    'ETW_TI_NOT_ISOLATED_IN_VTL1',
    'TPM_PCR_UNBOUND',
  ]);
});

test('windowsNativeAdapter: checks Azure IP Co-Sell readiness thresholds ($100k ACR, >50% native)', () => {
  assert.equal(evaluateAzureIpCoSellReadiness(100_000, 51).qualified, true);
  assert.equal(evaluateAzureIpCoSellReadiness(99_999, 60).qualified, false);
  assert.equal(evaluateAzureIpCoSellReadiness(150_000, 50).qualified, false);
});
