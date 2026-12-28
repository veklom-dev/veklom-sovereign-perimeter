import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DOME_CENTER,
  IEEE_2874_POLYGON,
  computeBarometricAltitude,
  computeClopperPearson95,
  createInitialEngineState,
  evaluateFirewallPolicy,
  evaluateLawZeroSpendClamp,
  matchIpOrCidr,
  pointInPolygon,
  stepAutonomousPerimeter,
} from './perimeterEngine';

test('pointInPolygon accurately classifies dome interior vs exterior breach coordinates', () => {
  assert.equal(pointInPolygon(DOME_CENTER, IEEE_2874_POLYGON), true);
  assert.equal(pointInPolygon({ x: 500, y: 200 }, IEEE_2874_POLYGON), true);
  assert.equal(pointInPolygon({ x: 100, y: 100 }, IEEE_2874_POLYGON), false);
  assert.equal(pointInPolygon({ x: 750, y: 318 }, IEEE_2874_POLYGON), false);
});

test('ISA barometric altitude formula matches reference telemetry readouts', () => {
  const altSafe = computeBarometricAltitude(1009.19);
  const altBreach = computeBarometricAltitude(1005.06);
  assert.ok(Math.abs(altSafe - 33.89) < 0.25, `Expected ~33.89m, got ${altSafe}`);
  assert.ok(Math.abs(altBreach - 68.38) < 0.25, `Expected ~68.38m, got ${altBreach}`);
});

test('Clopper-Pearson 95% confidence interval returns valid ordered bounds', () => {
  const stats = computeClopperPearson95(246, 250);
  assert.equal(stats.pointEstimatePct, 98.4);
  assert.ok(stats.lowerPct < stats.pointEstimatePct);
  assert.ok(stats.upperPct >= stats.pointEstimatePct);
  assert.ok(stats.upperPct <= 100);
});

test('Law Zero spend clamp physically reverts $570 against $500 cap with $0 loss', () => {
  const revert = evaluateLawZeroSpendClamp({
    requestedUsd: 570,
    dailyCapUsd: 500,
    currentEpoch: 42,
    payloadEpoch: 42,
  });
  assert.equal(revert.allowed, false);
  assert.equal(revert.reason, 'SpendCapExceededOrStateRootCorrupted');
  assert.equal(revert.deltaConsequenceUsd, 0);

  const stale = evaluateLawZeroSpendClamp({
    requestedUsd: 100,
    dailyCapUsd: 500,
    currentEpoch: 43,
    payloadEpoch: 42,
  });
  assert.equal(stale.allowed, false);
  assert.equal(stale.reason, 'DENY_STALE_EPOCH');
  assert.equal(stale.deltaConsequenceUsd, 0);
});

test('Geo/Country, IP/CIDR, and Device firewall policy blocks unauthorized origins and allows valid origins', () => {
  const rules = [
    { id: 'r1', type: 'COUNTRY' as const, value: 'KP', label: 'Block KP', enabled: true },
    { id: 'r2', type: 'IP_OR_CIDR' as const, value: '185.220.101.0/24', label: 'Block Tor Exit', enabled: true },
    { id: 'r3', type: 'DEVICE_ID' as const, value: 'ROGUE-UNIT-7', label: 'Revoked Device', enabled: true },
  ];

  assert.equal(matchIpOrCidr('185.220.101.44', '185.220.101.0/24'), true);
  assert.equal(matchIpOrCidr('185.220.102.44', '185.220.101.0/24'), false);

  const countryBlock = evaluateFirewallPolicy(rules, {
    sourceIp: '198.51.100.10',
    countryCode: 'kp',
    deviceId: 'CLIENT-01',
  });
  assert.equal(countryBlock.allowed, false);
  assert.equal(countryBlock.matchedRule?.id, 'r1');

  const cidrBlock = evaluateFirewallPolicy(rules, {
    sourceIp: '185.220.101.88',
    countryCode: 'CA',
    deviceId: 'CLIENT-02',
  });
  assert.equal(cidrBlock.allowed, false);
  assert.equal(cidrBlock.matchedRule?.id, 'r2');

  const cleanPass = evaluateFirewallPolicy(rules, {
    sourceIp: '198.51.100.25',
    countryCode: 'CA',
    deviceId: 'TRUSTED-NODE-01',
  });
  assert.equal(cleanPass.allowed, true);
  assert.equal(cleanPass.matchedRule, null);
});

test('autonomous perimeter scanner stays strictly cyan without unprovoked random red alerts and only alerts on real breaches', () => {
  let state = createInitialEngineState('testpqc');
  const startPos = { ...state.scannerPos };
  // Run 60 full seconds (600 ticks) of autonomous patrol with no attack
  for (let i = 0; i < 600; i++) {
    const res = stepAutonomousPerimeter(state, 0.1);
    state = res.nextState;
    assert.equal(state.legalState, 'SAFE_HARBOR_PATROL');
    assert.equal(res.breachTriggered, null);
  }
  const movedDist = Math.hypot(state.scannerPos.x - startPos.x, state.scannerPos.y - startPos.y);
  assert.ok(movedDist > 20, `Scanner should move autonomously, moved ${movedDist}px`);

  // Now send an actual unauthorized breach -> immediate red clamp -> recovery
  const breachStep = stepAutonomousPerimeter(state, 0.1, {
    forceBreach: {
      id: 'intr-test',
      sourceIp: '185.220.101.44',
      deviceId: 'HOSTILE-IP-BLOCK',
      vectorType: 'PERIMETER_CROSSING',
      position: { x: 660, y: 318 },
      detectedAt: new Date().toISOString(),
      actionTaken: 'SHIELD_CLAMP_OFFLINE',
      lossUsd: 0,
      blockNumber: 1,
    },
  });
  assert.equal(breachStep.nextState.legalState, 'EVM_PHYSICAL_REVERT_ENGAGED');
  assert.equal(breachStep.nextState.breachInterceptReverts, 1);

  let recoveryState = breachStep.nextState;
  let sawRecoveryPhase = false;
  let returnedToSafeHarbor = false;
  for (let i = 0; i < 120; i++) {
    const res = stepAutonomousPerimeter(recoveryState, 0.1);
    recoveryState = res.nextState;
    if (recoveryState.legalState === 'RE_ENTERING_SAFE_HARBOR_CORRIDOR') sawRecoveryPhase = true;
    if (res.recoveredToSafeHarbor) returnedToSafeHarbor = true;
  }
  assert.equal(sawRecoveryPhase, true);
  assert.equal(returnedToSafeHarbor, true);
  assert.equal(recoveryState.legalState, 'SAFE_HARBOR_PATROL');
});
