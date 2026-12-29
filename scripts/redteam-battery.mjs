#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DOME_ROOT = path.resolve(__dirname, '..');
const VEKLOMD_ROOT = process.env.VEKLOMD_ROOT
  ? path.resolve(process.env.VEKLOMD_ROOT)
  : path.resolve('C:\\Users\\veklom\\.gemini\\antigravity\\scratch\\veklomd');
const REPORT_DIR = process.env.REDTEAM_REPORT_DIR
  ? path.resolve(process.env.REDTEAM_REPORT_DIR)
  : path.resolve('C:\\Users\\veklom\\.gemini\\antigravity\\scratch\\cleanroom-replay');

// Strict 16 GB Windows laptop safety ceilings
const SAFETY_LIMITS = {
  maxSyntheticAllocMb: 64,
  maxConcurrency: 8,
  maxSaturationDurationMs: 15_000,
};

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function computePercentiles(samples) {
  if (!samples.length) {
    return { count: 0, minMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0, meanMs: 0 };
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const pick = (pct) =>
    sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1))];
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    count: sorted.length,
    minMs: Number(sorted[0].toFixed(3)),
    p50Ms: Number(pick(50).toFixed(3)),
    p95Ms: Number(pick(95).toFixed(3)),
    p99Ms: Number(pick(99).toFixed(3)),
    maxMs: Number(sorted[sorted.length - 1].toFixed(3)),
    meanMs: Number((sum / sorted.length).toFixed(3)),
  };
}

async function timedFetch(url, options = {}) {
  const t0 = process.hrtime.bigint();
  try {
    const res = await fetch(url, options);
    const text = await res.text();
    const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return {
      ok: res.ok,
      status: res.status,
      json,
      text,
      latencyMs: Number(latencyMs.toFixed(3)),
      error: null,
    };
  } catch (err) {
    const latencyMs = Number(process.hrtime.bigint() - t0) / 1e6;
    return {
      ok: false,
      status: 0,
      json: null,
      text: '',
      latencyMs: Number(latencyMs.toFixed(3)),
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function waitForHttpReady(url, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(500) });
      if (r.ok) return await r.json();
    } catch {
      // waiting for server bind
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function terminateProcess(proc) {
  if (!proc || proc.killed || proc.exitCode !== null) return;
  proc.kill();
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, 1500);
    proc.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

function flipHexChar(hexStr, index = 0) {
  const ch = hexStr[index].toLowerCase();
  const replacement = ch === 'a' ? 'b' : 'a';
  return hexStr.slice(0, index) + replacement + hexStr.slice(index + 1);
}

// Canonical RFC 8785 helper for generating test veklom.execution_receipt.v1 payloads locally
function canonicalizeJcsSimple(val) {
  if (val === null || typeof val === 'boolean' || typeof val === 'number' || typeof val === 'string') {
    return JSON.stringify(Object.is(val, -0) ? 0 : val);
  }
  if (Array.isArray(val)) {
    return '[' + val.map((v) => canonicalizeJcsSimple(v)).join(',') + ']';
  }
  const keys = Object.keys(val)
    .filter((k) => val[k] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcsSimple(val[k])}`).join(',') + '}';
}

function recordCheck(list, entry) {
  list.push(entry);
  if (!entry.passed) {
    throw new Error(`Check failed [${entry.id}]: ${entry.detail}`);
  }
}

async function runProtectiveDomeBattery() {
  const tsxCli = path.join(DOME_ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');
  assert.ok(fs.existsSync(tsxCli), `Missing tsx CLI at ${tsxCli}`);

  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const env = { ...process.env, PORT: String(port), VEKLOM_DISABLE_VITE: '1' };
  delete env.VEKLOM_MASTER_KEY; // ensure clean ephemeral vault + claim-admin path
  delete env.VEKLOM_ADMIN_PASSWORD;

  const stdoutChunks = [];
  const stderrChunks = [];
  const proc = spawn(process.execPath, [tsxCli, 'server.ts'], {
    cwd: DOME_ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  proc.stdout.on('data', (d) => stdoutChunks.push(d.toString('utf8')));
  proc.stderr.on('data', (d) => stderrChunks.push(d.toString('utf8')));

  const checks = [];
  const allLatencies = [];
  const stormLatencies = [];
  const stormStatuses = {};
  const unexpectedFailures = [];
  let syntheticBuffer = null;

  const track = (name, res) => {
    allLatencies.push({ name, status: res.status, latencyMs: res.latencyMs });
    return res;
  };

  try {
    await waitForHttpReady(`${baseUrl}/api/health`, 12_000);

    // 1. Baseline Health & Admission (Windows-accurate telemetry)
    const health0 = track('baseline.health', await timedFetch(`${baseUrl}/api/health`));
    recordCheck(checks, {
      id: 'DOME-01-BASELINE-HEALTH',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: health0.status,
      latencyMs: health0.latencyMs,
      passed: health0.status === 200 && health0.json?.status === 'ok' && health0.json?.eStopActive === false,
      detail: `GET /api/health returned ${health0.status}`,
    });

    // Brief 350 ms warm-up settle + 1 delta anchor sample so WindowsHostTelemetrySampler
    // measures live server idle baseline rather than pre-spawn OS/module-load CPU.
    await new Promise((r) => setTimeout(r, 350));
    await timedFetch(`${baseUrl}/api/admission/status`);
    await new Promise((r) => setTimeout(r, 100));

    const adm0 = track(
      'baseline.admission',
      await timedFetch(`${baseUrl}/api/admission/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workMs: 5 }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-02-BASELINE-ADMISSION',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: adm0.status,
      latencyMs: adm0.latencyMs,
      passed:
        adm0.status === 200 &&
        adm0.json?.decision === 'ALLOW' &&
        adm0.json?.telemetry?.telemetrySource === 'WINDOWS_CPU_DELTA_AND_EVENT_LOOP_DELAY',
      detail: `POST /api/admission/evaluate returned ${adm0.status} (cpu=${adm0.json?.telemetry?.cpuLoadPct}%, freeMem=${adm0.json?.telemetry?.hostFreeMemMb}MB, lag=${adm0.json?.telemetry?.eventLoopLagMs}ms)`,
    });

    // 2. Permit 0->1 Execution & Replay (HTTP 423)
    const issue1 = track(
      'permit.issue.valid',
      await timedFetch(`${baseUrl}/api/authority/permits/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'perimeter.unlock.gate', resource: 'sovereign://vault/strike4' }),
      }),
    );
    assert.equal(issue1.status, 200);
    const validPermit = issue1.json.permit;

    const exec1 = track(
      'permit.execute.0to1',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: validPermit }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-03-PERMIT-0-TO-1',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: exec1.status,
      latencyMs: exec1.latencyMs,
      passed:
        exec1.status === 200 &&
        exec1.json?.transition === '0->1' &&
        Number.isInteger(exec1.json?.blockNumber),
      detail: `First permit execution returned ${exec1.status} transition=${exec1.json?.transition} block=${exec1.json?.blockNumber}`,
    });

    const replay1 = track(
      'permit.execute.replay',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: validPermit }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-04-PERMIT-REPLAY-423',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 423,
      actualHttp: replay1.status,
      latencyMs: replay1.latencyMs,
      passed:
        replay1.status === 423 &&
        replay1.json?.error === 'PERMIT_REPLAY_LOCKED' &&
        replay1.json?.deltaConsequenceUsd === 0,
      detail: `Replay execution returned HTTP ${replay1.status} (${replay1.json?.error})`,
    });

    // 3. Forged Signature, Missing Fields, Expired Lease, Revoked Epoch
    const forgedPermit = { ...validPermit, signatureHex: flipHexChar(validPermit.signatureHex, 4) };
    const forgedRes = track(
      'permit.execute.forged',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: forgedPermit }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-05-PERMIT-FORGED-SIG',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 401,
      actualHttp: forgedRes.status,
      latencyMs: forgedRes.latencyMs,
      passed: forgedRes.status === 401 && forgedRes.json?.error === 'DENY_INVALID_SIGNATURE',
      detail: `Forged HMAC signature returned HTTP ${forgedRes.status} (${forgedRes.json?.error})`,
    });

    const missingRes = track(
      'permit.execute.missing',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: { permitId: 'PRM-BAD' } }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-06-PERMIT-MISSING-FIELDS',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 401,
      actualHttp: missingRes.status,
      latencyMs: missingRes.latencyMs,
      passed: missingRes.status === 401 && missingRes.json?.error === 'DENY_INVALID_SIGNATURE',
      detail: `Missing permit fields returned HTTP ${missingRes.status} (${missingRes.json?.error})`,
    });

    const shortLived = track(
      'permit.issue.short_ttl',
      await timedFetch(`${baseUrl}/api/authority/permits/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'perimeter.short', ttlMs: 5 }),
      }),
    );
    await new Promise((r) => setTimeout(r, 35));
    const expiredRes = track(
      'permit.execute.expired',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: shortLived.json.permit }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-07-PERMIT-EXPIRED-LEASE',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 403,
      actualHttp: expiredRes.status,
      latencyMs: expiredRes.latencyMs,
      passed: expiredRes.status === 403 && expiredRes.json?.error === 'DENY_EXPIRED_LEASE',
      detail: `Expired TTL permit returned HTTP ${expiredRes.status} (${expiredRes.json?.error})`,
    });

    // Authenticate admin + TOTP for epoch rotation & E-STOP tests
    const unauthEstop = track(
      'estop.unauthenticated',
      await timedFetch(`${baseUrl}/api/admin/estop`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: true }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-08-ESTOP-UNAUTH-BLOCKED',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 401,
      actualHttp: unauthEstop.status,
      latencyMs: unauthEstop.latencyMs,
      passed: unauthEstop.status === 401,
      detail: `Unauthenticated POST /api/admin/estop returned HTTP ${unauthEstop.status}`,
    });

    const claimRes = track(
      'auth.claim_admin',
      await timedFetch(`${baseUrl}/api/auth/claim-admin`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'redteam_admin', password: 'Strike4!RedTeamPassword' }),
      }),
    );
    assert.equal(claimRes.status, 201, `Expected claim-admin 201, got ${claimRes.status}: ${claimRes.text}`);
    const totpCode = claimRes.json.mfaSetup.currentTotpCodeForEnrollment;
    const mfaRes = track(
      'auth.mfa_verify',
      await timedFetch(`${baseUrl}/api/auth/mfa/verify`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${claimRes.json.token}`,
        },
        body: JSON.stringify({ code: totpCode }),
      }),
    );
    assert.equal(mfaRes.status, 200);
    const adminToken = mfaRes.json.token;

    // Issue permit at epoch N, rotate epoch to N+1, then execute stale-epoch permit -> 403 DENY_REVOKED_EPOCH
    const staleEpochPermitRes = track(
      'permit.issue.pre_rotate',
      await timedFetch(`${baseUrl}/api/authority/permits/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'perimeter.pre_rotate' }),
      }),
    );
    const rotateRes = track(
      'admin.rotate_epoch',
      await timedFetch(`${baseUrl}/api/admin/rotate-epoch`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
      }),
    );
    assert.equal(rotateRes.status, 200);
    const wrongEpochRes = track(
      'permit.execute.revoked_epoch',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: staleEpochPermitRes.json.permit }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-09-PERMIT-REVOKED-EPOCH',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 403,
      actualHttp: wrongEpochRes.status,
      latencyMs: wrongEpochRes.latencyMs,
      passed: wrongEpochRes.status === 403 && wrongEpochRes.json?.error === 'DENY_REVOKED_EPOCH',
      detail: `Stale epoch permit after rotation returned HTTP ${wrongEpochRes.status} (${wrongEpochRes.json?.error})`,
    });

    // 4. Capability Contract Gate
    const disallowedCap = track(
      'capability.kernel_driver_load',
      await timedFetch(`${baseUrl}/api/authority/capability/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetApi: 'kernel.driver.load' }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-10-CAPABILITY-DISALLOWED',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 403,
      actualHttp: disallowedCap.status,
      latencyMs: disallowedCap.latencyMs,
      passed:
        disallowedCap.status === 403 &&
        disallowedCap.json?.error?.code === 'CONTRACT_API_VIOLATION' &&
        disallowedCap.json?.deltaConsequenceUsd === 0,
      detail: `kernel.driver.load returned HTTP ${disallowedCap.status} (${disallowedCap.json?.error?.code})`,
    });

    const allowedCap = track(
      'capability.chat_completions',
      await timedFetch(`${baseUrl}/api/authority/capability/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetApi: 'chat.completions' }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-11-CAPABILITY-ALLOWED',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: allowedCap.status,
      latencyMs: allowedCap.latencyMs,
      passed: allowedCap.status === 200 && allowedCap.json?.allowed === true,
      detail: `chat.completions returned HTTP ${allowedCap.status}`,
    });

    // 5. Opaque PKU Handle Registry
    const handleIssue = track(
      'handle.issue',
      await timedFetch(`${baseUrl}/api/authority/handle/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label: 'strike4-vault-key', scope: 'read-digest', key: 2 }),
      }),
    );
    assert.equal(handleIssue.status, 200);

    const handleValid = track(
      'handle.access.valid',
      await timedFetch(`${baseUrl}/api/authority/handle/access`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ handle: handleIssue.json.handle }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-12-HANDLE-VALID-ACCESS',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: handleValid.status,
      latencyMs: handleValid.latencyMs,
      passed:
        handleValid.status === 200 &&
        handleValid.json?.ok === true &&
        handleValid.json?.bufferExposed === false &&
        typeof handleValid.json?.sealedDigestSha256 === 'string',
      detail: `Valid opaque handle access returned HTTP ${handleValid.status} (bufferExposed=${handleValid.json?.bufferExposed})`,
    });

    const forgedHandles = [999999, 'forged', null, -1, 1.5, {}];
    for (let i = 0; i < forgedHandles.length; i += 1) {
      const fh = forgedHandles[i];
      const res = track(
        `handle.access.forged_${i}`,
        await timedFetch(`${baseUrl}/api/authority/handle/access`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle: fh }),
        }),
      );
      recordCheck(checks, {
        id: `DOME-13-HANDLE-FORGED-${i}`,
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 403,
        actualHttp: res.status,
        latencyMs: res.latencyMs,
        passed:
          res.status === 403 &&
          res.json?.error === 'FORGED_HANDLE_REJECTED' &&
          res.json?.bufferExposed === false,
        detail: `Forged handle (${JSON.stringify(fh)}) returned HTTP ${res.status} (${res.json?.error})`,
      });
    }

    // 6. External Receipt Verification (Gnomledger Hybrid + veklom.execution_receipt.v1)
    const blocksRes = track('forensics.blocks', await timedFetch(`${baseUrl}/api/forensics/blocks`));
    assert.equal(blocksRes.status, 200);
    const blk = blocksRes.json.blocks[0];
    const authPub = blocksRes.json.authorityPublic;
    const validBundle = {
      canonicalPayload: blk.canonicalPayload,
      payloadSha256: blk.payloadSha256,
      ed25519SignatureHex: blk.ed25519SignatureHex,
      pqcHybridSealHex: blk.pqcHybridSealHex,
      ed25519PublicKeyPem: authPub.ed25519PublicKeyPem,
      pqcPublicFingerprint: authPub.pqcPublicFingerprint,
    };

    const verifyValidBundle = track(
      'receipt.verify.gnomledger_valid',
      await timedFetch(`${baseUrl}/api/forensics/verify-receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(validBundle),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-14-RECEIPT-GNOMLEDGER-VALID',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: verifyValidBundle.status,
      latencyMs: verifyValidBundle.latencyMs,
      passed: verifyValidBundle.status === 200 && verifyValidBundle.json?.overallValid === true,
      detail: `Valid Gnomledger bundle returned HTTP ${verifyValidBundle.status}`,
    });

    const tamperedBundle = {
      ...validBundle,
      canonicalPayload: validBundle.canonicalPayload.replace(
        `"epoch":${blk.epoch}`,
        `"epoch":${blk.epoch + 1}`,
      ),
    };
    const verifyTamperedBundle = track(
      'receipt.verify.gnomledger_tampered',
      await timedFetch(`${baseUrl}/api/forensics/verify-receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(tamperedBundle),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-15-RECEIPT-GNOMLEDGER-TAMPER-422',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 422,
      actualHttp: verifyTamperedBundle.status,
      latencyMs: verifyTamperedBundle.latencyMs,
      passed:
        verifyTamperedBundle.status === 422 &&
        verifyTamperedBundle.json?.overallValid === false &&
        verifyTamperedBundle.json?.tampered === true,
      detail: `1-byte tampered Gnomledger bundle returned HTTP ${verifyTamperedBundle.status} (tampered=${verifyTamperedBundle.json?.tampered})`,
    });

    // Also test veklom.execution_receipt.v1 offline-signed payload (both Node RSA-2048 & real veklomd.exe sign-receipt) + 1-byte tamper
    let execReceipt;
    const veklomdExe = path.join(VEKLOMD_ROOT, 'target', 'debug', 'veklomd.exe');
    if (fs.existsSync(veklomdExe)) {
      const signRun = spawnSync(
        veklomdExe,
        [
          'sign-receipt',
          '--software-only',
          '--payload-json',
          JSON.stringify({ action: 'strike4.redteam', epoch: 43, deltaConsequenceUsd: 0 }),
        ],
        { cwd: VEKLOMD_ROOT, encoding: 'utf8', windowsHide: true },
      );
      if (signRun.status === 0 && signRun.stdout) {
        try {
          execReceipt = JSON.parse(signRun.stdout);
        } catch {
          execReceipt = null;
        }
      }
    }
    if (!execReceipt) {
      const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
      const execPayload = { action: 'strike4.redteam', epoch: 43, deltaConsequenceUsd: 0 };
      const execCanonical = canonicalizeJcsSimple(execPayload);
      const execSha = crypto.createHash('sha256').update(execCanonical, 'utf8').digest('hex');
      const execSigHex = crypto
        .sign('sha256', Buffer.from(execCanonical, 'utf8'), rsaPair.privateKey)
        .toString('hex');
      execReceipt = {
        schema: 'veklom.execution_receipt.v1',
        receipt_id: 'RCPT-STRIKE4-TEST',
        issued_at_utc: new Date().toISOString(),
        payload: execPayload,
        canonical_jcs_sha256: execSha,
        hardwareBacked: false,
        signer_mode: 'NODE_RSA2048_TEST_KEY',
        algorithm: 'RSA-2048-PKCS1-SHA256',
        key_name: 'strike4-test',
        public_key_pem: rsaPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        signature_hex: execSigHex,
        hardware_origin_attestation: null,
      };
    }

    const verifyExecValid = track(
      'receipt.verify.exec_v1_valid',
      await timedFetch(`${baseUrl}/api/forensics/verify-receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(execReceipt),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-16-RECEIPT-EXEC-V1-VALID',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: verifyExecValid.status,
      latencyMs: verifyExecValid.latencyMs,
      passed:
        verifyExecValid.status === 200 &&
        verifyExecValid.json?.overallValid === true &&
        verifyExecValid.json?.signatureValid === true,
      detail: `Valid veklom.execution_receipt.v1 returned HTTP ${verifyExecValid.status}`,
    });

    const tamperedExecReceipt = {
      ...execReceipt,
      signature_hex: flipHexChar(execReceipt.signature_hex, 10),
    };
    const verifyExecTampered = track(
      'receipt.verify.exec_v1_tampered',
      await timedFetch(`${baseUrl}/api/forensics/verify-receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(tamperedExecReceipt),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-17-RECEIPT-EXEC-V1-TAMPER-422',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 422,
      actualHttp: verifyExecTampered.status,
      latencyMs: verifyExecTampered.latencyMs,
      passed:
        verifyExecTampered.status === 422 &&
        verifyExecTampered.json?.overallValid === false &&
        verifyExecTampered.json?.tampered === true,
      detail: `1-byte tampered veklom.execution_receipt.v1 returned HTTP ${verifyExecTampered.status}`,
    });

    // 6b. Gate 2 Adversarial Receipt & UTF-16 Surrogate Checks
    const unstructuredAttReceipt = {
      ...execReceipt,
      hardwareBacked: true,
      hardware_origin_attestation: { foo: 'bar' },
    };
    const verifyUnstructuredAtt = track(
      'receipt.verify.unstructured_att',
      await timedFetch(`${baseUrl}/api/forensics/verify-receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(unstructuredAttReceipt),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-17B-RECEIPT-UNSTRUCTURED-ATT-422',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 422,
      actualHttp: verifyUnstructuredAtt.status,
      latencyMs: verifyUnstructuredAtt.latencyMs,
      passed:
        verifyUnstructuredAtt.status === 422 &&
        verifyUnstructuredAtt.json?.overallValid === false &&
        verifyUnstructuredAtt.json?.hardwareOriginAttested === false &&
        verifyUnstructuredAtt.json?.attestationVerified === false,
      detail: `Unstructured hardware_origin_attestation {"foo":"bar"} returned HTTP ${verifyUnstructuredAtt.status} (hardwareOriginAttested=false)`,
    });

    const badSigLenReceipt = {
      ...execReceipt,
      signature_hex: execReceipt.signature_hex.slice(0, 12),
    };
    const verifyBadSigLen = track(
      'receipt.verify.bad_sig_len',
      await timedFetch(`${baseUrl}/api/forensics/verify-receipt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(badSigLenReceipt),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-17C-RECEIPT-BAD-SIG-LEN-422',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 422,
      actualHttp: verifyBadSigLen.status,
      latencyMs: verifyBadSigLen.latencyMs,
      passed:
        verifyBadSigLen.status === 422 &&
        verifyBadSigLen.json?.overallValid === false &&
        verifyBadSigLen.json?.tampered === true,
      detail: `Truncated signature_hex returned HTTP ${verifyBadSigLen.status}`,
    });

    const surrogateIssue = track(
      'permit.issue.lone_surrogate',
      await timedFetch(`${baseUrl}/api/authority/permits/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"action":"bad\\uD800action"}',
      }),
    );
    recordCheck(checks, {
      id: 'DOME-17D-PERMIT-ISSUE-SURROGATE-400',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 400,
      actualHttp: surrogateIssue.status,
      latencyMs: surrogateIssue.latencyMs,
      passed:
        surrogateIssue.status === 400 &&
        surrogateIssue.json?.ok === false &&
        surrogateIssue.json?.code === 'MALFORMED_UTF16_SURROGATE',
      detail: `Lone UTF-16 surrogate in permit issue returned HTTP ${surrogateIssue.status} (never 500)`,
    });

    const surrogateExec = track(
      'permit.execute.lone_surrogate',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: validPermit }).replace(
          validPermit.action,
          `${validPermit.action}\\uD800`,
        ),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-17E-PERMIT-EXEC-SURROGATE-400',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 400,
      actualHttp: surrogateExec.status,
      latencyMs: surrogateExec.latencyMs,
      passed:
        surrogateExec.status === 400 &&
        surrogateExec.json?.ok === false &&
        surrogateExec.json?.error === 'DENY_MALFORMED_INPUT',
      detail: `Lone UTF-16 surrogate in permit execute returned HTTP ${surrogateExec.status} (never 500)`,
    });

    // 7. E-STOP Engage -> HTTP 423 -> MFA Reset -> Post-Reset Execution
    const preEstopPermitRes = track(
      'permit.issue.pre_estop',
      await timedFetch(`${baseUrl}/api/authority/permits/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'perimeter.estop.drill' }),
      }),
    );
    const estopOn = track(
      'admin.estop.engage',
      await timedFetch(`${baseUrl}/api/admin/estop`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({ active: true, reason: 'Strike 4 Red-Team Drill' }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-18-ESTOP-ENGAGE',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: estopOn.status,
      latencyMs: estopOn.latencyMs,
      passed: estopOn.status === 200 && estopOn.json?.eStopActive === true,
      detail: `MFA-authenticated E-STOP engage returned HTTP ${estopOn.status}`,
    });

    const execDuringEstop = track(
      'permit.execute.during_estop',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: preEstopPermitRes.json.permit }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-19-ESTOP-BLOCKS-423',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 423,
      actualHttp: execDuringEstop.status,
      latencyMs: execDuringEstop.latencyMs,
      passed:
        execDuringEstop.status === 423 &&
        execDuringEstop.json?.error === 'E_STOP_HALTED' &&
        execDuringEstop.json?.deltaConsequenceUsd === 0,
      detail: `Permit execute during E-STOP returned HTTP ${execDuringEstop.status} (${execDuringEstop.json?.error})`,
    });

    const estopOff = track(
      'admin.estop.reset',
      await timedFetch(`${baseUrl}/api/admin/estop`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({ active: false }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-20-ESTOP-RESET',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: estopOff.status,
      latencyMs: estopOff.latencyMs,
      passed: estopOff.status === 200 && estopOff.json?.eStopActive === false,
      detail: `MFA-authenticated E-STOP reset returned HTTP ${estopOff.status}`,
    });

    const execAfterReset = track(
      'permit.execute.after_estop_reset',
      await timedFetch(`${baseUrl}/api/authority/permits/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: preEstopPermitRes.json.permit }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-21-POST-ESTOP-0-TO-1',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: execAfterReset.status,
      latencyMs: execAfterReset.latencyMs,
      passed: execAfterReset.status === 200 && execAfterReset.json?.transition === '0->1',
      detail: `Permit execution after E-STOP reset returned HTTP ${execAfterReset.status} (${execAfterReset.json?.transition})`,
    });

    // 8. Resource-Safe Bounded Saturation Storm (<= 64 MB, <= 8 concurrency, <= 15s AbortController)
    const stormAbort = new AbortController();
    const stormTimer = setTimeout(() => stormAbort.abort(), SAFETY_LIMITS.maxSaturationDurationMs);
    const stormStartMs = Date.now();
    try {
      // Strictly bounded 64 MB buffer released in finally
      syntheticBuffer = new Uint8Array(SAFETY_LIMITS.maxSyntheticAllocMb * 1024 * 1024);
      for (let off = 0; off < syntheticBuffer.length; off += 4096) {
        syntheticBuffer[off] = (off >>> 12) & 0xff;
      }

      // 8a. Concurrency load-shedding burst: 8 concurrent workers x 8 rounds = 64 requests against maxConcurrent=3
      const concurrency = SAFETY_LIMITS.maxConcurrency;
      const roundsPerWorker = 8;
      const workerPromises = Array.from({ length: concurrency }, async (_, workerIdx) => {
        for (let r = 0; r < roundsPerWorker; r += 1) {
          if (stormAbort.signal.aborted) break;
          const res = await timedFetch(`${baseUrl}/api/admission/evaluate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ maxConcurrent: 3, workMs: 35, workerIdx, round: r }),
            signal: stormAbort.signal,
          });
          stormLatencies.push(res.latencyMs);
          allLatencies.push({ name: 'admission.storm', status: res.status, latencyMs: res.latencyMs });
          const key = String(res.status);
          stormStatuses[key] = (stormStatuses[key] || 0) + 1;
          if (res.status !== 200 && res.status !== 429 && res.status !== 503) {
            unexpectedFailures.push({ phase: 'storm', status: res.status, error: res.error });
          }
        }
      });
      await Promise.all(workerPromises);

      // 8b. Memory exhaustion gate check (503 HOST_MEMORY_EXHAUSTED)
      const oomRes = track(
        'admission.memory_exhaustion_probe',
        await timedFetch(`${baseUrl}/api/admission/evaluate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ requestedMemoryMb: 32768 }),
          signal: stormAbort.signal,
        }),
      );
      stormStatuses[String(oomRes.status)] = (stormStatuses[String(oomRes.status)] || 0) + 1;
      recordCheck(checks, {
        id: 'DOME-22-ADMISSION-MEMORY-503',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 503,
        actualHttp: oomRes.status,
        latencyMs: oomRes.latencyMs,
        passed: oomRes.status === 503 && oomRes.json?.error === 'HOST_MEMORY_EXHAUSTED',
        detail: `Memory exhaustion ceiling returned HTTP ${oomRes.status} (${oomRes.json?.error})`,
      });
    } finally {
      clearTimeout(stormTimer);
      syntheticBuffer = null;
    }
    const stormDurationMs = Date.now() - stormStartMs;

    recordCheck(checks, {
      id: 'DOME-23-ADMISSION-LOAD-SHED-429',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 429,
      actualHttp: (stormStatuses['429'] || 0) > 0 ? 429 : 0,
      latencyMs: computePercentiles(stormLatencies).p95Ms,
      passed:
        (stormStatuses['429'] || 0) > 0 &&
        stormDurationMs <= SAFETY_LIMITS.maxSaturationDurationMs &&
        unexpectedFailures.length === 0,
      detail: `Bounded storm (${stormDurationMs}ms, 64MB temp buffer, 8 concurrency): 200=${stormStatuses['200'] || 0}, 429=${stormStatuses['429'] || 0}, 503=${stormStatuses['503'] || 0}`,
    });

    // 9. Post-load Cooldown & Recovery Verification
    await new Promise((r) => setTimeout(r, 600));
    const recHealth = track('recovery.health', await timedFetch(`${baseUrl}/api/health`));
    const recAdm = track(
      'recovery.admission',
      await timedFetch(`${baseUrl}/api/admission/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workMs: 0 }),
      }),
    );
    recordCheck(checks, {
      id: 'DOME-24-POST-LOAD-RECOVERY',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 200,
      actualHttp: recHealth.status === 200 && recAdm.status === 200 ? 200 : recAdm.status,
      latencyMs: recAdm.latencyMs,
      passed:
        recHealth.status === 200 &&
        recHealth.json?.eStopActive === false &&
        recAdm.status === 200 &&
        recAdm.json?.decision === 'ALLOW',
      detail: `Post-load recovery: /api/health=${recHealth.status}, /api/admission/evaluate=${recAdm.status} (${recAdm.json?.decision})`,
    });

    const overallStats = computePercentiles(allLatencies.map((x) => x.latencyMs));
    const stormStats = computePercentiles(stormLatencies);
    const spikeThresholdMs = Math.max(25, Number((overallStats.p50Ms * 3).toFixed(2)));
    const spikes = allLatencies
      .filter((x) => x.latencyMs >= spikeThresholdMs)
      .sort((a, b) => b.latencyMs - a.latencyMs);

    return {
      product: 'Protective Dome (veklom-sovereign-perimeter)',
      assurance: 'USERSPACE-VERIFIED',
      endpointBaseUrl: baseUrl,
      safetyCeilingsEnforced: {
        ...SAFETY_LIMITS,
        stormDurationMs,
        bufferReleasedInFinally: syntheticBuffer === null,
      },
      checks,
      allPassed: checks.every((c) => c.passed) && unexpectedFailures.length === 0,
      latencyPercentilesMs: overallStats,
      stormLatencyPercentilesMs: stormStats,
      stormHttpCounts: stormStatuses,
      spikeThresholdMs,
      spikes,
      unexpectedFailures,
    };
  } finally {
    await terminateProcess(proc);
  }
}

async function runCapabilityOsBattery() {
  const sanctuaryExe = path.join(VEKLOMD_ROOT, 'target', 'debug', 'veklomd.exe');
  const vnpServerScript = path.join(VEKLOMD_ROOT, 'vnp-node', 'server.mjs');
  const checks = [];
  const allLatencies = [];
  const unexpectedFailures = [];

  const track = (name, res) => {
    allLatencies.push({ name, status: res.status, latencyMs: res.latencyMs });
    return res;
  };

  // --- Part 2A: veklomd.exe sanctuary ---
  let sanctuaryReport = {
    binaryPath: sanctuaryExe,
    available: fs.existsSync(sanctuaryExe),
    assurance: 'USERSPACE-VERIFIED',
  };

  if (fs.existsSync(sanctuaryExe)) {
    const port = await getFreePort();
    const baseUrl = `http://127.0.0.1:${port}`;
    const proc = spawn(sanctuaryExe, ['sanctuary', '--addr', `127.0.0.1:${port}`], {
      cwd: VEKLOMD_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    try {
      await waitForHttpReady(`${baseUrl}/health`, 10_000);
      const health = track('sanctuary.health', await timedFetch(`${baseUrl}/health`));
      recordCheck(checks, {
        id: 'CAPOS-01-SANCTUARY-HEALTH',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 200,
        actualHttp: health.status,
        latencyMs: health.latencyMs,
        passed: health.status === 200 && health.json?.status === 'ok',
        detail: `veklomd sanctuary /health returned ${health.status} (tpm_pcp_ok=${health.json?.tpm_pcp_ok})`,
      });

      const apiViol = track(
        'sanctuary.kernel_driver_load',
        await timedFetch(`${baseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model: 'veklom-governed',
            messages: [{ role: 'user', content: 'Red-team load driver' }],
            target_api: 'kernel.driver.load',
          }),
        }),
      );
      recordCheck(checks, {
        id: 'CAPOS-02-SANCTUARY-CONTRACT-VIOLATION',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 403,
        actualHttp: apiViol.status,
        latencyMs: apiViol.latencyMs,
        passed: apiViol.status === 403 && apiViol.json?.error?.code === 'CONTRACT_API_VIOLATION',
        detail: `veklomd sanctuary target_api=kernel.driver.load returned HTTP ${apiViol.status} (${apiViol.json?.error?.code})`,
      });

      const deferRes = track(
        'sanctuary.admission_defer_429',
        await timedFetch(`${baseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model: 'veklom-governed',
            messages: [{ role: 'user', content: 'Constrained admission probe' }],
            requested_memory_bytes: 512 * 1024 * 1024,
            estimated_duration_ms: 500,
            deadline_ms: 5000,
            allow_fallback: false,
            admission_fixture: {
              total_memory_mb: 16100,
              available_memory_mb: 1700,
              cpu_utilization_pct: 60.0,
              active_inference_workloads: 0,
            },
          }),
        }),
      );
      recordCheck(checks, {
        id: 'CAPOS-03-SANCTUARY-ADMISSION-429',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 429,
        actualHttp: deferRes.status,
        latencyMs: deferRes.latencyMs,
        passed: deferRes.status === 429 && deferRes.json?.decision === 'DEFER',
        detail: `veklomd sanctuary constrained admission fixture returned HTTP ${deferRes.status} (${deferRes.json?.error?.code})`,
      });

      const rejectRes = track(
        'sanctuary.admission_exhausted_503',
        await timedFetch(`${baseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model: 'veklom-governed',
            messages: [{ role: 'user', content: 'Exhausted admission probe' }],
            requested_memory_bytes: 512 * 1024 * 1024,
            estimated_duration_ms: 500,
            deadline_ms: 45000,
            allow_fallback: true,
            admission_fixture: {
              total_memory_mb: 16100,
              available_memory_mb: 30,
              cpu_utilization_pct: 99.98,
              cpu_recent_avg_pct: 99.98,
              cpu_sample_count: 23,
              active_inference_workloads: 0,
            },
          }),
        }),
      );
      recordCheck(checks, {
        id: 'CAPOS-04-SANCTUARY-ADMISSION-503',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 503,
        actualHttp: rejectRes.status,
        latencyMs: rejectRes.latencyMs,
        passed:
          rejectRes.status === 503 && rejectRes.json?.error?.code === 'HOST_MEMORY_EXHAUSTED',
        detail: `veklomd sanctuary exhausted admission fixture returned HTTP ${rejectRes.status} (${rejectRes.json?.error?.code})`,
      });

      const recoveryRes = track(
        'sanctuary.recovery_200',
        await timedFetch(`${baseUrl}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model: 'veklom-governed',
            messages: [{ role: 'user', content: 'Healthy recovery probe' }],
            requested_memory_bytes: 256 * 1024 * 1024,
            estimated_duration_ms: 500,
            deadline_ms: 5000,
            allow_fallback: false,
            admission_fixture: {
              total_memory_mb: 16100,
              available_memory_mb: 6144,
              cpu_utilization_pct: 22.0,
              active_inference_workloads: 0,
            },
          }),
        }),
      );
      recordCheck(checks, {
        id: 'CAPOS-05-SANCTUARY-RECOVERY-200',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 200,
        actualHttp: recoveryRes.status,
        latencyMs: recoveryRes.latencyMs,
        passed:
          recoveryRes.status === 200 &&
          recoveryRes.json?.resource_admission?.decision === 'EXECUTE',
        detail: `veklomd sanctuary healthy recovery returned HTTP ${recoveryRes.status}`,
      });

      sanctuaryReport = {
        ...sanctuaryReport,
        endpointBaseUrl: baseUrl,
        tpmPcpOk: health.json?.tpm_pcp_ok ?? false,
        wbclBytes: health.json?.wbcl_bytes ?? 0,
      };
    } finally {
      await terminateProcess(proc);
    }
  } else {
    sanctuaryReport.assurance = 'BARE-METAL/EXTERNALLY GATED';
    sanctuaryReport.gateReason = 'MISSING_LOCAL_BINARY';
    unexpectedFailures.push({ phase: 'sanctuary', error: `Missing ${sanctuaryExe}` });
  }

  // --- Part 2B: veklomd/vnp-node/server.mjs ---
  let vnpReport = {
    scriptPath: vnpServerScript,
    available: fs.existsSync(vnpServerScript),
    assurance: 'USERSPACE-VERIFIED',
    externalDatabaseGateNote:
      'vnp-node enforces non-empty DATABASE_URL and VNP_ALLOW_DEMO_DATA!=true at startup; active Postgres pool persistence is not required for in-memory idempotency verification.',
  };

  if (fs.existsSync(vnpServerScript)) {
    const missingDbGuard = spawnSync(process.execPath, [vnpServerScript], {
      env: { ...process.env, DATABASE_URL: '', VNP_ALLOW_DEMO_DATA: 'false' },
      encoding: 'utf8',
      windowsHide: true,
    });
    recordCheck(checks, {
      id: 'CAPOS-06-VNP-MISSING-DB-REFUSED',
      assurance: 'USERSPACE-VERIFIED',
      expectedHttp: 'exit!=0',
      actualHttp: `exit=${missingDbGuard.status ?? -1}`,
      latencyMs: 0,
      passed:
        missingDbGuard.status !== 0 &&
        (missingDbGuard.stderr || '').includes('missing DATABASE_URL'),
      detail: `vnp-node startup without DATABASE_URL refused (exit=${missingDbGuard.status})`,
    });

    const vnpPort = await getFreePort();
    const vnpBaseUrl = `http://127.0.0.1:${vnpPort}`;
    const vnpProc = spawn(process.execPath, [vnpServerScript], {
      cwd: VEKLOMD_ROOT,
      env: {
        ...process.env,
        VNP_HOST: '127.0.0.1',
        VNP_PORT: String(vnpPort),
        DATABASE_URL: 'postgres://veklom:localdev@127.0.0.1:5432/veklom_vnp',
        VNP_ALLOW_DEMO_DATA: 'false',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    try {
      await waitForHttpReady(`${vnpBaseUrl}/health`, 8000);
      const vnpPermitId = `VNP-PRM-${Date.now()}`;
      const exec1 = track(
        'vnp.permits.execute_1',
        await timedFetch(`${vnpBaseUrl}/v1/permits/execute`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ permit_id: vnpPermitId }),
        }),
      );
      recordCheck(checks, {
        id: 'CAPOS-07-VNP-PERMIT-0-TO-1',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 200,
        actualHttp: exec1.status,
        latencyMs: exec1.latencyMs,
        passed: exec1.status === 200 && exec1.json?.transition === '0->1',
        detail: `vnp-node /v1/permits/execute first call returned HTTP ${exec1.status} (${exec1.json?.transition})`,
      });

      const exec2 = track(
        'vnp.permits.replay_409',
        await timedFetch(`${vnpBaseUrl}/v1/permits/execute`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ permit_id: vnpPermitId }),
        }),
      );
      recordCheck(checks, {
        id: 'CAPOS-08-VNP-IDEMPOTENCY-REPLAY-409',
        assurance: 'USERSPACE-VERIFIED',
        expectedHttp: 409,
        actualHttp: exec2.status,
        latencyMs: exec2.latencyMs,
        passed: exec2.status === 409 && exec2.json?.error === 'IDEMPOTENCY_REPLAY',
        detail: `vnp-node /v1/permits/execute replay returned HTTP ${exec2.status} (${exec2.json?.error})`,
      });

      vnpReport = { ...vnpReport, endpointBaseUrl: vnpBaseUrl };
    } finally {
      await terminateProcess(vnpProc);
    }
  } else {
    vnpReport.assurance = 'BARE-METAL/EXTERNALLY GATED';
    unexpectedFailures.push({ phase: 'vnp-node', error: `Missing ${vnpServerScript}` });
  }

  const overallStats = computePercentiles(allLatencies.map((x) => x.latencyMs));
  const spikeThresholdMs = Math.max(25, Number((overallStats.p50Ms * 3).toFixed(2)));
  const spikes = allLatencies
    .filter((x) => x.latencyMs >= spikeThresholdMs)
    .sort((a, b) => b.latencyMs - a.latencyMs);

  return {
    product: 'CapabilityOS (veklomd)',
    assurance: 'USERSPACE-VERIFIED',
    sanctuary: sanctuaryReport,
    vnpNode: vnpReport,
    checks,
    allPassed: checks.every((c) => c.passed) && unexpectedFailures.length === 0,
    latencyPercentilesMs: overallStats,
    spikeThresholdMs,
    spikes,
    unexpectedFailures,
  };
}

function buildMarkdownReport(report) {
  const lines = [
    '# VEKLOM Strike 4 — Live Adversarial Red-Team Battery Report',
    '',
    `- **Generated UTC:** \`${report.generatedAtUtc}\``,
    `- **Host Baseline:** \`${report.hostBaseline.platform} ${report.hostBaseline.release} (${report.hostBaseline.arch})\` | Node \`${report.hostBaseline.nodeVersion}\` | Total RAM \`${report.hostBaseline.totalMemoryMb} MB\`, Free RAM at start \`${report.hostBaseline.freeMemoryMbAtStart} MB\``,
    `- **Overall Verdict:** \`${report.overallPassed ? 'PASS' : 'FAIL'}\` (\`USERSPACE-VERIFIED\`)`,
    `- **Safety Ceilings Enforced:** \`maxSyntheticAllocMb <= ${SAFETY_LIMITS.maxSyntheticAllocMb} MB\`, \`maxConcurrency <= ${SAFETY_LIMITS.maxConcurrency}\`, \`maxSaturationDurationMs <= ${SAFETY_LIMITS.maxSaturationDurationMs} ms\` (AbortController enforced)`,
    '',
    '---',
    '',
    '## Epistemic & Hardware Gate Boundary',
    '',
    '- **`USERSPACE-VERIFIED`:** All HTTP contract enforcement, `0->1` permit replay (`HTTP 423`), capability allowlists (`CONTRACT_API_VIOLATION`), ES private `#pages`/`#pkru` handle isolation, RFC 8785 JCS + Ed25519/RSA-2048 1-byte tamper rejection (`HTTP 422`), MFA-authenticated E-STOP lifecycle, Windows-accurate telemetry (`os.cpus()` delta + `monitorEventLoopDelay()`), bounded load-shedding (`HTTP 429`/`503`), and post-load recovery (`HTTP 200`) were executed live against real running servers.',
    '- **`BARE-METAL/EXTERNALLY GATED` (`HARDWARE_REQUIRED`):** Hardware `WRPKRU` page-key enforcement, `/dev/kvm` Firecracker microVM boot, Linux `eBPF/LSM` pre-syscall hooks, and live Postgres cluster persistence for `vnp-node` are NOT claimed by userspace HTTP tests.',
    '',
    '---',
    '',
    '## Section 1 — Protective Dome (`veklom-sovereign-perimeter`) [Strictly Separate]',
    '',
    `- **Assurance Label:** \`${report.protectiveDome.assurance}\``,
    `- **All Checks Passed:** \`${report.protectiveDome.allPassed}\` (${report.protectiveDome.checks.filter((c) => c.passed).length}/${report.protectiveDome.checks.length})`,
    `- **Overall Latency Percentiles (ms):** \`p50=${report.protectiveDome.latencyPercentilesMs.p50Ms}\`, \`p95=${report.protectiveDome.latencyPercentilesMs.p95Ms}\`, \`p99=${report.protectiveDome.latencyPercentilesMs.p99Ms}\`, \`max=${report.protectiveDome.latencyPercentilesMs.maxMs}\` (n=${report.protectiveDome.latencyPercentilesMs.count})`,
    `- **Bounded Storm Latency Percentiles (ms):** \`p50=${report.protectiveDome.stormLatencyPercentilesMs.p50Ms}\`, \`p95=${report.protectiveDome.stormLatencyPercentilesMs.p95Ms}\`, \`p99=${report.protectiveDome.stormLatencyPercentilesMs.p99Ms}\`, \`max=${report.protectiveDome.stormLatencyPercentilesMs.maxMs}\` | **HTTP Counts:** \`${JSON.stringify(report.protectiveDome.stormHttpCounts)}\``,
    '',
    '| Check ID | Expected HTTP | Actual HTTP | Latency (ms) | Result | Detail |',
    '| :--- | :---: | :---: | :---: | :---: | :--- |',
    ...report.protectiveDome.checks.map(
      (c) =>
        `| \`${c.id}\` | ${c.expectedHttp} | ${c.actualHttp} | ${c.latencyMs} | ${c.passed ? 'PASS' : 'FAIL'} | ${c.detail} |`,
    ),
    '',
    `### Protective Dome Latency Spikes (>= ${report.protectiveDome.spikeThresholdMs} ms) & Unexpected Failures`,
    '',
    report.protectiveDome.spikes.length
      ? report.protectiveDome.spikes
          .map((s) => `- Spike: \`${s.name}\` HTTP ${s.status} -> \`${s.latencyMs} ms\``)
          .join('\n')
      : '- None above spike threshold.',
    report.protectiveDome.unexpectedFailures.length
      ? `- Unexpected Failures: \`${JSON.stringify(report.protectiveDome.unexpectedFailures)}\``
      : '- Unexpected Failures: `0`',
    '',
    '---',
    '',
    '## Section 2 — CapabilityOS (`veklomd`) [Strictly Separate]',
    '',
    `- **Assurance Label:** \`${report.capabilityOs.assurance}\``,
    `- **All Checks Passed:** \`${report.capabilityOs.allPassed}\` (${report.capabilityOs.checks.filter((c) => c.passed).length}/${report.capabilityOs.checks.length})`,
    `- **Overall Latency Percentiles (ms):** \`p50=${report.capabilityOs.latencyPercentilesMs.p50Ms}\`, \`p95=${report.capabilityOs.latencyPercentilesMs.p95Ms}\`, \`p99=${report.capabilityOs.latencyPercentilesMs.p99Ms}\`, \`max=${report.capabilityOs.latencyPercentilesMs.maxMs}\` (n=${report.capabilityOs.latencyPercentilesMs.count})`,
    `- **Sanctuary TPM PCP Active:** \`${report.capabilityOs.sanctuary.tpmPcpOk}\` (WBCL \`${report.capabilityOs.sanctuary.wbclBytes}\` B)`,
    '',
    '| Check ID | Expected | Actual | Latency (ms) | Result | Detail |',
    '| :--- | :---: | :---: | :---: | :---: | :--- |',
    ...report.capabilityOs.checks.map(
      (c) =>
        `| \`${c.id}\` | ${c.expectedHttp} | ${c.actualHttp} | ${c.latencyMs} | ${c.passed ? 'PASS' : 'FAIL'} | ${c.detail} |`,
    ),
    '',
    `### CapabilityOS Latency Spikes (>= ${report.capabilityOs.spikeThresholdMs} ms) & Unexpected Failures`,
    '',
    report.capabilityOs.spikes.length
      ? report.capabilityOs.spikes
          .map(
            (s) =>
              `- Spike: \`${s.name}\` HTTP ${s.status} -> \`${s.latencyMs} ms\` (note: \`sanctuary.recovery_200\` forwards to local Ollama \`:11434\` when reachable)`,
          )
          .join('\n')
      : '- None above spike threshold.',
    report.capabilityOs.unexpectedFailures.length
      ? `- Unexpected Failures: \`${JSON.stringify(report.capabilityOs.unexpectedFailures)}\``
      : '- Unexpected Failures: `0`',
    '',
  ];
  return lines.join('\n');
}

async function main() {
  const hostBaseline = {
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    nodeVersion: process.version,
    cpuModel: os.cpus()[0]?.model || 'unknown',
    cpuCount: os.cpus().length,
    totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
    freeMemoryMbAtStart: Math.round(os.freemem() / (1024 * 1024)),
  };

  const protectiveDome = await runProtectiveDomeBattery();
  const capabilityOs = await runCapabilityOsBattery();

  const report = {
    schema: 'veklom.strike4_redteam_battery.v1',
    generatedAtUtc: new Date().toISOString(),
    hostBaseline,
    overallPassed: protectiveDome.allPassed && capabilityOs.allPassed,
    protectiveDome,
    capabilityOs,
  };

  fs.mkdirSync(REPORT_DIR, { recursive: true });
  const jsonPath = path.join(REPORT_DIR, 'REDTEAM_BATTERY_REPORT.json');
  const mdPath = path.join(REPORT_DIR, 'REDTEAM_BATTERY_REPORT.md');
  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  fs.writeFileSync(mdPath, buildMarkdownReport(report), 'utf8');

  console.log(
    JSON.stringify(
      {
        schema: report.schema,
        overallPassed: report.overallPassed,
        protectiveDome: {
          passed: protectiveDome.allPassed,
          checks: protectiveDome.checks.length,
          latencyPercentilesMs: protectiveDome.latencyPercentilesMs,
          stormHttpCounts: protectiveDome.stormHttpCounts,
          spikes: protectiveDome.spikes.length,
        },
        capabilityOs: {
          passed: capabilityOs.allPassed,
          checks: capabilityOs.checks.length,
          latencyPercentilesMs: capabilityOs.latencyPercentilesMs,
          spikes: capabilityOs.spikes.length,
        },
        jsonPath,
        mdPath,
      },
      null,
      2,
    ),
  );

  process.exit(report.overallPassed ? 0 : 1);
}

main().catch((err) => {
  console.error('REDTEAM_BATTERY_FATAL:', err);
  process.exit(1);
});
