import test, { after, before, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { startServer, type RunningSovereignServer } from '../../server';
import { computeTotp } from './veklomCrypto';

interface JsonResponse {
  status: number;
  body: Record<string, unknown>;
}

async function postJson(url: string, payload: unknown, token?: string): Promise<JsonResponse> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body };
}

async function getJson(url: string): Promise<JsonResponse> {
  const res = await fetch(url);
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body };
}

function flipHexNibble(hex: string, index = 0): string {
  const ch = hex[index].toLowerCase();
  const flipped = ch === 'a' ? 'b' : 'a';
  return hex.slice(0, index) + flipped + hex.slice(index + 1);
}

describe('Strike 1/3/4 Integrated Live HTTP Acceptance (Protective Dome)', () => {
  let srv: RunningSovereignServer;
  let baseUrl = '';
  let adminToken = '';
  let prevMasterKey: string | undefined;
  let prevAdminPassword: string | undefined;

  before(async () => {
    prevMasterKey = process.env.VEKLOM_MASTER_KEY;
    prevAdminPassword = process.env.VEKLOM_ADMIN_PASSWORD;
    delete process.env.VEKLOM_MASTER_KEY;
    delete process.env.VEKLOM_ADMIN_PASSWORD;

    srv = await startServer({ enableVite: false, port: 0, host: '127.0.0.1' });
    baseUrl = `http://127.0.0.1:${srv.port}`;

    // Enroll first-run admin and verify TOTP via computeTotp()
    const claim = await postJson(`${baseUrl}/api/auth/claim-admin`, {
      username: 'strike_qa_admin',
      password: 'StrikeIntegration!2026',
    });
    assert.equal(claim.status, 201, `claim-admin failed: ${JSON.stringify(claim.body)}`);
    const mfaSetup = claim.body.mfaSetup as { secretBase32: string };
    assert.ok(typeof mfaSetup?.secretBase32 === 'string' && mfaSetup.secretBase32.length > 0);

    const totpCode = computeTotp(mfaSetup.secretBase32);
    const mfaVerify = await postJson(
      `${baseUrl}/api/auth/mfa/verify`,
      { code: totpCode },
      String(claim.body.token),
    );
    assert.equal(mfaVerify.status, 200, `mfa/verify failed: ${JSON.stringify(mfaVerify.body)}`);
    adminToken = String(mfaVerify.body.token);
  });

  after(async () => {
    if (srv) {
      // Stop background simulation interval if present so test worker exits cleanly
      const rt = srv.runtime as unknown as { tickTimer?: ReturnType<typeof setInterval> | null };
      if (rt.tickTimer) {
        clearInterval(rt.tickTimer);
        rt.tickTimer = null;
      }
      await srv.close();
    }
    if (prevMasterKey !== undefined) {
      process.env.VEKLOM_MASTER_KEY = prevMasterKey;
    } else {
      delete process.env.VEKLOM_MASTER_KEY;
    }
    if (prevAdminPassword !== undefined) {
      process.env.VEKLOM_ADMIN_PASSWORD = prevAdminPassword;
    } else {
      delete process.env.VEKLOM_ADMIN_PASSWORD;
    }
  });

  test('permits: 0->1 returns 200, replay returns 423 PERMIT_REPLAY_LOCKED, forged sig returns 401, wrong epoch returns 403', async () => {
    const issued = await postJson(`${baseUrl}/api/authority/permits/issue`, {
      action: 'perimeter.gate.unlock',
      resource: 'sovereign://vault/integration',
    });
    assert.equal(issued.status, 200);
    const permit = issued.body.permit as Record<string, unknown>;
    assert.ok(permit && typeof permit.signatureHex === 'string');

    // First execution: 0 -> 1
    const exec1 = await postJson(`${baseUrl}/api/authority/permits/execute`, { permit });
    assert.equal(exec1.status, 200);
    assert.equal(exec1.body.transition, '0->1');
    assert.equal(exec1.body.deltaConsequenceUsd, 0);

    // Replay: 423 PERMIT_REPLAY_LOCKED
    const replay = await postJson(`${baseUrl}/api/authority/permits/execute`, { permit });
    assert.equal(replay.status, 423);
    assert.equal(replay.body.error, 'PERMIT_REPLAY_LOCKED');
    assert.equal(replay.body.deltaConsequenceUsd, 0);

    // Forged signature: 401
    const forgedPermit = {
      ...permit,
      signatureHex: flipHexNibble(String(permit.signatureHex), 4),
    };
    const forged = await postJson(`${baseUrl}/api/authority/permits/execute`, { permit: forgedPermit });
    assert.equal(forged.status, 401);
    assert.equal(forged.body.error, 'DENY_INVALID_SIGNATURE');

    // Wrong / revoked epoch: issue fresh permit at epoch N, rotate epoch to N+1, then execute -> 403
    const staleIssued = await postJson(`${baseUrl}/api/authority/permits/issue`, {
      action: 'perimeter.epoch.bound',
    });
    assert.equal(staleIssued.status, 200);

    const rotated = await postJson(`${baseUrl}/api/admin/rotate-epoch`, {}, adminToken);
    assert.equal(rotated.status, 200);

    const wrongEpoch = await postJson(`${baseUrl}/api/authority/permits/execute`, {
      permit: staleIssued.body.permit,
    });
    assert.equal(wrongEpoch.status, 403);
    assert.equal(wrongEpoch.body.error, 'DENY_REVOKED_EPOCH');
  });

  test('capability evaluate: chat.completions returns 200 ALLOW; kernel.driver.load returns 403 CONTRACT_API_VIOLATION', async () => {
    const allowed = await postJson(`${baseUrl}/api/authority/capability/evaluate`, {
      targetApi: 'chat.completions',
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body.ok, true);
    assert.equal(allowed.body.allowed, true);

    const denied = await postJson(`${baseUrl}/api/authority/capability/evaluate`, {
      targetApi: 'kernel.driver.load',
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.body.ok, false);
    assert.equal((denied.body.error as Record<string, unknown>)?.code, 'CONTRACT_API_VIOLATION');
    assert.equal(denied.body.deltaConsequenceUsd, 0);
  });

  test('opaque handle registry: valid handle returns 200; forged handle 999999 and "forged" return 403 FORGED_HANDLE_REJECTED', async () => {
    const issued = await postJson(`${baseUrl}/api/authority/handle/issue`, {
      label: 'integration-slot',
      scope: 'read-digest',
      key: 3,
    });
    assert.equal(issued.status, 200);
    assert.equal(typeof issued.body.handle, 'number');

    const valid = await postJson(`${baseUrl}/api/authority/handle/access`, {
      handle: issued.body.handle,
    });
    assert.equal(valid.status, 200);
    assert.equal(valid.body.ok, true);
    assert.equal(valid.body.bufferExposed, false);
    assert.ok(typeof valid.body.sealedDigestSha256 === 'string');

    for (const badHandle of [999999, 'forged']) {
      const forged = await postJson(`${baseUrl}/api/authority/handle/access`, {
        handle: badHandle,
      });
      assert.equal(forged.status, 403);
      assert.equal(forged.body.error, 'FORGED_HANDLE_REJECTED');
      assert.equal(forged.body.bufferExposed, false);
    }
  });

  test('forensics verify-receipt: valid receipt returns 200; 1-byte mutated receipt returns 422 overallValid=false tampered=true', async () => {
    const blocksRes = await getJson(`${baseUrl}/api/forensics/blocks`);
    assert.equal(blocksRes.status, 200);
    const blocks = blocksRes.body.blocks as Array<Record<string, unknown>>;
    const authPub = blocksRes.body.authorityPublic as Record<string, unknown>;
    assert.ok(blocks.length > 0);

    const blk = blocks[0];
    const validBundle = {
      canonicalPayload: blk.canonicalPayload,
      payloadSha256: blk.payloadSha256,
      ed25519SignatureHex: blk.ed25519SignatureHex,
      pqcHybridSealHex: blk.pqcHybridSealHex,
      ed25519PublicKeyPem: authPub.ed25519PublicKeyPem,
      pqcPublicFingerprint: authPub.pqcPublicFingerprint,
    };

    const validRes = await postJson(`${baseUrl}/api/forensics/verify-receipt`, validBundle);
    assert.equal(validRes.status, 200);
    assert.equal(validRes.body.overallValid, true);

    // 1-byte mutation in canonicalPayload
    const rawPayload = String(validBundle.canonicalPayload);
    const mutatedPayload =
      rawPayload.slice(0, -2) + (rawPayload.slice(-2, -1) === '"' ? ' ' : '"') + rawPayload.slice(-1);
    const tamperedBundle = {
      ...validBundle,
      canonicalPayload: mutatedPayload,
    };
    const tamperedRes = await postJson(`${baseUrl}/api/forensics/verify-receipt`, tamperedBundle);
    assert.equal(tamperedRes.status, 422);
    assert.equal(tamperedRes.body.overallValid, false);
    assert.equal(tamperedRes.body.tampered, true);

    // Also test veklom.execution_receipt.v1 valid + 1-byte tampered
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const execPayload = { action: 'integration.verify', epoch: 1 };
    const canonical = '{"action":"integration.verify","epoch":1}';
    const execReceipt = {
      schema: 'veklom.execution_receipt.v1',
      receipt_id: 'RCPT-INTEGRATION-01',
      issued_at_utc: new Date().toISOString(),
      payload: execPayload,
      canonical_jcs_sha256: crypto.createHash('sha256').update(canonical, 'utf8').digest('hex'),
      hardwareBacked: false,
      signer_mode: 'NODE_RSA2048_TEST',
      algorithm: 'RSA-2048-PKCS1-SHA256',
      key_name: 'integration-test',
      public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      signature_hex: crypto.sign('sha256', Buffer.from(canonical, 'utf8'), privateKey).toString('hex'),
      hardware_origin_attestation: null,
    };

    const execValidRes = await postJson(`${baseUrl}/api/forensics/verify-receipt`, execReceipt);
    assert.equal(execValidRes.status, 200);
    assert.equal(execValidRes.body.overallValid, true);

    const execTamperedRes = await postJson(`${baseUrl}/api/forensics/verify-receipt`, {
      ...execReceipt,
      signature_hex: flipHexNibble(execReceipt.signature_hex, 2),
    });
    assert.equal(execTamperedRes.status, 422);
    assert.equal(execTamperedRes.body.overallValid, false);
    assert.equal(execTamperedRes.body.tampered, true);
  });

  test('E-STOP engage returns 423 on permit execution; reset restores 200 and admission evaluates 200', async () => {
    const prePermit = await postJson(`${baseUrl}/api/authority/permits/issue`, {
      action: 'perimeter.estop.integration',
    });
    assert.equal(prePermit.status, 200);

    // Engage E-STOP with MFA-authenticated admin token
    const engage = await postJson(
      `${baseUrl}/api/admin/estop`,
      { active: true, reason: 'Strike integration E-STOP verification' },
      adminToken,
    );
    assert.equal(engage.status, 200);
    assert.equal(engage.body.eStopActive, true);

    const blockedExec = await postJson(`${baseUrl}/api/authority/permits/execute`, {
      permit: prePermit.body.permit,
    });
    assert.equal(blockedExec.status, 423);
    assert.equal(blockedExec.body.error, 'E_STOP_HALTED');

    // Reset E-STOP
    const reset = await postJson(`${baseUrl}/api/admin/estop`, { active: false }, adminToken);
    assert.equal(reset.status, 200);
    assert.equal(reset.body.eStopActive, false);

    // Permit execution restored to 200
    const restoredExec = await postJson(`${baseUrl}/api/authority/permits/execute`, {
      permit: prePermit.body.permit,
    });
    assert.equal(restoredExec.status, 200);
    assert.equal(restoredExec.body.transition, '0->1');

    // Admission evaluate recovers cleanly to 200 (retry briefly if parallel test-suite CPU/event-loop contention triggers transient 429)
    let admission = await postJson(`${baseUrl}/api/admission/evaluate`, {
      workMs: 1,
      minFreeMemMb: 64,
      maxCpuLoadPct: 99.5,
      maxEventLoopLagMs: 1000,
    });
    for (let attempt = 0; attempt < 10 && admission.status === 429; attempt += 1) {
      await new Promise((r) => setTimeout(r, 200));
      admission = await postJson(`${baseUrl}/api/admission/evaluate`, {
        workMs: 1,
        minFreeMemMb: 64,
        maxCpuLoadPct: 99.5,
        maxEventLoopLagMs: 1000,
      });
    }
    assert.equal(admission.status, 200, `Expected admission 200, got ${admission.status}: ${JSON.stringify(admission.body)}`);
    assert.equal(admission.body.ok, true);
    assert.equal(admission.body.decision, 'ALLOW');
  });

  test('malformed UTF-16 surrogate permit requests fail closed with HTTP 400 (no 500/stack trace) and preserve valid state', async () => {
    // Issue a legitimate permit beforehand to prove authorization state remains intact
    const validPre = await postJson(`${baseUrl}/api/authority/permits/issue`, {
      action: 'perimeter.surrogate.control',
      resource: 'sovereign://vault/control',
    });
    assert.equal(validPre.status, 200);

    const postRaw = async (url: string, rawJson: string) => {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: rawJson,
      });
      const text = await res.text();
      assert.ok(res.status >= 400 && res.status < 500, `Expected 4xx, got ${res.status}: ${text}`);
      assert.equal(text.includes('at '), false, `Response leaked stack trace: ${text}`);
      assert.equal(text.includes('Error:'), false, `Response leaked internal Error: ${text}`);
      return { status: res.status, body: JSON.parse(text) as Record<string, unknown> };
    };

    // Lone high (\uD800) and lone low (\uDC00) surrogates on /api/authority/permits/issue
    for (const rawIssue of [
      '{"action":"bad\\ud800","resource":"sovereign://ok"}',
      '{"action":"ok.action","resource":"sovereign://bad\\udc00"}',
    ]) {
      const r = await postRaw(`${baseUrl}/api/authority/permits/issue`, rawIssue);
      assert.equal(r.status, 400);
      assert.equal(r.body.ok, false);
      assert.equal(r.body.permit, undefined);
      assert.equal(r.body.deltaConsequenceUsd, 0);
    }

    // Lone surrogates on /api/authority/permits/execute
    for (const rawExec of [
      `{"permit":{"permitId":"PRM-SUR1","nonce":"0011223344556677","epoch":1,"action":"bad\\ud800","resource":"sovereign://ok","issuedAtMs":1,"expiresAtMs":9999999999999,"signatureHex":"${'a'.repeat(64)}"}}`,
      `{"permit":{"permitId":"PRM-SUR2","nonce":"0011223344556688","epoch":1,"action":"ok","resource":"sovereign://bad\\udc00","issuedAtMs":1,"expiresAtMs":9999999999999,"signatureHex":"${'b'.repeat(64)}"}}`,
    ]) {
      const r = await postRaw(`${baseUrl}/api/authority/permits/execute`, rawExec);
      assert.equal(r.status, 400);
      assert.equal(r.body.ok, false);
      assert.equal(r.body.deltaConsequenceUsd, 0);
    }

    // Existing valid permit and authorization state must still succeed 0->1
    const execOk = await postJson(`${baseUrl}/api/authority/permits/execute`, {
      permit: validPre.body.permit,
    });
    assert.equal(execOk.status, 200);
    assert.equal(execOk.body.transition, '0->1');
  });

  test('single cross-language verification parity via HTTP using real veklomd software receipt & adversarial corpus', async () => {
    const veklomdRelease = 'C:\\Users\\veklom\\.gemini\\antigravity\\scratch\\veklomd\\target\\release\\veklomd.exe';
    const veklomdDebug = 'C:\\Users\\veklom\\.gemini\\antigravity\\scratch\\veklomd\\target\\debug\\veklomd.exe';
    const veklomdExe = fs.existsSync(veklomdRelease) ? veklomdRelease : veklomdDebug;
    assert.ok(fs.existsSync(veklomdExe), `Expected veklomd.exe at ${veklomdExe}`);

    // Canonical RFC 8785 boundary payload with literal -0, extreme floats, UTF-16 key order, and control escapes
    const payloadJson =
      '{"nums":[1e21,1e-7,1.23e-10,5e-324,1e20,1e-6],"neg_zero":-0,"msg":"€100","\\uE000":"pua","\\uD800\\uDC00":"astral","controls":"\\b\\t\\n\\f\\r\\"\\\\\\u0001"}';

    const signedRun = spawnSync(
      veklomdExe,
      ['sign-receipt', '--json', '--software-only', '--payload-json', payloadJson],
      { cwd: path.dirname(veklomdExe), encoding: 'utf8', windowsHide: true },
    );
    assert.equal(signedRun.status, 0, `sign-receipt failed: ${signedRun.stderr}`);
    const baseReceipt = JSON.parse(signedRun.stdout) as Record<string, unknown>;
    assert.equal(baseReceipt.schema, 'veklom.execution_receipt.v1');
    assert.equal(baseReceipt.hardwareBacked, false);
    const sigHex = String(baseReceipt.signature_hex);

    // 1. Valid veklomd boundary receipt -> 200
    const okRes = await postJson(`${baseUrl}/api/forensics/verify-receipt`, baseReceipt);
    assert.equal(okRes.status, 200, `Expected 200 on valid veklomd boundary receipt: ${JSON.stringify(okRes.body)}`);
    assert.equal(okRes.body.overallValid, true);
    assert.equal(okRes.body.signatureValid, true);
    assert.equal(okRes.body.hardwareOriginAttested, false);
    assert.equal(okRes.body.attestationVerified, false);

    // 2. Forged structured attestation -> 422 (signatureValid=true, hardwareOriginAttested=true, attestationVerified=false)
    const forgedAtt = await postJson(`${baseUrl}/api/forensics/verify-receipt`, {
      ...baseReceipt,
      hardwareBacked: true,
      hardware_origin_attestation: { quote: 'forged', attestation_type: 'TPM2_QUOTE' },
    });
    assert.equal(forgedAtt.status, 422);
    assert.equal(forgedAtt.body.overallValid, false);
    assert.equal(forgedAtt.body.signatureValid, true);
    assert.equal(forgedAtt.body.hardwareOriginAttested, true);
    assert.equal(forgedAtt.body.attestationVerified, false);

    // 3. Malformed attestation types -> every single one returns 422 (overallValid=false, hardwareOriginAttested=false, attestationVerified=false)
    for (const badAtt of [{}, { foo: 'bar' }, 'not-an-object', ['quote'], 123, true]) {
      const r = await postJson(`${baseUrl}/api/forensics/verify-receipt`, {
        ...baseReceipt,
        hardware_origin_attestation: badAtt,
      });
      assert.equal(r.status, 422, `Expected 422 for malformed attestation ${JSON.stringify(badAtt)}, got ${r.status}`);
      assert.equal(r.body.overallValid, false);
      assert.equal(r.body.hardwareOriginAttested, false);
      assert.equal(r.body.attestationVerified, false);
    }

    // 4. Invalid signature_hex encodings -> every single one returns 422 (overallValid=false, signatureValid=false)
    const missingSigReceipt = { ...baseReceipt };
    delete missingSigReceipt.signature_hex;
    const badSigVariants: Array<Record<string, unknown>> = [
      { ...baseReceipt, signature_hex: ` ${sigHex}` },
      { ...baseReceipt, signature_hex: `${sigHex}\n` },
      { ...baseReceipt, signature_hex: sigHex.slice(0, -1) },
      { ...baseReceipt, signature_hex: 'z'.repeat(sigHex.length) },
      { ...baseReceipt, signature_hex: null },
      missingSigReceipt,
      { ...baseReceipt, signature_hex: sigHex.slice(0, 128) },
    ];
    for (const variant of badSigVariants) {
      const r = await postJson(`${baseUrl}/api/forensics/verify-receipt`, variant);
      assert.equal(r.status, 422, `Expected 422 for invalid signature_hex ${String(variant.signature_hex).slice(0, 16)}`);
      assert.equal(r.body.overallValid, false);
      assert.equal(r.body.signatureValid, false);
    }

    // 5. 1-byte payload mutation & 1-byte signature flip -> 422
    const mutatedPayloadReceipt = structuredClone(baseReceipt);
    (mutatedPayloadReceipt.payload as Record<string, unknown>).msg = '€101';
    const rPayload = await postJson(`${baseUrl}/api/forensics/verify-receipt`, mutatedPayloadReceipt);
    assert.equal(rPayload.status, 422);
    assert.equal(rPayload.body.overallValid, false);

    const rSigFlip = await postJson(`${baseUrl}/api/forensics/verify-receipt`, {
      ...baseReceipt,
      signature_hex: flipHexNibble(sigHex, 6),
    });
    assert.equal(rSigFlip.status, 422);
    assert.equal(rSigFlip.body.overallValid, false);
    assert.equal(rSigFlip.body.signatureValid, false);
  });
});
