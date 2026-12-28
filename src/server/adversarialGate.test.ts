import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { AdversarialGateController, canonicalizeRfc8785Strict } from './adversarialGate';
import type { VeklomRuntimeManager } from './runtimeManager';

function makeSignedReceipt(extra: Record<string, unknown> = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const payload = { action: 'verify.test', amount: 0, epoch: 1 };
  const jcsBytes = Buffer.from(canonicalizeRfc8785Strict(payload), 'utf8');
  const canonical_jcs_sha256 = crypto.createHash('sha256').update(jcsBytes).digest('hex');
  const signature_hex = crypto.sign(null, jcsBytes, privateKey).toString('hex');
  const public_key_pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

  return {
    schema: 'veklom.execution_receipt.v1',
    algorithm: 'Ed25519',
    payload,
    canonical_jcs_sha256,
    public_key_pem,
    signature_hex,
    ...extra,
  };
}

function makeController(): AdversarialGateController {
  const mockRuntime = {
    vault: { getState: () => ({ epoch: 1 }) },
    notarizeBlock: () => ({ blockNumber: 1, payloadSha256: '0'.repeat(64), merkleRoot: '0'.repeat(64) }),
  } as unknown as VeklomRuntimeManager;
  return new AdversarialGateController(mockRuntime);
}

test('adversarialGate: forged/unverified hardware_origin_attestation fails closed with HTTP 422', () => {
  const ctrl = makeController();
  try {
    const forgedReceipt = makeSignedReceipt({
      hardwareBacked: true,
      hardware_origin_attestation: { quote: 'forged-tpm-quote', pcr0: 'deadbeef' },
    });
    const res = ctrl.verifyExternalReceipt(forgedReceipt);
    assert.equal(res.status, 422);
    assert.equal(res.body.overallValid, false);
    assert.equal(res.body.signatureValid, true);
    assert.equal(res.body.hardwareOriginAttested, true);
    assert.equal(res.body.attestationVerified, false);
  } finally {
    ctrl.dispose();
  }
});

test('adversarialGate: validly signed receipt with NO hardware attestation returns 200 without claiming hardware provenance', () => {
  const ctrl = makeController();
  try {
    const softwareOnlyReceipt = makeSignedReceipt({ hardwareBacked: false });
    const res = ctrl.verifyExternalReceipt(softwareOnlyReceipt);
    assert.equal(res.status, 200);
    assert.equal(res.body.overallValid, true);
    assert.equal(res.body.signatureValid, true);
    assert.equal(res.body.hardwareOriginAttested, false);
    assert.equal(res.body.attestationVerified, false);
  } finally {
    ctrl.dispose();
  }
});
