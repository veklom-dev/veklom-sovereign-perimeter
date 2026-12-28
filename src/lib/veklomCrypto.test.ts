import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildMerkleProof,
  canonicalJsonRfc8785,
  computeMerkleRootHex,
  computeTotp,
  decryptAes256Gcm,
  deriveAes256Key,
  encryptAes256Gcm,
  generateHybridIdentity,
  generateTotpSecret,
  hashPasswordScrypt,
  sha256Hex,
  signHybridPayload,
  validateExternalBackendUrl,
  verifyHybridSignature,
  verifyMerkleProof,
  verifyPasswordScrypt,
  verifyTotp,
} from './veklomCrypto';

test('RFC 8785 canonical JSON produces identical output regardless of key order', () => {
  const a = canonicalJsonRfc8785({ z: 1, a: { d: true, b: [3, 2, 1] }, m: 'veklom' });
  const b = canonicalJsonRfc8785({ m: 'veklom', a: { b: [3, 2, 1], d: true }, z: 1 });
  assert.equal(a, b);
  assert.equal(a, '{"a":{"b":[3,2,1],"d":true},"m":"veklom","z":1}');
});

test('AES-256-GCM encrypt/decrypt round-trip succeeds and rejects tampered ciphertext', () => {
  const key = deriveAes256Key('test-sovereign-master-secret-32b');
  const payload = JSON.stringify({ block: 1862, legalState: 'SAFE_HARBOR_PATROL', lossUsd: 0 });
  const envelope = encryptAes256Gcm(payload, key);
  assert.equal(envelope.cipher, 'AES-256-GCM');
  assert.equal(decryptAes256Gcm(envelope, key), payload);

  const tampered = {
    ...envelope,
    ciphertextHex:
      (envelope.ciphertextHex.startsWith('00') ? 'ff' : '00') + envelope.ciphertextHex.slice(2),
  };
  assert.throws(() => decryptAes256Gcm(tampered, key));
});

test('Ed25519 + Post-Quantum hybrid signature signs and verifies offline, rejecting tampering', () => {
  const identity = generateHybridIdentity();
  const payload = canonicalJsonRfc8785({ epoch: 42, capUsd: 500, deltaC: 0 });
  const sig = signHybridPayload(payload, identity);

  const validCheck = verifyHybridSignature(
    payload,
    sig,
    identity.ed25519PublicKeyPem,
    identity.pqcPublicFingerprint,
  );
  assert.equal(validCheck.ed25519Valid, true);
  assert.equal(validCheck.pqcSealValid, true);
  assert.equal(validCheck.valid, true);

  const tamperedCheck = verifyHybridSignature(
    canonicalJsonRfc8785({ epoch: 42, capUsd: 570, deltaC: 0 }),
    sig,
    identity.ed25519PublicKeyPem,
    identity.pqcPublicFingerprint,
  );
  assert.equal(tamperedCheck.valid, false);
});

test('Merkle root and inclusion proof verify every leaf accurately', () => {
  const leaves = ['b1', 'b2', 'b3', 'b4', 'b5'].map((s) => sha256Hex(s));
  const root = computeMerkleRootHex(leaves);
  for (let i = 0; i < leaves.length; i++) {
    const proof = buildMerkleProof(leaves, i);
    assert.equal(verifyMerkleProof(leaves[i], proof, root), true);
  }
  const fakeProof = buildMerkleProof(leaves, 2);
  assert.equal(verifyMerkleProof(sha256Hex('forged'), fakeProof, root), false);
});

test('RFC 6238 TOTP MFA generates and verifies 6-digit codes', () => {
  const secret = generateTotpSecret();
  const now = 1_760_000_000_000;
  const code = computeTotp(secret, now);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotp(secret, code, now), true);
  assert.equal(verifyTotp(secret, '000000', now) && code !== '000000', false);
});

test('scrypt password hashing verifies correct password and rejects invalid password', () => {
  const hash = hashPasswordScrypt('SovereignLawZero#2026');
  assert.equal(verifyPasswordScrypt('SovereignLawZero#2026', hash), true);
  assert.equal(verifyPasswordScrypt('wrong-password', hash), false);
});

test('SSRF validator blocks loopback, private, and cloud metadata endpoints while allowing public HTTPS', () => {
  assert.equal(validateExternalBackendUrl('https://api.github.com').ok, true);
  assert.equal(validateExternalBackendUrl('http://127.0.0.1:8080/health').ok, false);
  assert.equal(validateExternalBackendUrl('http://169.254.169.254/latest/meta-data').ok, false);
  assert.equal(validateExternalBackendUrl('http://10.0.0.5/internal').ok, false);
  assert.equal(validateExternalBackendUrl('http://192.168.1.1/admin').ok, false);
  assert.equal(validateExternalBackendUrl('http://localhost:3000').ok, false);
  assert.equal(validateExternalBackendUrl('javascript:alert(1)').ok, false);
});
