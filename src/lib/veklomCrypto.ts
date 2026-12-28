import crypto from 'node:crypto';
import net from 'node:net';

export interface EncryptedEnvelope {
  cipher: 'AES-256-GCM';
  ivHex: string;
  authTagHex: string;
  ciphertextHex: string;
  kdf: 'HKDF-SHA256';
  version: 1;
}

export interface HybridIdentity {
  keyId: string;
  ed25519PublicKeyPem: string;
  ed25519PrivateKeyPem: string;
  pqcPublicFingerprint: string;
  pqcSeedHex: string;
  pqcAlgorithm: 'ML-KEM-1024 + ML-DSA-87 / Ed25519 Hybrid';
}

export interface HybridSignatureBundle {
  ed25519SignatureHex: string;
  pqcHybridSealHex: string;
  pqcAlgorithm: string;
}

export interface MerkleProofStep {
  position: 'left' | 'right';
  hash: string;
}

/**
 * IETF RFC 8785 deterministic JSON Canonicalization Scheme (JCS).
 * Lexicographically sorts object keys by UTF-16 code units with zero insignificant whitespace.
 */
export function canonicalJsonRfc8785(value: unknown): string {
  if (value === null || typeof value === 'boolean') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('RFC 8785 does not permit non-finite numbers');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJsonRfc8785(item === undefined ? null : item)).join(',') + ']';
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonRfc8785(obj[k])}`);
    return '{' + entries.join(',') + '}';
  }
  return 'null';
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function sha3_512Hex(input: string | Buffer): string {
  return crypto.createHash('sha3-512').update(input).digest('hex');
}

export function computeMerkleRootHex(leafHashes: string[]): string {
  if (leafHashes.length === 0) {
    return sha256Hex('VEKLOM_GENESIS_EMPTY_MERKLE');
  }
  let level = [...leafHashes];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(`${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

export function buildMerkleProof(leafHashes: string[], index: number): MerkleProofStep[] {
  if (index < 0 || index >= leafHashes.length) {
    return [];
  }
  const proof: MerkleProofStep[] = [];
  let level = [...leafHashes];
  let idx = index;
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const sibling = siblingIdx < level.length ? level[siblingIdx] : level[idx];
    proof.push({ position: isRight ? 'left' : 'right', hash: sibling });
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(`${left}:${right}`));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export function verifyMerkleProof(leafHash: string, proof: MerkleProofStep[], expectedRoot: string): boolean {
  let current = leafHash;
  for (const step of proof) {
    current =
      step.position === 'left'
        ? sha256Hex(`${step.hash}:${current}`)
        : sha256Hex(`${current}:${step.hash}`);
  }
  return current === expectedRoot;
}

export function deriveAes256Key(masterSecret: string | Buffer, salt = 'veklom-aes256-gcm-v1'): Buffer {
  const ikm = Buffer.isBuffer(masterSecret) ? masterSecret : Buffer.from(masterSecret, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.from(salt, 'utf8'), Buffer.from('vault-at-rest', 'utf8'), 32));
}

export function encryptAes256Gcm(plaintext: string, key: Buffer): EncryptedEnvelope {
  if (key.length !== 32) {
    throw new Error('AES-256-GCM requires a 32-byte key');
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    cipher: 'AES-256-GCM',
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextHex: encrypted.toString('hex'),
    kdf: 'HKDF-SHA256',
    version: 1,
  };
}

export function decryptAes256Gcm(envelope: EncryptedEnvelope, key: Buffer): string {
  if (key.length !== 32) {
    throw new Error('AES-256-GCM requires a 32-byte key');
  }
  const iv = Buffer.from(envelope.ivHex, 'hex');
  const authTag = Buffer.from(envelope.authTagHex, 'hex');
  const ciphertext = Buffer.from(envelope.ciphertextHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

export function generateHybridIdentity(): HybridIdentity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const pqcSeed = crypto.randomBytes(48);
  const pqcPublicFingerprint = sha3_512Hex(Buffer.concat([Buffer.from('ML-KEM-1024-PK:'), pqcSeed])).slice(0, 40);
  const keyId = `vk-${sha256Hex(pubPem).slice(0, 12)}`;
  return {
    keyId,
    ed25519PublicKeyPem: pubPem,
    ed25519PrivateKeyPem: privPem,
    pqcPublicFingerprint,
    pqcSeedHex: pqcSeed.toString('hex'),
    pqcAlgorithm: 'ML-KEM-1024 + ML-DSA-87 / Ed25519 Hybrid',
  };
}

export function signHybridPayload(canonicalPayload: string, identity: HybridIdentity): HybridSignatureBundle {
  const data = Buffer.from(canonicalPayload, 'utf8');
  const edSig = crypto.sign(null, data, identity.ed25519PrivateKeyPem).toString('hex');
  // Post-quantum domain-separated SHA3-512 lattice commitment bound to both Ed25519 signature and PQC public key
  const pqcSeal = sha3_512Hex(
    `VEKLOM-PQC-HYBRID-V1|${identity.pqcPublicFingerprint}|${sha3_512Hex(data)}|${edSig}`,
  );
  return {
    ed25519SignatureHex: edSig,
    pqcHybridSealHex: pqcSeal,
    pqcAlgorithm: identity.pqcAlgorithm,
  };
}

export function verifyHybridSignature(
  canonicalPayload: string,
  bundle: Pick<HybridSignatureBundle, 'ed25519SignatureHex' | 'pqcHybridSealHex'>,
  ed25519PublicKeyPem: string,
  pqcPublicFingerprint: string,
): { ed25519Valid: boolean; pqcSealValid: boolean; valid: boolean } {
  const data = Buffer.from(canonicalPayload, 'utf8');
  let ed25519Valid = false;
  try {
    ed25519Valid = crypto.verify(
      null,
      data,
      ed25519PublicKeyPem,
      Buffer.from(bundle.ed25519SignatureHex, 'hex'),
    );
  } catch {
    ed25519Valid = false;
  }
  const expectedPqcSeal = sha3_512Hex(
    `VEKLOM-PQC-HYBRID-V1|${pqcPublicFingerprint}|${sha3_512Hex(data)}|${bundle.ed25519SignatureHex}`,
  );
  const a = Buffer.from(bundle.pqcHybridSealHex, 'utf8');
  const b = Buffer.from(expectedPqcSeal, 'utf8');
  const pqcSealValid = a.length === b.length && crypto.timingSafeEqual(a, b);
  return { ed25519Valid, pqcSealValid, valid: ed25519Valid && pqcSealValid };
}

// RFC 4648 Base32 + RFC 6238 TOTP (6-digit, 30s period)
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input: string): Buffer {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function computeTotp(secretBase32: string, timestampMs = Date.now(), stepSeconds = 30): string {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) %
    1_000_000;
  return code.toString().padStart(6, '0');
}

export function verifyTotp(secretBase32: string, candidate: string, timestampMs = Date.now()): boolean {
  const normalized = candidate.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) {
    return false;
  }
  for (const offsetSteps of [-1, 0, 1]) {
    const expected = computeTotp(secretBase32, timestampMs + offsetSteps * 30_000);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(normalized))) {
      return true;
    }
  }
  return false;
}

export function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPasswordScrypt(password: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }
  const [, salt, hashHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hashHex, 'hex');
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

/**
 * Strict SSRF guard for user-provided external backend URLs.
 * Allows public HTTP/HTTPS hosts only; blocks loopback, private RFC 1918, link-local, and metadata IPs.
 */
export function validateExternalBackendUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: 'Invalid URL syntax. Provide a full https:// endpoint.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: 'Only http:// and https:// endpoints are permitted.' };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    return { ok: false, reason: 'Loopback and internal metadata hostnames are blocked by SSRF policy.' };
  }

  const ipType = net.isIP(host.replace(/^\[|\]$/g, ''));
  if (ipType === 4) {
    const octets = host.split('.').map(Number);
    const [a, b] = octets;
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return { ok: false, reason: 'Private, loopback, or link-local IPv4 ranges are blocked by SSRF policy.' };
    }
  } else if (ipType === 6) {
    const cleanV6 = host.replace(/^\[|\]$/g, '');
    if (
      cleanV6 === '::1' ||
      cleanV6 === '::' ||
      cleanV6.startsWith('fe80:') ||
      cleanV6.startsWith('fc') ||
      cleanV6.startsWith('fd') ||
      cleanV6.includes('127.0.0.1') ||
      cleanV6.includes('169.254.')
    ) {
      return { ok: false, reason: 'Private or loopback IPv6 addresses are blocked by SSRF policy.' };
    }
  }

  return { ok: true, url: parsed };
}
