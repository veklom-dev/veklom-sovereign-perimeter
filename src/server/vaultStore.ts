import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AccessAttemptRecord,
  FirewallRule,
  GnomledgerBlock,
  IntruderContact,
  PagerDutyAlertRecord,
  UserRole,
} from '../types/veklom';
import {
  type EncryptedEnvelope,
  type HybridIdentity,
  decryptAes256Gcm,
  deriveAes256Key,
  encryptAes256Gcm,
  generateHybridIdentity,
} from '../lib/veklomCrypto';

export interface StoredUserRecord {
  id: string;
  username: string;
  role: UserRole;
  passwordHash: string;
  totpSecret: string;
  mfaEnabled: boolean;
  createdAt: string;
}

export interface PersistedVaultData {
  revision?: number;
  identity: HybridIdentity;
  epoch: number;
  blocks: GnomledgerBlock[];
  neutralizedContacts: IntruderContact[];
  pagerDutyAlerts: PagerDutyAlertRecord[];
  users: StoredUserRecord[];
  adminClaimed: boolean;
  firewallRules: FirewallRule[];
  accessLog: AccessAttemptRecord[];
}

export interface VaultStatusMetadata {
  cipher: 'AES-256-GCM';
  kdf: 'HKDF-SHA256';
  encryptedBytes: number;
  ivHexPreview: string;
  authTagHexPreview: string;
  ciphertextPreview: string;
  recordCount: number;
  lastEncryptedAt: string;
  keySource: 'ENV_VEKLOM_MASTER_KEY' | 'EPHEMERAL_IN_MEMORY_KEY';
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const VAULT_FILE = path.resolve(DATA_DIR, 'veklom-vault.enc.json');

function createDefaultFirewallRules(): FirewallRule[] {
  const now = new Date().toISOString();
  return [
    {
      id: 'rule-geo-kp',
      type: 'COUNTRY',
      value: 'KP',
      label: 'Geo-Fence: Block KP Jurisdiction',
      action: 'DENY_SHUTDOWN',
      enabled: true,
      createdAt: now,
      hitCount: 0,
    },
    {
      id: 'rule-geo-ir',
      type: 'COUNTRY',
      value: 'IR',
      label: 'Geo-Fence: Block IR Jurisdiction',
      action: 'DENY_SHUTDOWN',
      enabled: true,
      createdAt: now,
      hitCount: 0,
    },
    {
      id: 'rule-cidr-tor',
      type: 'IP_OR_CIDR',
      value: '185.220.101.0/24',
      label: 'Block Known Rogue Exit Subnet',
      action: 'DENY_SHUTDOWN',
      enabled: true,
      createdAt: now,
      hitCount: 0,
    },
    {
      id: 'rule-device-revoked',
      type: 'DEVICE_ID',
      value: 'ROGUE-UNIT-09',
      label: 'Revoked Hardware Token',
      action: 'DENY_SHUTDOWN',
      enabled: true,
      createdAt: now,
      hitCount: 0,
    },
  ];
}

export class EncryptedVaultStore {
  private readonly aesKey: Buffer;
  private readonly keySource: 'ENV_VEKLOM_MASTER_KEY' | 'EPHEMERAL_IN_MEMORY_KEY';
  private data: PersistedVaultData;
  private loadedRevision = 0;
  private lastEnvelope: EncryptedEnvelope | null = null;
  private lastEncryptedAt: string = new Date().toISOString();

  constructor() {
    if (process.env.VEKLOM_MASTER_KEY && process.env.VEKLOM_MASTER_KEY.trim().length > 0) {
      this.aesKey = deriveAes256Key(process.env.VEKLOM_MASTER_KEY.trim());
      this.keySource = 'ENV_VEKLOM_MASTER_KEY';
    } else {
      this.aesKey = deriveAes256Key(crypto.randomBytes(32));
      this.keySource = 'EPHEMERAL_IN_MEMORY_KEY';
    }

    this.data = this.loadOrInit();
  }

  private ensureSafeVaultPath(): string {
    const dataDir = path.resolve(process.cwd(), 'data');
    const vaultFile = path.resolve(dataDir, 'veklom-vault.enc.json');
    const resolved = path.resolve(vaultFile);
    if (!resolved.startsWith(dataDir + path.sep)) {
      throw new Error('Vault path escaped confined data directory');
    }
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    }
    return resolved;
  }

  private loadOrInit(): PersistedVaultData {
    const targetPath = this.ensureSafeVaultPath();
    if (fs.existsSync(targetPath)) {
      if (this.keySource === 'EPHEMERAL_IN_MEMORY_KEY') {
        throw new Error(
          'VAULT_LOAD_REFUSED_MISSING_KEY: Existing vault file found, but VEKLOM_MASTER_KEY is not set. Refusing to overwrite existing vault.',
        );
      }
      try {
        const raw = fs.readFileSync(targetPath, 'utf8');
        const envelope = JSON.parse(raw) as EncryptedEnvelope;
        const decrypted = decryptAes256Gcm(envelope, this.aesKey);
        const parsed = JSON.parse(decrypted) as PersistedVaultData;
        if (!Array.isArray(parsed.firewallRules)) {
          parsed.firewallRules = createDefaultFirewallRules();
        }
        if (!Array.isArray(parsed.accessLog)) {
          parsed.accessLog = [];
        }
        this.loadedRevision = typeof parsed.revision === 'number' && Number.isInteger(parsed.revision) ? parsed.revision : 0;
        parsed.revision = this.loadedRevision;
        this.lastEnvelope = envelope;
        return parsed;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(
          `VAULT_LOAD_FAILED_PRESERVED: Existing vault file could not be decrypted or parsed (${msg}). Original file preserved.`,
        );
      }
    }

    const fresh: PersistedVaultData = {
      revision: 0,
      identity: generateHybridIdentity(),
      epoch: 42,
      blocks: [],
      neutralizedContacts: [],
      pagerDutyAlerts: [],
      users: [],
      adminClaimed: false,
      firewallRules: createDefaultFirewallRules(),
      accessLog: [],
    };
    this.data = fresh;
    this.loadedRevision = 0;
    this.persist();
    return fresh;
  }

  public getState(): PersistedVaultData {
    return this.data;
  }

  private acquireLock(lockPath: string, targetPath: string): number {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const fd = fs.openSync(lockPath, 'wx', 0o600);
        fs.writeSync(fd, `${process.pid}:${Date.now()}`);
        return fd;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code !== 'EEXIST') throw err;

        // Check whether the recorded owner PID is dead before reclaiming
        let ownerDead = false;
        try {
          const raw = fs.readFileSync(lockPath, 'utf8').trim();
          const pidStr = raw.split(':')[0];
          const pid = Number(pidStr);
          if (Number.isInteger(pid) && pid > 0) {
            try {
              process.kill(pid, 0);
            } catch (killErr) {
              if ((killErr as NodeJS.ErrnoException)?.code === 'ESRCH') {
                ownerDead = true;
              }
            }
          }
        } catch {
          // Lock vanished or unreadable; retry once
        }

        if (ownerDead && attempt === 0) {
          try {
            fs.unlinkSync(lockPath);
          } catch {
            // Another process may have already reclaimed it
          }
          // Best-effort cleanup of orphaned temp files left by the dead writer
          const dir = path.dirname(targetPath);
          const prefix = `${path.basename(targetPath)}.tmp.`;
          try {
            for (const name of fs.readdirSync(dir)) {
              if (name.startsWith(prefix)) {
                try { fs.unlinkSync(path.join(dir, name)); } catch { /* ignore */ }
              }
            }
          } catch { /* ignore */ }
          continue;
        }

        throw new Error(
          'VAULT_LOCK_CONTENTION: Another writer holds the exclusive vault lock. Refusing overlapping write.',
        );
      }
    }
    throw new Error(
      'VAULT_LOCK_CONTENTION: Another writer holds the exclusive vault lock. Refusing overlapping write.',
    );
  }

  public persist(): void {
    const targetPath = this.ensureSafeVaultPath();
    const lockPath = `${targetPath}.lock`;
    const lockFd = this.acquireLock(lockPath, targetPath);

    try {
      if (fs.existsSync(targetPath)) {
        const diskRaw = fs.readFileSync(targetPath, 'utf8');
        const diskEnv = JSON.parse(diskRaw) as EncryptedEnvelope;
        const diskDec = decryptAes256Gcm(diskEnv, this.aesKey);
        const diskData = JSON.parse(diskDec) as PersistedVaultData;
        const diskRev = typeof diskData.revision === 'number' && Number.isInteger(diskData.revision) ? diskData.revision : 0;
        if (diskRev > this.loadedRevision) {
          throw new Error(
            `VAULT_STALE_WRITE_REJECTED: On-disk revision (${diskRev}) is newer than loaded revision (${this.loadedRevision}). Refusing to overwrite committed state.`,
          );
        }
      }

      const nextRevision = this.loadedRevision + 1;
      this.data.revision = nextRevision;
      const serialized = JSON.stringify(this.data);
      const envelope = encryptAes256Gcm(serialized, this.aesKey);
      const tmpPath = `${targetPath}.tmp.${process.pid}.${Date.now()}`;
      const fd = fs.openSync(tmpPath, 'w', 0o600);
      try {
        fs.writeSync(fd, JSON.stringify(envelope, null, 2));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tmpPath, targetPath);
      this.loadedRevision = nextRevision;
      this.lastEnvelope = envelope;
      this.lastEncryptedAt = new Date().toISOString();
    } finally {
      try {
        fs.closeSync(lockFd);
      } finally {
        try {
          fs.unlinkSync(lockPath);
        } catch {
          // Lockfile may already be cleaned up
        }
      }
    }
  }

  public getMetadata(): VaultStatusMetadata {
    const env = this.lastEnvelope;
    const encryptedBytes = env ? Buffer.byteLength(env.ciphertextHex, 'utf8') / 2 : 0;
    return {
      cipher: 'AES-256-GCM',
      kdf: 'HKDF-SHA256',
      encryptedBytes: Math.round(encryptedBytes),
      ivHexPreview: env ? env.ivHex : '000000000000000000000000',
      authTagHexPreview: env ? env.authTagHex : '00000000000000000000000000000000',
      ciphertextPreview: env ? `${env.ciphertextHex.slice(0, 64)}...` : '',
      recordCount:
        this.data.blocks.length +
        this.data.neutralizedContacts.length +
        this.data.pagerDutyAlerts.length +
        this.data.users.length,
      lastEncryptedAt: this.lastEncryptedAt,
      keySource: this.keySource,
    };
  }
}
