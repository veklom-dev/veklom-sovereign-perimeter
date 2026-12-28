import 'dotenv/config';
import crypto from 'node:crypto';
import type http from 'node:http';
import type { AddressInfo } from 'node:net';
import express, { type NextFunction, type Request, type Response } from 'express';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer as createViteServer, type ViteDevServer } from 'vite';
import type { AuthSessionInfo, IntruderContact, UserRole } from './src/types/veklom';
import {
  computeTotp,
  generateTotpSecret,
  hashPasswordScrypt,
  verifyPasswordScrypt,
  verifyTotp,
} from './src/lib/veklomCrypto';
import { AdversarialGateController } from './src/server/adversarialGate';
import { VeklomRuntimeManager } from './src/server/runtimeManager';

const PORT = process.env.PORT ? Number(process.env.PORT) : 8400;
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

interface SessionPayload {
  sid: string;
  userId: string;
  username: string;
  role: UserRole;
  mfaVerified: boolean;
  mfaEnabled: boolean;
  exp: number;
}

const revokedSessionIds = new Set<string>();

function signBearerToken(payload: SessionPayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyBearerToken(authHeader?: string): SessionPayload | null {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (Date.now() > parsed.exp || revokedSessionIds.has(parsed.sid)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

interface AuthedRequest extends Request {
  sessionUser?: SessionPayload | null;
}

export interface CreateAppOptions {
  enableVite?: boolean;
  runtime?: VeklomRuntimeManager;
}

export interface SovereignPerimeterAppContext {
  app: express.Express;
  runtime: VeklomRuntimeManager;
  adversarialGate: AdversarialGateController;
  vite: ViteDevServer | null;
  dispose: () => Promise<void>;
}

export async function createApp(options: CreateAppOptions = {}): Promise<SovereignPerimeterAppContext> {
  const app = express();
  const runtime = options.runtime ?? new VeklomRuntimeManager();
  const adversarialGate = new AdversarialGateController(runtime);

  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));

  // Cross-Origin Isolation headers required for SharedArrayBuffer (RCPT-1410)
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
    next();
  });

  // Attach verified bearer session if present
  app.use((req: AuthedRequest, _res: Response, next: NextFunction) => {
    req.sessionUser = verifyBearerToken(req.header('authorization'));
    next();
  });

  function requireAdminMfa(req: AuthedRequest, res: Response, next: NextFunction): void {
    const u = req.sessionUser;
    if (!u) {
      res.status(401).json({ error: 'Authentication required. Sign in with an Admin account.' });
      return;
    }
    if (u.role !== 'ADMIN') {
      res.status(403).json({ error: 'Admin role required for this operation.' });
      return;
    }
    if (!u.mfaVerified) {
      res.status(403).json({ error: 'TOTP Multi-Factor Authentication verification required.' });
      return;
    }
    next();
  }

  // --- Health & Sovereign Telemetry Endpoints ---
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'veklom-sovereign-perimeter',
      eStopActive: adversarialGate.isEStopActive(),
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/metrics', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(runtime.getPrometheusMetrics());
  });

  app.get('/api/grafana/dashboard.json', (_req, res) => {
    res.setHeader('Content-Disposition', 'attachment; filename="veklom-perimeter-grafana.json"');
    res.json(runtime.getGrafanaDashboardJson());
  });

  app.get('/api/grafana/metrics', (_req, res) => {
    res.json({
      snapshot: runtime.getSnapshot(),
      history: runtime.getTelemetryHistory(),
      prometheusEndpoint: '/metrics',
    });
  });

  app.get('/api/snapshot', (_req, res) => {
    res.json({
      snapshot: runtime.getSnapshot(),
      history: runtime.getTelemetryHistory(),
      vault: runtime.vault.getMetadata(),
      pagerDuty: runtime.getPagerDutyStatus(),
    });
  });

  // Real-time Server-Sent Events stream (sub-second live telemetry push)
  app.get('/api/telemetry/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const sendFrame = (payload: unknown) => {
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    };

    sendFrame({
      type: 'init',
      snapshot: runtime.getSnapshot(),
      history: runtime.getTelemetryHistory(),
      vault: runtime.vault.getMetadata(),
    });

    const unsubscribe = runtime.subscribe((snapshot, point) => {
      sendFrame({ type: 'tick', snapshot, point });
    });

    req.on('close', () => {
      unsubscribe();
      res.end();
    });
  });

  // --- Forensics, Offline Gnomledger & AES-256 Vault Endpoints ---
  app.get('/api/forensics/blocks', (_req, res) => {
    const state = runtime.vault.getState();
    res.json({
      blocks: [...state.blocks].reverse(),
      neutralizedContacts: state.neutralizedContacts,
      vault: runtime.vault.getMetadata(),
      authorityPublic: {
        keyId: state.identity.keyId,
        pqcAlgorithm: state.identity.pqcAlgorithm,
        pqcPublicFingerprint: state.identity.pqcPublicFingerprint,
        ed25519PublicKeyPem: state.identity.ed25519PublicKeyPem,
      },
    });
  });

  app.post('/api/forensics/verify-block', (req, res) => {
    const blockNumber = Number(req.body?.blockNumber);
    if (!Number.isInteger(blockNumber) || blockNumber <= 0) {
      res.status(400).json({ error: 'Valid positive integer blockNumber required.' });
      return;
    }
    res.json(runtime.verifyBlockOffline(blockNumber));
  });

  app.get('/api/forensics/export-fre902/:blockNumber', (req, res) => {
    const blockNumber = Number(req.params.blockNumber);
    const state = runtime.vault.getState();
    const block = state.blocks.find((b) => b.blockNumber === blockNumber);
    if (!block) {
      res.status(404).json({ error: 'Gnomledger block not found.' });
      return;
    }
    const verification = runtime.verifyBlockOffline(blockNumber);
    const bundle = {
      schema: 'VEKLOM_FRE_902_13_14_EVIDENCE_BUNDLE_V1',
      exportedAt: new Date().toISOString(),
      '01_rfc8785_canonical_state.json': JSON.parse(block.canonicalPayload),
      '02_hardware_root_of_trust_attestation.json': {
        keyId: state.identity.keyId,
        ed25519PublicKeyPem: state.identity.ed25519PublicKeyPem,
        pqcAlgorithm: block.pqcAlgorithm,
        pqcPublicFingerprint: state.identity.pqcPublicFingerprint,
        payloadSha256: block.payloadSha256,
        merkleRoot: block.merkleRoot,
        ed25519SignatureHex: block.ed25519SignatureHex,
        pqcHybridSealHex: block.pqcHybridSealHex,
        offlineVerificationPass: verification.overallValid,
      },
      '03_qualified_custodian_certification.txt': verification.fre902Certificate,
    };
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="veklom-fre902-block-${blockNumber}.json"`,
    );
    res.json(bundle);
  });

  // --- Interactive Perimeter Breach Simulation & Universal Backend Connector ---
  const allowedVectors = new Set<IntruderContact['vectorType']>([
    'PERIMETER_CROSSING',
    'SPEND_CAP_ASSAULT',
    'OPTICAL_SPOOF_REPLAY',
    'UNAUTHORIZED_SOCKET',
    'SPATIAL_DRIFT_WIND_SHEAR',
  ]);

  app.post('/api/perimeter/simulate-breach', (req, res) => {
    const rawVector = String(req.body?.vectorType || 'PERIMETER_CROSSING') as IntruderContact['vectorType'];
    const vectorType = allowedVectors.has(rawVector) ? rawVector : 'PERIMETER_CROSSING';
    const requestedUsd = req.body?.requestedUsd !== undefined ? Number(req.body.requestedUsd) : 570;
    const dailyCapUsd = req.body?.dailyCapUsd !== undefined ? Number(req.body.dailyCapUsd) : 500;
    const result = runtime.triggerBreachSimulation({
      vectorType,
      requestedUsd: Number.isFinite(requestedUsd) ? requestedUsd : 570,
      dailyCapUsd: Number.isFinite(dailyCapUsd) ? dailyCapUsd : 500,
    });
    res.json({
      ok: true,
      block: result.block,
      clampResult: result.clampResult,
      snapshot: runtime.getSnapshot(),
    });
  });

  app.post('/api/backend/connect', async (req, res) => {
    const targetMode =
      req.body?.targetMode === 'EXTERNAL_HTTPS' ? 'EXTERNAL_HTTPS' : 'SOVEREIGN_LOCAL';
    const targetUrl = typeof req.body?.targetUrl === 'string' ? req.body.targetUrl.trim() : '';
    const result = await runtime.connectAndDeployBackend({ targetMode, targetUrl });
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  // --- Real Geo/Country, IP/CIDR, and Device Perimeter Firewall Endpoints ---
  app.get('/api/firewall/rules', (_req, res) => {
    res.json(runtime.getFirewallState());
  });

  app.post('/api/firewall/rules', (req, res) => {
    const rawType = String(req.body?.type || '').toUpperCase();
    const type =
      rawType === 'COUNTRY' || rawType === 'IP_OR_CIDR' || rawType === 'DEVICE_ID'
        ? rawType
        : null;
    const value = String(req.body?.value || '').trim();
    const label = typeof req.body?.label === 'string' ? req.body.label.trim() : '';

    if (!type || !value || value.length > 64) {
      res.status(400).json({ error: 'Valid rule type (COUNTRY, IP_OR_CIDR, DEVICE_ID) and value are required.' });
      return;
    }
    if (type === 'COUNTRY' && !/^[A-Za-z]{2}$/.test(value)) {
      res.status(400).json({ error: 'Country rules must use a 2-letter ISO country code (e.g., KP, RU, IR, CN).' });
      return;
    }

    const rule = runtime.addFirewallRule({ type, value, label });
    res.status(201).json({ ok: true, rule, ...runtime.getFirewallState() });
  });

  app.patch('/api/firewall/rules/:id/toggle', (req, res) => {
    const updated = runtime.toggleFirewallRule(req.params.id);
    if (!updated) {
      res.status(404).json({ error: 'Firewall rule not found.' });
      return;
    }
    res.json({ ok: true, rule: updated, ...runtime.getFirewallState() });
  });

  app.delete('/api/firewall/rules/:id', (req, res) => {
    const removed = runtime.deleteFirewallRule(req.params.id);
    if (!removed) {
      res.status(404).json({ error: 'Firewall rule not found.' });
      return;
    }
    res.json({ ok: true, ...runtime.getFirewallState() });
  });

  app.post('/api/firewall/evaluate', (req, res) => {
    const sourceIp =
      typeof req.body?.sourceIp === 'string' && req.body.sourceIp.trim()
        ? req.body.sourceIp.trim()
        : req.ip || '198.51.100.14';
    const countryCode =
      typeof req.body?.countryCode === 'string' && req.body.countryCode.trim()
        ? req.body.countryCode.trim().toUpperCase().slice(0, 2)
        : 'CA';
    const deviceId =
      typeof req.body?.deviceId === 'string' && req.body.deviceId.trim()
        ? req.body.deviceId.trim().slice(0, 48)
        : 'CLIENT-NODE-01';
    const resourcePath =
      typeof req.body?.resourcePath === 'string' && req.body.resourcePath.trim()
        ? req.body.resourcePath.trim().slice(0, 96)
        : '/api/protected/vault-read';

    const outcome = runtime.evaluateInboundAccess({
      sourceIp,
      countryCode,
      deviceId,
      resourcePath,
    });
    res.status(200).json({
      ...outcome,
      ...runtime.getFirewallState(),
    });
  });

  // Hard Stop (arXiv:2609.29808v1) Kernel LSM Effect-Parameter & cgroup.freeze Gate
  app.post('/api/hardstop/evaluate-lsm', (req, res) => {
    const rawInput = typeof req.body?.rawInput === 'string' ? req.body.rawInput.trim() : '';
    if (!rawInput || rawInput.length > 512) {
      res.status(400).json({ error: 'Provide a command or effect payload (1-512 chars).' });
      return;
    }
    const rawPgid = req.body?.pgid !== undefined ? Number(req.body.pgid) : undefined;
    const pgid =
      rawPgid !== undefined && Number.isInteger(rawPgid) && rawPgid > 1 && rawPgid < 999999
        ? rawPgid
        : undefined;
    const outcome = runtime.evaluateLsmHardStop({ rawInput, pgid });
    res.status(200).json(outcome);
  });

  // Live HTTP perimeter-protected resource gate (any real external request hits this middleware)
  app.use('/api/protected', (req, res) => {
    const forwardedIp = (req.header('x-forwarded-for') || '').split(',')[0].trim();
    const sourceIp = forwardedIp || req.ip || '198.51.100.1';
    const countryCode = (req.header('x-veklom-country') || req.header('cf-ipcountry') || 'CA').slice(0, 2);
    const deviceId = (req.header('x-veklom-device') || 'EXTERNAL-HTTP-CLIENT').slice(0, 48);

    const outcome = runtime.evaluateInboundAccess({
      sourceIp,
      countryCode,
      deviceId,
      resourcePath: req.originalUrl.split('?')[0],
    });
    if (!outcome.allowed) {
      res.status(403).json({
        error: 'VEKLOM_PERIMETER_SHUTDOWN',
        reason: outcome.record.matchedRuleLabel,
        blockNumber: outcome.block?.blockNumber,
        deltaConsequenceUsd: 0,
      });
      return;
    }
    res.json({
      ok: true,
      message: 'Perimeter verified. Request cleared inside Safe Harbor.',
      accessId: outcome.record.id,
    });
  });

  // --- Authentication, First-Run Admin Claim, RBAC & RFC 6238 TOTP MFA ---
  app.get('/api/auth/session', (req: AuthedRequest, res) => {
    const vaultState = runtime.vault.getState();
    const envAdminConfigured = Boolean(process.env.VEKLOM_ADMIN_PASSWORD?.trim());
    const u = req.sessionUser;
    const payload: AuthSessionInfo = {
      authenticated: Boolean(u),
      adminClaimed: vaultState.adminClaimed || envAdminConfigured,
      envAdminConfigured,
      user: u
        ? {
            id: u.userId,
            username: u.username,
            role: u.role,
            mfaVerified: u.mfaVerified,
            mfaEnabled: u.mfaEnabled,
          }
        : null,
    };
    res.json(payload);
  });

  // One-time atomic first-run admin setup when VEKLOM_ADMIN_PASSWORD is unset
  app.post('/api/auth/claim-admin', (req, res) => {
    const vaultState = runtime.vault.getState();
    const envAdminConfigured = Boolean(process.env.VEKLOM_ADMIN_PASSWORD?.trim());
    if (envAdminConfigured || vaultState.adminClaimed) {
      res.status(409).json({
        error: 'Admin account is already configured. Please sign in instead.',
      });
      return;
    }

    const username = String(req.body?.username || 'admin').trim();
    const password = String(req.body?.password || '');
    if (username.length < 3 || username.length > 32 || !/^[a-zA-Z0-9._-]+$/.test(username)) {
      res.status(400).json({ error: 'Username must be 3-32 alphanumeric characters.' });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ error: 'Admin password must be at least 8 characters.' });
      return;
    }

    const totpSecret = generateTotpSecret();
    const adminUser = {
      id: crypto.randomUUID(),
      username,
      role: 'ADMIN' as UserRole,
      passwordHash: hashPasswordScrypt(password),
      totpSecret,
      mfaEnabled: true,
      createdAt: new Date().toISOString(),
    };

    vaultState.users = [adminUser];
    vaultState.adminClaimed = true;
    runtime.vault.persist();

    const sessionPayload: SessionPayload = {
      sid: crypto.randomUUID(),
      userId: adminUser.id,
      username: adminUser.username,
      role: 'ADMIN',
      mfaVerified: false,
      mfaEnabled: true,
      exp: Date.now() + 8 * 60 * 60 * 1000,
    };
    const token = signBearerToken(sessionPayload);
    const otpauthUri = `otpauth://totp/VeklomPerimeter:${encodeURIComponent(username)}?secret=${totpSecret}&issuer=VeklomPerimeter`;

    res.status(201).json({
      token,
      user: {
        id: adminUser.id,
        username: adminUser.username,
        role: adminUser.role,
        mfaVerified: false,
        mfaEnabled: true,
      },
      mfaSetup: {
        secretBase32: totpSecret,
        otpauthUri,
        currentTotpCodeForEnrollment: computeTotp(totpSecret),
      },
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const totpCode = typeof req.body?.totpCode === 'string' ? req.body.totpCode.trim() : '';

    if (!username || !password) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }

    const vaultState = runtime.vault.getState();
    const envAdminPass = process.env.VEKLOM_ADMIN_PASSWORD?.trim();

    // Check env-configured admin override first
    if (envAdminPass && username === 'admin') {
      const a = Buffer.from(password);
      const b = Buffer.from(envAdminPass);
      const match = a.length === b.length && crypto.timingSafeEqual(a, b);
      if (!match) {
        res.status(401).json({ error: 'Invalid credentials.' });
        return;
      }
      let envAdminRecord = vaultState.users.find((u) => u.username === 'admin' && u.role === 'ADMIN');
      if (!envAdminRecord) {
        envAdminRecord = {
          id: crypto.randomUUID(),
          username: 'admin',
          role: 'ADMIN',
          passwordHash: hashPasswordScrypt(envAdminPass),
          totpSecret: generateTotpSecret(),
          mfaEnabled: true,
          createdAt: new Date().toISOString(),
        };
        vaultState.users.push(envAdminRecord);
        runtime.vault.persist();
      }
      const mfaVerified = totpCode ? verifyTotp(envAdminRecord.totpSecret, totpCode) : false;
      const sessionPayload: SessionPayload = {
        sid: crypto.randomUUID(),
        userId: envAdminRecord.id,
        username: envAdminRecord.username,
        role: 'ADMIN',
        mfaVerified,
        mfaEnabled: true,
        exp: Date.now() + 8 * 60 * 60 * 1000,
      };
      res.json({
        token: signBearerToken(sessionPayload),
        user: {
          id: envAdminRecord.id,
          username: envAdminRecord.username,
          role: 'ADMIN',
          mfaVerified,
          mfaEnabled: true,
        },
        mfaRequired: !mfaVerified,
      });
      return;
    }

    const user = vaultState.users.find((u) => u.username === username);
    if (!user || !verifyPasswordScrypt(password, user.passwordHash)) {
      res.status(401).json({ error: 'Invalid username or password.' });
      return;
    }

    let mfaVerified = !user.mfaEnabled;
    if (user.mfaEnabled && totpCode) {
      if (!verifyTotp(user.totpSecret, totpCode)) {
        res.status(401).json({ error: 'Invalid 6-digit TOTP authenticator code.' });
        return;
      }
      mfaVerified = true;
    }

    const sessionPayload: SessionPayload = {
      sid: crypto.randomUUID(),
      userId: user.id,
      username: user.username,
      role: user.role,
      mfaVerified,
      mfaEnabled: user.mfaEnabled,
      exp: Date.now() + 8 * 60 * 60 * 1000,
    };

    res.json({
      token: signBearerToken(sessionPayload),
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        mfaVerified,
        mfaEnabled: user.mfaEnabled,
      },
      mfaRequired: user.mfaEnabled && !mfaVerified,
    });
  });

  app.post('/api/auth/mfa/verify', (req: AuthedRequest, res) => {
    const u = req.sessionUser;
    if (!u) {
      res.status(401).json({ error: 'Sign in before verifying MFA.' });
      return;
    }
    const code = String(req.body?.code || '').trim();
    const record = runtime.vault.getState().users.find((x) => x.id === u.userId);
    if (!record) {
      res.status(404).json({ error: 'User record not found.' });
      return;
    }
    if (!verifyTotp(record.totpSecret, code)) {
      res.status(401).json({ error: 'Invalid 6-digit TOTP code. Check your authenticator clock.' });
      return;
    }
    const upgraded: SessionPayload = {
      ...u,
      sid: crypto.randomUUID(),
      mfaVerified: true,
    };
    res.json({
      token: signBearerToken(upgraded),
      user: {
        id: upgraded.userId,
        username: upgraded.username,
        role: upgraded.role,
        mfaVerified: true,
        mfaEnabled: true,
      },
    });
  });

  app.post('/api/auth/logout', (req: AuthedRequest, res) => {
    if (req.sessionUser) {
      revokedSessionIds.add(req.sessionUser.sid);
    }
    res.json({ ok: true });
  });

  // --- Admin + MFA Protected RBAC & Security Controls ---
  app.get('/api/admin/users', requireAdminMfa, (_req, res) => {
    const users = runtime.vault.getState().users.map((u) => ({
      id: u.id,
      username: u.username,
      role: u.role,
      mfaEnabled: u.mfaEnabled,
      createdAt: u.createdAt,
    }));
    res.json({ users });
  });

  app.post('/api/admin/users', requireAdminMfa, (req, res) => {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const roleRaw = String(req.body?.role || 'OPERATOR').toUpperCase();
    const role: UserRole =
      roleRaw === 'ADMIN' || roleRaw === 'OPERATOR' || roleRaw === 'AUDITOR'
        ? (roleRaw as UserRole)
        : 'OPERATOR';

    if (username.length < 3 || username.length > 32 || !/^[a-zA-Z0-9._-]+$/.test(username)) {
      res.status(400).json({ error: 'Username must be 3-32 alphanumeric characters.' });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters.' });
      return;
    }
    const vaultState = runtime.vault.getState();
    if (vaultState.users.some((u) => u.username === username)) {
      res.status(409).json({ error: 'Username already exists.' });
      return;
    }

    const totpSecret = generateTotpSecret();
    const created = {
      id: crypto.randomUUID(),
      username,
      role,
      passwordHash: hashPasswordScrypt(password),
      totpSecret,
      mfaEnabled: role === 'ADMIN',
      createdAt: new Date().toISOString(),
    };
    vaultState.users.push(created);
    runtime.vault.persist();

    res.status(201).json({
      user: {
        id: created.id,
        username: created.username,
        role: created.role,
        mfaEnabled: created.mfaEnabled,
        createdAt: created.createdAt,
      },
      totpSecretBase32: role === 'ADMIN' ? totpSecret : undefined,
    });
  });

  app.post('/api/admin/rotate-epoch', requireAdminMfa, (req: AuthedRequest, res) => {
    const block = runtime.rotateEpoch(req.sessionUser?.username || 'admin');
    res.json({ ok: true, block, snapshot: runtime.getSnapshot() });
  });

  app.get('/api/integrations/pagerduty', (_req, res) => {
    res.json(runtime.getPagerDutyStatus());
  });

  app.post('/api/admin/pagerduty/config', requireAdminMfa, (req, res) => {
    const routingKey = typeof req.body?.routingKey === 'string' ? req.body.routingKey.trim() : '';
    runtime.setPagerDutyRoutingKey(routingKey);
    res.json({ ok: true, status: runtime.getPagerDutyStatus() });
  });

  app.post('/api/admin/pagerduty/test', requireAdminMfa, async (_req, res) => {
    const snap = runtime.getSnapshot();
    const record = await runtime.dispatchPagerDutyAlert({
      severity: 'warning',
      summary: `Veklom Admin PagerDuty Verification Alert (Epoch #${snap.epoch})`,
      dedupKey: `veklom-admin-test-${Date.now()}`,
      blockNumber: snap.latestBlockNumber,
    });
    res.json({ ok: true, alert: record, status: runtime.getPagerDutyStatus() });
  });

  app.post('/api/admin/pagerduty/ack', requireAdminMfa, (req, res) => {
    const alertId = String(req.body?.alertId || '');
    const ok = runtime.acknowledgeAlert(alertId);
    if (!ok) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    res.json({ ok: true, status: runtime.getPagerDutyStatus() });
  });

  // --- Live Adversarial Gate Surfaces (0->1 Permits, E-STOP, Capabilities, Handles, Receipts, Admission) ---
  adversarialGate.mountRoutes(app, requireAdminMfa);

  // --- Vite Dev Middleware / Production Static Serving ---
  const shouldEnableVite =
    options.enableVite !== undefined
      ? options.enableVite
      : process.env.NODE_ENV !== 'production' && process.env.VEKLOM_DISABLE_VITE !== '1';

  let vite: ViteDevServer | null = null;
  if (shouldEnableVite && process.env.NODE_ENV !== 'production') {
    vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const dispose = async () => {
    adversarialGate.dispose();
    if (vite) {
      await vite.close();
    }
  };

  return { app, runtime, adversarialGate, vite, dispose };
}

export interface StartServerOptions extends CreateAppOptions {
  port?: number;
  host?: string;
}

export interface RunningSovereignServer extends SovereignPerimeterAppContext {
  server: http.Server;
  port: number;
  close: () => Promise<void>;
}

export async function startServer(
  portOrOptions: number | StartServerOptions = PORT,
): Promise<RunningSovereignServer> {
  const opts: StartServerOptions =
    typeof portOrOptions === 'number' ? { port: portOrOptions } : portOrOptions;
  const targetPort = opts.port !== undefined && Number.isFinite(opts.port) ? opts.port : PORT;
  const targetHost = opts.host || '0.0.0.0';

  const ctx = await createApp({
    enableVite: opts.enableVite,
    runtime: opts.runtime,
  });

  const server = await new Promise<http.Server>((resolve, reject) => {
    const srv = ctx.app.listen(targetPort, targetHost, () => resolve(srv));
    srv.on('error', reject);
  });

  const addr = server.address() as AddressInfo | null;
  const boundPort = addr?.port ?? targetPort;
  console.log(`Veklom Sovereign Perimeter listening on http://${targetHost}:${boundPort}`);

  const close = async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    await ctx.dispose();
  };

  return { ...ctx, server, port: boundPort, close };
}

const isMain =
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  void startServer();
}
