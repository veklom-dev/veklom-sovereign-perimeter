import { useEffect, useState, type FormEvent } from 'react';
import { KeyRound, Lock, LogOut, RefreshCw, ShieldCheck, UserPlus, Users } from 'lucide-react';
import type { AuthSessionInfo, UserRole } from '../types/veklom';

interface AccessControlViewProps {
  auth: AuthSessionInfo | null;
  authToken: string | null;
  onAuthChange: (token: string | null, session: AuthSessionInfo) => void;
  currentEpoch: number;
}

interface AdminUserRow {
  id: string;
  username: string;
  role: UserRole;
  mfaEnabled: boolean;
  createdAt: string;
}

export function AccessControlView({
  auth,
  authToken,
  onAuthChange,
  currentEpoch,
}: AccessControlViewProps) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [mfaVerifyInput, setMfaVerifyInput] = useState('');
  const [mfaEnrollment, setMfaEnrollment] = useState<{
    secretBase32: string;
    otpauthUri: string;
    currentTotpCodeForEnrollment: string;
  } | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  // Admin user creation state
  const [users, setUsers] = useState<AdminUserRow[]>([]);
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'OPERATOR' as UserRole });
  const [epochMsg, setEpochMsg] = useState<string | null>(null);

  const isAdminMfa = Boolean(auth?.authenticated && auth.user?.role === 'ADMIN' && auth.user?.mfaVerified);

  const loadUsers = async (token: string) => {
    const res = await fetch('/api/admin/users', {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (res.ok) {
      const data = await res.json();
      setUsers(data.users ?? []);
    }
  };

  useEffect(() => {
    if (isAdminMfa && authToken) {
      void loadUsers(authToken);
    } else {
      setUsers([]);
    }
  }, [isAdminMfa, authToken]);

  const handleClaimAdmin = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch('/api/auth/claim-admin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: 'err', text: data.error || 'Could not claim admin account.' });
        return;
      }
      setMfaEnrollment(data.mfaSetup);
      setMfaVerifyInput(data.mfaSetup.currentTotpCodeForEnrollment);
      setPassword('');
      onAuthChange(data.token, {
        authenticated: true,
        adminClaimed: true,
        envAdminConfigured: false,
        user: data.user,
      });
      setFeedback({
        type: 'ok',
        text: 'Admin account claimed with scrypt password hash. Complete the 6-digit TOTP MFA verification below to unlock Admin privileges.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, totpCode: totpCode || undefined }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: 'err', text: data.error || 'Sign-in failed.' });
        return;
      }
      setPassword('');
      setTotpCode('');
      onAuthChange(data.token, {
        authenticated: true,
        adminClaimed: true,
        envAdminConfigured: Boolean(auth?.envAdminConfigured),
        user: data.user,
      });
      setFeedback({
        type: 'ok',
        text: data.mfaRequired
          ? 'Password verified. Enter your 6-digit TOTP authenticator code to finish Admin MFA.'
          : `Signed in as ${data.user.username} (${data.user.role}).`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyMfa = async (e: FormEvent) => {
    e.preventDefault();
    if (!authToken) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch('/api/auth/mfa/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ code: mfaVerifyInput }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: 'err', text: data.error || 'MFA verification failed.' });
        return;
      }
      setMfaVerifyInput('');
      setMfaEnrollment(null);
      onAuthChange(data.token, {
        authenticated: true,
        adminClaimed: true,
        envAdminConfigured: Boolean(auth?.envAdminConfigured),
        user: data.user,
      });
      setFeedback({
        type: 'ok',
        text: 'RFC 6238 TOTP Multi-Factor Authentication verified. Full Admin RBAC controls unlocked.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    if (authToken) {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      });
    }
    setMfaEnrollment(null);
    onAuthChange(null, {
      authenticated: false,
      adminClaimed: Boolean(auth?.adminClaimed),
      envAdminConfigured: Boolean(auth?.envAdminConfigured),
      user: null,
    });
    setFeedback({ type: 'ok', text: 'Signed out cleanly. Session token revoked on server.' });
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    if (!authToken) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await fetch('/api/admin/users', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify(newUser),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ type: 'err', text: data.error || 'Failed to provision user.' });
        return;
      }
      setNewUser({ username: '', password: '', role: 'OPERATOR' });
      await loadUsers(authToken);
      setFeedback({
        type: 'ok',
        text: `Provisioned ${data.user.username} (${data.user.role}) in AES-256-GCM encrypted vault.`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRotateEpoch = async () => {
    if (!authToken) return;
    setBusy(true);
    setEpochMsg(null);
    try {
      const res = await fetch('/api/admin/rotate-epoch', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      const data = await res.json();
      if (res.ok) {
        setEpochMsg(
          `Epoch rotated to #${data.snapshot.epoch}. Notarized Gnomledger Block #${data.block.blockNumber}.`,
        );
      } else {
        setEpochMsg(data.error || 'Epoch rotation rejected.');
      }
    } finally {
      setBusy(false);
    }
  };

  const needsFirstRunClaim = auth !== null && !auth.adminClaimed && !auth.envAdminConfigured && !auth.authenticated;
  const needsMfaStep = Boolean(auth?.authenticated && auth.user?.mfaEnabled && !auth.user?.mfaVerified);

  return (
    <div className="mx-auto max-w-[1380px] px-6 py-6 space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100 tracking-tight">
            Role-Based Access Control (RBAC) &amp; TOTP Multi-Factor Authentication
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Server-enforced Admin, Operator, and Auditor roles with scrypt password hashing, RFC 6238 TOTP MFA, and memory-resident signed Bearer sessions.
          </p>
        </div>
        {auth?.authenticated && auth.user && (
          <div className="flex items-center gap-3 text-xs font-mono">
            <span className="text-slate-300">
              {auth.user.username} · <span className="text-cyan-300">{auth.user.role}</span> ·{' '}
              <span className={auth.user.mfaVerified ? 'text-emerald-300' : 'text-amber-300'}>
                {auth.user.mfaVerified ? 'MFA Verified' : 'MFA Pending'}
              </span>
            </span>
            <button
              type="button"
              onClick={() => void handleLogout()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              Sign Out
            </button>
          </div>
        )}
      </div>

      {feedback && (
        <div
          className={`rounded-md border px-4 py-3 text-xs ${
            feedback.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-950/25 text-emerald-200'
              : 'border-rose-500/50 bg-rose-950/30 text-rose-200'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-[440px_1fr] gap-6 items-start">
        {/* Left Column: Auth / First-Run Claim / TOTP MFA Verification */}
        <section className="border border-slate-800 bg-[#0A101A] rounded-md p-5 space-y-4">
          {needsFirstRunClaim ? (
            <>
              <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300">
                <KeyRound className="w-4 h-4" aria-hidden="true" />
                First-Run Admin Setup &amp; MFA Claim
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                No admin credential has been claimed yet. Claim the initial Admin account below to generate a scrypt password hash and RFC 6238 TOTP MFA secret inside the AES-256 encrypted vault.
              </p>
              <form onSubmit={handleClaimAdmin} className="space-y-3">
                <div>
                  <label htmlFor="claim-user" className="block text-xs text-slate-300 mb-1">
                    Admin Username
                  </label>
                  <input
                    id="claim-user"
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="claim-pass" className="block text-xs text-slate-300 mb-1">
                    Admin Passphrase (min. 8 characters)
                  </label>
                  <input
                    id="claim-pass"
                    type="password"
                    required
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Choose strong BFU passphrase"
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full rounded-md bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition-colors cursor-pointer"
                >
                  {busy ? 'Provisioning...' : 'Claim Admin & Generate TOTP MFA'}
                </button>
              </form>
            </>
          ) : needsMfaStep ? (
            <>
              <div className="flex items-center gap-2 text-sm font-semibold text-amber-300">
                <Lock className="w-4 h-4" aria-hidden="true" />
                Complete RFC 6238 TOTP MFA Verification
              </div>
              {mfaEnrollment && (
                <div className="rounded-md border border-cyan-500/40 bg-[#05080D] p-3 space-y-2 text-xs font-mono">
                  <div className="text-slate-400">Authenticator Base32 Secret (save offline):</div>
                  <div className="text-cyan-300 break-all font-semibold">{mfaEnrollment.secretBase32}</div>
                  <div className="text-slate-400 pt-1">
                    Current 30s TOTP Verification Code:{' '}
                    <span className="text-emerald-300 font-semibold" data-testid="enrollment-totp-code">
                      {mfaEnrollment.currentTotpCodeForEnrollment}
                    </span>
                  </div>
                </div>
              )}
              <form onSubmit={handleVerifyMfa} className="space-y-3">
                <div>
                  <label htmlFor="mfa-code" className="block text-xs text-slate-300 mb-1">
                    6-Digit TOTP Code
                  </label>
                  <input
                    id="mfa-code"
                    type="text"
                    required
                    maxLength={6}
                    value={mfaVerifyInput}
                    onChange={(e) => setMfaVerifyInput(e.target.value)}
                    placeholder="123456"
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-3 py-2 text-sm font-mono tracking-widest text-slate-100 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 transition-colors cursor-pointer"
                >
                  {busy ? 'Verifying...' : 'Verify MFA & Unlock Admin'}
                </button>
              </form>
            </>
          ) : !auth?.authenticated ? (
            <>
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <KeyRound className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                Sign In to RBAC Console
              </div>
              <form onSubmit={handleLogin} className="space-y-3">
                <div>
                  <label htmlFor="login-user" className="block text-xs text-slate-300 mb-1">
                    Username
                  </label>
                  <input
                    id="login-user"
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="login-pass" className="block text-xs text-slate-300 mb-1">
                    Password
                  </label>
                  <input
                    id="login-pass"
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="login-totp" className="block text-xs text-slate-300 mb-1">
                    6-Digit TOTP Code (Admin MFA)
                  </label>
                  <input
                    id="login-totp"
                    type="text"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="Optional for Operator/Auditor"
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full rounded-md bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition-colors cursor-pointer"
                >
                  {busy ? 'Authenticating...' : 'Sign In'}
                </button>
              </form>
            </>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                Active Privileged Session
              </div>
              <dl className="space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <dt className="text-slate-400">Principal</dt>
                  <dd className="text-slate-100">{auth.user?.username}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Assigned Role</dt>
                  <dd className="text-cyan-300">{auth.user?.role}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">MFA State</dt>
                  <dd className="text-emerald-300">{auth.user?.mfaVerified ? 'VERIFIED (RFC 6238)' : 'NOT REQUIRED'}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-400">Token Storage</dt>
                  <dd className="text-slate-200">JS Memory Only (Zero localStorage)</dd>
                </div>
              </dl>

              {isAdminMfa && (
                <div className="pt-3 border-t border-slate-800 space-y-2">
                  <div className="text-xs font-medium text-slate-300">
                    Post-Quantum Perimeter Epoch Authority (Current: #{currentEpoch})
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRotateEpoch()}
                    disabled={busy}
                    className="w-full inline-flex items-center justify-center gap-2 rounded-md border border-cyan-500/60 bg-cyan-950/60 px-3 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-900/60 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                    Rotate Post-Quantum Epoch Key
                  </button>
                  {epochMsg && <div className="text-[11px] font-mono text-emerald-300">{epochMsg}</div>}
                </div>
              )}
            </div>
          )}
        </section>

        {/* Right Column: RBAC Matrix & User Provisioning */}
        <div className="space-y-6">
          <section className="border border-slate-800 bg-[#0A101A] rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Role Permission Matrix</h2>
              <span className="text-xs font-mono text-slate-400">Server-Enforced</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-[#070B12] text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Capability</th>
                    <th className="px-4 py-2.5 font-medium">AUDITOR</th>
                    <th className="px-4 py-2.5 font-medium">OPERATOR</th>
                    <th className="px-4 py-2.5 font-medium">ADMIN + MFA</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                  <tr>
                    <td className="px-4 py-2.5 font-sans text-slate-200">Live Force Field &amp; Grafana Telemetry</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-sans text-slate-200">Offline FRE 902 Merkle Verification</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-sans text-slate-200">Backend Runner/Mesh Deployment</td>
                    <td className="px-4 py-2.5 text-slate-500">READ</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-sans text-slate-200">PagerDuty Key Config &amp; Incident Ack</td>
                    <td className="px-4 py-2.5 text-rose-400">DENY</td>
                    <td className="px-4 py-2.5 text-rose-400">DENY</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-sans text-slate-200">Post-Quantum Epoch Rotation &amp; RBAC Users</td>
                    <td className="px-4 py-2.5 text-rose-400">DENY</td>
                    <td className="px-4 py-2.5 text-rose-400">DENY</td>
                    <td className="px-4 py-2.5 text-emerald-300">ALLOW</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          {isAdminMfa && (
            <section className="border border-slate-800 bg-[#0A101A] rounded-md p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Users className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                  Provision RBAC Operator / Auditor Accounts
                </h2>
                <span className="text-xs font-mono text-slate-400 tabular-nums">{users.length} principals</span>
              </div>

              <form onSubmit={handleCreateUser} className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
                <div>
                  <label htmlFor="new-username" className="block text-xs text-slate-300 mb-1">
                    Username
                  </label>
                  <input
                    id="new-username"
                    type="text"
                    required
                    value={newUser.username}
                    onChange={(e) => setNewUser((p) => ({ ...p, username: e.target.value }))}
                    placeholder="sec-operator"
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-2.5 py-2 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="new-password" className="block text-xs text-slate-300 mb-1">
                    Password
                  </label>
                  <input
                    id="new-password"
                    type="password"
                    required
                    minLength={8}
                    value={newUser.password}
                    onChange={(e) => setNewUser((p) => ({ ...p, password: e.target.value }))}
                    placeholder="Min 8 chars"
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-2.5 py-2 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="new-role" className="block text-xs text-slate-300 mb-1">
                    Role
                  </label>
                  <select
                    id="new-role"
                    value={newUser.role}
                    onChange={(e) => setNewUser((p) => ({ ...p, role: e.target.value as UserRole }))}
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] px-2.5 py-2 text-xs font-mono text-slate-100"
                  >
                    <option value="OPERATOR">OPERATOR</option>
                    <option value="AUDITOR">AUDITOR</option>
                    <option value="ADMIN">ADMIN</option>
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="inline-flex items-center justify-center gap-1.5 rounded-md bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 cursor-pointer"
                >
                  <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
                  Add User
                </button>
              </form>

              <div className="border border-slate-800 rounded-md overflow-hidden">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="border-b border-slate-800 bg-[#070B12] text-slate-400">
                    <tr>
                      <th className="px-3 py-2 font-medium">Username</th>
                      <th className="px-3 py-2 font-medium">Role</th>
                      <th className="px-3 py-2 font-medium">MFA</th>
                      <th className="px-3 py-2 font-medium text-right">Provisioned</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {users.map((u) => (
                      <tr key={u.id}>
                        <td className="px-3 py-2 text-slate-100">{u.username}</td>
                        <td className="px-3 py-2 text-cyan-300">{u.role}</td>
                        <td className="px-3 py-2 text-emerald-300">
                          {u.mfaEnabled ? 'TOTP Enforced' : 'Optional'}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-400 tabular-nums">
                          {new Date(u.createdAt).toLocaleDateString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
