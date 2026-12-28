import { useEffect, useState, type FormEvent } from 'react';
import { Bell, CheckCircle2, Globe, Network, Play, Server, Shield } from 'lucide-react';
import type { AuthSessionInfo, PagerDutyAlertRecord, PerimeterSnapshot } from '../types/veklom';

interface BackendOrchestratorViewProps {
  snapshot: PerimeterSnapshot | null;
  auth: AuthSessionInfo | null;
  authToken: string | null;
  onJumpToAccess: () => void;
}

interface PagerDutyStatus {
  configured: boolean;
  source: string;
  alertCount: number;
  alerts: PagerDutyAlertRecord[];
}

export function BackendOrchestratorView({
  snapshot,
  auth,
  authToken,
  onJumpToAccess,
}: BackendOrchestratorViewProps) {
  const [targetMode, setTargetMode] = useState<'SOVEREIGN_LOCAL' | 'EXTERNAL_HTTPS'>(
    snapshot?.backend.targetMode ?? 'SOVEREIGN_LOCAL',
  );
  const [targetUrl, setTargetUrl] = useState<string>('https://api.github.com');
  const [deploying, setDeploying] = useState(false);
  const [deployFeedback, setDeployFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const [pdStatus, setPdStatus] = useState<PagerDutyStatus | null>(null);
  const [pdRoutingKey, setPdRoutingKey] = useState('');
  const [pdMessage, setPdMessage] = useState<string | null>(null);
  const [pdBusy, setPdBusy] = useState(false);

  const isAdminMfa = Boolean(auth?.authenticated && auth.user?.role === 'ADMIN' && auth.user?.mfaVerified);

  const loadPagerDuty = async () => {
    const res = await fetch('/api/integrations/pagerduty');
    if (res.ok) {
      setPdStatus((await res.json()) as PagerDutyStatus);
    }
  };

  useEffect(() => {
    void loadPagerDuty();
  }, [snapshot?.breachInterceptReverts]);

  const handleConnectBackend = async (e: FormEvent) => {
    e.preventDefault();
    setDeploying(true);
    setDeployFeedback(null);
    try {
      const res = await fetch('/api/backend/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetMode,
          targetUrl: targetMode === 'EXTERNAL_HTTPS' ? targetUrl : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setDeployFeedback({ ok: false, text: data.error || 'Backend connection failed.' });
      } else {
        setDeployFeedback({
          ok: true,
          text: `Connected (${data.backend.measuredRttMs} ms RTT). Runner Agent deployed 10 nodes and Mesh Agent sealed Epoch #${data.backend.epochId}.`,
        });
      }
    } catch {
      setDeployFeedback({ ok: false, text: 'Network error communicating with Veklom daemon.' });
    } finally {
      setDeploying(false);
    }
  };

  const handleSavePagerDuty = async (e: FormEvent) => {
    e.preventDefault();
    if (!authToken) return;
    setPdBusy(true);
    setPdMessage(null);
    try {
      const res = await fetch('/api/admin/pagerduty/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ routingKey: pdRoutingKey }),
      });
      const data = await res.json();
      if (!res.ok) {
        setPdMessage(data.error || 'Could not update PagerDuty routing key.');
      } else {
        setPdStatus(data.status);
        setPdRoutingKey('');
        setPdMessage('PagerDuty Events API v2 routing key stored securely in server memory.');
      }
    } finally {
      setPdBusy(false);
    }
  };

  const handleTestPagerDuty = async () => {
    if (!authToken) return;
    setPdBusy(true);
    setPdMessage(null);
    try {
      const res = await fetch('/api/admin/pagerduty/test', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      const data = await res.json();
      if (!res.ok) {
        setPdMessage(data.error || 'Failed to dispatch test alert.');
      } else {
        setPdStatus(data.status);
        setPdMessage(
          `Alert dispatched via ${data.alert.deliveryMode} (HTTP ${data.alert.httpStatus}).`,
        );
      }
    } finally {
      setPdBusy(false);
    }
  };

  const handleAckAlert = async (alertId: string) => {
    if (!authToken) return;
    const res = await fetch('/api/admin/pagerduty/ack', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({ alertId }),
    });
    if (res.ok) {
      const data = await res.json();
      setPdStatus(data.status);
    }
  };

  const stages = [
    { key: 'CONNECTING_BACKEND', label: '1. Backend Handshake' },
    { key: 'RUNNER_DEPLOYING_NODES', label: '2. Runner Agent (10 Nodes)' },
    { key: 'MESH_SEALING_DOME', label: '3. Mesh Agent (PQC Seal)' },
    { key: 'FORCE_FIELD_ACTIVE', label: '4. Force Field Active' },
  ];
  const currentStage = snapshot?.backend.deployStage ?? 'FORCE_FIELD_ACTIVE';

  return (
    <div className="mx-auto max-w-[1380px] px-6 py-6 space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100 tracking-tight">
            Universal Backend Connector, Agent Mesh &amp; PagerDuty Alerting
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Attach the Veklom Force Field to any public HTTPS backend or the Sovereign Local Daemon, then deploy the Runner and Mesh agents.
          </p>
        </div>
        <div className="text-xs font-mono text-slate-400 tabular-nums">
          Active Target: <span className="text-cyan-300">{snapshot?.backend.targetUrl ?? '—'}</span>
        </div>
      </div>

      {/* Universal Backend Connector + Staged Agent Pipeline */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.1fr_1fr] gap-6">
        <section className="border border-slate-800 bg-[#0A101A] rounded-md p-5 space-y-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              Connect Backend &amp; Deploy Perimeter Agents
            </h2>
            <span className="text-xs font-mono text-emerald-300 tabular-nums">
              {snapshot?.backend.measuredRttMs != null
                ? `${snapshot.backend.measuredRttMs} ms RTT`
                : 'Standby'}
            </span>
          </div>

          <form onSubmit={handleConnectBackend} className="space-y-4">
            <div className="flex items-center gap-1 p-1 rounded-md bg-[#05080D] border border-slate-800">
              <button
                type="button"
                onClick={() => setTargetMode('SOVEREIGN_LOCAL')}
                className={`flex-1 px-3 py-2 text-xs font-medium rounded transition-colors cursor-pointer ${
                  targetMode === 'SOVEREIGN_LOCAL'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Sovereign Local Daemon
              </button>
              <button
                type="button"
                onClick={() => setTargetMode('EXTERNAL_HTTPS')}
                className={`flex-1 px-3 py-2 text-xs font-medium rounded transition-colors cursor-pointer ${
                  targetMode === 'EXTERNAL_HTTPS'
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                External HTTPS Backend
              </button>
            </div>

            {targetMode === 'EXTERNAL_HTTPS' ? (
              <div>
                <label htmlFor="backend-url" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Target Backend Endpoint URL (SSRF-validated public HTTPS)
                </label>
                <div className="relative">
                  <Globe
                    className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2"
                    aria-hidden="true"
                  />
                  <input
                    id="backend-url"
                    type="url"
                    required
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder="https://api.your-company.com/health"
                    className="w-full rounded-md border border-slate-700 bg-[#05080D] pl-9 pr-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
                  />
                </div>
                <p className="text-[11px] text-slate-500 mt-1">
                  Performs a real server-side HTTP handshake and blocks loopback, RFC 1918 private networks, and cloud metadata IPs.
                </p>
              </div>
            ) : (
              <div className="rounded-md border border-slate-800 bg-[#05080D] p-3 text-xs font-mono text-slate-300">
                Target: <span className="text-cyan-300">sovereign://local-host-daemon:3000</span> — Zero external cloud dependencies, hardware-anchored Ed25519 + ML-KEM-1024 perimeter seal.
              </div>
            )}

            <button
              type="submit"
              disabled={deploying}
              className="inline-flex items-center gap-2 rounded-md bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition-colors disabled:opacity-50 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              {deploying ? 'Deploying Runner & Mesh Agents...' : 'Deploy Perimeter Agents'}
            </button>

            {deployFeedback && (
              <div
                className={`rounded-md border px-3 py-2 text-xs ${
                  deployFeedback.ok
                    ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                    : 'border-rose-500/50 bg-rose-950/30 text-rose-200'
                }`}
              >
                {deployFeedback.text}
              </div>
            )}
          </form>

          {/* 4-Stage Agent Pipeline Indicator */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-slate-800">
            {stages.map((st) => {
              const isCurrent = currentStage === st.key;
              const isDone = currentStage === 'FORCE_FIELD_ACTIVE';
              return (
                <div
                  key={st.key}
                  className={`rounded border px-2.5 py-2 text-[11px] font-mono ${
                    isCurrent || isDone
                      ? 'border-cyan-500/40 bg-cyan-950/25 text-cyan-200'
                      : 'border-slate-800 bg-[#05080D] text-slate-500'
                  }`}
                >
                  {st.label}
                </div>
              );
            })}
          </div>
        </section>

        {/* Live Runner & Mesh Agent Execution Log */}
        <section className="border border-slate-800 bg-[#0A101A] rounded-md overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Network className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              Live Runner &amp; Mesh Agent Log
            </h2>
            <span className="text-[11px] font-mono text-slate-400">
              {snapshot?.backend.runnerAgentId ?? 'runner'} · {snapshot?.backend.meshAgentId ?? 'mesh'}
            </span>
          </div>
          <div className="p-3 bg-[#05080D] flex-1 max-h-[340px] overflow-y-auto space-y-2 font-mono text-[11px]">
            {(snapshot?.backend.agentLogs ?? []).map((entry) => (
              <div key={entry.id} className="border-b border-slate-900 pb-2 last:border-0">
                <div className="flex items-center justify-between text-slate-500 tabular-nums">
                  <span
                    className={
                      entry.level === 'critical'
                        ? 'text-rose-400 font-semibold'
                        : entry.level === 'success'
                          ? 'text-emerald-400'
                          : entry.level === 'warn'
                            ? 'text-amber-300'
                            : 'text-cyan-400'
                    }
                  >
                    [{entry.agent}]
                  </span>
                  <span>{new Date(entry.timestamp).toLocaleTimeString()}</span>
                </div>
                <div className="text-slate-200 mt-0.5 leading-snug">{entry.message}</div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* PagerDuty Events API v2 Automated Alerting */}
      <section className="border border-slate-800 bg-[#0A101A] rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Bell className="w-4 h-4 text-rose-400" aria-hidden="true" />
              PagerDuty Events API v2 Critical Breach Alerting
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Every Consequence Law Zero boundary breach automatically dispatches a signed PagerDuty v2 trigger payload.
            </p>
          </div>
          <div className="text-xs font-mono text-slate-300">
            Status:{' '}
            <span className={pdStatus?.configured ? 'text-emerald-300' : 'text-amber-300'}>
              {pdStatus?.configured ? `LIVE (${pdStatus.source})` : 'SOVEREIGN LOCAL QUEUE (Set Key to Dispatch Live)'}
            </span>
          </div>
        </div>

        {isAdminMfa ? (
          <form onSubmit={handleSavePagerDuty} className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[260px]">
              <label htmlFor="pd-routing-key" className="block text-xs text-slate-300 mb-1">
                PagerDuty Events v2 Integration / Routing Key (stored server-side only)
              </label>
              <input
                id="pd-routing-key"
                type="password"
                value={pdRoutingKey}
                onChange={(e) => setPdRoutingKey(e.target.value)}
                placeholder="Enter 32-character PagerDuty routing key"
                className="w-full rounded-md border border-slate-700 bg-[#05080D] px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={pdBusy}
              className="rounded-md border border-cyan-500/60 bg-cyan-950/60 px-4 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-900/60 transition-colors cursor-pointer"
            >
              Save Routing Key
            </button>
            <button
              type="button"
              onClick={() => void handleTestPagerDuty()}
              disabled={pdBusy}
              className="rounded-md border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
            >
              Send Test Alert
            </button>
          </form>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-800 bg-[#05080D] px-4 py-3 text-xs text-slate-300">
            <span className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-amber-400" aria-hidden="true" />
              Configuring live PagerDuty routing keys and acknowledging incidents requires an Admin session with verified TOTP MFA.
            </span>
            <button
              type="button"
              onClick={onJumpToAccess}
              className="text-cyan-400 hover:text-cyan-300 font-medium underline underline-offset-2 cursor-pointer"
            >
              Open Admin MFA
            </button>
          </div>
        )}

        {pdMessage && (
          <div className="rounded-md border border-cyan-500/40 bg-cyan-950/20 px-3 py-2 text-xs text-cyan-200">
            {pdMessage}
          </div>
        )}

        {/* Alert Dispatch History Table */}
        <div className="overflow-x-auto border border-slate-800 rounded-md">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead className="border-b border-slate-800 bg-[#070B12] text-slate-400">
              <tr>
                <th className="px-3 py-2 font-medium">Time</th>
                <th className="px-3 py-2 font-medium">Severity</th>
                <th className="px-3 py-2 font-medium">Summary</th>
                <th className="px-3 py-2 font-medium">Mode</th>
                <th className="px-3 py-2 font-medium text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {!pdStatus || pdStatus.alerts.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-4 text-slate-400 font-sans">
                    No PagerDuty threshold breaches dispatched yet. Trigger a breach on the Force Field screen to see automated alerting in real time.
                  </td>
                </tr>
              ) : (
                pdStatus.alerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-slate-900/40">
                    <td className="px-3 py-2 text-slate-400 whitespace-nowrap">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </td>
                    <td
                      className={`px-3 py-2 font-semibold uppercase ${
                        alert.severity === 'critical' ? 'text-rose-400' : 'text-amber-300'
                      }`}
                    >
                      {alert.severity}
                    </td>
                    <td className="px-3 py-2 text-slate-200">{alert.summary}</td>
                    <td className="px-3 py-2 text-slate-400 whitespace-nowrap">
                      {alert.deliveryMode} ({alert.httpStatus})
                    </td>
                    <td className="px-3 py-2 text-right whitespace-nowrap">
                      {alert.acknowledged ? (
                        <span className="inline-flex items-center gap-1 text-emerald-300">
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" /> Ack
                        </span>
                      ) : isAdminMfa ? (
                        <button
                          type="button"
                          onClick={() => void handleAckAlert(alert.id)}
                          className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
                        >
                          Acknowledge
                        </button>
                      ) : (
                        <span className="text-amber-300">Open</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
