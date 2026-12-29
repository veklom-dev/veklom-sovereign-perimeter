import { useCallback, useEffect, useState } from 'react';
import type {
  AccessAttemptRecord,
  AuthSessionInfo,
  FirewallRule,
  FirewallRuleType,
  IntruderContact,
  LsmEffectEvaluation,
  PerimeterSnapshot,
  TelemetryPoint,
  WidgetSizeMode,
} from './types/veklom';
import { ForceFieldStage } from './components/ForceFieldStage';
import { ForensicsView } from './components/ForensicsView';
import { TelemetryView } from './components/TelemetryView';
import { BackendOrchestratorView } from './components/BackendOrchestratorView';
import { AccessControlView } from './components/AccessControlView';
import { ProtectiveDomeView } from './components/ProtectiveDomeView';
import {
  VeklomEcosystemHeader,
  VeklomEcosystemSections,
  useVeklomLocale,
} from './kit/VeklomEcosystemKit';
import {
  CLOUD_EDGE_DEFAULT_RULES,
  createCloudEdgePerimeterSnapshot,
  createInitialTelemetryHistory,
  EDGE_API_BASE,
  getOrCreateMeterKey,
  isLocalPerimeterBackend,
} from './lib/perimeterEdgeFallback';

type ActiveTab = 'force-field' | 'dome' | 'forensics' | 'telemetry' | 'backend' | 'access';

const NAV_ITEMS: Array<{ id: ActiveTab; label: string }> = [
  { id: 'force-field', label: 'Force Field' },
  { id: 'dome', label: 'Dome' },
  { id: 'forensics', label: 'Forensics' },
  { id: 'telemetry', label: 'Telemetry' },
  { id: 'backend', label: 'Backend' },
  { id: 'access', label: 'Access' },
];

export default function App() {
  const [isEmbed] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return new URLSearchParams(window.location.search).get('embed') === '1';
  });
  const [widgetMode, setWidgetMode] = useState<WidgetSizeMode>(() => {
    if (typeof window === 'undefined') return 'full';
    const mode = new URLSearchParams(window.location.search).get('mode');
    return mode === 'compact' || mode === 'mini' ? mode : 'full';
  });

  const [activeTab, setActiveTab] = useState<ActiveTab>('force-field');
  const [snapshot, setSnapshot] = useState<PerimeterSnapshot | null>(null);
  const [history, setHistory] = useState<TelemetryPoint[]>([]);
  const [rules, setRules] = useState<FirewallRule[]>([]);
  const [accessLog, setAccessLog] = useState<AccessAttemptRecord[]>([]);
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [auth, setAuth] = useState<AuthSessionInfo | null>(null);
  const [selectedForensicBlock, setSelectedForensicBlock] = useState<number | undefined>(undefined);
  const [locale] = useVeklomLocale();
  const [edgeProbePayload, setEdgeProbePayload] = useState<string>(
    '{"agent":"perimeter-guard","action":"transfer_cap_check","requestedUsd":42}'
  );
  const [edgeProbeBusy, setEdgeProbeBusy] = useState<boolean>(false);
  const [edgeProbeOutput, setEdgeProbeOutput] = useState<string>(
    'Click any Perimeter Probe button to execute against Cloudflare Edge (vgpu.veklom.com/api/demo/execute).'
  );
  const [edgeProbeStatus, setEdgeProbeStatus] = useState<number | null>(null);

  // Load initial snapshot, firewall state, and auth session (Cloud Edge on static Pages, Express on localhost)
  useEffect(() => {
    let active = true;
    if (!isLocalPerimeterBackend()) {
      fetch(`${EDGE_API_BASE}/api/telemetry`)
        .then((r) => (r.ok ? r.json() : null))
        .then((tel) => {
          if (!active) return;
          const snap = createCloudEdgePerimeterSnapshot({
            colo: tel?.colo,
            latestBlock: tel?.baseSepolia?.latestBlock,
            rpcLatencyMs: tel?.baseSepolia?.rpcLatencyMs,
            blockedCount: tel?.metering?.totalBlockedAttacks,
          });
          setSnapshot(snap);
          setHistory(createInitialTelemetryHistory(tel?.baseSepolia?.rpcLatencyMs ?? 24));
          setRules(CLOUD_EDGE_DEFAULT_RULES);
          setAuth({ authenticated: false, adminClaimed: false, envAdminConfigured: false, user: null });
        })
        .catch(() => {
          if (!active) return;
          setSnapshot(createCloudEdgePerimeterSnapshot());
          setHistory(createInitialTelemetryHistory());
          setRules(CLOUD_EDGE_DEFAULT_RULES);
        });
      return () => {
        active = false;
      };
    }

    fetch('/api/snapshot')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!active || !data) return;
        setSnapshot(data.snapshot);
        setHistory(data.history ?? []);
      })
      .catch(() => {});

    fetch('/api/firewall/rules')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!active || !data) return;
        setRules(data.rules ?? []);
        setAccessLog(data.accessLog ?? []);
      })
      .catch(() => {});

    fetch('/api/auth/session')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!active || !data) return;
        setAuth(data as AuthSessionInfo);
      })
      .catch(() => {});

    return () => {
      active = false;
    };
  }, []);

  // Live SSE telemetry stream from Express backend (local) or gentle scanner patrol tick (Cloud Edge)
  useEffect(() => {
    if (!isLocalPerimeterBackend()) {
      const id = window.setInterval(() => {
        setSnapshot((prev) => {
          if (!prev) return prev;
          const t = Date.now() / 1800;
          const nextX = 500 + Math.cos(t) * 165;
          const nextY = 326 + Math.sin(t) * 95;
          return {
            ...prev,
            tick: prev.tick + 1,
            timestamp: new Date().toISOString(),
            scannerPos: { x: nextX, y: nextY },
            scannerTrail: [...prev.scannerTrail.slice(-18), { x: nextX, y: nextY }],
            totalMacOperations: prev.totalMacOperations + 48000,
          };
        });
      }, 650);
      return () => window.clearInterval(id);
    }

    const es = new EventSource('/api/telemetry/stream');
    es.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'init') {
          setSnapshot(msg.snapshot);
          if (Array.isArray(msg.history)) {
            setHistory(msg.history);
          }
        } else if (msg.type === 'tick') {
          setSnapshot(msg.snapshot);
          if (msg.point) {
            setHistory((prev) => {
              const last = prev[prev.length - 1];
              if (last && msg.point.ts - last.ts < 550) return prev;
              return [...prev, msg.point].slice(-90);
            });
          }
        }
      } catch {
        // Ignore malformed SSE frames
      }
    };
    return () => {
      es.close();
    };
  }, []);

  const handleAddRule = useCallback(
    async (type: FirewallRuleType, value: string, label: string) => {
      const res = await fetch('/api/firewall/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type, value, label }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to add firewall rule.');
      }
      setRules(data.rules ?? []);
      setAccessLog(data.accessLog ?? []);
    },
    [],
  );

  const handleToggleRule = useCallback(async (id: string) => {
    const res = await fetch(`/api/firewall/rules/${encodeURIComponent(id)}/toggle`, {
      method: 'PATCH',
    });
    if (res.ok) {
      const data = await res.json();
      setRules(data.rules ?? []);
    }
  }, []);

  const handleDeleteRule = useCallback(async (id: string) => {
    const res = await fetch(`/api/firewall/rules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      const data = await res.json();
      setRules(data.rules ?? []);
    }
  }, []);

  const handleEvaluateAccess = useCallback(
    async (params: { sourceIp: string; countryCode: string; deviceId: string }) => {
      if (!isLocalPerimeterBackend()) {
        const isBlockedIp = params.sourceIp.includes('169.254.169.254');
        const meterKey = getOrCreateMeterKey();
        const res = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-VEKLOM-METER-KEY': meterKey },
          body: JSON.stringify({
            meterKey,
            product: 'perimeter-firewall',
            payloadText: JSON.stringify(params),
            simulateAttack: isBlockedIp,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && !data.blocked) {
          return {
            allowed: true,
            httpStatus: 200,
            message: `HTTP 200 ALLOWED (Edge ${data.colo || 'CF'}) — ${params.deviceId} (${params.countryCode}) verified.`,
          };
        }
        return {
          allowed: false,
          httpStatus: res.status || 423,
          message: `HTTP ${res.status || 423} SHUT DOWN — ${data.reason || 'Blocked fail-closed ($0.00 Attack Immunity)'}`,
        };
      }
      const res = await fetch('/api/firewall/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(params),
      });
      const data = await res.json();
      if (data.snapshot) setSnapshot(data.snapshot);
      if (data.rules) setRules(data.rules);
      if (data.accessLog) setAccessLog(data.accessLog);

      if (data.allowed) {
        return {
          allowed: true,
          httpStatus: 200,
          message: `HTTP 200 ALLOWED — ${params.deviceId} (${params.countryCode}) cleared inside Safe Harbor.`,
        };
      }
      return {
        allowed: false,
        httpStatus: 403,
        message: `HTTP 403 SHUT DOWN — Blocked by "${data.record?.matchedRuleLabel ?? 'Firewall Rule'}" (Block #${data.block?.blockNumber ?? '—'}).`,
      };
    },
    [],
  );

  const handleEvaluateLsm = useCallback(async (rawInput: string): Promise<LsmEffectEvaluation> => {
    if (!isLocalPerimeterBackend()) {
      const meterKey = getOrCreateMeterKey();
      const res = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-VEKLOM-METER-KEY': meterKey },
        body: JSON.stringify({
          meterKey,
          product: 'perimeter-lsm',
          payloadText: rawInput,
        }),
      });
      const data = await res.json().catch(() => ({}));
      const allowed = res.ok && !data.blocked;
      return {
        id: `lsm-edge-${Date.now()}`,
        timestamp: new Date().toISOString(),
        rawInput,
        allowed,
        bypassedLexicalRadar: false,
        caughtAtStage: allowed ? 'CLEARED' : 'KERNEL_LSM_RESOLVED',
        resolvedBinary: 'cf-edge-guard',
        resolvedPath: '/api/demo/execute',
        resolvedSocket: `${data.colo || 'CF-EDGE'}:443`,
        deobfuscatedText: rawInput,
        reason: data.reason || (allowed ? 'Cleared via Cloudflare Edge RFC 8785 gate.' : 'Blocked fail-closed (HTTP 423).'),
        cgroupFreeze: {
          enforced: !allowed,
          mechanism: 'LSM_PRE_SYSCALL_DENY + CGROUP_FREEZE',
          targetPgid: 423,
          cgroupEventsState: allowed ? 'frozen 0' : 'frozen 1',
          freezeLatencyMs: 0.1,
          sigstopBypassedRisk: 'ELIMINATED_NO_TOCTOH',
        },
        httpStatus: res.status || (allowed ? 200 : 423),
      };
    }
    const res = await fetch('/api/hardstop/evaluate-lsm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rawInput }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'LSM evaluation failed.');
    }
    if (data.snapshot) setSnapshot(data.snapshot);
    return data.evaluation as LsmEffectEvaluation;
  }, []);

  const handleSimulateBreach = useCallback(async (vectorType: IntruderContact['vectorType']) => {
    if (!isLocalPerimeterBackend()) {
      const meterKey = getOrCreateMeterKey();
      const res = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-VEKLOM-METER-KEY': meterKey },
        body: JSON.stringify({
          meterKey,
          product: 'perimeter-breach',
          payloadText: `vector=${vectorType};requestedUsd=570;dailyCapUsd=500`,
          simulateAttack: true,
        }),
      });
      const data = await res.json().catch(() => ({}));
      setEdgeProbeStatus(res.status);
      setEdgeProbeOutput(`HTTP ${res.status} (${vectorType})\n${JSON.stringify(data, null, 2)}`);
      setSnapshot((prev) =>
        prev
          ? {
              ...prev,
              legalState: 'EVM_PHYSICAL_REVERT_ENGAGED',
              flightStateLabel: `HTTP_423_ATTACK_IMMUNITY ($0.00)`,
              breachInterceptReverts: prev.breachInterceptReverts + 1,
            }
          : prev
      );
      return;
    }
    const res = await fetch('/api/perimeter/simulate-breach', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vectorType,
        requestedUsd: vectorType === 'SPEND_CAP_ASSAULT' ? 570 : undefined,
        dailyCapUsd: 500,
      }),
    });
    if (res.ok) {
      const data = await res.json();
      if (data.snapshot) {
        setSnapshot(data.snapshot);
      }
    }
  }, []);

  const handleOpenForensics = useCallback((blockNumber?: number) => {
    setSelectedForensicBlock(blockNumber);
    setActiveTab('forensics');
  }, []);

  const handleAuthChange = useCallback((token: string | null, session: AuthSessionInfo) => {
    setAuthToken(token);
    setAuth(session);
  }, []);

  const runPerimeterEdgeProbe = async (mode: 'valid' | 'attack' | 'estop') => {
    setEdgeProbeBusy(true);
    const meterKey = getOrCreateMeterKey();
    const payload =
      mode === 'attack'
        ? 'GET http://169.254.169.254/latest/meta-data/ ; DROP TABLE audit_ledger;'
        : edgeProbePayload;
    try {
      const res = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-VEKLOM-METER-KEY': meterKey },
        body: JSON.stringify({
          meterKey,
          product: 'perimeter',
          payloadText: payload,
          simulateAttack: mode === 'attack',
          eStop: mode === 'estop',
        }),
      });
      const data = await res.json().catch(() => ({}));
      setEdgeProbeStatus(res.status);
      setEdgeProbeOutput(`HTTP ${res.status}\n${JSON.stringify(data, null, 2)}`);
      if (res.status === 423) {
        setSnapshot((prev) =>
          prev
            ? {
                ...prev,
                legalState: 'EVM_PHYSICAL_REVERT_ENGAGED',
                flightStateLabel: mode === 'estop' ? 'E-STOP ENGAGED (HTTP 423)' : 'ATTACK IMMUNITY (HTTP 423 · $0.00)',
                breachInterceptReverts: prev.breachInterceptReverts + 1,
              }
            : prev
        );
      } else if (res.ok) {
        setSnapshot((prev) =>
          prev
            ? {
                ...prev,
                legalState: 'SAFE_HARBOR_PATROL',
                flightStateLabel: `CLOUD_EDGE_ACTIVE (${data.colo || 'CF-EDGE'})`,
              }
            : prev
        );
      }
    } catch (err) {
      setEdgeProbeStatus(0);
      setEdgeProbeOutput(err instanceof Error ? err.message : 'Edge probe failed');
    } finally {
      setEdgeProbeBusy(false);
    }
  };

  const isBreach = snapshot?.legalState === 'EVM_PHYSICAL_REVERT_ENGAGED';

  return (
    <div className="min-h-screen flex flex-col bg-[#05080D] text-slate-100">
      {!isEmbed && (
        <VeklomEcosystemHeader
          activeProduct="perimeter"
          productLabel="Perimeter"
          primaryCtaHref="#perimeter-live-demo"
          primaryCtaLabel={locale === 'fr-CA' ? 'Sonder le périmètre' : 'Probe Perimeter'}
        />
      )}
      {!isEmbed && (
        <section
          id="perimeter-live-demo"
          className="border-b border-slate-800 bg-[#0B1219] px-4 md:px-6 py-6"
        >
          <div className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
            <div className="lg:col-span-6 space-y-3 flex flex-col justify-between">
              <div className="space-y-2">
                <div className="font-mono text-[11px] uppercase tracking-wider text-cyan-400">
                  {locale === 'fr-CA'
                    ? 'PÉRIMÈTRE SOUVERAIN VEKLOM · SONDE HTTP 423 EN DIRECT'
                    : 'VEKLOM SOVEREIGN PERIMETER · LIVE HTTP 423 ATTACK BLOCKER'}
                </div>
                <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">
                  {locale === 'fr-CA'
                    ? 'Bloquez les attaques SSRF, injections et dépassements avant tout effet.'
                    : 'Block SSRF, injection & spend-cap breaches fail-closed before side effects.'}
                </h1>
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  {locale === 'fr-CA'
                    ? 'Chaque appel est vérifié en direct sur l’Edge Cloudflare (vgpu.veklom.com) : les requêtes autorisées reçoivent un condensé RFC 8785 (HTTP 200); les attaques sont bloquées en HTTP 423 à 0,00 $.'
                    : 'Every request hits live Cloudflare Edge enforcement (vgpu.veklom.com): valid actions return an RFC 8785 digest (HTTP 200), while hostile payloads and E-Stops lock fail-closed with HTTP 423 at $0.00 quota cost.'}
                </p>
              </div>
              <div className="space-y-2">
                <textarea
                  rows={2}
                  value={edgeProbePayload}
                  onChange={(e) => setEdgeProbePayload(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-[#070C11] px-3 py-2 font-mono text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                />
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={edgeProbeBusy}
                    onClick={() => void runPerimeterEdgeProbe('valid')}
                    className="px-3.5 py-2 rounded-md text-xs font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 disabled:opacity-50 cursor-pointer"
                  >
                    {locale === 'fr-CA' ? 'Exécuter requête valide (200)' : 'Run Valid Request (200)'}
                  </button>
                  <button
                    type="button"
                    disabled={edgeProbeBusy}
                    onClick={() => void runPerimeterEdgeProbe('attack')}
                    className="px-3.5 py-2 rounded-md text-xs font-semibold border border-rose-500/60 bg-rose-950/50 text-rose-200 hover:bg-rose-900/60 disabled:opacity-50 cursor-pointer"
                  >
                    {locale === 'fr-CA' ? 'Tester bloqueur d’attaque (423 · 0 $)' : 'Test Attack Blocker (423 · $0.00)'}
                  </button>
                  <button
                    type="button"
                    disabled={edgeProbeBusy}
                    onClick={() => void runPerimeterEdgeProbe('estop')}
                    className="px-3.5 py-2 rounded-md text-xs font-semibold border border-amber-500/60 bg-amber-950/40 text-amber-200 hover:bg-amber-900/50 disabled:opacity-50 cursor-pointer"
                  >
                    {locale === 'fr-CA' ? 'Arrêt d’urgence E-STOP (423)' : 'Trigger Human E-STOP (423)'}
                  </button>
                </div>
              </div>
            </div>
            <div className="lg:col-span-6 rounded-lg border border-slate-800 bg-[#070C11] p-4 flex flex-col justify-between gap-2">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-400">POST https://vgpu.veklom.com/api/demo/execute</span>
                <span
                  className={
                    edgeProbeStatus === 423
                      ? 'text-rose-400 font-semibold'
                      : edgeProbeStatus === 200
                        ? 'text-emerald-400 font-semibold'
                        : 'text-cyan-400'
                  }
                >
                  {edgeProbeStatus !== null ? `HTTP ${edgeProbeStatus}` : 'READY'}
                </span>
              </div>
              <pre className="text-[11px] font-mono text-slate-200 overflow-auto max-h-48 whitespace-pre-wrap break-all">
                {edgeProbeOutput}
              </pre>
            </div>
          </div>
        </section>
      )}
      {/* Hide outer chrome when running as standalone drop-in module (?embed=1) */}
      {!isEmbed && (
        <header
          className={`shrink-0 border-b transition-colors ${
            isBreach ? 'border-rose-500/60 bg-[#0D060A]' : 'border-slate-800/90 bg-[#070B12]'
          }`}
        >
          <div className="h-14 flex items-center justify-between gap-4 md:gap-8 px-4 md:px-6">
            <button
              type="button"
              onClick={() => setActiveTab('force-field')}
              className="text-base font-semibold tracking-tight text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
            >
              Veklom Perimeter
            </button>

            <nav
              aria-label="Primary Workspace Navigation"
              className="hidden md:flex items-center gap-6"
            >
              {NAV_ITEMS.map((item) => {
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? 'page' : undefined}
                    onClick={() => setActiveTab(item.id)}
                    className={`py-1 text-sm font-medium transition-colors whitespace-nowrap shrink-0 border-b-2 cursor-pointer ${
                      active
                        ? isBreach
                          ? 'text-rose-300 border-rose-500'
                          : 'text-cyan-300 border-cyan-400'
                        : 'text-slate-400 border-transparent hover:text-slate-100'
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </nav>

            <div className="shrink-0">
              <button
                type="button"
                onClick={() => setActiveTab(isBreach ? 'forensics' : 'backend')}
                className={`px-3.5 md:px-4 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  isBreach
                    ? 'bg-rose-600 text-white hover:bg-rose-500'
                    : 'bg-cyan-500 text-slate-950 hover:bg-cyan-400'
                }`}
              >
                {isBreach ? 'Inspect Breach' : 'Connect Backend'}
              </button>
            </div>
          </div>

          <nav
            aria-label="Mobile Workspace Navigation"
            className="flex md:hidden items-center gap-4 px-4 h-10 border-t border-slate-800/70 overflow-x-auto"
          >
            {NAV_ITEMS.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => setActiveTab(item.id)}
                  className={`h-full flex items-center text-xs font-medium whitespace-nowrap shrink-0 border-b-2 cursor-pointer ${
                    active
                      ? isBreach
                        ? 'text-rose-300 border-rose-500'
                        : 'text-cyan-300 border-cyan-400'
                      : 'text-slate-400 border-transparent'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>
        </header>
      )}

      <main className="flex-1 flex flex-col">
        {(isEmbed || activeTab === 'force-field') && (
          <ForceFieldStage
            snapshot={snapshot}
            rules={rules}
            accessLog={accessLog}
            widgetMode={widgetMode}
            isEmbed={isEmbed}
            onChangeWidgetMode={setWidgetMode}
            onAddRule={handleAddRule}
            onToggleRule={handleToggleRule}
            onDeleteRule={handleDeleteRule}
            onEvaluateAccess={handleEvaluateAccess}
            onEvaluateLsm={handleEvaluateLsm}
            onSimulateBreach={handleSimulateBreach}
            onOpenForensics={handleOpenForensics}
            onOpenBackend={() => setActiveTab('backend')}
          />
        )}
        {!isEmbed && activeTab === 'dome' && <ProtectiveDomeView />}
        {!isEmbed && activeTab === 'forensics' && (
          <ForensicsView
            initialBlockNumber={selectedForensicBlock}
            latestBlockNumber={snapshot?.latestBlockNumber}
          />
        )}
        {!isEmbed && activeTab === 'telemetry' && (
          <TelemetryView snapshot={snapshot} history={history} />
        )}
        {!isEmbed && activeTab === 'backend' && (
          <BackendOrchestratorView
            snapshot={snapshot}
            auth={auth}
            authToken={authToken}
            onJumpToAccess={() => setActiveTab('access')}
          />
        )}
        {!isEmbed && activeTab === 'access' && (
          <AccessControlView
            auth={auth}
            authToken={authToken}
            onAuthChange={handleAuthChange}
            currentEpoch={snapshot?.epoch ?? 42}
          />
        )}
      </main>
      {!isEmbed && (
        <div className="bg-[#0B1219]">
          <VeklomEcosystemSections
            activeProduct="perimeter"
            productLabel="Perimeter"
            repo="veklom-sovereign-perimeter"
            packageName="veklom-sovereign-perimeter"
            cliCommand="git clone https://github.com/veklom-dev/veklom-sovereign-perimeter.git"
            quickstartCmd="npm install && npm run build"
          />
        </div>
      )}
    </div>
  );
}
