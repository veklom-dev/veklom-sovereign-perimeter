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

  // Load initial snapshot, firewall state, and auth session
  useEffect(() => {
    let active = true;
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

  // Live SSE telemetry stream from Express backend
  useEffect(() => {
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

  const isBreach = snapshot?.legalState === 'EVM_PHYSICAL_REVERT_ENGAGED';

  return (
    <div className="min-h-screen flex flex-col bg-[#05080D] text-slate-100">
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
    </div>
  );
}
