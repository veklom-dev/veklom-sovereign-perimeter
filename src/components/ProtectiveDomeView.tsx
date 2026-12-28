import React, { useMemo, useState } from 'react';
import {
  Shield,
  Cpu,
  Box,
  Radio,
  Lock,
  Activity,
  CheckCircle2,
  XCircle,
  Zap,
  Globe,
} from 'lucide-react';
import {
  DoubleBufferedTelemetryBus,
  evaluateGuardSpine,
  RCPT_1410_META,
} from '../lib/rcpt1410Guard';

type Locale = 'en-CA' | 'fr-CA';
type GridPreset = 'obsidian' | 'midnight' | 'drafting-green' | 'blueprint-steel';
type SlotMode = 'A' | 'B';

const GRID_PRESETS: Record<GridPreset, { label: string; style: React.CSSProperties }> = {
  obsidian: {
    label: 'Clean Obsidian',
    style: {
      backgroundColor: '#020617',
      backgroundImage:
        'radial-gradient(circle at 20% 0%, rgba(34,211,238,0.08), transparent 45%), radial-gradient(rgba(148,163,184,0.14) 1px, transparent 1px), linear-gradient(to right, rgba(148,163,184,0.05) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.05) 1px, transparent 1px)',
      backgroundSize: '100% 100%, 20px 20px, 60px 60px, 60px 60px',
    },
  },
  midnight: {
    label: 'Midnight Slate',
    style: {
      backgroundColor: '#0f172a',
      backgroundImage:
        'radial-gradient(circle at 80% 10%, rgba(56,189,248,0.1), transparent 42%), radial-gradient(rgba(148,163,184,0.16) 1px, transparent 1px), linear-gradient(to right, rgba(148,163,184,0.06) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.06) 1px, transparent 1px)',
      backgroundSize: '100% 100%, 20px 20px, 60px 60px, 60px 60px',
    },
  },
  'drafting-green': {
    label: 'Drafting Green',
    style: {
      backgroundColor: '#051b14',
      backgroundImage:
        'radial-gradient(circle at 50% 0%, rgba(16,185,129,0.12), transparent 45%), radial-gradient(rgba(52,211,153,0.16) 1px, transparent 1px), linear-gradient(to right, rgba(16,185,129,0.07) 1px, transparent 1px), linear-gradient(to bottom, rgba(16,185,129,0.07) 1px, transparent 1px)',
      backgroundSize: '100% 100%, 20px 20px, 60px 60px, 60px 60px',
    },
  },
  'blueprint-steel': {
    label: 'Blueprint Steel',
    style: {
      backgroundColor: '#0a192f',
      backgroundImage:
        'radial-gradient(circle at 25% 15%, rgba(96,165,250,0.12), transparent 45%), radial-gradient(rgba(96,165,250,0.18) 1px, transparent 1px), linear-gradient(to right, rgba(96,165,250,0.08) 1px, transparent 1px), linear-gradient(to bottom, rgba(96,165,250,0.08) 1px, transparent 1px)',
      backgroundSize: '100% 100%, 20px 20px, 60px 60px, 60px 60px',
    },
  },
};

const DICT = {
  'en-CA': {
    title: '5-Plane Protective Dome',
    subtitle:
      'Cyber-physical containment, post-quantum final-key governance, and zero-copy RCPT-1410 runtime.',
    toggleLang: 'FR-CA',
    probeTitle: 'Live RCPT-1410 Constant-Time LUT & Double-Buffered SAB Probe',
    sharedMem: 'SharedArrayBuffer',
    isolated: 'COOP/COEP Isolated',
    fallback: 'ArrayBuffer Fallback',
    updatesLabel: 'Updates / sec',
    contextsLabel: 'Active WebGL Contexts',
    lockLabel: 'Lock Contention (µs)',
    runProbe: 'Run LUT + SAB Swap',
    allowLabel: 'ALLOW_VERIFIED',
    blockLabel: 'BLOCK (FAIL-CLOSED)',
    eStopLabel: 'Simulate E-STOP (HTTP 423)',
    phasesTitle: 'End-to-End 4-Phase Zero-Shortcut Rollout',
  },
  'fr-CA': {
    title: 'Dôme protecteur à 5 plans',
    subtitle:
      'Confinement cyberphysique, clé finale post-quantique et moteur RCPT-1410 sans copie.',
    toggleLang: 'EN-CA',
    probeTitle: 'Sonde en direct : LUT temps constant RCPT-1410 et SAB double tampon',
    sharedMem: 'SharedArrayBuffer',
    isolated: 'Isolé COOP/COEP',
    fallback: 'Mode repli ArrayBuffer',
    updatesLabel: 'Mises à jour / s',
    contextsLabel: 'Contextes WebGL actifs',
    lockLabel: 'Contention de verrou (µs)',
    runProbe: 'Exécuter LUT + permutation SAB',
    allowLabel: 'ALLOW_VERIFIED',
    blockLabel: 'BLOCK (ÉCHEC FERMÉ)',
    eStopLabel: 'Simuler E-STOP (HTTP 423)',
    phasesTitle: 'Déploiement en 4 phases sans raccourci',
  },
} as const;

const PLANES = [
  {
    id: 'plane-1',
    icon: Globe,
    enTitle: 'Plane 1 · Outer Perimeter Coherence',
    frTitle: 'Plan 1 · Cohérence du périmètre externe',
    metric: '< 50 µs RMP drop',
    controls: ['JA4/JA4+ Coherence', 'RPKI ROV Drop Mode', 'FIDO2 / Privacy Pass (RFC 9576–9578)', 'Allow-by-Design Geo'],
  },
  {
    id: 'plane-2',
    icon: Cpu,
    enTitle: 'Plane 2 · Out-of-Band Kernel Wall',
    frTitle: 'Plan 2 · Mur noyau hors bande',
    metric: '500/500 intercepted',
    controls: ['eBPF LSM (bpf_override_return)', 'cgroups v2 (23%/68% QoS + PSI)', 'Landlock (≤ 16 layers)', 'VirtualDB 0.04 ms CoW'],
  },
  {
    id: 'plane-3',
    icon: Box,
    enTitle: 'Plane 3 · MicroVM & TEE Isolation',
    frTitle: 'Plan 3 · Isolation MicroVM et TEE',
    metric: '≤ 5 MiB RAM / guest',
    controls: ['Firecracker v1.18.0', 'Brokered Egress Proxy', 'AMD SEV-SNP / Intel TDX', 'IETF RATS (RFC 9334)'],
  },
  {
    id: 'plane-4',
    icon: Radio,
    enTitle: 'Plane 4 · Physical Air-Gap & EMSEC',
    frTitle: 'Plan 4 · Coupure physique et EMSEC',
    metric: '> 100 dB (SDIP-27 A)',
    controls: ['EAL 7+ Optical Data Diodes', 'IPC Spectral CNN + DVFS', '8T SRAM CIM Macros', 'Dual STO1/STO2 (< 2 ms)'],
  },
  {
    id: 'plane-5',
    icon: Lock,
    enTitle: 'Plane 5 · Post-Quantum & Alliance Quorum',
    frTitle: 'Plan 5 · Post-quantique et quorum souverain',
    metric: '$0.011–$0.019 Base L2',
    controls: ['X25519MLKEM768 + MTC', 'SLH-DSA Cold Roots', 'MLDSA44Verifier (ERC-7579)', '3-of-N / 8-of-N Quorum'],
  },
] as const;

const PHASES = [
  { phase: 'Phase 1', window: 'Weeks 1–2', focus: 'Outer Dome & Transport (JA4+, RPKI, X25519MLKEM768 + MTC)' },
  { phase: 'Phase 2', window: 'Weeks 2–6', focus: 'Kernel & MicroVM Wall (eBPF LSM, Landlock ≤ 16, Firecracker v1.18.0)' },
  { phase: 'Phase 3', window: 'Months 2–3', focus: 'TEE, Formal & Base L2 Gate (RATS RFC 9334, Certora ΔC ≡ 0, ML-DSA-44)' },
  { phase: 'Phase 4', window: '2027–2028', focus: 'EMSEC & PQ Hardware Roots (SDIP-27 A, EAL 7+ Diodes, FIPS 140-3 L3 HSM)' },
] as const;

export function ProtectiveDomeView() {
  const [locale, setLocale] = useState<Locale>('en-CA');
  const [gridPreset, setGridPreset] = useState<GridPreset>('obsidian');
  const [slotMode, setSlotMode] = useState<SlotMode>('A');
  const [updatesPerSec, setUpdatesPerSec] = useState(75000);
  const [activeContexts, setActiveContexts] = useState(12);
  const [lockContention, setLockContention] = useState(750);
  const [eStopHalted, setEStopHalted] = useState(false);
  const [lastEpoch, setLastEpoch] = useState(1);

  const bus = useMemo(() => new DoubleBufferedTelemetryBus(), []);
  const verdict = useMemo(
    () =>
      evaluateGuardSpine(
        {
          updates_per_sec: updatesPerSec,
          active_contexts: activeContexts,
          lock_contention: lockContention,
        },
        new Set(),
        eStopHalted,
      ),
    [updatesPerSec, activeContexts, lockContention, eStopHalted],
  );

  const t = DICT[locale];

  const handleSwapProbe = () => {
    const epoch = bus.writeFrame(updatesPerSec, activeContexts, lockContention);
    const frame = bus.readFrame();
    setLastEpoch(frame.epoch || epoch);
  };

  return (
    <div
      style={GRID_PRESETS[gridPreset].style}
      className="flex-1 p-5 md:p-6 space-y-6 w-full text-slate-100 transition-colors"
    >
      <div className="max-w-7xl mx-auto space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-cyan-400">
            <Shield className="w-5 h-5" />
            <h1 className="text-lg font-semibold tracking-tight">{t.title}</h1>
          </div>
          <p className="text-xs text-slate-400 max-w-3xl">{t.subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="px-2 py-1 rounded text-[10px] font-mono bg-amber-950/50 border border-amber-700/60 text-amber-300">
            Zone 1: E-STOP Locked
          </span>
          <select
            aria-label="Drafting Grid Preset"
            value={gridPreset}
            onChange={(e) => setGridPreset(e.target.value as GridPreset)}
            className="px-2 py-1 rounded text-[11px] font-mono bg-slate-900 border border-slate-700 text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            {(Object.keys(GRID_PRESETS) as GridPreset[]).map((key) => (
              <option key={key} value={key}>
                {GRID_PRESETS[key].label}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => setSlotMode((m) => (m === 'A' ? 'B' : 'A'))}
            className="px-2.5 py-1 rounded text-[11px] font-mono bg-slate-900 hover:bg-slate-800 border border-cyan-700/70 text-cyan-300 transition-colors"
          >
            Slot {slotMode} ({slotMode === 'A' ? 'Engineer' : 'Operator'})
          </button>
          <span className="px-2.5 py-1 rounded text-[11px] font-mono bg-slate-900 border border-slate-700 text-slate-300">
            {RCPT_1410_META.sourceReceiptId} · {RCPT_1410_META.status}
          </span>
          <button
            type="button"
            onClick={() => setLocale((prev) => (prev === 'en-CA' ? 'fr-CA' : 'en-CA'))}
            className="px-2.5 py-1 rounded text-[11px] font-semibold bg-slate-800 hover:bg-slate-700 border border-slate-600 text-cyan-300 transition-colors"
          >
            {t.toggleLang}
          </button>
        </div>
      </div>

      {/* 5 Concentric Planes */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
        {PLANES.map((plane) => {
          const Icon = plane.icon;
          return (
            <div
              key={plane.id}
              className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 flex flex-col gap-3"
            >
              <div className="flex items-start justify-between gap-2">
                <Icon className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-950/60 border border-cyan-800/60 text-cyan-300">
                  {plane.metric}
                </span>
              </div>
              <h2 className="text-xs font-semibold text-slate-100 leading-snug">
                {locale === 'en-CA' ? plane.enTitle : plane.frTitle}
              </h2>
              <ul className="space-y-1.5 text-[11px] text-slate-400">
                {plane.controls.map((ctrl) => (
                  <li key={ctrl} className="flex items-start gap-1.5">
                    <span className="text-emerald-400 mt-0.5">•</span>
                    <span>{ctrl}</span>
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>

      {/* Interactive RCPT-1410 LUT + SAB Probe */}
      <section className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold">{t.probeTitle}</h2>
          </div>
          <div className="flex items-center gap-2 text-[11px] font-mono">
            <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-300">
              {t.sharedMem}: {bus.isSharedMemoryActive ? t.isolated : t.fallback}
            </span>
            <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-cyan-300">
              Epoch #{lastEpoch}
            </span>
          </div>
        </div>

        {slotMode === 'A' ? (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <label className="space-y-1.5">
            <span className="text-slate-400">{t.updatesLabel}</span>
            <input
              type="number"
              value={updatesPerSec}
              onChange={(e) => setUpdatesPerSec(Number(e.target.value))}
              className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>
          <label className="space-y-1.5">
            <span className="text-slate-400">{t.contextsLabel}</span>
            <input
              type="number"
              value={activeContexts}
              onChange={(e) => setActiveContexts(Number(e.target.value))}
              className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>
          <label className="space-y-1.5">
            <span className="text-slate-400">{t.lockLabel}</span>
            <input
              type="number"
              value={lockContention}
              onChange={(e) => setLockContention(Number(e.target.value))}
              className="w-full rounded bg-slate-950 border border-slate-700 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </label>
        </div>
        ) : (
        <div className={`rounded-lg border p-4 flex items-center justify-between ${verdict.allowed ? 'bg-emerald-950/30 border-emerald-700/60' : 'bg-rose-950/40 border-rose-700/60'}`}>
          <div>
            <p className="text-sm font-semibold text-slate-100">
              {verdict.allowed ? 'Shift Status: All Systems Nominal' : `Shift Alert: ${verdict.rule_id}`}
            </p>
            <p className="text-xs text-slate-400 mt-0.5">{verdict.plain_english_reason}</p>
          </div>
          <span className={`px-3 py-1 rounded-full text-xs font-mono font-semibold ${verdict.allowed ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'}`}>
            {verdict.allowed ? 'GREEN' : 'RED'}
          </span>
        </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleSwapProbe}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
            >
              <Zap className="w-3.5 h-3.5" />
              {t.runProbe}
            </button>
            <button
              type="button"
              onClick={() => setEStopHalted((v) => !v)}
              className={`px-3 py-1.5 rounded text-xs font-medium border transition-colors ${
                eStopHalted
                  ? 'bg-rose-600 border-rose-400 text-white'
                  : 'bg-slate-800 border-slate-600 text-rose-300 hover:bg-slate-700'
              }`}
            >
              {t.eStopLabel}
            </button>
          </div>

          <div
            className={`flex items-center gap-2 px-3 py-1.5 rounded border text-xs font-mono ${
              verdict.allowed
                ? 'bg-emerald-950/50 border-emerald-700 text-emerald-300'
                : 'bg-rose-950/50 border-rose-700 text-rose-300'
            }`}
          >
            {verdict.allowed ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0" />
            )}
            <span>
              {verdict.allowed ? t.allowLabel : `${t.blockLabel} · ${verdict.rule_id}`} —{' '}
              {verdict.plain_english_reason}
            </span>
          </div>
        </div>
      </section>

      {/* 4-Phase Rollout */}
      <section className="space-y-2.5">
        <h2 className="text-sm font-semibold text-slate-200">{t.phasesTitle}</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          {PHASES.map((item) => (
            <div key={item.phase} className="rounded-lg border border-slate-800 bg-slate-900/50 p-3">
              <div className="flex items-center justify-between text-[11px] font-mono text-cyan-400 mb-1">
                <span>{item.phase}</span>
                <span className="text-slate-400">{item.window}</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">{item.focus}</p>
            </div>
          ))}
        </div>
      </section>
      </div>
    </div>
  );
}
