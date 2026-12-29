import { useEffect, useState } from 'react';
import { Activity, Cpu, Download, RefreshCw } from 'lucide-react';
import { VeklomActivityCue } from '../kit/VeklomActivityCue';
import type { PerimeterSnapshot, TelemetryPoint } from '../types/veklom';

interface TelemetryViewProps {
  snapshot: PerimeterSnapshot | null;
  history: TelemetryPoint[];
}

function SparklineChart({
  points,
  accessor,
  color,
  unit,
  label,
  minOverride,
  maxOverride,
}: {
  points: TelemetryPoint[];
  accessor: (p: TelemetryPoint) => number;
  color: string;
  unit: string;
  label: string;
  minOverride?: number;
  maxOverride?: number;
}) {
  const values = points.map(accessor);
  const latest = values.length > 0 ? values[values.length - 1] : 0;
  const minVal = minOverride ?? (values.length > 0 ? Math.min(...values) * 0.95 : 0);
  const maxVal = maxOverride ?? (values.length > 0 ? Math.max(...values) * 1.05 : 100);
  const range = Math.max(0.001, maxVal - minVal);

  const w = 520;
  const h = 120;
  const path =
    values.length > 1
      ? values
          .map((v, i) => {
            const x = (i / (values.length - 1)) * w;
            const y = h - ((v - minVal) / range) * (h - 16) - 8;
            return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ')
      : '';

  return (
    <div className="border border-slate-800 bg-[#0A101A] rounded-md p-4">
      <div className="flex items-baseline justify-between gap-2 mb-3">
        <span className="text-xs font-medium text-slate-400">{label}</span>
        <span className="font-mono text-lg font-semibold text-slate-100 tabular-nums">
          {latest.toLocaleString(undefined, { maximumFractionDigits: 2 })}
          <span className="text-xs text-slate-400 ml-1">{unit}</span>
        </span>
      </div>
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="w-full h-28 overflow-visible"
        role="img"
        aria-label={`${label} live telemetry chart`}
      >
        <line x1={0} y1={h * 0.25} x2={w} y2={h * 0.25} stroke="#1E293B" strokeDasharray="3 3" />
        <line x1={0} y1={h * 0.5} x2={w} y2={h * 0.5} stroke="#1E293B" strokeDasharray="3 3" />
        <line x1={0} y1={h * 0.75} x2={w} y2={h * 0.75} stroke="#1E293B" strokeDasharray="3 3" />
        {path && <path d={path} fill="none" stroke={color} strokeWidth={2} />}
      </svg>
      <div className="flex justify-between text-[11px] font-mono text-slate-500 mt-1 tabular-nums">
        <span>Min {minVal.toFixed(1)}{unit}</span>
        <span>Stream: SSE Live</span>
        <span>Max {maxVal.toFixed(1)}{unit}</span>
      </div>
    </div>
  );
}

export function TelemetryView({ snapshot, history }: TelemetryViewProps) {
  const [promText, setPromText] = useState<string>('');
  const [refreshingProm, setRefreshingProm] = useState(false);

  const loadPrometheus = async () => {
    setRefreshingProm(true);
    try {
      const res = await fetch('/metrics');
      if (res.ok) {
        setPromText(await res.text());
      }
    } finally {
      setRefreshingProm(false);
    }
  };

  useEffect(() => {
    void loadPrometheus();
  }, []);

  return (
    <div className="mx-auto max-w-[1380px] px-6 py-6 space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100 tracking-tight">
            Live Grafana Stream &amp; CPU/GPU Perimeter Matrix
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Sub-second SSE telemetry paired with a live Prometheus <code className="text-cyan-300">/metrics</code> endpoint and importable Grafana dashboard JSON.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a
            href="/api/grafana/dashboard.json"
            download="veklom-perimeter-grafana.json"
            className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/60 bg-cyan-950/60 px-3 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-900/60 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Export Grafana JSON
          </a>
        </div>
      </div>

      {/* Live Grafana Time-Series Panels */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <SparklineChart
          points={history}
          accessor={(p) => p.macOpsPerSec}
          color="#06B6D4"
          unit=" ops/s"
          label="8T SRAM CIM MAC Throughput"
          minOverride={80000}
          maxOverride={160000}
        />
        <SparklineChart
          points={history}
          accessor={(p) => p.hdcLatencyNs}
          color="#34D399"
          unit=" ns"
          label="In-Memory HDC Hyper-TorR Latency"
          minOverride={1.8}
          maxOverride={3.0}
        />
        <SparklineChart
          points={history}
          accessor={(p) => p.gpuPct}
          color="#F59E0B"
          unit="%"
          label="Perimeter GPU (Vulkan / Tensor) Utilization"
          minOverride={0}
          maxOverride={100}
        />
        <SparklineChart
          points={history}
          accessor={(p) => p.cpuPct}
          color="#38BDF8"
          unit="%"
          label="Perimeter CPU Host Enforcement Load"
          minOverride={0}
          maxOverride={100}
        />
      </div>

      {/* 10-Node CPU / GPU / 8T-SRAM Perimeter Anchor Table */}
      <section className="border border-slate-800 bg-[#0A101A] rounded-md overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            Active Perimeter Nodes (Runner + Mesh Agent Topology)
          </h2>
          <span className="text-xs font-mono text-slate-400 tabular-nums">
            {snapshot?.nodes.length ?? 0} anchor vertices · Epoch #{snapshot?.epoch ?? 42}
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono tabular-nums">
            <thead className="border-b border-slate-800 text-slate-400 bg-[#070B12]">
              <tr>
                <th className="px-4 py-2.5 font-medium">Vertex</th>
                <th className="px-4 py-2.5 font-medium">Compute Tier</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">PQC Key Fingerprint</th>
                <th className="px-4 py-2.5 font-medium text-right">CPU %</th>
                <th className="px-4 py-2.5 font-medium text-right">GPU %</th>
                <th className="px-4 py-2.5 font-medium text-right">CIM Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(snapshot?.nodes ?? []).map((node) => (
                <tr key={node.id} className="hover:bg-slate-900/50">
                  <td className="px-4 py-2.5 text-slate-100 font-semibold">{node.label}</td>
                  <td className="px-4 py-2.5 text-cyan-300">{node.computeTier}</td>
                  <td
                    className={`px-4 py-2.5 font-medium ${
                      node.status === 'ALERT'
                        ? 'text-rose-400'
                        : node.status === 'DEPLOYING'
                          ? 'text-amber-300'
                          : 'text-emerald-300'
                    }`}
                  >
                    {node.status}
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">{node.pqcKeyFingerprint}</td>
                  <td className="px-4 py-2.5 text-right text-slate-200">{node.cpuLoadPct.toFixed(1)}%</td>
                  <td className="px-4 py-2.5 text-right text-slate-200">{node.gpuLoadPct.toFixed(1)}%</td>
                  <td className="px-4 py-2.5 text-right text-slate-300">{node.latencyNs.toFixed(1)} ns</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Live Prometheus Scrape Preview */}
      <section className="border border-slate-800 bg-[#0A101A] rounded-md overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Activity className="w-4 h-4 text-emerald-400" aria-hidden="true" />
            Live Prometheus / Grafana Scrape Feed (<code className="text-cyan-300">GET /metrics</code>)
          </h2>
          <button
            type="button"
            onClick={() => void loadPrometheus()}
            disabled={refreshingProm}
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-800 transition-colors cursor-pointer"
          >
            {refreshingProm ? (
              <VeklomActivityCue kind="transport" condition="active" size={14} showCaption={false} />
            ) : (
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            Refresh Scrape
          </button>
        </div>
        <pre className="p-4 text-[11px] font-mono text-slate-300 bg-[#05080D] overflow-x-auto leading-relaxed">
          {promText || 'Loading Prometheus metrics...'}
        </pre>
      </section>
    </div>
  );
}
