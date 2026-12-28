import { useEffect, useState } from 'react';
import { CheckCircle2, Download, Lock, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
import type { GnomledgerBlock, IntruderContact } from '../types/veklom';

interface VaultMetadata {
  cipher: 'AES-256-GCM';
  kdf: 'HKDF-SHA256';
  encryptedBytes: number;
  ivHexPreview: string;
  authTagHexPreview: string;
  ciphertextPreview: string;
  recordCount: number;
  lastEncryptedAt: string;
  keySource: string;
}

interface VerificationResult {
  found: boolean;
  blockNumber: number;
  canonicalSha256Match: boolean;
  merkleInclusionValid: boolean;
  ed25519Valid: boolean;
  pqcSealValid: boolean;
  overallValid: boolean;
  merkleProofLength: number;
  fre902Certificate: string;
}

interface ForensicsViewProps {
  initialBlockNumber?: number;
  latestBlockNumber?: number;
}

export function ForensicsView({ initialBlockNumber, latestBlockNumber }: ForensicsViewProps) {
  const [blocks, setBlocks] = useState<GnomledgerBlock[]>([]);
  const [contacts, setContacts] = useState<IntruderContact[]>([]);
  const [vault, setVault] = useState<VaultMetadata | null>(null);
  const [authorityKeyId, setAuthorityKeyId] = useState<string>('');
  const [pqcFingerprint, setPqcFingerprint] = useState<string>('');
  const [selectedBlockNum, setSelectedBlockNum] = useState<number | null>(initialBlockNumber ?? null);
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadForensics = async () => {
    try {
      const res = await fetch('/api/forensics/blocks');
      if (!res.ok) return;
      const data = await res.json();
      setBlocks(data.blocks ?? []);
      setContacts(data.neutralizedContacts ?? []);
      setVault(data.vault ?? null);
      setAuthorityKeyId(data.authorityPublic?.keyId ?? '');
      setPqcFingerprint(data.authorityPublic?.pqcPublicFingerprint ?? '');
      if (!selectedBlockNum && data.blocks?.length > 0) {
        setSelectedBlockNum(initialBlockNumber ?? data.blocks[0].blockNumber);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadForensics();
  }, [latestBlockNumber]);

  useEffect(() => {
    if (initialBlockNumber) {
      setSelectedBlockNum(initialBlockNumber);
    }
  }, [initialBlockNumber]);

  const selectedBlock =
    blocks.find((b) => b.blockNumber === selectedBlockNum) ?? blocks[0] ?? null;

  const runOfflineVerify = async (blockNumber: number) => {
    setVerifying(true);
    try {
      const res = await fetch('/api/forensics/verify-block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ blockNumber }),
      });
      if (res.ok) {
        const result = (await res.json()) as VerificationResult;
        setVerification(result);
      }
    } finally {
      setVerifying(false);
    }
  };

  useEffect(() => {
    if (selectedBlock) {
      void runOfflineVerify(selectedBlock.blockNumber);
    }
  }, [selectedBlock?.blockNumber]);

  return (
    <div className="mx-auto max-w-[1380px] px-6 py-6 space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100 tracking-tight">
            Breach Forensics &amp; Offline Gnomledger Verification
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Inspect neutralized perimeter intrusions, verify RFC 8785 Merkle proofs offline, and audit AES-256-GCM encrypted vault envelopes.
          </p>
        </div>
        <div className="text-xs font-mono text-slate-400 tabular-nums">
          Authority Key: <span className="text-cyan-300">{authorityKeyId || '—'}</span> · PQC Root:{' '}
          <span className="text-slate-200">{pqcFingerprint ? `${pqcFingerprint.slice(0, 16)}…` : '—'}</span>
        </div>
      </div>

      {/* AES-256-GCM Encryption At Rest Proof Strip */}
      <section
        aria-label="AES-256-GCM Encrypted Vault Status"
        className="grid grid-cols-1 md:grid-cols-4 gap-4 border border-slate-800 bg-[#0A101A] rounded-md p-4"
      >
        <div>
          <div className="text-xs text-slate-400 flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
            Vault Encryption At Rest
          </div>
          <div className="mt-1 font-mono text-base font-semibold text-slate-100">
            {vault?.cipher ?? 'AES-256-GCM'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-0.5">
            KDF: {vault?.kdf ?? 'HKDF-SHA256'}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-400">Encrypted Disk Payload</div>
          <div className="mt-1 font-mono text-base font-semibold text-slate-100 tabular-nums">
            {vault ? `${(vault.encryptedBytes / 1024).toFixed(2)} KB` : '0.00 KB'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-0.5 tabular-nums">
            {vault?.recordCount ?? 0} sealed records on disk
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-400">Active 96-bit Nonce (IV)</div>
          <div className="mt-1 font-mono text-xs text-cyan-300 break-all tabular-nums">
            {vault?.ivHexPreview ?? '—'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-0.5">
            Rotated on every write
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-400">128-bit GCM Auth Tag</div>
          <div className="mt-1 font-mono text-xs text-emerald-300 break-all tabular-nums">
            {vault?.authTagHexPreview ?? '—'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-0.5">
            Tamper-evident ciphertext
          </div>
        </div>
      </section>

      {/* Neutralized Intrusions & Clamped Devices */}
      <section className="border border-slate-800 bg-[#0A101A] rounded-md overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400" aria-hidden="true" />
            Clamped &amp; Neutralized Perimeter Threats
          </h2>
          <span className="text-xs font-mono text-slate-400 tabular-nums">
            {contacts.length} intercepted · $0.00 total loss
          </span>
        </div>
        {contacts.length === 0 ? (
          <div className="px-4 py-6 text-sm text-slate-400">
            No boundary breaches recorded yet. Use <span className="text-slate-200 font-medium">Test Perimeter Breach</span> or{' '}
            <span className="text-slate-200 font-medium">Test $570 Cap Revert</span> on the Force Field screen to inspect a live clamp event.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono tabular-nums">
              <thead className="border-b border-slate-800 text-slate-400 bg-[#070B12]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Block</th>
                  <th className="px-4 py-2.5 font-medium">Device ID</th>
                  <th className="px-4 py-2.5 font-medium">Source IP</th>
                  <th className="px-4 py-2.5 font-medium">Attack Vector</th>
                  <th className="px-4 py-2.5 font-medium">Law 0 Action</th>
                  <th className="px-4 py-2.5 font-medium text-right">Consequence (ΔC)</th>
                  <th className="px-4 py-2.5 font-medium text-right">Audit</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {contacts.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-900/50">
                    <td className="px-4 py-2.5 text-cyan-300">#{c.blockNumber}</td>
                    <td className="px-4 py-2.5 text-slate-100 font-medium">{c.deviceId}</td>
                    <td className="px-4 py-2.5 text-slate-300">{c.sourceIp}</td>
                    <td className="px-4 py-2.5 text-rose-300">{c.vectorType}</td>
                    <td className="px-4 py-2.5 text-amber-300">{c.actionTaken}</td>
                    <td className="px-4 py-2.5 text-right text-emerald-300">$0.00</td>
                    <td className="px-4 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => setSelectedBlockNum(c.blockNumber)}
                        className="text-cyan-400 hover:text-cyan-300 underline underline-offset-2 cursor-pointer"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Split Panel: Gnomledger Block Stream + Deep Offline Verification Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-[360px_1fr] gap-6 items-start">
        <section className="border border-slate-800 bg-[#0A101A] rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Gnomledger Merkle Chain</h2>
            <span className="text-xs font-mono text-slate-400 tabular-nums">{blocks.length} blocks</span>
          </div>
          {loading ? (
            <div className="p-4 text-xs text-slate-400">Loading notarized ledger...</div>
          ) : (
            <div className="max-h-[480px] overflow-y-auto divide-y divide-slate-800/70">
              {blocks.map((block) => {
                const active = selectedBlock?.blockNumber === block.blockNumber;
                const isBreachBlock =
                  block.eventType === 'BOUNDARY_BREACH_REVERT' ||
                  block.eventType === 'SPEND_CAP_CLAMP';
                return (
                  <button
                    key={block.blockNumber}
                    type="button"
                    onClick={() => setSelectedBlockNum(block.blockNumber)}
                    className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                      active ? 'bg-slate-800/70' : 'hover:bg-slate-900/60'
                    }`}
                  >
                    <div className="flex items-center justify-between font-mono text-xs tabular-nums">
                      <span className={isBreachBlock ? 'text-rose-400 font-semibold' : 'text-cyan-300 font-semibold'}>
                        Block #{block.blockNumber}
                      </span>
                      <span className="text-slate-400">Epoch {block.epoch}</span>
                    </div>
                    <div className="text-xs text-slate-200 mt-1 line-clamp-2">{block.summary}</div>
                    <div className="text-[11px] font-mono text-slate-500 mt-1 tabular-nums">
                      {new Date(block.timestamp).toLocaleTimeString()} · 0x{block.payloadSha256.slice(0, 12)}…
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </section>

        <section className="border border-slate-800 bg-[#0A101A] rounded-md p-5 space-y-5">
          {selectedBlock ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                <div>
                  <div className="text-xs font-mono text-cyan-400">
                    GnomledgerBlock #{selectedBlock.blockNumber} · {selectedBlock.eventType}
                  </div>
                  <h2 className="text-base font-semibold text-slate-100 mt-1">
                    {selectedBlock.summary}
                  </h2>
                  <div className="text-xs font-mono text-slate-400 mt-1 tabular-nums">
                    {selectedBlock.timestamp} · Altitude {selectedBlock.altitudeM.toFixed(2)}m · Pressure{' '}
                    {selectedBlock.pressureHpa.toFixed(2)}hPa · ΔC ≡ ${selectedBlock.deltaConsequenceUsd.toFixed(2)}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void runOfflineVerify(selectedBlock.blockNumber)}
                    disabled={verifying}
                    className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/60 bg-cyan-950/60 px-3 py-2 text-xs font-medium text-cyan-200 hover:bg-cyan-900/60 transition-colors cursor-pointer"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    {verifying ? 'Verifying...' : 'Re-Verify Offline'}
                  </button>
                  <a
                    href={`/api/forensics/export-fre902/${selectedBlock.blockNumber}`}
                    download={`veklom-fre902-block-${selectedBlock.blockNumber}.json`}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    Export FRE 902 Bundle
                  </a>
                </div>
              </div>

              {/* Offline Verification Proof Matrix */}
              {verification && (
                <div
                  data-testid="offline-verification-result"
                  className={`rounded-md border p-4 ${
                    verification.overallValid
                      ? 'border-emerald-500/40 bg-emerald-950/20'
                      : 'border-rose-500/50 bg-rose-950/25'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-3">
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                      {verification.overallValid ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400" aria-hidden="true" />
                      ) : (
                        <XCircle className="w-4 h-4 text-rose-400" aria-hidden="true" />
                      )}
                      {verification.overallValid
                        ? 'AIR-GAPPED CRYPTOGRAPHIC VERIFICATION PASSED'
                        : 'VERIFICATION FAILED'}
                    </div>
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      Merkle Depth: {verification.merkleProofLength} steps
                    </span>
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs font-mono">
                    <div>
                      <div className="text-slate-400">RFC 8785 SHA-256</div>
                      <div className={verification.canonicalSha256Match ? 'text-emerald-300' : 'text-rose-400'}>
                        {verification.canonicalSha256Match ? 'MATCH' : 'MISMATCH'}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-400">Merkle Inclusion</div>
                      <div className={verification.merkleInclusionValid ? 'text-emerald-300' : 'text-rose-400'}>
                        {verification.merkleInclusionValid ? 'VALID' : 'INVALID'}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-400">Ed25519 Signature</div>
                      <div className={verification.ed25519Valid ? 'text-emerald-300' : 'text-rose-400'}>
                        {verification.ed25519Valid ? 'VERIFIED' : 'INVALID'}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-400">Post-Quantum Seal</div>
                      <div className={verification.pqcSealValid ? 'text-emerald-300' : 'text-rose-400'}>
                        {verification.pqcSealValid ? 'VERIFIED' : 'INVALID'}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* Cryptographic Digests & RFC 8785 Canonical JSON */}
              <div className="space-y-3 text-xs font-mono">
                <div>
                  <div className="text-slate-400 mb-1">Payload SHA-256 Digest</div>
                  <div className="p-2.5 rounded bg-[#05080D] border border-slate-800 text-cyan-200 break-all">
                    {selectedBlock.payloadSha256}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400 mb-1">Merkle State Root</div>
                  <div className="p-2.5 rounded bg-[#05080D] border border-slate-800 text-slate-200 break-all">
                    {selectedBlock.merkleRoot}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400 mb-1">
                    Ed25519 Signature (64-byte hex) + {selectedBlock.pqcAlgorithm}
                  </div>
                  <div className="p-2.5 rounded bg-[#05080D] border border-slate-800 text-slate-300 break-all">
                    {selectedBlock.ed25519SignatureHex}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400 mb-1">Post-Quantum Hybrid Seal (SHA3-512 Lattice Commitment)</div>
                  <div className="p-2.5 rounded bg-[#05080D] border border-slate-800 text-emerald-300/90 break-all">
                    {selectedBlock.pqcHybridSealHex}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400 mb-1">RFC 8785 Canonical JSON Payload</div>
                  <pre className="p-3 rounded bg-[#05080D] border border-slate-800 text-slate-300 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                    {selectedBlock.canonicalPayload}
                  </pre>
                </div>
              </div>
            </>
          ) : (
            <div className="text-sm text-slate-400">Select a Gnomledger block to inspect its cryptographic proof.</div>
          )}
        </section>
      </div>
    </div>
  );
}
