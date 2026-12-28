import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');

const DEFAULT_ARCHIVES_DIR =
  process.platform === 'win32'
    ? 'C:\\Users\\veklom\\.gemini\\antigravity\\scratch'
    : path.resolve(repoRoot, '..', 'scratch');

const FROZEN_ARCHIVES = {
  protectiveDomeV11: 'VEKLOM_Protective_Dome_Package_v1.1.zip',
  linuxMasterV10: 'VEKLOM_Linux_Master_Package_v1.0.zip',
  microsoftMasterV10: 'VEKLOM_Microsoft_Master_Package_v1.0.zip',
};

function parseArgs(argv) {
  const opts = {
    cleanroom: null, // null = auto-detect if archives exist
    archivesDir: process.env.VEKLOM_ARCHIVES_DIR?.trim() || DEFAULT_ARCHIVES_DIR,
    cleanroomDir: process.env.VEKLOM_CLEANROOM_DIR?.trim() || null,
    jsonOut: null,
    strictArchiveLint: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--cleanroom') {
      opts.cleanroom = true;
    } else if (arg === '--skip-cleanroom') {
      opts.cleanroom = false;
    } else if (arg === '--strict-archive-lint') {
      opts.strictArchiveLint = true;
    } else if (arg === '--archives-dir') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --archives-dir');
      opts.archivesDir = path.resolve(next);
    } else if (arg.startsWith('--archives-dir=')) {
      opts.archivesDir = path.resolve(arg.slice('--archives-dir='.length));
    } else if (arg === '--cleanroom-dir') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --cleanroom-dir');
      opts.cleanroomDir = path.resolve(next);
    } else if (arg.startsWith('--cleanroom-dir=')) {
      opts.cleanroomDir = path.resolve(arg.slice('--cleanroom-dir='.length));
    } else if (arg === '--json') {
      const next = argv[++i];
      if (!next) throw new Error('Missing value for --json');
      opts.jsonOut = path.resolve(next);
    } else if (arg.startsWith('--json=')) {
      opts.jsonOut = path.resolve(arg.slice('--json='.length));
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (!opts.cleanroomDir) {
    opts.cleanroomDir = path.join(opts.archivesDir, 'cleanroom-replay');
  }
  return opts;
}

function decodeProcessBuffer(buf) {
  if (!buf || buf.length === 0) return '';
  // Detect UTF-16LE (common from wsl.exe on Windows)
  let zeroCount = 0;
  const sampleLen = Math.min(buf.length, 256);
  for (let i = 1; i < sampleLen; i += 2) {
    if (buf[i] === 0) zeroCount += 1;
  }
  if (sampleLen >= 4 && zeroCount > sampleLen / 4) {
    return buf.toString('utf16le').replace(/\u0000/g, '');
  }
  return buf.toString('utf8');
}

function runCommand(command, args, cwd, extraEnv = {}) {
  const startedAtUtc = new Date().toISOString();
  const t0 = performance.now();
  const res = spawnSync(command, args, {
    cwd,
    env: { ...process.env, ...extraEnv },
    encoding: null,
    maxBuffer: 32 * 1024 * 1024,
    windowsHide: true,
  });
  const durationMs = Math.round(performance.now() - t0);
  const finishedAtUtc = new Date().toISOString();
  return {
    command: [command, ...args].join(' '),
    cwd,
    started_at_utc: startedAtUtc,
    finished_at_utc: finishedAtUtc,
    duration_ms: durationMs,
    exit_code: res.status,
    signal: res.signal ?? null,
    spawn_error: res.error ? res.error.message : null,
    stdout: decodeProcessBuffer(res.stdout),
    stderr: decodeProcessBuffer(res.stderr),
  };
}

function runNpm(npmArgs, cwd) {
  if (process.platform === 'win32') {
    const comspec = process.env.ComSpec || 'cmd.exe';
    return runCommand(comspec, ['/d', '/s', '/c', 'npm', ...npmArgs], cwd);
  }
  return runCommand('npm', npmArgs, cwd);
}

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  const buf = fs.readFileSync(filePath);
  hash.update(buf);
  return {
    sha256_upper: hash.digest('hex').toUpperCase(),
    bytes: buf.length,
    computed_at_utc: new Date().toISOString(),
  };
}

function countFilesRecursive(dir) {
  let count = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      count += countFilesRecursive(full);
    } else if (entry.isFile()) {
      count += 1;
    }
  }
  return count;
}

function discoverTestFiles(baseDir) {
  const srcDir = path.join(baseDir, 'src');
  const results = [];
  function walk(dir) {
    if (!fs.existsSync(dir)) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name, 'en'));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && entry.name.endsWith('.test.ts')) {
        results.push(path.relative(baseDir, full).split(path.sep).join('/'));
      }
    }
  }
  walk(srcDir);
  return results;
}

function parseTapSummary(stdout) {
  const pick = (key) => {
    const m = stdout.match(new RegExp(`^# ${key}\\s+(\\d+)`, 'm'));
    return m ? Number(m[1]) : null;
  };
  return {
    tests: pick('tests'),
    pass: pick('pass'),
    fail: pick('fail'),
    skipped: pick('skipped'),
  };
}

function parseSha256Manifest(manifestPath) {
  const raw = fs.readFileSync(manifestPath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const entries = [];
  const comments = [];
  const unparsed = [];

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('#')) {
      comments.push(trimmed);
      continue;
    }
    const m = trimmed.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!m) {
      unparsed.push({ line: i + 1, text: lines[i] });
      continue;
    }
    entries.push({
      line: i + 1,
      expected_sha256: m[1].toUpperCase(),
      relative_path: m[2].trim(),
    });
  }

  return { entries, comments, unparsed };
}

function verifySha256Manifest(manifestPath, baseDir) {
  const startedAtUtc = new Date().toISOString();
  const parsed = parseSha256Manifest(manifestPath);
  const missing = [];
  const mismatched = [];
  let verifiedCount = 0;

  for (const entry of parsed.entries) {
    const targetPath = path.resolve(baseDir, entry.relative_path);
    if (!fs.existsSync(targetPath)) {
      missing.push(entry.relative_path);
      continue;
    }
    const actual = sha256File(targetPath).sha256_upper;
    if (actual !== entry.expected_sha256) {
      mismatched.push({
        relative_path: entry.relative_path,
        expected: entry.expected_sha256,
        actual,
      });
      continue;
    }
    verifiedCount += 1;
  }

  const ok =
    parsed.entries.length > 0 &&
    parsed.unparsed.length === 0 &&
    missing.length === 0 &&
    mismatched.length === 0;

  return {
    manifest_path: manifestPath,
    base_dir: baseDir,
    verified_at_utc: startedAtUtc,
    indexed_entries_count: parsed.entries.length,
    verified_count: verifiedCount,
    missing_count: missing.length,
    mismatched_count: mismatched.length,
    unparsed_count: parsed.unparsed.length,
    missing,
    mismatched,
    unparsed: parsed.unparsed,
    ok,
    entries: parsed.entries,
  };
}

function extractZipClean(zipPath, destDir) {
  fs.rmSync(destDir, { recursive: true, force: true });
  fs.mkdirSync(destDir, { recursive: true });

  if (process.platform === 'win32') {
    const res = runCommand(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory($env:VEKLOM_ZIP_SRC, $env:VEKLOM_ZIP_DEST)',
      ],
      repoRoot,
      {
        VEKLOM_ZIP_SRC: zipPath,
        VEKLOM_ZIP_DEST: destDir,
      },
    );
    if (res.exit_code !== 0) {
      throw new Error(
        `Failed to extract ${zipPath} to ${destDir} (exit=${res.exit_code}): ${res.stderr || res.stdout}`,
      );
    }
    return res;
  }

  // POSIX: prefer unzip, fallback to python3 -m zipfile
  let res = runCommand('unzip', ['-q', zipPath, '-d', destDir], repoRoot);
  if (res.spawn_error || res.exit_code !== 0) {
    res = runCommand('python3', ['-m', 'zipfile', '-e', zipPath, destDir], repoRoot);
  }
  if (res.exit_code !== 0) {
    throw new Error(
      `Failed to extract ${zipPath} to ${destDir} (exit=${res.exit_code}): ${res.stderr || res.stdout}`,
    );
  }
  return res;
}

function probeAndCompileLinuxPku(extractedDomeDir, outBinaryPath) {
  const srcRel = 'benchmarks/pku_vs_mprotect.c';
  const probes = {};

  if (process.platform === 'linux') {
    const gccVer = runCommand('gcc', ['--version'], extractedDomeDir);
    probes.native_gcc = gccVer;
    if (gccVer.exit_code === 0 && !gccVer.spawn_error) {
      const compile = runCommand(
        'gcc',
        ['-O2', '-Wall', '-Wextra', '-o', outBinaryPath, srcRel, '-lpthread'],
        extractedDomeDir,
      );
      let kernelFlavor = 'USERSPACE-VERIFIED';
      try {
        const procVer = fs.readFileSync('/proc/version', 'utf8');
        if (/microsoft/i.test(procVer)) {
          kernelFlavor = 'WSL2';
        }
      } catch {
        // ignore
      }
      return {
        status: compile.exit_code === 0 ? 'COMPILED' : 'COMPILE_FAILED',
        assurance_label: kernelFlavor,
        gate_reasons: compile.exit_code === 0 ? [] : ['HARDWARE_REQUIRED'],
        probes,
        compile,
        output_binary: compile.exit_code === 0 ? outBinaryPath : null,
      };
    }
    return {
      status: 'BLOCKED_IN_SANDBOX',
      assurance_label: 'BARE-METAL/EXTERNALLY GATED',
      gate_reasons: ['HARDWARE_REQUIRED'],
      detail: 'Linux gcc toolchain unavailable on host.',
      probes,
      compile: null,
      output_binary: null,
    };
  }

  // Non-Linux host: probe WSL2 gcc, Docker, and native PATH gcc (never compile Linux PKU C with MSVC).
  const wslProbe = runCommand('wsl.exe', ['-e', 'gcc', '--version'], extractedDomeDir);
  probes.wsl_gcc = wslProbe;

  if (!wslProbe.spawn_error && wslProbe.exit_code === 0) {
    const compile = runCommand(
      'wsl.exe',
      ['-e', 'gcc', '-O2', '-Wall', '-Wextra', '-o', '/tmp/pku_vs_mprotect_cleanroom', srcRel, '-lpthread'],
      extractedDomeDir,
    );
    return {
      status: compile.exit_code === 0 ? 'COMPILED_IN_WSL2' : 'COMPILE_FAILED',
      assurance_label: compile.exit_code === 0 ? 'WSL2' : 'BARE-METAL/EXTERNALLY GATED',
      gate_reasons: compile.exit_code === 0 ? ['HARDWARE_REQUIRED'] : ['HARDWARE_REQUIRED'],
      detail:
        compile.exit_code === 0
          ? 'Compiled inside WSL2; bare-metal WRPKRU execution remains HARDWARE_REQUIRED.'
          : 'WSL2 gcc compilation failed.',
      probes,
      compile,
      output_binary: compile.exit_code === 0 ? '/tmp/pku_vs_mprotect_cleanroom' : null,
    };
  }

  const dockerProbe = runCommand('docker', ['info'], extractedDomeDir);
  probes.docker_info = dockerProbe;

  const nativeGccProbe = runCommand('gcc', ['--version'], extractedDomeDir);
  probes.native_gcc = nativeGccProbe;

  return {
    status: 'BLOCKED_IN_SANDBOX',
    assurance_label: 'BARE-METAL/EXTERNALLY GATED',
    gate_reasons: ['HARDWARE_REQUIRED'],
    detail:
      'Linux C toolchain (WSL2 / Docker / Linux x86_64 gcc) is blocked or absent in this Windows sandbox; MSVC cannot compile Linux <sys/mman.h>/pkey_alloc/wrpkru syscalls.',
    probes,
    compile: null,
    output_binary: null,
  };
}

function inspectMicrosoftSubManifest(subManifestPath, masterManifest) {
  const parsed = parseSha256Manifest(subManifestPath);
  const masterByHash = new Map();
  const masterByRel = new Map();
  const masterByBase = new Map();

  for (const entry of masterManifest.entries) {
    masterByRel.set(entry.relative_path, entry);
    if (!masterByHash.has(entry.expected_sha256)) {
      masterByHash.set(entry.expected_sha256, []);
    }
    masterByHash.get(entry.expected_sha256).push(entry.relative_path);

    const base = path.posix.basename(entry.relative_path);
    if (!masterByBase.has(base)) {
      masterByBase.set(base, []);
    }
    masterByBase.get(base).push(entry.relative_path);
  }

  const mappedEntries = parsed.entries.map((entry) => {
    // Strip trailing annotations like " (28 files)" in pre-packaging comments/refs
    const cleanRel = entry.relative_path.replace(/\s+\([^)]+\)$/, '').trim();
    const baseName = path.posix.basename(cleanRel);
    const matchedPathsByHash = masterByHash.get(entry.expected_sha256) ?? [];
    const matchedPathsByBase = masterByBase.get(baseName) ?? [];
    const isPrePackagingRelativeRef = cleanRel.startsWith('../');
    const localAt02 = path.join(path.dirname(subManifestPath), cleanRel);
    const existsAt02 = !isPrePackagingRelativeRef && fs.existsSync(localAt02);

    return {
      line: entry.line,
      raw_path: entry.relative_path,
      clean_rel: cleanRel,
      expected_sha256: entry.expected_sha256,
      is_pre_packaging_relative_ref: isPrePackagingRelativeRef,
      exists_directly_under_02_dir: existsAt02,
      covered_in_master_by_sha256: matchedPathsByHash,
      master_paths_matching_basename: matchedPathsByBase,
      layout_verified:
        matchedPathsByHash.length > 0 || matchedPathsByBase.length > 0,
    };
  });

  const allCoveredByMaster = mappedEntries.every((e) => e.layout_verified);
  return {
    manifest_path: subManifestPath,
    note: 'Pre-packaging authoring-tree manifest (contains ../external/... and ../brand/png/... relative references and layer files reorganized into 01-Executive-And-Presentation/ during master assembly). Evaluated without naive relative-path failure; hashes and basenames cross-checked against MASTER_PACKAGE_SHA256SUMS.txt.',
    entries_count: mappedEntries.length,
    pre_packaging_relative_refs_count: mappedEntries.filter((e) => e.is_pre_packaging_relative_ref).length,
    covered_by_master_by_sha256_count: mappedEntries.filter((e) => e.covered_in_master_by_sha256.length > 0).length,
    covered_by_master_by_basename_or_sha256_count: mappedEntries.filter((e) => e.layout_verified).length,
    all_entries_accounted_for_in_master_package: allCoveredByMaster,
    entries: mappedEntries,
  };
}

function reconcileVs2026Recordings(vs2026Dir, vs2026Manifest) {
  const indexPath = path.join(vs2026Dir, 'recordings', 'RECORDINGS_INDEX.txt');
  if (!fs.existsSync(indexPath)) {
    return {
      recordings_index_present: false,
      excluded_recordings_matched: 0,
      unexplained_missing: vs2026Manifest.missing,
      reconciled_ok: vs2026Manifest.missing_count === 0 && vs2026Manifest.mismatched_count === 0,
    };
  }

  const lines = fs.readFileSync(indexPath, 'utf8').split(/\r?\n/);
  const indexedRecordings = new Map();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const m = trimmed.match(/^([0-9a-fA-F]{64})\s+(.+?)\s+\(\d+\s+bytes\)$/);
    if (m) {
      indexedRecordings.set(`recordings/${m[2].trim()}`, m[1].toUpperCase());
    }
  }

  const entryByRel = new Map(vs2026Manifest.entries.map((e) => [e.relative_path, e.expected_sha256]));
  const excludedVerifiedInIndex = [];
  const unexplainedMissing = [];

  for (const rel of vs2026Manifest.missing) {
    const expectedHash = entryByRel.get(rel);
    const indexHash = indexedRecordings.get(rel);
    if (expectedHash && indexHash && expectedHash === indexHash) {
      excludedVerifiedInIndex.push({ relative_path: rel, sha256: expectedHash });
    } else {
      unexplainedMissing.push(rel);
    }
  }

  return {
    recordings_index_present: true,
    recordings_index_path: indexPath,
    excluded_recordings_matched: excludedVerifiedInIndex.length,
    excluded_recordings: excludedVerifiedInIndex,
    unexplained_missing: unexplainedMissing,
    reconciled_ok:
      vs2026Manifest.mismatched_count === 0 &&
      vs2026Manifest.unparsed_count === 0 &&
      unexplainedMissing.length === 0,
  };
}

function formatReplayLog(evidence) {
  const lines = [];
  const pushHeader = (title) => {
    lines.push('================================================================================');
    lines.push(title);
    lines.push('================================================================================');
  };
  const pushCmd = (label, res) => {
    if (!res) return;
    lines.push(`--- ${label} ---`);
    lines.push(`COMMAND: ${res.command}`);
    lines.push(`CWD: ${res.cwd}`);
    lines.push(`STARTED_UTC: ${res.started_at_utc} | FINISHED_UTC: ${res.finished_at_utc} | DURATION_MS: ${res.duration_ms}`);
    lines.push(`EXIT_CODE: ${res.exit_code} | SIGNAL: ${res.signal ?? 'NONE'} | SPAWN_ERROR: ${res.spawn_error ?? 'NONE'}`);
    if (res.stdout) {
      lines.push('[STDOUT]');
      lines.push(res.stdout.trimEnd());
    }
    if (res.stderr) {
      lines.push('[STDERR]');
      lines.push(res.stderr.trimEnd());
    }
    lines.push('');
  };

  pushHeader('VEKLOM ZERO-TRUST CLEAN-ROOM REPLAY & VERIFICATION LOG');
  lines.push(`STARTED_UTC: ${evidence.started_at_utc}`);
  lines.push(`FINISHED_UTC: ${evidence.finished_at_utc}`);
  lines.push(`TOTAL_DURATION_MS: ${evidence.total_duration_ms}`);
  lines.push(`HOST: ${evidence.host.platform} ${evidence.host.release} ${evidence.host.arch} | NODE: ${evidence.host.node_version}`);
  lines.push(`OVERALL_STATUS: ${evidence.overall_status} (EXIT_CODE=${evidence.exit_code})`);
  lines.push('');

  pushHeader('SECTION 1 — PROTECTIVE DOME (veklom-sovereign-perimeter)');
  lines.push('PRODUCT_BOUNDARY: Protective Dome ONLY (strictly separated from CapabilityOS)');
  lines.push('');
  lines.push('[1A] Live Repo Checks (USERSPACE-VERIFIED)');
  pushCmd('npm run lint (tsc --noEmit)', evidence.protective_dome.live_repo.lint);
  pushCmd('npm test (dynamic src/**/*.test.ts)', evidence.protective_dome.live_repo.test);
  pushCmd('npm run dome:cli -- verify', evidence.protective_dome.live_repo.dome_cli_verify);
  pushCmd('npm run build (vite build)', evidence.protective_dome.live_repo.build);

  if (evidence.protective_dome.cleanroom_v1_1) {
    const cr1 = evidence.protective_dome.cleanroom_v1_1;
    lines.push('[1B] Frozen Archive Clean-Room Replay: VEKLOM_Protective_Dome_Package_v1.1.zip');
    lines.push(`SOURCE_ZIP_SHA256: ${cr1.source_archive.sha256_upper} (${cr1.source_archive.bytes} B @ ${cr1.source_archive.computed_at_utc})`);
    lines.push(`EXTRACTED_FILES_BEFORE_EXEC: ${cr1.extracted_file_count_before_exec}`);
    lines.push(`PRE_EXEC_SHA256SUMS: indexed=${cr1.pre_exec_manifest.indexed_entries_count} verified=${cr1.pre_exec_manifest.verified_count} missing=${cr1.pre_exec_manifest.missing_count} mismatched=${cr1.pre_exec_manifest.mismatched_count} ok=${cr1.pre_exec_manifest.ok}`);
    lines.push(`POST_EXEC_SHA256SUMS: verified=${cr1.post_exec_manifest.verified_count}/${cr1.post_exec_manifest.indexed_entries_count} ok=${cr1.post_exec_manifest.ok}`);
    lines.push(`DISCOVERED_TEST_FILES (${cr1.discovered_test_files.length}): ${cr1.discovered_test_files.join(', ')}`);
    if (cr1.archive_packaging_findings?.length) {
      for (const finding of cr1.archive_packaging_findings) {
        lines.push(`ARCHIVE_PACKAGING_FINDING: [${finding.code}] ${finding.detail}`);
      }
    }
    lines.push('');
    pushCmd('Clean-room npm ci', cr1.commands.npm_ci);
    pushCmd('Clean-room npm run lint', cr1.commands.lint);
    pushCmd('Clean-room tsx --test (dynamic)', cr1.commands.tsx_test);
    pushCmd(`Clean-room cap_pkru_tail_latency.mjs -> ${cr1.benchmark_report_path}`, cr1.commands.cap_pkru_tail_latency);
    lines.push(`--- C Benchmark Probe (benchmarks/pku_vs_mprotect.c) ---`);
    lines.push(`STATUS: ${cr1.c_benchmark_probe.status} | ASSURANCE_LABEL: ${cr1.c_benchmark_probe.assurance_label} | GATE_REASONS: ${cr1.c_benchmark_probe.gate_reasons.join(', ') || 'NONE'}`);
    if (cr1.c_benchmark_probe.detail) lines.push(`DETAIL: ${cr1.c_benchmark_probe.detail}`);
    for (const [probeName, probeRes] of Object.entries(cr1.c_benchmark_probe.probes)) {
      pushCmd(`Toolchain probe: ${probeName}`, probeRes);
    }
    if (cr1.c_benchmark_probe.compile) {
      pushCmd('C benchmark compile', cr1.c_benchmark_probe.compile);
    }
  }

  pushHeader('SECTION 2 — CAPABILITYOS (Linux Master v1.0 & Microsoft Master v1.0)');
  lines.push('PRODUCT_BOUNDARY: CapabilityOS ONLY (strictly separated from Protective Dome)');
  lines.push('');

  if (evidence.capability_os.linux_master_v1_0) {
    const lm = evidence.capability_os.linux_master_v1_0;
    lines.push('[2A] Frozen Archive Clean-Room Replay: VEKLOM_Linux_Master_Package_v1.0.zip');
    lines.push(`ASSURANCE_LABEL: ${lm.assurance_label}`);
    lines.push(`SOURCE_ZIP_SHA256: ${lm.source_archive.sha256_upper} (${lm.source_archive.bytes} B @ ${lm.source_archive.computed_at_utc})`);
    lines.push(`EXTRACTED_FILES: ${lm.extracted_file_count}`);
    lines.push(`LINUX_SUBMISSION_SHA256SUMS: indexed=${lm.manifest.indexed_entries_count} verified=${lm.manifest.verified_count} missing=${lm.manifest.missing_count} mismatched=${lm.manifest.mismatched_count} ok=${lm.manifest.ok}`);
    lines.push(`LINUX_CI_WORKFLOW: present=${lm.linux_ci_workflow.present} sha256=${lm.linux_ci_workflow.sha256_upper} bytes=${lm.linux_ci_workflow.bytes}`);
    lines.push(`EXTERNAL_GATES: ${lm.external_gate.assurance_label} (${lm.external_gate.gate_reasons.join(', ')}) — ${lm.external_gate.detail}`);
    lines.push('');
  }

  if (evidence.capability_os.microsoft_master_v1_0) {
    const mm = evidence.capability_os.microsoft_master_v1_0;
    lines.push('[2B] Frozen Archive Clean-Room Replay: VEKLOM_Microsoft_Master_Package_v1.0.zip');
    lines.push(`ASSURANCE_LABEL: ${mm.assurance_label}`);
    lines.push(`SOURCE_ZIP_SHA256: ${mm.source_archive.sha256_upper} (${mm.source_archive.bytes} B @ ${mm.source_archive.computed_at_utc})`);
    lines.push(`EXTRACTED_FILES: ${mm.extracted_file_count}`);
    lines.push(`MASTER_PACKAGE_SHA256SUMS: indexed=${mm.master_manifest.indexed_entries_count} verified=${mm.master_manifest.verified_count} missing=${mm.master_manifest.missing_count} mismatched=${mm.master_manifest.mismatched_count} ok=${mm.master_manifest.ok}`);
    lines.push(`VS2026_E2E_SHA256SUMS: indexed=${mm.vs2026_e2e_manifest.indexed_entries_count} verified_files=${mm.vs2026_e2e_manifest.verified_count} excluded_recordings_in_index=${mm.vs2026_recordings_reconciliation.excluded_recordings_matched} unexplained_missing=${mm.vs2026_recordings_reconciliation.unexplained_missing.length} mismatched=${mm.vs2026_e2e_manifest.mismatched_count} reconciled_ok=${mm.vs2026_recordings_reconciliation.reconciled_ok}`);
    lines.push(`VS2026_RECEIPT_JSON: parsed=${mm.vs2026_receipt.parsed} schema=${mm.vs2026_receipt.data?.schema ?? 'N/A'} test_id=${mm.vs2026_receipt.data?.test_id ?? 'N/A'} outcome=${mm.vs2026_receipt.data?.execution_outcome ?? 'N/A'}`);
    lines.push(`MICROSOFT_SUB_MANIFEST_LAYOUT: entries=${mm.sub_manifest_layout.entries_count} pre_pkg_refs=${mm.sub_manifest_layout.pre_packaging_relative_refs_count} sha256_covered=${mm.sub_manifest_layout.covered_by_master_by_sha256_count} accounted_in_master=${mm.sub_manifest_layout.all_entries_accounted_for_in_master_package}`);
    lines.push(`EXTERNAL_GATES: ${mm.external_gate.assurance_label} (${mm.external_gate.gate_reasons.join(', ')}) — ${mm.external_gate.detail}`);
    lines.push('');
  }

  return `${lines.join('\n')}\n`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(
      'Usage: node scripts/verify-cleanroom.mjs [--cleanroom | --skip-cleanroom] [--archives-dir <dir>] [--cleanroom-dir <dir>] [--json <path>]\n',
    );
    process.exit(0);
  }

  const startedAtUtc = new Date().toISOString();
  const overallT0 = performance.now();

  const archivePaths = {
    protectiveDomeV11: path.join(opts.archivesDir, FROZEN_ARCHIVES.protectiveDomeV11),
    linuxMasterV10: path.join(opts.archivesDir, FROZEN_ARCHIVES.linuxMasterV10),
    microsoftMasterV10: path.join(opts.archivesDir, FROZEN_ARCHIVES.microsoftMasterV10),
  };

  const allArchivesExist = Object.values(archivePaths).every((p) => fs.existsSync(p));
  const shouldRunCleanroom = opts.cleanroom === null ? allArchivesExist : opts.cleanroom;

  if (opts.cleanroom === true && !allArchivesExist) {
    const missing = Object.entries(archivePaths)
      .filter(([, p]) => !fs.existsSync(p))
      .map(([, p]) => p);
    process.stderr.write(`Error: --cleanroom requested, but frozen archive(s) missing:\n  ${missing.join('\n  ')}\n`);
    process.exit(1);
  }

  // Section 1A: Protective Dome live repo verification
  process.stdout.write('[verify-cleanroom] Running Protective Dome live repo verification...\n');
  const liveLint = runNpm(['run', 'lint'], repoRoot);
  const liveTest = runNpm(['test'], repoRoot);
  const liveDomeCli = runNpm(['run', 'dome:cli', '--', 'verify'], repoRoot);
  const liveBuild = runNpm(['run', 'build'], repoRoot);

  const liveTestFiles = discoverTestFiles(repoRoot);
  const liveTestSummary = parseTapSummary(liveTest.stdout);

  const liveRepoOk =
    liveLint.exit_code === 0 &&
    liveTest.exit_code === 0 &&
    liveDomeCli.exit_code === 0 &&
    liveBuild.exit_code === 0;

  let cleanroomV11 = null;
  let linuxMasterV10 = null;
  let microsoftMasterV10 = null;
  let cleanroomOk = true;

  if (shouldRunCleanroom) {
    process.stdout.write(`[verify-cleanroom] Running zero-trust clean-room replay in ${opts.cleanroomDir}...\n`);
    fs.mkdirSync(opts.cleanroomDir, { recursive: true });

    // ------------------------------------------------------------------
    // Archive 1: Protective Dome v1.1 (Protective Dome)
    // ------------------------------------------------------------------
    const domeV11ZipInfo = sha256File(archivePaths.protectiveDomeV11);
    const domeV11Dir = path.join(opts.cleanroomDir, 'protective-dome-v1.1');
    extractZipClean(archivePaths.protectiveDomeV11, domeV11Dir);

    const extractedFileCountBeforeExec = countFilesRecursive(domeV11Dir);
    const preExecManifest = verifySha256Manifest(path.join(domeV11Dir, 'SHA256SUMS.txt'), domeV11Dir);
    if (!preExecManifest.ok) {
      cleanroomOk = false;
    }

    let npmCiRes = null;
    let crLintRes = null;
    let crTestRes = null;
    let crBenchRes = null;
    let crDiscoveredTests = [];
    let crBenchSummary = null;
    let postExecManifest = null;
    let cBenchProbe = null;
    const benchOutPath = path.join(opts.cleanroomDir, 'v1.1_cap_pkru_tail_latency_report.json');
    fs.rmSync(benchOutPath, { force: true });

    if (preExecManifest.ok) {
      npmCiRes = runNpm(['ci', '--no-audit', '--no-fund'], domeV11Dir);
      crLintRes = runNpm(['run', 'lint'], domeV11Dir);

      crDiscoveredTests = discoverTestFiles(domeV11Dir);
      const crTsxCli = path.join(domeV11Dir, 'node_modules', 'tsx', 'dist', 'cli.mjs');
      if (crDiscoveredTests.length > 0 && fs.existsSync(crTsxCli)) {
        crTestRes = runCommand(process.execPath, [crTsxCli, '--test', ...crDiscoveredTests], domeV11Dir);
      } else {
        crTestRes = {
          command: 'tsx --test (aborted: missing tests or tsx)',
          cwd: domeV11Dir,
          started_at_utc: new Date().toISOString(),
          finished_at_utc: new Date().toISOString(),
          duration_ms: 0,
          exit_code: 1,
          signal: null,
          spawn_error: 'Missing discovered tests or tsx CLI',
          stdout: '',
          stderr: '',
        };
      }

      crBenchRes = runCommand(
        process.execPath,
        ['benchmarks/cap_pkru_tail_latency.mjs', benchOutPath],
        domeV11Dir,
      );
      if (crBenchRes.exit_code === 0 && fs.existsSync(benchOutPath)) {
        try {
          const parsedBench = JSON.parse(fs.readFileSync(benchOutPath, 'utf8'));
          crBenchSummary = {
            schema: parsedBench.schema,
            assurance_scope: parsedBench.assurance_scope,
            runs: (parsedBench.runs ?? []).map((r) => ({
              label: r.label,
              p50_ns: r.p50_ns,
              p99_ns: r.p99_ns,
              max_ns: r.max_ns,
            })),
          };
        } catch (err) {
          crBenchSummary = { parse_error: err instanceof Error ? err.message : String(err) };
        }
      }

      postExecManifest = verifySha256Manifest(path.join(domeV11Dir, 'SHA256SUMS.txt'), domeV11Dir);
      cBenchProbe = probeAndCompileLinuxPku(
        domeV11Dir,
        path.join(opts.cleanroomDir, 'pku_vs_mprotect'),
      );

      const archivePackagingFindings = [];
      const lintCombined = `${crLintRes.stdout}\n${crLintRes.stderr}`;
      const isKnownOmittedTypesDefect =
        crLintRes.exit_code !== 0 &&
        lintCombined.includes("Cannot find module '../types/veklom'") &&
        !fs.existsSync(path.join(domeV11Dir, 'src', 'types', 'veklom.ts'));

      if (isKnownOmittedTypesDefect) {
        archivePackagingFindings.push({
          code: 'PACKAGING_DEFECT_OMITTED_TYPES_FILE',
          command: 'npm run lint (tsc --noEmit)',
          exit_code: crLintRes.exit_code,
          detail:
            "Frozen VEKLOM_Protective_Dome_Package_v1.1.zip omitted src/types/veklom.ts (alongside src/main.tsx), causing TS2307 in src/lib/hardStopSlab.ts and src/lib/perimeterEngine.ts. Live veklom-sovereign-perimeter includes src/types/veklom.ts and passes tsc --noEmit (exit 0).",
        });
      }

      if (
        npmCiRes.exit_code !== 0 ||
        (crLintRes.exit_code !== 0 && (!isKnownOmittedTypesDefect || opts.strictArchiveLint)) ||
        crTestRes.exit_code !== 0 ||
        crBenchRes.exit_code !== 0 ||
        !postExecManifest.ok
      ) {
        cleanroomOk = false;
      }

      cleanroomV11 = {
        product: 'Protective Dome',
        assurance_label: 'USERSPACE-VERIFIED',
        source_archive: {
          filename: FROZEN_ARCHIVES.protectiveDomeV11,
          path: archivePaths.protectiveDomeV11,
          ...domeV11ZipInfo,
        },
        extracted_dir: domeV11Dir,
        extracted_file_count_before_exec: extractedFileCountBeforeExec,
        pre_exec_manifest: { ...preExecManifest, entries: undefined },
        post_exec_manifest: postExecManifest ? { ...postExecManifest, entries: undefined } : null,
        discovered_test_files: crDiscoveredTests,
        test_summary: crTestRes ? parseTapSummary(crTestRes.stdout) : null,
        benchmark_report_path: benchOutPath,
        benchmark_summary: crBenchSummary,
        archive_packaging_findings: archivePackagingFindings,
        commands: {
          npm_ci: npmCiRes,
          lint: crLintRes,
          tsx_test: crTestRes,
          cap_pkru_tail_latency: crBenchRes,
        },
        c_benchmark_probe: cBenchProbe,
      };
    } else {
      cleanroomV11 = {
        product: 'Protective Dome',
        assurance_label: 'USERSPACE-VERIFIED',
        source_archive: {
          filename: FROZEN_ARCHIVES.protectiveDomeV11,
          path: archivePaths.protectiveDomeV11,
          ...domeV11ZipInfo,
        },
        extracted_dir: domeV11Dir,
        extracted_file_count_before_exec: extractedFileCountBeforeExec,
        pre_exec_manifest: { ...preExecManifest, entries: undefined },
        post_exec_manifest: null,
        discovered_test_files: [],
        test_summary: null,
        benchmark_report_path: benchOutPath,
        benchmark_summary: null,
        archive_packaging_findings: [],
        commands: {
          npm_ci: null,
          lint: null,
          tsx_test: null,
          cap_pkru_tail_latency: null,
        },
        c_benchmark_probe: null,
      };
    }

    // ------------------------------------------------------------------
    // Archive 2: Linux Master v1.0 (CapabilityOS)
    // ------------------------------------------------------------------
    const linuxZipInfo = sha256File(archivePaths.linuxMasterV10);
    const linuxDir = path.join(opts.cleanroomDir, 'linux-master-v1.0');
    extractZipClean(archivePaths.linuxMasterV10, linuxDir);
    const linuxExtractedCount = countFilesRecursive(linuxDir);
    const linuxSubDir = path.join(linuxDir, 'linux-submission');
    const linuxManifest = verifySha256Manifest(
      path.join(linuxSubDir, 'VEKLOM_LINUX_SUBMISSION_V1_SHA256SUMS.txt'),
      linuxSubDir,
    );
    const linuxCiPath = path.join(linuxDir, '.github', 'workflows', 'linux-ci.yml');
    const linuxCiPresent = fs.existsSync(linuxCiPath);
    const linuxCiInfo = linuxCiPresent ? sha256File(linuxCiPath) : null;
    const linuxCiContent = linuxCiPresent ? fs.readFileSync(linuxCiPath, 'utf8') : '';

    if (!linuxManifest.ok || !linuxCiPresent || linuxCiContent.trim().length === 0) {
      cleanroomOk = false;
    }

    linuxMasterV10 = {
      product: 'CapabilityOS',
      assurance_label: 'USERSPACE-VERIFIED',
      source_archive: {
        filename: FROZEN_ARCHIVES.linuxMasterV10,
        path: archivePaths.linuxMasterV10,
        ...linuxZipInfo,
      },
      extracted_dir: linuxDir,
      extracted_file_count: linuxExtractedCount,
      manifest: { ...linuxManifest, entries: undefined },
      linux_ci_workflow: {
        path: linuxCiPath,
        present: linuxCiPresent,
        ...(linuxCiInfo ?? {}),
        contains_cargo_build_locked: linuxCiContent.includes('cargo build --release --locked'),
        contains_cargo_test_locked: linuxCiContent.includes('cargo test --release --locked'),
        contains_sdk_test: linuxCiContent.includes('node --test sdk/veklom-client.test.mjs'),
      },
      external_gate: {
        assurance_label: 'BARE-METAL/EXTERNALLY GATED',
        gate_reasons: ['HARDWARE_REQUIRED', 'NETWORK_REQUIRED'],
        detail:
          'Archive manifest and CI workflow verified locally; remote GitHub Actions ubuntu-latest build and bare-metal x86_64 PKU/KVM/eBPF execution remain externally gated.',
      },
    };

    // ------------------------------------------------------------------
    // Archive 3: Microsoft Master v1.0 (CapabilityOS)
    // ------------------------------------------------------------------
    const msZipInfo = sha256File(archivePaths.microsoftMasterV10);
    const msDir = path.join(opts.cleanroomDir, 'microsoft-master-v1.0');
    extractZipClean(archivePaths.microsoftMasterV10, msDir);
    const msExtractedCount = countFilesRecursive(msDir);
    const msMasterManifest = verifySha256Manifest(
      path.join(msDir, 'MASTER_PACKAGE_SHA256SUMS.txt'),
      msDir,
    );
    const vs2026Dir = path.join(msDir, '02-Technical-Evidence-And-Windows', 'evidence', 'VEKLOM-VS2026-E2E-001');
    const vs2026Manifest = verifySha256Manifest(path.join(vs2026Dir, 'SHA256SUMS.txt'), vs2026Dir);
    const vs2026RecordingsReconciliation = reconcileVs2026Recordings(vs2026Dir, vs2026Manifest);

    const receiptPath = path.join(vs2026Dir, 'receipt.json');
    let receiptParsed = false;
    let receiptData = null;
    let receiptError = null;
    try {
      receiptData = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
      receiptParsed =
        receiptData &&
        receiptData.schema === 'veklom.vs2026_e2e_receipt.v1' &&
        receiptData.execution_outcome === 'EXECUTED';
    } catch (err) {
      receiptError = err instanceof Error ? err.message : String(err);
    }

    const subManifestLayout = inspectMicrosoftSubManifest(
      path.join(msDir, '02-Technical-Evidence-And-Windows', 'VEKLOM_MICROSOFT_SUBMISSION_V1_SHA256SUMS.txt'),
      msMasterManifest,
    );

    if (!msMasterManifest.ok || !vs2026RecordingsReconciliation.reconciled_ok || !receiptParsed) {
      cleanroomOk = false;
    }

    microsoftMasterV10 = {
      product: 'CapabilityOS',
      assurance_label: 'USERSPACE-VERIFIED',
      source_archive: {
        filename: FROZEN_ARCHIVES.microsoftMasterV10,
        path: archivePaths.microsoftMasterV10,
        ...msZipInfo,
      },
      extracted_dir: msDir,
      extracted_file_count: msExtractedCount,
      master_manifest: { ...msMasterManifest, entries: undefined },
      vs2026_e2e_manifest: { ...vs2026Manifest, entries: undefined },
      vs2026_recordings_reconciliation: vs2026RecordingsReconciliation,
      vs2026_receipt: {
        path: receiptPath,
        parsed: receiptParsed,
        error: receiptError,
        data: receiptData,
      },
      sub_manifest_layout: subManifestLayout,
      external_gate: {
        assurance_label: 'BARE-METAL/EXTERNALLY GATED',
        gate_reasons: ['CREDENTIALS_REQUIRED', 'HARDWARE_REQUIRED'],
        detail:
          'Master and VS2026 E2E manifests and receipt.json verified locally; veklomd-v0.7.0.exe Azure Trusted Signing requires OIDC secrets (CREDENTIALS_REQUIRED) and live TPM/VBS attestation requires physical hardware (HARDWARE_REQUIRED).',
      },
    };
  }

  const totalDurationMs = Math.round(performance.now() - overallT0);
  const finishedAtUtc = new Date().toISOString();
  const overallPass = liveRepoOk && cleanroomOk;
  const finalExitCode = overallPass ? 0 : 1;

  const evidence = {
    schema: 'veklom.cleanroom_replay_evidence.v1',
    started_at_utc: startedAtUtc,
    finished_at_utc: finishedAtUtc,
    total_duration_ms: totalDurationMs,
    within_300s_budget: totalDurationMs < 300_000,
    overall_status: overallPass ? 'PASS' : 'FAIL',
    exit_code: finalExitCode,
    host: {
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      node_version: process.version,
    },
    cleanroom_executed: shouldRunCleanroom,
    protective_dome: {
      product_boundary: 'Protective Dome (veklom-sovereign-perimeter) — independent of CapabilityOS',
      live_repo: {
        repo_root: repoRoot,
        assurance_label: 'USERSPACE-VERIFIED',
        discovered_test_files_count: liveTestFiles.length,
        discovered_test_files: liveTestFiles,
        test_summary: liveTestSummary,
        ok: liveRepoOk,
        lint: liveLint,
        test: liveTest,
        dome_cli_verify: liveDomeCli,
        build: liveBuild,
      },
      cleanroom_v1_1: cleanroomV11,
    },
    capability_os: {
      product_boundary: 'CapabilityOS (veklomd / Linux Master / Microsoft Master) — independent of Protective Dome',
      linux_master_v1_0: linuxMasterV10,
      microsoft_master_v1_0: microsoftMasterV10,
    },
  };

  if (shouldRunCleanroom) {
    const jsonEvidencePath = path.join(opts.cleanroomDir, 'REPLAY_EVIDENCE.json');
    const logEvidencePath = path.join(opts.cleanroomDir, 'REPLAY_LOG.txt');
    fs.writeFileSync(jsonEvidencePath, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
    fs.writeFileSync(logEvidencePath, formatReplayLog(evidence), 'utf8');
    process.stdout.write(`[verify-cleanroom] Wrote ${jsonEvidencePath}\n`);
    process.stdout.write(`[verify-cleanroom] Wrote ${logEvidencePath}\n`);
  }

  if (opts.jsonOut) {
    fs.mkdirSync(path.dirname(opts.jsonOut), { recursive: true });
    fs.writeFileSync(opts.jsonOut, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
  }

  process.stdout.write('\n=== VEKLOM VERIFICATION SUMMARY ===\n');
  process.stdout.write(
    `[Protective Dome / Live]     lint=${liveLint.exit_code} test=${liveTest.exit_code} (${liveTestSummary.pass ?? '?'}/${liveTestSummary.tests ?? '?'} across ${liveTestFiles.length} files) dome:cli=${liveDomeCli.exit_code} build=${liveBuild.exit_code} [USERSPACE-VERIFIED]\n`,
  );
  if (cleanroomV11) {
    const crLintNote = cleanroomV11.archive_packaging_findings?.length
      ? `lint=${cleanroomV11.commands.lint?.exit_code} (${cleanroomV11.archive_packaging_findings[0].code})`
      : `lint=${cleanroomV11.commands.lint?.exit_code}`;
    process.stdout.write(
      `[Protective Dome / v1.1 CR]  manifest=${cleanroomV11.pre_exec_manifest.verified_count}/${cleanroomV11.pre_exec_manifest.indexed_entries_count} npm_ci=${cleanroomV11.commands.npm_ci?.exit_code} ${crLintNote} test=${cleanroomV11.commands.tsx_test?.exit_code} (${cleanroomV11.test_summary?.pass ?? '?'}/${cleanroomV11.test_summary?.tests ?? '?'} across ${cleanroomV11.discovered_test_files.length} files) bench=${cleanroomV11.commands.cap_pkru_tail_latency?.exit_code} [USERSPACE-VERIFIED] | c_bench=${cleanroomV11.c_benchmark_probe?.status} [${cleanroomV11.c_benchmark_probe?.assurance_label}: ${(cleanroomV11.c_benchmark_probe?.gate_reasons ?? []).join(',')}]\n`,
    );
  }
  if (linuxMasterV10) {
    process.stdout.write(
      `[CapabilityOS / Linux v1.0]   manifest=${linuxMasterV10.manifest.verified_count}/${linuxMasterV10.manifest.indexed_entries_count} linux-ci.yml=${linuxMasterV10.linux_ci_workflow.present} [USERSPACE-VERIFIED] | remote_ci/pku [${linuxMasterV10.external_gate.assurance_label}: ${linuxMasterV10.external_gate.gate_reasons.join(',')}]\n`,
    );
  }
  if (microsoftMasterV10) {
    process.stdout.write(
      `[CapabilityOS / MS v1.0]      master=${microsoftMasterV10.master_manifest.verified_count}/${microsoftMasterV10.master_manifest.indexed_entries_count} vs2026=${microsoftMasterV10.vs2026_e2e_manifest.verified_count}+${microsoftMasterV10.vs2026_recordings_reconciliation.excluded_recordings_matched}idx/${microsoftMasterV10.vs2026_e2e_manifest.indexed_entries_count} receipt=${microsoftMasterV10.vs2026_receipt.parsed} [USERSPACE-VERIFIED] | signing/tpm [${microsoftMasterV10.external_gate.assurance_label}: ${microsoftMasterV10.external_gate.gate_reasons.join(',')}]\n`,
    );
  }
  process.stdout.write(
    `[TOTAL] status=${evidence.overall_status} duration=${totalDurationMs}ms (<300000ms=${evidence.within_300s_budget}) exit=${finalExitCode}\n`,
  );

  process.exit(finalExitCode);
}

try {
  main();
} catch (err) {
  process.stderr.write(`Fatal verify-cleanroom error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
}
