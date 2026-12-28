import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

type StepStatus = 'PASS' | 'FAIL' | 'EXTERNAL_GATE';

interface StepRecord {
  index: number;
  name: string;
  status: StepStatus;
  exitCode: number | null;
  durationMs: number;
  detail: string;
}

interface CpuInfoPkuFlags {
  readable: boolean;
  hasPku: boolean;
  hasOspke: boolean;
  rawFlagsLine: string | null;
  error?: string;
}

interface CommandRunResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  spawnError?: string;
  durationMs: number;
}

const RCPT_TEST_FILES: readonly string[] = [
  'src/lib/rcpt1423/falsifier.test.ts',
  'src/lib/rcpt1424FrozenLut.test.ts',
  'src/lib/rcpt1425AuthorityPath.test.ts',
  'src/lib/rcpt1425/walAuthority.test.ts',
  'src/lib/rcpt1426DurableWal.test.ts',
  'src/lib/rcpt1427MultiProcessWal.test.ts',
  'src/lib/rcpt1427SigkillCrash.test.ts',
];

function parseCliArgs(argv: string[]): { logPath: string | null; help: boolean } {
  let cliLogPath: string | null = null;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg === '--log') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error('Missing path argument after --log');
      }
      cliLogPath = next.trim();
      i += 1;
      continue;
    }
    if (arg.startsWith('--log=')) {
      const value = arg.slice('--log='.length).trim();
      if (!value) {
        throw new Error('Empty path in --log=<path>');
      }
      cliLogPath = value;
      continue;
    }
    throw new Error(`Unknown argument: ${arg}`);
  }

  const envLog = process.env.VERIFY_ALL_LOG?.trim() || null;
  const resolved = cliLogPath ?? envLog;
  return {
    logPath: resolved ? path.resolve(process.cwd(), resolved) : null,
    help,
  };
}

function parseProcCpuinfoPkuFlags(cpuinfoPath = '/proc/cpuinfo'): CpuInfoPkuFlags {
  try {
    const content = fs.readFileSync(cpuinfoPath, 'utf8');
    const lines = content.split(/\r?\n/);
    for (const line of lines) {
      // Match ONLY canonical "flags" lines (starts with "flags" followed by whitespace or ":"),
      // explicitly skipping "vmx flags", "bugs", etc.
      if (!/^flags(?:[ \t]+|:)/.test(line)) {
        continue;
      }
      const colonIdx = line.indexOf(':');
      if (colonIdx < 0) {
        continue;
      }
      const flagTokens = line
        .slice(colonIdx + 1)
        .trim()
        .split(/\s+/)
        .filter((token) => token.length > 0);
      const tokenSet = new Set(flagTokens);
      return {
        readable: true,
        hasPku: tokenSet.has('pku'),
        hasOspke: tokenSet.has('ospke'),
        rawFlagsLine: line.trim(),
      };
    }
    return {
      readable: true,
      hasPku: false,
      hasOspke: false,
      rawFlagsLine: null,
    };
  } catch (err) {
    return {
      readable: false,
      hasPku: false,
      hasOspke: false,
      rawFlagsLine: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function probeTscVersion(tscBin: string): string {
  const res = spawnSync(process.execPath, [tscBin, '--version'], {
    encoding: 'utf8',
    windowsHide: true,
  });
  if (res.status === 0 && res.stdout) {
    return res.stdout.trim().split(/\r?\n/)[0] ?? 'unknown';
  }
  return 'unavailable';
}

function probeGccVersion(): { available: boolean; versionLine: string } {
  const res = spawnSync('gcc', ['--version'], {
    encoding: 'utf8',
    windowsHide: true,
  });
  if (!res.error && res.status === 0 && res.stdout) {
    const firstLine = res.stdout.trim().split(/\r?\n/)[0]?.trim() || 'gcc (unknown version)';
    return { available: true, versionLine: firstLine };
  }
  return { available: false, versionLine: 'unavailable' };
}

class TeeLogger {
  private logFd: number | null = null;
  public readonly logPath: string | null;

  constructor(logPath: string | null) {
    this.logPath = logPath;
    if (this.logPath) {
      fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
      this.logFd = fs.openSync(this.logPath, 'w');
    }
  }

  public writeOut(chunk: string | Buffer): void {
    process.stdout.write(chunk);
    if (this.logFd !== null) {
      if (typeof chunk === 'string') {
        fs.writeSync(this.logFd, chunk);
      } else {
        fs.writeSync(this.logFd, chunk);
      }
    }
  }

  public writeErr(chunk: string | Buffer): void {
    process.stderr.write(chunk);
    if (this.logFd !== null) {
      if (typeof chunk === 'string') {
        fs.writeSync(this.logFd, chunk);
      } else {
        fs.writeSync(this.logFd, chunk);
      }
    }
  }

  public outLine(line = ''): void {
    this.writeOut(`${line}\n`);
  }

  public errLine(line = ''): void {
    this.writeErr(`${line}\n`);
  }

  public finalizeAndHash(): { sha256: string; sha256FilePath: string } | null {
    if (this.logFd !== null) {
      fs.fsyncSync(this.logFd);
      fs.closeSync(this.logFd);
      this.logFd = null;
    }
    if (!this.logPath) {
      return null;
    }
    const bytes = fs.readFileSync(this.logPath);
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    const sha256FilePath = `${this.logPath}.sha256`;
    fs.writeFileSync(sha256FilePath, `${sha256}  ${path.basename(this.logPath)}\n`, 'utf8');
    return { sha256, sha256FilePath };
  }
}

async function runStreamingCommand(
  command: string,
  args: string[],
  cwd: string,
  logger: TeeLogger,
): Promise<CommandRunResult> {
  const startedAt = Date.now();
  return new Promise<CommandRunResult>((resolve) => {
    const child = spawn(command, args, {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    let settled = false;
    const finish = (result: Omit<CommandRunResult, 'durationMs'>): void => {
      if (settled) {
        return;
      }
      settled = true;
      resolve({
        ...result,
        durationMs: Date.now() - startedAt,
      });
    };

    child.stdout?.on('data', (chunk: Buffer) => {
      logger.writeOut(chunk);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      logger.writeErr(chunk);
    });
    child.on('error', (err: Error) => {
      finish({
        exitCode: null,
        signal: null,
        spawnError: err.message,
      });
    });
    child.on('close', (code, signal) => {
      finish({
        exitCode: code,
        signal,
      });
    });
  });
}

async function runPkuBenchmarkStep(
  stepIndex: number,
  repoRoot: string,
  gccProbe: { available: boolean; versionLine: string },
  logger: TeeLogger,
): Promise<StepRecord> {
  const stepName = 'Hardware PKU vs mprotect Benchmark (benchmarks/pku_vs_mprotect.c)';
  const startedAt = Date.now();
  logger.outLine('');
  logger.outLine(`=== [${stepIndex}] ${stepName} ===`);

  const cSourcePath = path.join(repoRoot, 'benchmarks', 'pku_vs_mprotect.c');
  if (!fs.existsSync(cSourcePath)) {
    const detail = `Missing benchmark source file: ${cSourcePath}`;
    logger.errLine(`FAIL: ${detail}`);
    return {
      index: stepIndex,
      name: stepName,
      status: 'FAIL',
      exitCode: 1,
      durationMs: Date.now() - startedAt,
      detail,
    };
  }

  const platform = process.platform;

  if (platform === 'linux') {
    const cpuFlags = parseProcCpuinfoPkuFlags('/proc/cpuinfo');
    if (!cpuFlags.readable) {
      const detail = `Unable to inspect /proc/cpuinfo: ${cpuFlags.error ?? 'unknown error'}`;
      logger.errLine(`FAIL: ${detail}`);
      return {
        index: stepIndex,
        name: stepName,
        status: 'FAIL',
        exitCode: 1,
        durationMs: Date.now() - startedAt,
        detail,
      };
    }

    logger.outLine(
      `LINUX_CPUINFO_PKU: pku=${cpuFlags.hasPku ? 1 : 0} ospke=${cpuFlags.hasOspke ? 1 : 0}`,
    );

    if (!gccProbe.available) {
      const detail = 'gcc not available on Linux runner';
      logger.errLine(`FAIL: ${detail}`);
      return {
        index: stepIndex,
        name: stepName,
        status: 'FAIL',
        exitCode: 1,
        durationMs: Date.now() - startedAt,
        detail,
      };
    }

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-pku-'));
    const tempBin = path.join(tempDir, 'pku_vs_mprotect');
    try {
      const compileArgs = ['-O2', '-Wall', '-Wextra', '-o', tempBin, cSourcePath];
      logger.outLine(`CMD: gcc ${compileArgs.join(' ')}`);
      const compileRes = await runStreamingCommand('gcc', compileArgs, repoRoot, logger);
      if (compileRes.spawnError || compileRes.exitCode !== 0) {
        const detail = compileRes.spawnError
          ? `gcc spawn failed: ${compileRes.spawnError}`
          : `gcc compile failed with exit=${compileRes.exitCode}`;
        logger.errLine(`FAIL: ${detail}`);
        return {
          index: stepIndex,
          name: stepName,
          status: 'FAIL',
          exitCode: compileRes.exitCode ?? 1,
          durationMs: Date.now() - startedAt,
          detail,
        };
      }

      logger.outLine(`CMD: ${tempBin}`);
      const execRes = await runStreamingCommand(tempBin, [], repoRoot, logger);
      const bothPkuFlagsPresent = cpuFlags.hasPku && cpuFlags.hasOspke;

      if (execRes.spawnError || execRes.signal !== null) {
        const detail = execRes.spawnError
          ? `benchmark spawn failed: ${execRes.spawnError}`
          : `benchmark terminated by signal ${execRes.signal}`;
        logger.errLine(`FAIL: ${detail}`);
        return {
          index: stepIndex,
          name: stepName,
          status: 'FAIL',
          exitCode: execRes.exitCode ?? 1,
          durationMs: Date.now() - startedAt,
          detail,
        };
      }

      if (execRes.exitCode === 0) {
        const detail = 'WRPKRU + SIGSEGV enforcement verified (VERIFIED)';
        logger.outLine(`STEP_STATUS: PASS (${detail})`);
        return {
          index: stepIndex,
          name: stepName,
          status: 'PASS',
          exitCode: 0,
          durationMs: Date.now() - startedAt,
          detail,
        };
      }

      if (execRes.exitCode === 2) {
        if (!bothPkuFlagsPresent) {
          const detail = 'pku/ospke masked in /proc/cpuinfo';
          logger.outLine(`WRPKRU_GATE: EXTERNAL_GATE (${detail})`);
          logger.outLine(`STEP_STATUS: EXTERNAL_GATE (${detail})`);
          return {
            index: stepIndex,
            name: stepName,
            status: 'EXTERNAL_GATE',
            exitCode: 2,
            durationMs: Date.now() - startedAt,
            detail,
          };
        }
        const detail = 'Inconsistent exit 2: pku and ospke are both present in /proc/cpuinfo';
        logger.errLine(`FAIL: ${detail}`);
        return {
          index: stepIndex,
          name: stepName,
          status: 'FAIL',
          exitCode: 2,
          durationMs: Date.now() - startedAt,
          detail,
        };
      }

      const detail =
        execRes.exitCode === 4
          ? 'pkey_alloc failed despite pku+ospke present (exit 4)'
          : `benchmark failed with exit=${execRes.exitCode}`;
      logger.errLine(`FAIL: ${detail}`);
      return {
        index: stepIndex,
        name: stepName,
        status: 'FAIL',
        exitCode: execRes.exitCode ?? 1,
        durationMs: Date.now() - startedAt,
        detail,
      };
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }

  // Non-Linux (e.g. Windows)
  const gateReason =
    platform === 'win32'
      ? 'Windows host — Linux x86_64 ELF + WRPKRU requires Linux runner'
      : `${platform} host — Linux x86_64 ELF + WRPKRU requires Linux runner`;

  if (!gccProbe.available) {
    logger.outLine(`PKU_BENCHMARK: EXTERNAL_GATE (${gateReason}; gcc not in PATH)`);
    logger.outLine(`STEP_STATUS: EXTERNAL_GATE (${gateReason})`);
    return {
      index: stepIndex,
      name: stepName,
      status: 'EXTERNAL_GATE',
      exitCode: null,
      durationMs: Date.now() - startedAt,
      detail: `${gateReason}; gcc not in PATH`,
    };
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-pku-'));
  const tempBin = path.join(tempDir, platform === 'win32' ? 'pku_vs_mprotect.exe' : 'pku_vs_mprotect');
  try {
    const compileArgs = ['-O2', '-Wall', '-Wextra', '-o', tempBin, cSourcePath];
    logger.outLine(`CMD: gcc ${compileArgs.join(' ')}`);
    const compileRes = await runStreamingCommand('gcc', compileArgs, repoRoot, logger);
    if (compileRes.spawnError || compileRes.exitCode !== 0) {
      const detail = compileRes.spawnError
        ? `gcc spawn failed: ${compileRes.spawnError}`
        : `gcc compile failed with exit=${compileRes.exitCode}`;
      logger.errLine(`FAIL: ${detail}`);
      return {
        index: stepIndex,
        name: stepName,
        status: 'FAIL',
        exitCode: compileRes.exitCode ?? 1,
        durationMs: Date.now() - startedAt,
        detail,
      };
    }

    logger.outLine(`CMD: ${tempBin}`);
    const execRes = await runStreamingCommand(tempBin, [], repoRoot, logger);
    if (execRes.spawnError || execRes.signal !== null) {
      const detail = execRes.spawnError
        ? `benchmark spawn failed: ${execRes.spawnError}`
        : `benchmark terminated by signal ${execRes.signal}`;
      logger.errLine(`FAIL: ${detail}`);
      return {
        index: stepIndex,
        name: stepName,
        status: 'FAIL',
        exitCode: execRes.exitCode ?? 1,
        durationMs: Date.now() - startedAt,
        detail,
      };
    }

    if (execRes.exitCode === 2) {
      logger.outLine(`PKU_BENCHMARK: EXTERNAL_GATE (${gateReason})`);
      logger.outLine(`STEP_STATUS: EXTERNAL_GATE (${gateReason})`);
      return {
        index: stepIndex,
        name: stepName,
        status: 'EXTERNAL_GATE',
        exitCode: 2,
        durationMs: Date.now() - startedAt,
        detail: gateReason,
      };
    }

    if (execRes.exitCode === 0) {
      const detail = 'benchmark exited 0';
      logger.outLine(`STEP_STATUS: PASS (${detail})`);
      return {
        index: stepIndex,
        name: stepName,
        status: 'PASS',
        exitCode: 0,
        durationMs: Date.now() - startedAt,
        detail,
      };
    }

    const detail = `benchmark failed with exit=${execRes.exitCode}`;
    logger.errLine(`FAIL: ${detail}`);
    return {
      index: stepIndex,
      name: stepName,
      status: 'FAIL',
      exitCode: execRes.exitCode ?? 1,
      durationMs: Date.now() - startedAt,
      detail,
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  let parsedArgs: { logPath: string | null; help: boolean };
  try {
    parsedArgs = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
    return;
  }

  if (parsedArgs.help) {
    process.stdout.write(
      'Usage: tsx scripts/verify-all.ts [--log <path>]\n' +
        'Env:   VERIFY_ALL_LOG=<path>\n',
    );
    process.exitCode = 0;
    return;
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(scriptDir, '..');
  const tscBin = path.join(repoRoot, 'node_modules', 'typescript', 'bin', 'tsc');
  const tsxBin = path.join(repoRoot, 'node_modules', 'tsx', 'dist', 'cli.mjs');

  const logger = new TeeLogger(parsedArgs.logPath);
  const steps: StepRecord[] = [];
  const startUtc = new Date().toISOString();
  const invokedCommand = `${process.execPath} ${process.argv.slice(1).join(' ')}`;

  const tscVersion = fs.existsSync(tscBin) ? probeTscVersion(tscBin) : 'unavailable';
  const gccProbe = probeGccVersion();

  logger.outLine('====================================================================');
  logger.outLine('VEKLOM SOVEREIGN PERIMETER — VERIFY-ALL EVIDENCE HARNESS');
  logger.outLine('====================================================================');
  logger.outLine(`OS_PLATFORM: ${os.platform()}`);
  logger.outLine(`OS_RELEASE: ${os.release()}`);
  logger.outLine(`OS_ARCH: ${os.arch()}`);
  logger.outLine(`NODE_VERSION: ${process.version}`);
  logger.outLine(`TSC_VERSION: ${tscVersion}`);
  logger.outLine(`GCC_VERSION: ${gccProbe.versionLine}`);
  logger.outLine(`COMMAND: ${invokedCommand}`);
  logger.outLine(`TIMESTAMP_UTC: ${startUtc}`);
  if (parsedArgs.logPath) {
    logger.outLine(`LOG_TARGET: ${parsedArgs.logPath}`);
  }

  let stepCounter = 1;

  // Step 1: TypeScript check (tsc --noEmit)
  {
    const stepName = 'TypeScript Check (tsc --noEmit)';
    const idx = stepCounter;
    stepCounter += 1;
    logger.outLine('');
    logger.outLine(`=== [${idx}] ${stepName} ===`);
    if (!fs.existsSync(tscBin)) {
      const detail = `Missing TypeScript CLI at ${tscBin}`;
      logger.errLine(`FAIL: ${detail}`);
      steps.push({
        index: idx,
        name: stepName,
        status: 'FAIL',
        exitCode: 1,
        durationMs: 0,
        detail,
      });
    } else {
      logger.outLine(`CMD: ${process.execPath} ${tscBin} --noEmit`);
      const res = await runStreamingCommand(process.execPath, [tscBin, '--noEmit'], repoRoot, logger);
      const passed = !res.spawnError && res.signal === null && res.exitCode === 0;
      const status: StepStatus = passed ? 'PASS' : 'FAIL';
      const detail = passed
        ? 'tsc --noEmit exited 0'
        : res.spawnError
          ? `spawn error: ${res.spawnError}`
          : res.signal
            ? `killed by signal ${res.signal}`
            : `exited ${res.exitCode}`;
      logger.outLine(`STEP_STATUS: ${status} (${detail})`);
      steps.push({
        index: idx,
        name: stepName,
        status,
        exitCode: res.exitCode,
        durationMs: res.durationMs,
        detail,
      });
    }
  }

  // Steps 2..8: All 7 RCPT test files sequentially via tsx --test
  for (const relTestPath of RCPT_TEST_FILES) {
    const idx = stepCounter;
    stepCounter += 1;
    const stepName = `RCPT Test (${relTestPath})`;
    logger.outLine('');
    logger.outLine(`=== [${idx}] ${stepName} ===`);

    const fullTestPath = path.join(repoRoot, relTestPath);
    if (!fs.existsSync(tsxBin)) {
      const detail = `Missing tsx CLI at ${tsxBin}`;
      logger.errLine(`FAIL: ${detail}`);
      steps.push({
        index: idx,
        name: stepName,
        status: 'FAIL',
        exitCode: 1,
        durationMs: 0,
        detail,
      });
      continue;
    }
    if (!fs.existsSync(fullTestPath)) {
      const detail = `Missing test file: ${relTestPath}`;
      logger.errLine(`FAIL: ${detail}`);
      steps.push({
        index: idx,
        name: stepName,
        status: 'FAIL',
        exitCode: 1,
        durationMs: 0,
        detail,
      });
      continue;
    }

    logger.outLine(`CMD: ${process.execPath} ${tsxBin} --test ${relTestPath}`);
    const res = await runStreamingCommand(
      process.execPath,
      [tsxBin, '--test', relTestPath],
      repoRoot,
      logger,
    );
    const passed = !res.spawnError && res.signal === null && res.exitCode === 0;
    const status: StepStatus = passed ? 'PASS' : 'FAIL';
    const detail = passed
      ? 'test suite exited 0'
      : res.spawnError
        ? `spawn error: ${res.spawnError}`
        : res.signal
          ? `killed by signal ${res.signal}`
          : `exited ${res.exitCode}`;
    logger.outLine(`STEP_STATUS: ${status} (${detail})`);
    steps.push({
      index: idx,
      name: stepName,
      status,
      exitCode: res.exitCode,
      durationMs: res.durationMs,
      detail,
    });
  }

  // Step 9: Hardware PKU vs mprotect benchmark
  {
    const idx = stepCounter;
    stepCounter += 1;
    const pkuRecord = await runPkuBenchmarkStep(idx, repoRoot, gccProbe, logger);
    steps.push(pkuRecord);
  }

  // Summary & Evidence Identity block
  const passCount = steps.filter((s) => s.status === 'PASS').length;
  const failCount = steps.filter((s) => s.status === 'FAIL').length;
  const externalGateCount = steps.filter((s) => s.status === 'EXTERNAL_GATE').length;
  const finalExitCode = failCount > 0 ? 1 : 0;
  const endUtc = new Date().toISOString();

  logger.outLine('');
  logger.outLine('====================================================================');
  logger.outLine('VERIFY-ALL SUMMARY & EVIDENCE IDENTITY');
  logger.outLine('====================================================================');
  for (const s of steps) {
    logger.outLine(
      `[${s.index}] ${s.status.padEnd(13)} | exit=${String(s.exitCode)} | ${s.durationMs}ms | ${s.name} — ${s.detail}`,
    );
  }
  logger.outLine('--------------------------------------------------------------------');
  logger.outLine(`OS_PLATFORM: ${os.platform()}`);
  logger.outLine(`OS_RELEASE: ${os.release()}`);
  logger.outLine(`OS_ARCH: ${os.arch()}`);
  logger.outLine(`NODE_VERSION: ${process.version}`);
  logger.outLine(`TSC_VERSION: ${tscVersion}`);
  logger.outLine(`GCC_VERSION: ${gccProbe.versionLine}`);
  logger.outLine(`COMMAND: ${invokedCommand}`);
  logger.outLine(`STARTED_UTC: ${startUtc}`);
  logger.outLine(`FINISHED_UTC: ${endUtc}`);
  logger.outLine(
    `COUNTS: PASS=${passCount} FAIL=${failCount} EXTERNAL_GATE=${externalGateCount} TOTAL=${steps.length}`,
  );
  logger.outLine(`FINAL_EXIT_CODE: ${finalExitCode}`);
  logger.outLine('====================================================================');

  // Finalize & close log stream BEFORE computing SHA-256 so sha256sum <log> matches byte-for-byte.
  const digestInfo = logger.finalizeAndHash();
  if (digestInfo) {
    process.stdout.write(`EVIDENCE_LOG_SHA256: ${digestInfo.sha256}\n`);
    process.stdout.write(`EVIDENCE_LOG_SHA256_FILE: ${digestInfo.sha256FilePath}\n`);
  }

  process.exitCode = finalExitCode;
}

main().catch((err) => {
  process.stderr.write(`Fatal verify-all error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exitCode = 1;
});
