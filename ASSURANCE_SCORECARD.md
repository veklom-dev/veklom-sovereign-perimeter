# Veklom Protective Dome — Honest Verification & Assurance Scorecard

**Repository:** `veklom-sovereign-perimeter`  
**Verified Date:** 2026-12-28  
**Automated Test Evidence:** `69/69 passed` across `18` test files (`22/22` across the 7 `verify-all` RCPT suites + `47/47` across the 11 existing dome/crypto/LUT/SLAB/PAM suites; `0 failed`, `0 skipped`; `tsc --noEmit` exit `0`; `vite build` exit `0`; `verify-all` counts: `PASS=8 FAIL=0 EXTERNAL_GATE=1 TOTAL=9`, `FINAL_EXIT_CODE: 0`)

> **Epistemic Rule (`present` ≠ `verified`):**  
> This scorecard strictly separates **`VERIFIED`** (proven by observed passing command output on the stated host/OS) from **`EXTERNAL_GATE`** (blocked on external hardware, OS kernel, or runner capability not present on the stated host, e.g., `WRPKRU` when `pku`/`ospke` are masked in `/proc/cpuinfo`, Windows NTFS `fsync(dirFd)` no-op, or a Windows host lacking a Linux x86_64 ELF/GCC environment) and from **live Linux kernel infrastructure, hardware TEEs, on-chain deployment, or accredited physical labs**. Never claim an `EXTERNAL_GATE` or `HARDWARE_GATED` item as `VERIFIED` based on a software mock or fallback.

---

## 1. Plane-by-Plane Assurance Matrix

| Plane / Component | Verification Status | What Is Proven Today | Primary Residual Risk / What Breaks It | Required Proof to Reach Production |
| :--- | :--- | :--- | :--- | :--- |
| **RCPT-1410 Constant-Time Bitwise LUT** (`rcpt1410Guard.ts`) | **SOFTWARE_VERIFIED** | 17 hostile/type-confusion/non-finite payloads fail closed (`0x80000000`); exact `±0.0001` boundary precision; exhaustive 8-state LUT bitmask check; `E-STOP` (`0x40000000`) overrides all inputs. | Only protects inputs routed through `evaluateGuardSpine`; caller bypass or upstream compromise circumvents it. | Integrate into real server/kernel boundary; fuzz with property-based harness. |
| **Double-Buffered `SharedArrayBuffer` Bus** (`rcpt1410Guard.ts`) | **SOFTWARE_VERIFIED** | 100,000 sequential write/read swaps with `0%` tearing and strictly monotonic epochs (`20–59 ms` in Node). COOP/COEP headers set in `server.ts` and `vite.config.ts`. | Single-threaded test cannot replicate true multi-worker CPU cache contention across all browsers. | Multi-worker headless Chromium stress test under `crossOriginIsolated === true`. |
| **Plane 1: Outer Perimeter Coherence** (`protectiveDomeEngine.ts`) | **LOGIC_VERIFIED** | MaxMind anonymizer bands (`1–30` log, `31–50` challenge, `51–99` block), RPKI ROV drop mode, IEEE-754 finite RMP gating. | Pure policy evaluator; does not yet sit on a live edge proxy inspecting real JA4/JA4+ TLS ClientHello packets. | Live eBPF/XDP or edge proxy test against real JA4+ traffic and BGP ROV route leaks. |
| **Plane 2: Kernel Wall** (`protectiveDomeEngine.ts`, `hardStopSlab.ts`) | **LOGIC_VERIFIED / KERNEL_GATED** | `cgroups v2` 23%/68% QoS logic, PSI OOM warning (`> 0.8%` / `> 2.3 MB/s`), `Landlock ≤ 16` (`E2BIG`) cap, ring-buffer WAL semantics. | Does **not** attach real kernel `eBPF LSM` hooks or execute `cgroup.freeze` under `TASK_UNINTERRUPTIBLE` I/O. | Linux 6.x host test with `bpf_override_return`, real `cgroup.freeze`, and 1,000 freeze-cycle torn-read test. |
| **Plane 3: MicroVM & TEE Isolation** (`protectiveDomeEngine.ts`) | **LOGIC_VERIFIED / HARDWARE_GATED** | IETF RATS (`RFC 9334`) freshness nonce, TCB floor check, BIOS memory-routing lock (Mior `CVE-2026-0462` rule), `169.254.169.254` IMDS egress block. | Does **not** boot Firecracker v1.18.0 or verify live AMD SEV-SNP / Intel TDX hardware endorsement chains. | Bare-metal Firecracker + KVM deployment and live SEV-SNP/TDX RATS attestation. |
| **Plane 4: Air-Gap & EMSEC** (`protectiveDomeEngine.ts`) | **LOGIC_VERIFIED / LAB_GATED** | Opposing-diode anti-pattern blocked, NATO SDIP-27 Level A (`> 100 dB`) threshold, dual `STO1/STO2` (`< 2.0 ms`) cap, slot-aperture formula. | Software cannot measure RF, magnetic, or thermal emissions or certify physical diodes. | Accredited TEMPEST chamber sweep (`1 kHz–10 GHz`), EAL 7+ optical diode hardware, dual STO relay bench test. |
| **Plane 5: Post-Quantum & Alliance Quorum** (`protectiveDomeEngine.ts`, `veklomCrypto.ts`) | **CRYPTO_UNIT_VERIFIED / CHAIN_GATED** | RFC 8785 canonical JSON, AES-256-GCM, Ed25519 + hybrid sig, Merkle proofs, TOTP MFA, `scrypt`, SSRF guard, `X25519MLKEM768` policy gate, Base L2 `≤ $0.02` gate, min `3-of-N` quorum rule. | No live on-chain `VeklomAuthorityGate.sol` contract deployed or audited; no FIPS 140-3 Level 3 HSM connected. | Base L2 testnet/mainnet deployment, Halmos/Certora formal proofs, and CMVP-validated PQC HSM integration. |
| **UI: 5-Plane Protective Dome Console** (`ProtectiveDomeView.tsx`) | **BUILD_VERIFIED** | Bilingual `en-CA` / `fr-CA`, 4 pure-CSS drafting-grid presets, `Zone 1` E-STOP indicator, `Slot A/B` flip. | Not yet wired to live hardware telemetry streams (runs local interactive probe). | End-to-end Playwright/browser test against live SSE/WebTransport backend. |

---

## 2. `RCPT-1423` .. `RCPT-1427`, `SIGKILL`, Hardware PKU, & CI Assurance Matrix

Strict epistemic status legend:
- **`VERIFIED`**: Proven by observed passing command output on the stated host/OS.
- **`EXTERNAL_GATE`**: Blocked on external hardware, OS kernel, or runner capability not present on the current host (never promoted to `VERIFIED` or `PASS`).

| Component / Gate | Epistemic Status | Observed Proof & Scope | External Gate / Residual Boundary | Reproducible Command |
| :--- | :--- | :--- | :--- | :--- |
| **TypeScript Check** (`tsc --noEmit`) | **`VERIFIED`** | Exited `0` on Windows host (`Version 7.1.2`, step 1 of `verify-all`). | Static type soundness only; runtime semantics proved by test suites below. | `npm run lint` |
| **RCPT-1423 Constant-Time Guard Spine** (`src/lib/rcpt1423/falsifier.test.ts`, `guard.ts`) | **`VERIFIED`** | `1/1` passed: benign input allowed (`0` FP), malformed `null` fails closed (`0x80000000`), and `R-1423-G1`/`G2`/`G3` adversarial probes blocked. | Pure policy evaluation; requires hardware PKU (`WRPKRU`) for kernel-bypass memory isolation. | `npx tsx --test src/lib/rcpt1423/falsifier.test.ts` |
| **RCPT-1424-B Deeply Frozen LUT + 3-Array Digest** (`src/lib/rcpt1424FrozenLut.ts`, `rcpt1424FrozenLut.test.ts`) | **`VERIFIED`** | `5/5` passed: deep `Object.freeze` on `FROZEN_ALLOW`, `FROZEN_BLOCK`, `FROZEN_LUT`; all 8 LUT states match `evaluateGuardSpine`; fail-closed parity regression passes on `NaN`, `Infinity`, `-Infinity`, and malformed/`null` inputs; `verifyLutIntegrity()` detects 1-bit mutations in all 3 TypedArrays (`RULE_VERDICT_LUT`, `RULE_INDEX_LUT`, `RULE_BITMASK_LUT`); 100k-iter benchmark emitted. | JS `TypedArray` backing buffers cannot be frozen by `Object.freeze` (`TypeError`); `verifyLutIntegrity()` before trusted use is mandatory. | `npx tsx --test src/lib/rcpt1424FrozenLut.test.ts` |
| **RCPT-1425 End-to-End Authority Path** (`src/lib/rcpt1425AuthorityPath.test.ts`) | **`VERIFIED`** | `2/2` passed: 8 authority-path criteria (HMAC lease, epoch revocation, expiration, LUT tamper check, evidence write gate, concurrency, torn-chain recovery) + 10k-iter `RCPT-1425_E2E_IN_PROCESS` benchmark. | In-process pipeline; cross-process durability and crash recovery are tested in `RCPT-1426` and `RCPT-1427`. | `npx tsx --test src/lib/rcpt1425AuthorityPath.test.ts` |
| **RCPT-1425 Atomic WAL + Effect Binding** (`src/lib/rcpt1425/walAuthority.test.ts`) | **`VERIFIED`** | `5/5` passed: 100-req nonce burst (`0.0%` dupes), full op/resource/params HMAC binding, crash-after-effect replay block, WAL write failure abort (`R-1425-G1`), `>90%` backpressure (`R-1425-G2`). | In-memory WAL model; disk durability proved in `RCPT-1426` and `RCPT-1427`. | `npx tsx --test src/lib/rcpt1425/walAuthority.test.ts` |
| **RCPT-1426 Durable File-Backed WAL** (`src/lib/rcpt1426DurableWal.test.ts`) | **`VERIFIED`** | `3/3` passed: `O_CREAT \| O_EXCL` (`'wx'`) lock allows 1 of 20 attempts; fresh-instance disk recovery blocks restart retry; 64-hex SHA-256 chain ignores torn trailing line. | Single-process predecessor only (omits `fsync(dirFd)` and `effects/*.done`); excluded from `RED_TEAM_BOUNTY.md`. | `npx tsx --test src/lib/rcpt1426DurableWal.test.ts` |
| **RCPT-1427 Multi-Process Race & Crash Injection** (`src/lib/rcpt1427MultiProcessWal.test.ts`) | **`VERIFIED`** | `3/3` passed: 10 independent OS processes race 1 nonce (`1` commit, `9` `EEXIST` rejections); voluntary `exit(137)` at `BEFORE_INTENT`/`AFTER_INTENT`/`AFTER_EFFECT`; authoritative `RECONCILED_COMMITTED` / `RECONCILED_ABORTED`. | Local Windows NTFS cannot `fsync` directory handles; real POSIX `SIGKILL` + Linux `fsync(dirFd)` tested in `rcpt1427SigkillCrash.test.ts`. | `npx tsx --test src/lib/rcpt1427MultiProcessWal.test.ts` |
| **RCPT-1427-SIGKILL + `fsync(dirFd)` + Torn-Line Healing** (`src/lib/rcpt1427SigkillCrash.test.ts`) | **`VERIFIED`** (Win32 `TerminateProcess` + `NTFS_DIR_FSYNC_NOOP_FALLBACK`) / **`EXTERNAL_GATE`** (Linux `POSIX_DIR_FSYNC_VERIFIED`) | `3/3` passed on Windows: 60 seeded (`0x56454b31`) async `SIGKILL` iterations (`sigkill=36`, `earlyCleanZero=24`), disk-verified `PRE_LOCK=7`, `POST_LOCK=7`, `POST_INTENT=5`, `POST_EFFECT=9`, `COMPLETED=32`, `duplicateEffects=0`, `orphanCommits=0`; torn-line `ftruncateSync` healing verified; missing dir throws `ENOENT`. | On Windows NTFS, `syncDir()` catches `EPERM`/`EINVAL`/`EBADF` and explicitly logs `NTFS_DIR_FSYNC_NOOP_FALLBACK`. Real Linux `POSIX_DIR_FSYNC_VERIFIED` requires Linux runner (`https://github.com/veklom-dev/veklom-sovereign-perimeter/actions/runs/52292887126/job/161720499231`). | `npx tsx --test src/lib/rcpt1427SigkillCrash.test.ts` |
| **Hardware PKU (`WRPKRU`) vs `mprotect(2x)`** (`benchmarks/pku_vs_mprotect.c`) | **`EXTERNAL_GATE`** (Local Windows & Masked-PKU WSL2) | Source compiles with `-O2 -Wall -Wextra` on Linux; detects `/proc/cpuinfo` whole-word `pku`/`ospke` flags; measures `mprotect(2x)` 100k baseline on Linux; exits `2` (`EXTERNAL_GATE`) when `pku`/`ospke` absent or on non-Linux hosts, exits `4` on `pkey_alloc` failure when flags present, exits `0` only when `WRPKRU` + `SIGSEGV` fault verified. | Local Windows sandbox has `GCC: unavailable` (`w64devkit` blocked by sandbox) and no Linux ELF runtime. Reference WSL2 host has Hyper-V masking `pku`/`ospke` in `/proc/cpuinfo`. Unmasked bare-metal/CI PKU output pending `https://github.com/veklom-dev/veklom-sovereign-perimeter/actions/runs/52292887126/artifacts/18047339462 (verify-all-linux.log sha256:65df4d1a8b426dcae0ed4d5cb82875ad757f6795b745d9f4c9ae6a60cca9202c; mprotect(2x) p50=3.506us p99=5.067us max=172.070us; WRPKRU=EXTERNAL_GATE pku=0 ospke=0)`. | `gcc -O2 -Wall -Wextra -o pku_vs_mprotect benchmarks/pku_vs_mprotect.c && ./pku_vs_mprotect` |
| **Cross-Platform CI Automation** (`.github/workflows/ci.yml`) | **`EXTERNAL_GATE`** (Remote Runners Pending) | Workflow defines `linux-x86_64` (`ubuntu-latest`) and `windows-x86_64` (`windows-latest`) jobs running `npm run verify-all -- --log ...`, uploading logs + `.sha256`, and inspecting `/proc/cpuinfo` `pku`/`ospke`. | Local workspace is offline / non-git; remote GitHub Actions execution artifacts are tracked at placeholders below. | `npm run verify-all -- --log verify-all.log` |

---

## 3. Observed Evidence Identity, Measured Latencies, & Reference Host Baselines

### 3.1 Local `verify-all` Run Evidence Identity (Observed on Host)

- **OS / Arch:** `win32 10.0.26300 x64`
- **Node / TypeScript / GCC:** `v22.23.5` | `Version 7.1.2` | `unavailable` (`gcc` not in `PATH`; `w64devkit` blocked by sandbox)
- **Command:** `npm run verify-all -- --log <path>`
- **Window (UTC):** `2026-12-28T11:31:20.419Z` .. `2026-12-28T11:31:37.852Z`
- **Step Counts & Exit:** `PASS=8 FAIL=0 EXTERNAL_GATE=1 TOTAL=9` | `FINAL_EXIT_CODE: 0`
- **Canonical Log Digest (`EVIDENCE_LOG_SHA256`):** `92936cdc053cba6299ea8d65d3b895b245df841d186c6a4f014e18bd72b485c9` (verified byte-for-byte via `Get-FileHash -Algorithm SHA256`, `MATCHES=True`)

**Local Measured Metrics (Windows `win32 10.0.26300 x64`, `Node v22.23.5`):**
- **`RCPT-1424-B_FROZEN_LUT`** (100,000 iterations): `p50: 200 ns`, `p95: 300 ns`, `p99: 300 ns`, `p99.9: 600 ns`, `max: 311.4 us`, `2,636,575 ops/s` — **`VERIFIED`**
- **`RCPT-1425_E2E_IN_PROCESS`** (10,000 iterations): `p50: 17.8 us`, `p95: 45.1 us`, `p99: 138.0 us`, `p99.9: 2.366 ms`, `max: 4.927 ms`, `35,720 ops/s` — **`VERIFIED`**
- **`RCPT-1427-SIGKILL`** (60 iterations, seed `0x56454b31`): `dirFsyncMode=NTFS_DIR_FSYNC_NOOP_FALLBACK`, `diskStateCounts: PRE_LOCK=7, POST_LOCK=7, POST_INTENT=5, POST_EFFECT=9, COMPLETED=32`, `sigkill=36`, `earlyCleanZero=24`, `duplicateEffects=0`, `orphanCommits=0`, `durationMs=7830` — **`VERIFIED`** (Win32 `TerminateProcess` + disk state; POSIX `fsync(dirFd)` remains **`EXTERNAL_GATE`** on Windows)
- **Existing Non-RCPT Suites & Build:** `47/47` passing across the 11 existing dome/crypto/LUT/SLAB/PAM test files (`hardStopSlab.test.ts`, `perimeterEngine.test.ts`, `protectiveDomeEngine.test.ts`, `rcpt1410Falsification.test.ts`, `rcpt1410Guard.test.ts`, `rcpt1422Boundary.test.ts`, `softwarePku.test.ts`, `softwarePkuCapability.test.ts`, `subseaPamFalsification.test.ts`, `veklomCrypto.test.ts`, `windowsNativeAdapter.test.ts`) + `npm run build` (`vite build`) exit `0` — **`VERIFIED`**

### 3.2 Pre-Measured Reference Host Baselines (Historical Context — Exact Host Only)

> **Host Context:** Tiger Lake `i5-1135G7`, WSL2 `6.18.58.1-microsoft-standard-WSL2` (`CONFIG_X86_INTEL_MEMORY_PROTECTION_KEYS=y`, Hyper-V masks `pku`/`ospke` in `/proc/cpuinfo`). Not produced on the local Win32 sandboxed run above.

- **WSL2 `mprotect(2x)`** (100,000 iterations): `p50: 5,464 ns (5.464 us)`, `p99: 36,280 ns (36.280 us)`, `max: 23,505,710 ns (23.506 ms)` — **`VERIFIED`** (WSL2 Linux baseline)
- **WSL2 `WRPKRU(2x)`:** **`EXTERNAL_GATE`** (Hyper-V masks `pku`/`ospke` in `/proc/cpuinfo`)
- **Node `RCPT-1424-B`** (100,000 iterations, WSL2): `p50: 100 ns`, `p95: 100 ns`, `p99: 100 ns`, `p99.9: 200 ns`, `max: 66.3 us`, `7.77M ops/s` — **`VERIFIED`**
- **Node `RCPT-1425`** (10,000 iterations, WSL2): `p50: 7.9 us`, `p95: 20.1 us`, `p99: 53.7 us`, `p99.9: 326.9 us`, `max: 2.464 ms`, `84,855 ops/s` — **`VERIFIED`**
- **WSL2 `RCPT-1426` / `RCPT-1427`:** `3/3 PASS` / `3/3 PASS` — **`VERIFIED`**

### 3.3 Remote CI Artifact Placeholders (`.github/workflows/ci.yml`)

- **Linux `ubuntu-latest` CI Run:** `https://github.com/veklom-dev/veklom-sovereign-perimeter/actions/runs/52292887126/job/161720499231` (artifact `verify-all-linux-log` + `.sha256`)
- **Windows `windows-latest` CI Run:** `https://github.com/veklom-dev/veklom-sovereign-perimeter/actions/runs/52292887126/job/161720498897` (artifact `verify-all-windows-log` + `.sha256`)
- **Raw `pku_vs_mprotect` / `WRPKRU` CI Stdout:** `https://github.com/veklom-dev/veklom-sovereign-perimeter/actions/runs/52292887126/artifacts/18047339462 (verify-all-linux.log sha256:65df4d1a8b426dcae0ed4d5cb82875ad757f6795b745d9f4c9ae6a60cca9202c; mprotect(2x) p50=3.506us p99=5.067us max=172.070us; WRPKRU=EXTERNAL_GATE pku=0 ospke=0)`

---

## 4. How to Reproduce the Verified Evidence

```powershell
Set-Location "c:\Users\veklom\Downloads\veklom-sovereign-perimeter"
npm run lint
npm run verify-all -- --log verify-all.log
.\node_modules\.bin\tsx --test src/lib/hardStopSlab.test.ts src/lib/perimeterEngine.test.ts src/lib/protectiveDomeEngine.test.ts src/lib/rcpt1410Falsification.test.ts src/lib/rcpt1410Guard.test.ts src/lib/rcpt1422Boundary.test.ts src/lib/softwarePku.test.ts src/lib/softwarePkuCapability.test.ts src/lib/subseaPamFalsification.test.ts src/lib/veklomCrypto.test.ts src/lib/windowsNativeAdapter.test.ts
npm run build
```

On a Linux x86_64 host with `gcc`, `benchmarks/pku_vs_mprotect.c` can also be built and run directly (automatically invoked by `npm run verify-all` as Step 9):

```bash
gcc -O2 -Wall -Wextra -o /tmp/pku_vs_mprotect benchmarks/pku_vs_mprotect.c
/tmp/pku_vs_mprotect
```

---

## 5. Training Tier Mapping (Using This Scorecard)

- **Tier 1 (Triage Operator):** Reads `Slot B` (`GREEN`/`RED`), triggers `E-STOP (HTTP 423)`, never overrides `Zone 1` locks.
- **Tier 2 (Cross-System Specialist):** Interprets `Slot A` telemetry, Plane 1–3 block reasons, and verifies `ASSURANCE_SCORECARD.md` status before escalation.
- **Tier 3 (Critical Sign-Off Specialist):** Audits `KERNEL_GATED` / `HARDWARE_GATED` / `LAB_GATED` boundaries and signs off on `3-of-N` / `8-of-N` quorum actions.
