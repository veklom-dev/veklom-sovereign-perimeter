# The Protective Dome: 5-Plane Lifecycle Blueprint (Status Matrix)

**Canonical Date:** 2026-12-28 · **Repo:** `veklom-dev/veklom-sovereign-perimeter` (`v1.0.0-gate3` @ `fed79d4`)
**Purpose:** Grounded engineering tracking matrix mapping the 5-Plane Protective Dome Blueprint directly to what is **verified in CI today** vs. what remains **gated on Linux kernel, hardware, lab, or on-chain partners**.

| Plane / Phase | Blueprint Capability | Status Today | Concrete Evidence / Remaining Gate |
| --- | --- | --- | --- |
| **Plane 1: Outer Perimeter** | Fail-closed policy & schema gates, zero-input interactive Dome demo | `SOFTWARE_VERIFIED` | `landing/index.html` live at `veklom-sovereign-perimeter.pages.dev` (`HTTP 200`); `rcpt1423` + `rcpt1424FrozenLut` passing in dual-runner CI |
| **Plane 1: Edge / Routing** | JA4/JA4+, RPKI ROV drop mode, Privacy Pass (RFC 9576–9578), X25519MLKEM768 + MTC | `EXTERNAL_GATE` | Requires live edge/origin TLS 1.3 & BGP/RPKI deployment |
| **Plane 2: Policy & WAL** | Frozen 3-array LUT, `O_CREAT \| O_EXCL` nonce lock, durable `INTENT`-before-effect WAL, `SIGKILL` recovery | `VERIFIED` (local + CI) | `rcpt1425`, `rcpt1426`, `rcpt1427`, `rcpt1427SigkillCrash` (`60` iterations, `0` dupes, `0` orphan commits); GitHub Actions `#1–#9` green |
| **Plane 2: Vault & Ledger** | Non-destructive vault load, revision check, dead-PID lock reclaim, full offline ledger history | `VERIFIED` | Commits `c907691`, `3d40bdd`, `cf13bb9`, `2914dfe` (`vaultStore.test.ts` `5/5`, `runtimeManager.test.ts` `125/125`) |
| **Plane 2: Kernel Wall** | Live eBPF LSM (`bpf_override_return`), Landlock (<=16 layers), cgroups v2 (`23%/68%`), `BPF_MAP_TYPE_RINGBUF` | `KERNEL_GATED` | Requires Linux 6.x privileged host with BPF LSM enabled |
| **Plane 3: MicroVM & TEE** | Firecracker v1.18.0, AMD SEV-SNP / Intel TDX, IETF RATS (RFC 9334) | `HARDWARE_GATED` | Requires bare-metal KVM / Nitro / SEV-SNP / TDX host + patched TCB |
| **Plane 3: PKU (`WRPKRU`)** | Ring-3 memory protection keys vs. `mprotect` | `EXTERNAL_GATE` | `benchmarks/pku_vs_mprotect.c` ready; Azure/WSL2 masks `pku`/`ospke` (`mprotect(2x)` measured: `p50=3.506 µs / p99=5.067 µs` on Azure Linux CI; `p50=5.464 µs / p99=36.280 µs` on local WSL2) |
| **Plane 4: Air-Gap & EMSEC** | Optical data diodes (EAL 7+), SDIP-27 Level A, DVFS thermal defense, dual STO relays | `LAB_GATED` | Requires accredited TEMPEST chamber & physical Layer 1 hardware |
| **Plane 5: Attestation Gate** | Fail-closed rejection of forged `hardware_origin_attestation` (HTTP `422`) | `VERIFIED` | Commit `e9aacb2` (`adversarialGate.test.ts` `2/2 PASS`) |
| **Plane 5: PQC & On-Chain** | Base L2 `MLDSA44Verifier`, SLH-DSA FIPS 140-3 L3 HSM, Certora/Halmos formal proofs | `CHAIN_GATED` / `LAB_GATED` | Base Sepolia `84532` foundation contracts deployed; PQ validator & HSM remain separate milestones |

## Honest Note on External Numbers
Industry figures, CVE citations, gas estimates, and Phase 1–4 targets in the blueprint are architectural planning inputs — **not** measurements produced by this repository's CI. Only the rows marked `VERIFIED` / `SOFTWARE_VERIFIED` are proven by this repository's automated tests and GitHub Actions logs.
