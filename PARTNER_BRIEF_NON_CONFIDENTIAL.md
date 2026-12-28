# Veklom — Non-Confidential Partner Research Brief

**Classification:** PUBLIC / NON-CONFIDENTIAL (Safe for external research & preliminary partner evaluation)  
**Prepared For:** Enterprise Infrastructure & Hardware Partner Review  
**Scope:** Architecture Overview, Verification Status, and Partner Evaluation Questions

---

## 1. Executive Summary

Veklom is building a deterministic cyber-physical containment and operator command architecture organized around two tightly coupled layers:

1. **The 5-Plane Protective Dome** — A defense-in-depth blueprint moving critical containment decisions out of probabilistic edge filters and in-band AI prompts into deterministic, fail-closed policy gates spanning network routing, OS kernel enforcement, MicroVM/TEE isolation, physical/EMSEC boundaries, and post-quantum governance.
2. **The Veklom Modular Command Factory** — A spatial operator console built around a dual-layer split: a low-fatigue, zero-copy visual layer (`SharedArrayBuffer` + `Atomics` double-buffering) on top of deterministic machine-to-machine policy contracts underneath, designed for 4–6 hour Follow-the-Sun shifts and tiered operator certification.

---

## 2. The 5 Concentric Planes (At a Glance)

| Plane | Focus | Core Controls / Standards Referenced | Current Verification Status |
| :--- | :--- | :--- | :--- |
| **Plane 1** | Outer Perimeter Coherence | JA4/JA4+ correlation, MaxMind anonymizer scoring, RPKI ROV drop mode, FIDO2 / Privacy Pass (RFC 9576–9578), finite-only RMP checks | Policy logic verified in unit tests; live edge proxy pending |
| **Plane 2** | Out-of-Band Kernel Wall | `eBPF LSM` (`bpf_override_return`), `cgroups v2` 23%/68% QoS + PSI OOM warning, `Landlock ≤ 16` layers, ring-buffer WAL | Policy logic verified in unit tests; Linux 6.x host testing pending |
| **Plane 3** | MicroVM & Hardware TEE | Firecracker MicroVMs, host-mediated egress chokepoints, AMD SEV-SNP / Intel TDX, IETF RATS (`RFC 9334`) attestation | Policy logic verified in unit tests; bare-metal hardware attestation pending |
| **Plane 4** | Physical Air-Gap & EMSEC | Optical data diodes (one-way export), accredited CDS (bidirectional), NATO SDIP-27 Level A (`> 100 dB`), dual STO1/STO2 (`< 2.0 ms`) | Policy logic verified in unit tests; accredited lab/hardware testing pending |
| **Plane 5** | Post-Quantum & Governance | `X25519MLKEM768` (`RFC 10024`), SLH-DSA cold roots, Base L2 `ML-DSA-44` verification gate, `3-of-N` / `8-of-N` multi-party quorum | Crypto unit tests verified; on-chain deployment & FIPS 140-3 L3 HSM pending |

---

## 3. What Is Proven Today vs. Partner-Gated

We separate **software-verified logic** from **hardware/lab-certified assurance**:

- **Proven in software today:** Deterministic policy engines for Planes 1–5, constant-time bitwise LUT guard (`RCPT-1410`), SPSC double-buffered `SharedArrayBuffer` ring (tested to 100,000 sequential swaps with 0% tearing), cryptographic unit primitives (RFC 8785, AES-256-GCM, Ed25519 + hybrid sig, Merkle proofs, TOTP MFA, `scrypt`, SSRF guard), bilingual `en-CA` / `fr-CA` console, and a canonical CLI (`status`, `verify`, `--json`).
- **Requires specialized infrastructure / partners:** Live Linux 6.x `eBPF LSM` stress tests under `TASK_UNINTERRUPTIBLE` I/O, Firecracker + SEV-SNP/TDX bare-metal attestation, Base L2 smart-contract formal verification (Halmos/Certora), TEMPEST chamber certification (`1 kHz–10 GHz`), EAL 7+ optical data diodes, and CMVP-validated FIPS 140-3 Level 3 HSMs.

---

## 4. High-Value Research Areas for Enterprise Infrastructure Partners

For reviewers with deep enterprise server, hardware, and datacenter experience (e.g., Dell-scale infrastructure):

1. **Bare-Metal TEE & BIOS Baseline:** How to enforce locked BIOS memory routing and minimum TCB/microcode floors at fleet scale via IETF RATS (`RFC 9334`).
2. **Kernel & MicroVM Hosting:** Reference server profiles for running Firecracker MicroVMs + `eBPF LSM` + `cgroups v2` (23%/68% QoS) with predictable tail latency.
3. **Physical / Air-Gap Boundary Packaging:** Rack-level optical data diode integration and accredited Cross-Domain Solution (CDS) topologies.
4. **Operator Console & Training Tiers:** Mapping Tier 1 (Triage), Tier 2 (Cross-System Specialist), and Tier 3 (Critical Sign-Off / Quorum) to enterprise SOC/NOC shift structures.

---

## 5. Ownership & Responsibility Matrix

| Layer / Deliverable | Primary Owner | Partner / Third-Party Role | Customer / Operator Role |
| :--- | :--- | :--- | :--- |
| **5-Plane Policy Contracts, LUT Guard & CLI** | **Veklom** | Independent code review / red-team audit | Configure approved thresholds & deploy |
| **Operator Console (`Slot A/B`, `en-CA` / `fr-CA`)** | **Veklom** | UX / accessibility review | Tier 1–3 shift operation & training |
| **Bare-Metal Servers, BIOS Locks & TEE Fleet** | **Infrastructure Partner** | Hardware supply, firmware baseline, RATS attestation | Physical datacenter access & power |
| **Linux Kernel Enforcement (`eBPF LSM`, `cgroups v2`)** | **Joint (Veklom + Kernel Eng.)** | Distribution hardening & kernel QA | Host patching & change control |
| **Optical Data Diodes, CDS, TEMPEST & FIPS HSMs** | **Accredited Hardware Lab** | Certification (`SDIP-27 A`, `EAL 7+`, `FIPS 140-3 L3`) | Physical zoning & key-custody quorum |
| **On-Chain Governance (`VeklomAuthorityGate.sol`)** | **Joint (Veklom + Formal Auditors)** | Halmos / Certora formal verification & audits | `3-of-N` / `8-of-N` institutional signers |

---

## 6. Failure & Incident Escalation Contract ("What Happens When Something Breaks")

All five planes operate **fail-closed** — uncertainty, malformed input (`NaN` / `Infinity` / `null`), stale attestation nonces, or unverified TCB states always deny execution rather than passing through.

1. **Automated Containment (Sub-Millisecond):** Policy violations return `BLOCK` or trigger `E-STOP (HTTP 423)` with a deterministic rule ID and bitmask (`0x80000000` schema/numeric, `0x40000000` E-Stop, `0x00000001`–`0x00000007` RCPT-1410 LUT).
2. **Tier 1 Triage (`Slot B`):** Sees `RED` shift cue and rule ID; cannot hide, delete, or override `Zone 1` locks.
3. **Tier 2 Engineering Escalation (`Slot A`):** Inspects full telemetry, epoch counter, and `ASSURANCE_SCORECARD.md` status; verifies whether the issue is an operational input spike or a gated infrastructure fault.
4. **Tier 3 Quorum Recovery (`3-of-N` / `8-of-N`):** Clearing a high-impact halt or updating core policy requires independent multi-party cryptographic approval — no unilateral single-operator override.

---

## 7. Legal & Compliance Boundary (No Overclaiming)

- This brief describes a **software-verified reference architecture and policy engine**.
- It does **not** constitute government accreditation, TEMPEST certification, FIPS 140-3 validation, or a production security warranty.
- Any formal compliance claim (e.g., `NIST IR 8547`, `CNSA 2.0`, `EU AI Act Art. 14`, `SDIP-27 Level A`) requires independent third-party testing against the target deployment hardware and environment.

---

## 8. What Is Intentionally Excluded From This Brief

To protect security and IP, this non-confidential brief excludes: proprietary source code, private keys/secrets, internal vault schemas, customer/partner data, and unredacted internal audit transcripts.
