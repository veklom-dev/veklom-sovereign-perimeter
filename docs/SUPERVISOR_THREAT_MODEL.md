# Threat Model — VEKLOM Independent Supervisor

**Scope:** The out-of-band supervisory control plane sitting between an autonomous AI agent and consequential system/network/treasury actions.

## 1. Trust Boundaries
- **Untrusted Domain:** Agent process, generated code, tool outputs, web/MCP inputs, and VTL 0 user-mode callers.
- **Trusted Control Plane:** Separate supervisor process/cgroup (Linux) or signed VTL 1 VBS Enclave (Windows) holding policy rules, monotonic epoch state, and containment authority.
- **External / Off-Host Anchor:** Immutable Base L2 contracts (`VeklomAuthorityGate.sol`, live on Base Sepolia Chain ID `84532`) and multi-party quorum signers (`3-of-N` / `8-of-N`).

## 2. Primary Threats & Mitigations

| Threat | Attack Vector | Mitigation | Residual Risk / Honest Limit |
| :--- | :--- | :--- | :--- |
| **Policy Bypass / Obfuscation** | Base64, string slicing, reflection evading lexical filters | Enforce at resolved syscall / typed capability boundaries, not raw text | Kernel rules only cover interfaces they actually hook |
| **Unconfirmed Halt (TOCTOH)** | Thread enters `TASK_UNINTERRUPTIBLE` or spawns orphaned forks during `SIGSTOP` | Treat `cgroup.freeze` as an async transition; confirm `frozen 1` in `cgroup.events` | Hardware I/O latency still bounds final halt time |
| **Telemetry Blinding** | User-mode ETW hooking/patching (`EtwEventWrite` RET patch) | Use privileged kernel telemetry (ETW-TI / eBPF) isolated from untrusted processes | Compromised VTL 0 can still delay or drop unbuffered messages |
| **Debuggable Enclave / Pointer Alias** | `ENCLAVE_VBS_FLAG_DEBUG` or modifying VTL 0 buffers mid-`CallEnclave` | Reject debug flags in production; validate pointer ranges outside VTL 1 & copy-in | Requires native signed Windows enclave binary |
| **Stale / Replayed Permits** | Re-submitting an expired authorization token after containment | Monotonic epoch fencing (`E_cmd > E_sys`), `HTTP 423` fail-closed reject | Depends on synchronized, non-rolled-back epoch state |
| **Correlated Verifier Failure** | Pairing same-family LLM worker + verifier (~90% co-failure reported) | Deterministic bytecode/policy sinks (Law 0) + cross-family review | Deterministic rules can still contain authoring bugs |
| **Economic Slow-Drip Drain** | Hundreds of sub-threshold micro-transfers beneath static cap | Combine per-tx velocity decay **with** hard cumulative epoch spend caps | Single decay curve alone doesn't replace cumulative caps |
| **Host-Root Compromise** | Attacker already holds Ring 0 / hypervisor root before deployment | Hardware Secure Boot, TPM 2.0 PCR binding, MicroVM/TEE, off-host L2 gate | Software-only supervisors cannot defeat pre-existing host root |

## 3. Explicit Non-Goals
- Does **not** claim "impenetrable" or "zero-microsecond" execution.
- Does **not** assume WSL2 containment protects the Windows host.
- Does **not** replace accredited hardware labs for physical/EMSEC/TEMPEST certification.
