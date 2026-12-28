# VEKLOM — Executive Investor Brief (Non-Confidential)

**One-Line Thesis:**  
*An AI agent may propose an action, but it must never be the authority that approves or stops consequential execution.*

## 1. The Problem
Enterprises deploying autonomous AI agents rely on probabilistic edge filters, in-band prompt guardrails, and user-space monitoring. These break down under obfuscation, ambient cloud permissions, slow-drip treasury drains, and disconnected/sovereign deployments where continuous cloud telemetry is unavailable.

## 2. The VEKLOM Architecture
A **single shared policy & evidence core** with **thin ecosystem-native adapters**:
- **5-Plane Protective Dome** (`veklom-sovereign-perimeter`): Deterministic fail-closed policy gates across outer coherence, kernel/memory bounds, MicroVM/TEE attestation, physical/EMSEC standards, and post-quantum/quorum governance — plus a thin **Windows-Native VBS/TPM posture adapter**.
- **Agent In A Box** (live on Cloudflare edge: `https://main.veklom-agent-in-a-box.pages.dev`): Approachable creative/simulation studio feeding the decoupled operations console over stateless MCP (`2026-07-28`) and inline default-deny authority.
- **On-Chain Proof Layer (Base Sepolia, Chain ID `84532`):** Four live contracts (`VeklomSafetyRegistry`, `VeklomEthicalSlashingDispatcher`, `VeklomAuthorityGate`, `OperatorStakingFactory`).

## 3. Honest Stage & Verified Evidence
| Layer | Status | Evidence |
| :--- | :--- | :--- |
| **Policy Engine, RCPT-1410 LUT & Windows Adapter** | **SOFTWARE_VERIFIED** | `31/31` unit & falsification tests, `tsc --noEmit` exit `0`, Vite build `424 ms`, canonical CLI `verify` exit `0` |
| **Agent In A Box Edge UI** | **LIVE** | HTTP `200` on `https://main.veklom-agent-in-a-box.pages.dev` |
| **Base Sepolia Testnet Contracts** | **LIVE (Testnet)** | Verified bytecode via `eth_getCode` on all 4 contracts (`84532`) |
| **Stripe Billing Sandbox** | **TEST_MODE** | 4 Payment Links created + HMAC-SHA256 webhook verifier (`3/3` tests) |
| **Kernel eBPF / VBS Enclave / TEMPEST / FIPS HSM** | **PARTNER_GATED** | Requires live Linux/Windows native binaries & accredited lab certification |

## 4. Commercial Motion (3-Tier PLG → Enterprise)
1. **Creator Pro (`$29/mo`):** Self-serve `Agent In A Box` studio, exports, local Copilot MCP bridge.
2. **Team (annual):** Shared workspaces, governed runs, OTel telemetry, receipt histories.
3. **Business / Sovereign (annual + services):** Dedicated deployment, inline authority policies, Québec Law 25 residency profiles, Windows/GCP/Azure native adapters, and partner-led certification.

## 5. What Capital Unlocks Next
1. Live **Linux 6.x `eBPF LSM`** + **signed Windows VTL 1 VBS Enclave** proof-of-concept prototypes.
2. Independent third-party security audit, formal verification (`Halmos` / `Certora`), and SOC 2 Type II readiness.
3. First regulated design-partner pilots (Canadian finance/health/infrastructure & Microsoft/Dell ecosystem partners).
