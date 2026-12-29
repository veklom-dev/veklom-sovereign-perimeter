<div align="center">

# VEKLOM Sovereign Perimeter
### Fail-closed deterministic execution boundary, crash-safe WAL, and encrypted vault for governed AI agents.

**A VEKLOM Technology Product**

[Live Dome Demo](https://dome.veklom.com/) |
[Website](https://veklom.com/) |
[Assurance Scorecard](./ASSURANCE_SCORECARD.md) |
[Red-Team Bounty](./RED_TEAM_BOUNTY.md) |
[Manifest](./veklom.yaml)

</div>

---

## 01. Corporate & Product Identity

| Field | Value |
| --- | --- |
| Legal Entity | Veklom Inc. |
| Jurisdiction | Canada |
| Corporate Statute | Canada Business Corporations Act (CBCA) |
| Product | VEKLOM Sovereign Perimeter (5-Plane Protective Dome) |
| Product ID | `VKLM-DOME-001` |
| Division | Cyber-Physical Containment & Authority |
| Repository Type | Source & Reproducible Verification |
| Product Version | `1.0.0-gate3` |
| Standard | `VGS-004` (`1.0.0-draft`) |
| Development Status | `PREVIEW` |
| Verification Status | `VERIFIED` (software baseline; hardware `WRPKRU` marked `EXTERNAL_GATE`) |
| License | Pending formal corporate review |
| Maintainer | `anthony@veklom.com` |
| Last Reviewed | `2026-12-28` |

Corporate identity verification:
- Legal name: **Veklom Inc.**
- Corporation ID: **`CBCA #1846466-9`** (CBCA Request ID `21675841`)
- Verification date: `2026-12-28`

*Corporate identity does not establish ownership of every asset contained in this repository.*

### Verification Status & Open Gates

| Surface | Status | Scope |
|---|---|---|
| TypeScript check, test suite & production build | `VERIFIED_LOCAL` | Reproducible via `npm run lint`, `npm test`, `npm run build` |
| Hosted CI workflows | `CI_CONFIGURED` | `.github/workflows/ci.yml` and `.github/workflows/vgs-004.yml` |
| Hardware `WRPKRU` / PKU enforcement | `OPEN_HARDWARE_GATE` | Marked `EXTERNAL_GATE` until verified on an unmasked Linux host |
| Legal IP & commercial license review | `OPEN_LEGAL_GATE` | `approved_for_publication: false` in `veklom.yaml` pending counsel sign-off |

---

## 02. Executive Overview

**VEKLOM Sovereign Perimeter** enforces deterministic, fail-closed execution control before autonomous AI agents or untrusted operations mutate state, write files, or trigger external side effects. It combines a deeply frozen 3-array constant-time policy lookup table (`RCPT-1423` / `RCPT-1424-B`), an exclusive `O_CREAT | O_EXCL` nonce lock and durable `INTENT`-before-effect write-ahead log (`RCPT-1425..1427`), fail-closed hardware-attestation rejection (`HTTP 422`), and non-destructive encrypted vault storage (`AES-256-GCM`).

### Who is it for?
- Enterprise security teams evaluating fail-closed AI agent execution boundaries.
- Platform engineers requiring reproducible, cross-platform (`ubuntu-latest` + `windows-latest`) verification harnesses.
- Technical partners and reviewers auditing exact claims (`VERIFIED` vs. `EXTERNAL_GATE`).

### Who is it not for?
- Teams seeking certified hardware TEMPEST / FIPS 140-3 Level 3 HSM appliances from software alone.

---

## 03. Capabilities & Maturity

| ID | Capability | Status | Evidence |
| --- | --- | --- | --- |
| `VKLM-CAP-001` | Frozen 3-array constant-time policy LUT (`RCPT-1423` / `RCPT-1424-B`) | `VERIFIED` | [rcpt1424FrozenLut.test.ts](./src/lib/rcpt1424FrozenLut.test.ts) |
| `VKLM-CAP-002` | Exclusive `O_CREAT \| O_EXCL` nonce lock & crash-safe WAL (`RCPT-1425..1427`) | `VERIFIED` | [rcpt1427SigkillCrash.test.ts](./src/lib/rcpt1427SigkillCrash.test.ts) |
| `VKLM-CAP-003` | Fail-closed HTTP `422` on forged/unverified `hardware_origin_attestation` | `VERIFIED` | [adversarialGate.test.ts](./src/server/adversarialGate.test.ts) |
| `VKLM-CAP-004` | Non-destructive encrypted vault, revision lock, dead-PID lock reclaim | `VERIFIED` | [vaultStore.test.ts](./src/server/vaultStore.test.ts) |
| `VKLM-CAP-005` | Full offline ledger history past 120 blocks (`125/125` verified) | `VERIFIED` | [runtimeManager.test.ts](./src/server/runtimeManager.test.ts) |
| `VKLM-CAP-006` | Hardware PKU (`WRPKRU`) vs. `mprotect` benchmark | `EXTERNAL_GATE` | [pku_vs_mprotect.c](./benchmarks/pku_vs_mprotect.c) |

---

## 04. Architecture & Live Demo

- **Live Zero-Input Demo (5-Ring Dome Radar):** https://dome.veklom.com/
- **Blueprint Status Matrix:** [docs/PROTECTIVE_DOME_BLUEPRINT_2026.md](./docs/PROTECTIVE_DOME_BLUEPRINT_2026.md)
- **Supporting Research Annex (Outside v1.0 Boundary):** [docs/ANNEX_MATH_ASSURANCE_AND_QUANTUM_CO2_V0_1.md](./docs/ANNEX_MATH_ASSURANCE_AND_QUANTUM_CO2_V0_1.md)
- **Locked Local Port:** `8400` (`server.ts`)

---

## 05. Quick Start & Verification

```bash
npm install
npm run verify-all
npm run build
```

Dual-runner GitHub Actions CI (`ubuntu-latest` + `windows-latest`): [ci.yml](./.github/workflows/ci.yml)

---

## 06. Reproducibility & Evidence

- **Assurance Scorecard:** [ASSURANCE_SCORECARD.md](./ASSURANCE_SCORECARD.md)
- **Red-Team Challenge:** [RED_TEAM_BOUNTY.md](./RED_TEAM_BOUNTY.md)
- **Fresh Machine Setup:** [SETUP_FRESH_MACHINE.md](./SETUP_FRESH_MACHINE.md)
- **Verified CI Runs:** https://github.com/veklom-dev/veklom-sovereign-perimeter/actions

---

## 07. Machine Discovery

- **Canonical Manifest:** [veklom.yaml](./veklom.yaml)
- Discovery metadata is descriptive only and grants no execution authority, source access beyond what is public, or licensing rights.

---

## 08. Federal Incorporation Disclaimer

Veklom Inc. is a Canadian corporation incorporated under the Canada Business Corporations Act. Federal incorporation does not constitute Government of Canada endorsement, regulatory certification, approval of software or security claims, patent protection, trademark registration, automatic transfer of intellectual property, or a guarantee of commercial or technical performance.

---

<div align="center">

**VEKLOM**
*Where Cloud Meets Its Private Side.*
Canadian Technology · Governed Execution · Sovereign Infrastructure
https://veklom.com · Standard: `VGS-004` (`1.0.0-draft`) · Last Reviewed: `2026-12-28`

</div>
