# VEKLOM Independent Supervisor & Containment — Phased Implementation Roadmap

**Principle:** Every gate must produce reproducible evidence before the next begins.  
**Core Rule:** *An AI agent can request an action, but it must never be the authority that approves or stops consequential execution.*

---

## Gate 1 — Agent Capability Restrictions (Software Verified)
- **Deliverable:** Default-deny policy evaluator (`authorityPolicy.ts`, `protectiveDomeEngine.ts`, `rcpt1410Guard.ts`) + Windows host posture gate (`windowsNativeAdapter.ts`).
- **Acceptance Criterion:** Unauthorized, malformed, non-finite (`NaN`/`Infinity`), and out-of-bounds actions deterministically return `BLOCK` / `policy_refusal`.
- **Status Today:** **PASS** — `31/31` unit & falsification tests green in `veklom-sovereign-perimeter` (`0` type errors, clean Vite build).

## Gate 2 — Independent Supervisor Isolation (Next Build)
- **Deliverable:** Run the policy/containment supervisor in a separate OS process/cgroup (Linux) or VTL 1 VBS Enclave (Windows), outside the agent's authority domain.
- **Acceptance Criterion:** Hostile agent cannot modify supervisor memory, policy rules, or credentials.

## Gate 3 — Confirmed Process Containment
- **Deliverable:** Atomic containment state machine: issue freeze (`cgroup.freeze = 1` on Linux, or job/process suspension on Windows) → **poll/confirm** `frozen 1` in `cgroup.events` rather than assuming instantaneous halt.
- **Acceptance Criterion:** Entire process tree (including forks and threads in `TASK_UNINTERRUPTIBLE`) confirmed halted with measured p50/p99 latency.

## Gate 4 — Durable, Tamper-Evident Evidence
- **Deliverable:** Sequenced event pipeline: lock-free ring buffer (`BPF_MAP_TYPE_RINGBUF` or SPSC `SharedArrayBuffer`) feeding **durable** hash-chained storage (not ring buffer alone).
- **Acceptance Criterion:** Zero silent loss on backpressure, explicit overflow counter, and offline verifiable digest chain.

## Gate 5 — Epoch Fencing & Recovery Control
- **Deliverable:** Monotonic epoch increment (`E_sys ← E_sys + 1`) on every containment event; reject stale/replayed permits with `HTTP 423`.
- **Acceptance Criterion:** Stale authorization tokens captured before containment are deterministically rejected after recovery.
