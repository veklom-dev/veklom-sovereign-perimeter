# Veklom Sovereign Perimeter — Red-Team Challenge (`RCPT-1427` WAL Boundary)

**Reward:** `[REWARD_AMOUNT_USD]` | **Submission Window:** `[SUBMISSION_WINDOW]`  
**Contact:** `[SECURITY_CONTACT_EMAIL]` | **PGP / Advisories:** `[PGP_KEY_OR_URL]`

---

## 1. Challenge Objective & Exact Scope

Veklom invites independent security researchers to falsify the cross-process write-ahead log (WAL) and exclusive nonce-lock finality invariants enforced by the **`rcpt1427`** perimeter boundary:

- **In-Scope Targets:**
  - `src/lib/rcpt1427MultiProcessWal.test.ts` (10-process `O_CREAT | O_EXCL` race, `exit(137)` crash points, reconciliation)
  - `src/lib/rcpt1427SigkillCrash.test.ts` (60-iteration async `SIGKILL`, `syncDir()`, torn-line WAL healing, disk state verification)
- **Predecessor Context (Out of Scope):** `src/lib/rcpt1426DurableWal.test.ts` is cited strictly as single-process predecessor context; it is **not** an in-scope falsification target because it omits `fsync(dirFd)` and `effects/*.done` artifact locking.

---

## 2. Falsification Win Conditions (Either Wins)

A submission qualifies for `[REWARD_AMOUNT_USD]` if it deterministically demonstrates **either** violation against the unmodified `rcpt1427` protocol (`nonces/{sha256(nonce)}.lock`, `wal.ndjson`, `effects/{sha256(nonce)}.done`) on a supported POSIX/Linux or Windows host:

1. **Duplicate External Effect on One Nonce:** Trigger **2 external effects on 1 `nonceKey`** — either `effects/{sha256(nonce)}.done` is created/executed twice (or more than once) for a single `nonceKey`, or two `COMMITTED` / `RECONCILED_COMMITTED` receipts are committed in `wal.ndjson` for one `nonceKey`.
2. **Orphan Commit Without Prior `INTENT`:** Cause a receipt (`COMMITTED` or `RECONCILED_COMMITTED`) to be committed in `wal.ndjson` **without a valid, hash-chained prior `INTENT` record** for that same `nonceKey`.

---

## 3. Explicit Exclusions

The following are **excluded** from bounty eligibility:
- Hardware CPU, DRAM, or storage controller faults (bit-flips, silent disk corruption).
- OS kernel, filesystem driver, or hypervisor bugs outside normal POSIX/Win32 syscall semantics.
- Full physical power-loss without disk write-cache flush (e.g., disabled barrier/FUA storage).
- The already-disclosed Windows NTFS limitation where `fsync(dirFd)` returns `EPERM`/`EINVAL`/`EBADF` and records `NTFS_DIR_FSYNC_NOOP_FALLBACK`.
- Modifying test assertions, worker scripts, or environment mocks to fabricate a failure.

---

## 4. Minimal Reproduction & Required PoC Format

Reproduce the baseline `rcpt1427` suites locally before building a PoC:

```bash
npm run verify-all
npx tsx --test src/lib/rcpt1427MultiProcessWal.test.ts src/lib/rcpt1427SigkillCrash.test.ts
```

**Required PoC Submission Package** (send encrypted to `[SECURITY_CONTACT_EMAIL]` via `[PGP_KEY_OR_URL]` within `[SUBMISSION_WINDOW]`):
1. **Environment:** OS/kernel (`uname -a` or Win32 build), filesystem type, Node.js version (`node -v`), and PRNG seed (`RCPT1427_SEED`).
2. **Deterministic Reproducer:** Self-contained script or patch demonstrating Win Condition 1 or 2 against the unmodified `rcpt1427` worker/reconcile invariants in `<= 60s`.
3. **Filesystem Evidence:** Raw `wal.ndjson`, directory listing of `nonces/` and `effects/`, and stdout/stderr logs proving the duplicate effect or orphan commit.
