# Deterministic Distributed Fault Simulation & Replay (`machine/fault_sim.mbt`, `machine/dist_fixture.mbt`)

`kernel.mbt` provides an opt-in, fully deterministic distributed fault-injection and replay substrate built directly on `MachinePool` (generational `MachineId`, lazy virtual clock, ready queue), `MachineTemplate` CoW forks, and real RV32I Linux-ABI guests.

## Architecture & Guarantees

- **Opt-In & Zero Normal-Path Mutation**: All fault scheduling lives in `FaultBus` (`machine/fault_sim.mbt`). Existing `Machine`, `MachinePool`, `MachineSnapshot`, `VirtualNetwork`, and `FoolBatch*` APIs remain unchanged.
- **Deterministic Total Ordering**: Scheduled transport events are popped from a binary min-heap ordered strictly by `(deliver_at_ns, event_id, src_node, dst_node, seq)`. Host wall-clock telemetry (`wall_ms`, `rss_peak_kib`) is never mixed into `canonical_trace_digest` or `terminal_state_digest`.
- **Planned vs. Observed Accounting & Genuine Scale Delivery Boundary**: Every `FaultRule` tracks `planned_count` separately from `observed_applied` and emits per-event `target_site`, `EventOutcome`, and numeric `outcome_arg`. In both core scenarios and the 0..1,000,000 scale harness, the planned fault schedule is computed independently before execution and every request/response traverses `FaultBus::send` + `FaultBus::drain_due` (so `Delay` takes effect strictly before guest reception, `Drop` suppresses delivery until logical timeout/retry, and `Duplicate` delivers a second frame observed by the RV32I guest). Schedule and trace digests hash only actual expanded rules and observed events (never the raw seed value).
- **Tamper-Evident Independent Auditor (`tools/audit_fault_sim.py`)**: Safe under `python3 -O -B`. Recomputes FNV-1a 64-bit `trace_sample_digest` on every run and full `canonical_trace_digest` + trace-to-summary counter reconciliation on every complete-trace run (`trace_complete=true`), enforces strict `planned_fault_mode` (`exact` vs `window`), rejects duplicate/corrupted rows, and validates exact expected matrix completeness (`--mode ci-smoke | pr-verify | full-1m`).
- **Real RV32I Distributed Service Guest (`/bin/kv_service_guest`)**:
  - Executes RV32I instructions in `Rv32Engine` over Linux-ABI `RingPipe` FD 0 / FD 1 (`SYS_READ`, `SYS_WRITE`, `SYS_EXIT_GROUP`).
  - Maintains a 16-entry idempotency table, `commit_count`, and 32-bit `state_acc` inside guest stack memory (`GuestMem` CoW pages).
  - **Transport vs. Commit Semantics**: Transport is **at-least-once** (logical-clock retries on timeout); application commit is **exactly-once per `op_id`** within the guest's idempotency window.
  - **Crash / Restart & Durability Boundary**: `CrashRestart` destroys the live guest via `MachinePool::destroy` (invalidating stale `MachineId` handles) and respawns from `MachineTemplate::fork` plus explicit durable WAL recovery (`KV_FLAG_RECOVER_WAL`). Only operations durably flushed to the WAL before `crash_at_ns` survive restart; in-flight/uncommitted requests are volatile.
  - **Snapshot Capability Guards Preserved**: `Machine::try_snapshot()` continues to reject `OpenSockets` and `OpenEpoll` fail-closed.

## Five Core Scenarios

1. `normal_req_resp` — Clean request/response baseline; 3 commits, 0 retries/drops/timeouts.
2. `resp_drop_retry_idempotent` — Service commits `op_id=1`, `RESP` is dropped, client retries on logical timeout, RV32 guest returns `KV_STATUS_IDEMPOTENT_REPLAY` without double-committing.
3. `delay_reorder_duplicate` — Deterministic `Reorder`, `Duplicate`, and `Delay` with seed-dependent jitter; proves order-convergent state and zero double commits.
4. `partition_heal_converge` — Bidirectional link partition `[10ms, 28ms)` drops attempts with `AppliedPartitionDrop`; post-heal retries converge cleanly.
5. `crash_restart_recovery` — Guest crash at `15ms` + stale `MachineId` rejection + template restart + WAL recovery at `24ms`: proves durable pre-crash commit replay (Op 1), post-restart recovery of in-flight op (Op 2), and deterministic timeout during outage when retry budget expires (Op 3).

## Non-Goals & Scope Boundaries

- Fault injection runs **strictly inside the in-process virtual environment** and never touches external hosts or services.
- Live TCP/UDP socket state migration, kernel `epoll` checkpoint/restore, multi-process `fork` snapshots, and full Linux kernel ABI parity are **not** claimed.
- Physical GPU acceleration is out of scope for this round.

## Reproduction Commands

```bash
# Multi-target check & unit tests (includes all 5 scenarios, replay, seed divergence, negative controls)
moon check --deny-warn --target native
moon check --deny-warn --target js
moon check --deny-warn --target wasm-gc
moon test --target native
moon test --target js
moon test --target wasm-gc

# Fail-closed Python auditor negative tests (python3 -O safe)
python3 -O -m unittest tools/test_audit_fault_sim.py -v

# Native release CLI: 5 scenarios across multiple seeds + fail-closed audit
moon build --release --target native bench_cli
./_build/native/release/build/bench_cli/bench_cli.exe fault-scenarios 42 --check --json > /tmp/r6_42.jsonl
./_build/native/release/build/bench_cli/bench_cli.exe fault-scenarios 101 --check --json > /tmp/r6_101.jsonl
python3 -O tools/audit_fault_sim.py --file /tmp/r6_42.jsonl --file /tmp/r6_101.jsonl

# Staged scale sweep up to 1,000,000 active guests (each replayed 2x)
./_build/native/release/build/bench_cli/bench_cli.exe fault-scale 10000 10000 on 42 2 --check --json
./_build/native/release/build/bench_cli/bench_cli.exe fault-scale 1000000 1000000 on 42 2 --check --json
```
