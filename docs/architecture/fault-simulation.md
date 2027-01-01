# Deterministic Distributed Fault Simulation & Replay (`machine/fault_sim.mbt`, `machine/dist_fixture.mbt`)

`kernel.mbt` provides an opt-in, fully deterministic distributed fault-injection and replay substrate built directly on `MachinePool` (generational `MachineId`, lazy virtual clock, ready queue), `MachineTemplate` CoW forks, and real RV32I Linux-ABI guests.

## Architecture & Guarantees

- **Opt-In & Zero Normal-Path Mutation**: All fault scheduling lives in `FaultBus` (`machine/fault_sim.mbt`). Existing `Machine`, `MachinePool`, `MachineSnapshot`, `VirtualNetwork`, and `FoolBatch*` APIs remain unchanged.
- **Deterministic Total Ordering**: Scheduled transport events are popped from a binary min-heap ordered strictly by `(deliver_at_ns, event_id, src_node, dst_node, seq)`. Host wall-clock telemetry (`wall_ms`, `rss_peak_kib`) is never mixed into `canonical_trace_digest` or `terminal_state_digest`.
- **Planned vs. Observed Accounting & Genuine Scale Delivery Boundary**: Every `FaultRule` tracks `planned_count` separately from `observed_applied` and emits per-event `target_site`, `EventOutcome`, and numeric `outcome_arg`. In both core scenarios and the 0..1,000,000 scale harness, the planned fault schedule is computed independently before execution and every request/response traverses `FaultBus::send` + `FaultBus::drain_due` (so `Delay` takes effect strictly before guest reception, `Drop` suppresses delivery until logical timeout/retry, and `Duplicate` delivers a second frame observed by the RV32I guest). Schedule and trace digests hash only actual expanded rules and observed events (never the raw seed value).
- **Tamper-Evident Independent Auditor (`tools/audit_fault_sim.py`)**: Safe under `python3 -O -B`. Recomputes FNV-1a 64-bit `trace_sample_digest` on every run and full `canonical_trace_digest` + trace-to-summary counter reconciliation on every complete-trace run (`trace_complete=true`), enforces strict `planned_fault_mode` (`exact` vs `window`), rejects duplicate/corrupted rows, validates exact expected matrix completeness (`--mode ci-smoke | pr-verify | full-1m`), and verifies expected `git_sha` / `base_sha` / `toolchain` / ELF digest / seed matrix via `--expected-git-sha`, `--expected-base-sha`, `--expected-toolchain`.
- **Full Sequential Evidence Stream for Truncated (1M) Runs**: `fault-scale ... --stream-dir=<dir>` writes a bounded-memory sequential `.fstream` file per run: a header line (`KMBT_FAULT_STREAM_V1`), fixed 80-byte records containing every actual send/receive/fault action with exact `event_id` / tick / endpoints / op_id / seq / target site / outcome / argument / transport payload, every guest result (idx/op/key/val/independent oracle accumulator/commit/replay/retry/delivery timing), and a terminal footer with digests and counters. The manifest records the stream basename, byte count, SHA-256, and record count. The auditor streams the file (never loading the full trace into memory), independently regenerates the expected fault schedule from `(seed, total_guests, active_guests, fault_enabled)`, recomputes canonical/sample/terminal digests over every event and guest result, validates payload bytes against the independent KV oracle, event ordering/uniqueness/completeness, per-guest fault effects, counters, byte count, SHA-256, and footer consistency. The bounded trace sample remains `<= 256` entries. `tools/mutate_fault_stream_negatives.py` takes a real 1M artifact and generates single-field/single-record mutations (digests, HEAD/base, byte count, stream SHA, tail/middle events, payload, missing/duplicate/reordered records, guest result, footer, planned/observed) requiring the original to PASS and every mutated copy to exit non-zero under `python3 -O`.
- **Normal-Path A/B Regression Gate**: see `docs/architecture/normal-path-ab-gate.md` and `tools/ab_normal_path_gate.py` / `tools/ab_normal_path_gate_config.json`. Thresholds and fail-closed criteria are predefined before measurement; mandatory CI runs 25 paired alternating trials after warmup and rejects missing/bad samples, condition mismatches, threshold excess, statistically significant regression, and uncertain confidence intervals.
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
mkdir -p /tmp/r006_streams
./_build/native/release/build/bench_cli/bench_cli.exe fault-scale 10000 10000 on 42 2 --check --json --stream-dir=/tmp/r006_streams
./_build/native/release/build/bench_cli/bench_cli.exe fault-scale 1000000 1000000 on 42 2 --check --json --stream-dir=/tmp/r006_streams
# Truncated traces require the stream evidence file; the auditor rejects a
# missing/absent stream (fail-closed) and independently recomputes every digest.
python3 -O tools/audit_fault_sim.py --file /tmp/r006_42.jsonl --file /tmp/r006_101.jsonl
# Real 1M mutation negatives (requires a real 1M artifact directory):
python3 -O tools/mutate_fault_stream_negatives.py --artifact-dir /tmp/r006_streams --manifest /tmp/r006_streams/scale_1m.jsonl --fault-mode on --jobs 4 --out-summary /tmp/r006_streams/negatives.json
```
