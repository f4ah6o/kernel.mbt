#!/usr/bin/env python3
"""Fail-closed independent auditor for kernel.mbt R006 fault simulation manifests.

Safe under `python3 -O -B` (never relies on `assert` statements).
Validates:
- Versioned manifest schema (`schema_version == 1`, `manifest_kind == "kernel_mbt_fault_sim_v1"`)
- Strict non-bool integer and overflow/range bounds
- Separation of intentional drops vs unexplained missing, intentional duplicates vs double commits
- Planned vs observed fault accounting
- Replay consistency (`replay_runs >= 2` and digest/state/outcome match flags)
- Full-verification vs sample-only distinction (`full_verification == True` & `verified_unique_guests == active_guests`)
- Trace sample monotonic logical ticks and strictly increasing event IDs
- Seed divergence across distinct seeds under fault injection
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

SCHEMA_VERSION = 1
MANIFEST_KIND = "kernel_mbt_fault_sim_v1"
MAX_I64 = (1 << 63) - 1
MAX_GUESTS = 10_000_000
TRACE_SAMPLE_CAP = 256


class AuditError(Exception):
    pass


def require(cond: bool, msg: str, ctx: str) -> None:
    if not cond:
        raise AuditError(f"[{ctx}] {msg}")


def require_bool(obj: dict[str, Any], key: str, ctx: str) -> bool:
    require(key in obj, f"missing required boolean field '{key}'", ctx)
    val = obj[key]
    require(isinstance(val, bool), f"field '{key}' must be bool, got {type(val).__name__}", ctx)
    return val


def require_int(
    obj: dict[str, Any],
    key: str,
    ctx: str,
    *,
    min_val: int = 0,
    max_val: int = MAX_I64,
) -> int:
    require(key in obj, f"missing required integer field '{key}'", ctx)
    val = obj[key]
    require(
        isinstance(val, int) and not isinstance(val, bool),
        f"field '{key}' must be int (not bool), got {type(val).__name__}",
        ctx,
    )
    require(min_val <= val <= max_val, f"field '{key}'={val} out of bounds [{min_val}, {max_val}]", ctx)
    return val


def require_hex_digest(obj: dict[str, Any], key: str, ctx: str) -> str:
    require(key in obj, f"missing required digest field '{key}'", ctx)
    val = obj[key]
    require(isinstance(val, str) and val.startswith("0x") and len(val) == 18, f"invalid hex64 digest '{key}': {val!r}", ctx)
    try:
        int(val[2:], 16)
    except ValueError as exc:
        raise AuditError(f"[{ctx}] non-hex digest '{key}': {val!r}") from exc
    return val


def audit_record(rec: dict[str, Any], ctx: str, *, require_replay: bool = True) -> None:
    require(isinstance(rec, dict), "record must be JSON object", ctx)
    sv = require_int(rec, "schema_version", ctx, min_val=1, max_val=100)
    require(sv == SCHEMA_VERSION, f"unsupported schema_version={sv}, expected {SCHEMA_VERSION}", ctx)
    require(rec.get("manifest_kind") == MANIFEST_KIND, f"unexpected manifest_kind={rec.get('manifest_kind')!r}", ctx)

    ok = require_bool(rec, "ok", ctx)
    oracle_ok = require_bool(rec, "oracle_ok", ctx)
    require(ok, "record reports ok=false", ctx)
    require(oracle_ok, "record reports oracle_ok=false", ctx)

    fault_enabled = require_bool(rec, "fault_enabled", ctx)
    full_ver = require_bool(rec, "full_verification", ctx)
    require(full_ver, "sample-only run cannot satisfy full verification contract", ctx)

    require_hex_digest(rec, "guest_elf_digest", ctx)
    require_hex_digest(rec, "fault_schedule_digest", ctx)
    require_hex_digest(rec, "canonical_trace_digest", ctx)
    require_hex_digest(rec, "terminal_state_digest", ctx)
    require_int(rec, "seed", ctx, min_val=-MAX_I64, max_val=MAX_I64)
    require_int(rec, "final_logical_tick_ns", ctx, min_val=0)

    total_guests = require_int(rec, "total_guests", ctx, min_val=0, max_val=MAX_GUESTS)
    active_guests = require_int(rec, "active_guests", ctx, min_val=0, max_val=total_guests)
    worker_count = require_int(rec, "worker_count", ctx, min_val=1, max_val=1024)
    _ = worker_count

    verified_unique = require_int(rec, "verified_unique_guests", ctx, min_val=0, max_val=total_guests)
    dup_visits = require_int(rec, "duplicate_visits", ctx, min_val=0)
    require(verified_unique == active_guests, f"verified_unique_guests ({verified_unique}) != active_guests ({active_guests})", ctx)
    require(dup_visits == 0, f"duplicate_visits must be 0, got {dup_visits}", ctx)

    issued = require_int(rec, "issued_ops", ctx, min_val=0)
    received = require_int(rec, "received_reqs", ctx, min_val=0)
    transport = require_int(rec, "transport_events", ctx, min_val=0)
    int_drops = require_int(rec, "intentional_drops", ctx, min_val=0)
    part_drops = require_int(rec, "partition_drops", ctx, min_val=0)
    unexplained = require_int(rec, "unexplained_missing", ctx, min_val=0)
    int_dups = require_int(rec, "intentional_duplicates", ctx, min_val=0)
    double_commits = require_int(rec, "double_commits", ctx, min_val=0)
    retried = require_int(rec, "retried_ops", ctx, min_val=0)
    completed = require_int(rec, "completed_ops", ctx, min_val=0)
    timed_out = require_int(rec, "timed_out_ops", ctx, min_val=0)
    unique_commits = require_int(rec, "unique_commits", ctx, min_val=0)
    planned_faults = require_int(rec, "planned_faults", ctx, min_val=0)
    observed_faults = require_int(rec, "observed_faults_applied", ctx, min_val=0)
    planned_diff = require_int(rec, "planned_vs_observed_diff", ctx, min_val=-MAX_I64, max_val=MAX_I64)

    require(unexplained == 0, f"unexplained_missing must be 0, got {unexplained}", ctx)
    require(double_commits == 0, f"double_commits must be 0, got {double_commits}", ctx)
    require(completed + timed_out == issued, f"completed ({completed}) + timed_out ({timed_out}) != issued ({issued})", ctx)
    require(unique_commits == completed, f"unique_commits ({unique_commits}) != completed_ops ({completed})", ctx)
    require(planned_diff == observed_faults - planned_faults, f"planned_vs_observed_diff ({planned_diff}) != observed ({observed_faults}) - planned ({planned_faults})", ctx)

    if not fault_enabled:
        require(observed_faults == 0, f"fault_enabled=false but observed_faults_applied={observed_faults}", ctx)
        require(int_drops == 0 and part_drops == 0 and int_dups == 0, "fault_enabled=false must have 0 injected drops/duplicates", ctx)
        require(timed_out == 0, f"fault_enabled=false must have 0 timed_out_ops, got {timed_out}", ctx)

    if issued > 0:
        require(received >= unique_commits, f"received_reqs ({received}) < unique_commits ({unique_commits})", ctx)
        require(transport >= issued, f"transport_events ({transport}) < issued_ops ({issued})", ctx)

    # Replay contract
    replay_runs = require_int(rec, "replay_runs", ctx, min_val=1, max_val=100)
    if require_replay:
        require(replay_runs >= 2, f"replay_runs must be >= 2, got {replay_runs}", ctx)
        require(require_bool(rec, "replay_trace_digest_match", ctx), "replay_trace_digest_match is false", ctx)
        require(require_bool(rec, "replay_state_digest_match", ctx), "replay_state_digest_match is false", ctx)
        require(require_bool(rec, "replay_outcomes_match", ctx), "replay_outcomes_match is false", ctx)

    # Trace sample monotonicity & cap
    sample = rec.get("trace_sample")
    require(isinstance(sample, list), "trace_sample must be a list", ctx)
    sample_count = require_int(rec, "trace_sample_count", ctx, min_val=0, max_val=TRACE_SAMPLE_CAP)
    require(len(sample) == sample_count, f"trace_sample len ({len(sample)}) != trace_sample_count ({sample_count})", ctx)
    prev_eid = 0
    prev_tick = -1
    for i, ev in enumerate(sample):
        require(isinstance(ev, dict), f"trace_sample[{i}] must be dict", ctx)
        eid = require_int(ev, "event_id", f"{ctx}.trace[{i}]", min_val=1)
        tick = require_int(ev, "logical_tick_ns", f"{ctx}.trace[{i}]", min_val=0)
        require(eid > prev_eid, f"trace_sample[{i}] event_id={eid} not strictly increasing (prev={prev_eid})", ctx)
        require(tick >= prev_tick, f"trace_sample[{i}] logical_tick_ns={tick} regressed (prev={prev_tick})", ctx)
        prev_eid = eid
        prev_tick = tick

    # Scenario-specific checks for core 5 scenarios when fault_enabled=True
    sc = rec.get("scenario")
    if fault_enabled and sc == "resp_drop_retry_idempotent":
        require(int_drops >= 1 and retried >= 1, "resp_drop_retry_idempotent requires >=1 drop and >=1 retry", ctx)
    elif fault_enabled and sc == "delay_reorder_duplicate":
        require(int_dups >= 1, "delay_reorder_duplicate requires >=1 intentional duplicate", ctx)
    elif fault_enabled and sc == "partition_heal_converge":
        require(part_drops >= 1 and retried >= 1, "partition_heal_converge requires >=1 partition drop and >=1 retry", ctx)
    elif fault_enabled and sc == "crash_restart_recovery":
        restarts = require_int(rec, "restarts_executed", ctx, min_val=0)
        stale = require_int(rec, "stale_id_rejections", ctx, min_val=0)
        require(restarts >= 1 and stale >= 1 and timed_out >= 1, "crash_restart_recovery requires restart, stale-id rejection, and outage timeout", ctx)


def audit_seed_divergence(records: list[dict[str, Any]]) -> None:
    """When multiple distinct seeds exist for the same fault-enabled scenario,
    verify that fault_schedule_digest and canonical_trace_digest actually diverge."""
    by_key: dict[tuple[str, int, int], list[dict[str, Any]]] = {}
    for r in records:
        if r.get("fault_enabled") is True and r.get("scenario") != "normal_req_resp":
            key = (str(r.get("scenario")), int(r.get("total_guests", 0)), int(r.get("active_guests", 0)))
            by_key.setdefault(key, []).append(r)
    for key, group in by_key.items():
        seeds = {r["seed"] for r in group}
        if len(seeds) >= 2:
            sched_digests = {r["fault_schedule_digest"] for r in group}
            trace_digests = {r["canonical_trace_digest"] for r in group}
            require(
                len(sched_digests) >= 2,
                f"distinct seeds {sorted(seeds)} produced identical fault_schedule_digest for {key}",
                "seed_divergence",
            )
            require(
                len(trace_digests) >= 2,
                f"distinct seeds {sorted(seeds)} produced identical canonical_trace_digest for {key}",
                "seed_divergence",
            )


def load_jsonl_files(paths: list[pathlib.Path]) -> list[tuple[str, dict[str, Any]]]:
    loaded: list[tuple[str, dict[str, Any]]] = []
    for p in paths:
        text = p.read_text(encoding="utf-8")
        for line_no, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if not s or not s.startswith("{"):
                continue
            rec = json.loads(s)
            if rec.get("manifest_kind") == MANIFEST_KIND:
                loaded.append((f"{p.name}:{line_no}", rec))
    return loaded


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed auditor for R006 fault simulation JSONL results")
    ap.add_argument("--dir", type=pathlib.Path, help="Directory containing .jsonl result files")
    ap.add_argument("--file", type=pathlib.Path, action="append", default=[], help="Specific .jsonl file(s) to audit")
    args = ap.parse_args(argv)

    paths: list[pathlib.Path] = list(args.file)
    if args.dir is not None:
        paths.extend(sorted(args.dir.glob("*.jsonl")))
    if not paths:
        print("AUDIT ERROR: no JSONL files provided", file=sys.stderr)
        return 2

    items = load_jsonl_files(paths)
    if not items:
        print("AUDIT ERROR: no R006 fault-sim manifest records found", file=sys.stderr)
        return 2

    for ctx, rec in items:
        audit_record(rec, ctx)
    audit_seed_divergence([r for _, r in items])
    print(f"FAULT-SIM AUDIT PASS: verified {len(items)} manifest record(s) across {len(paths)} file(s)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except AuditError as e:
        print(f"FAULT-SIM AUDIT FAIL: {e}", file=sys.stderr)
        sys.exit(1)
