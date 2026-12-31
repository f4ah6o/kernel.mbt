#!/usr/bin/env python3
"""Fail-closed independent auditor for kernel.mbt R006 fault simulation manifests.

Safe under `python3 -O -B` (never relies on `assert` statements).
Validates:
- Versioned manifest schema (`schema_version == 1`, `manifest_kind == "kernel_mbt_fault_sim_v1"`)
  plus provenance metadata (`backend`, `toolchain`, `git_sha`, `base_sha`, `guest_elf_digest`,
  `fault_rules_summary`, `planned_fault_mode`).
- Independent pure-Python FNV-1a 64-bit recomputation of `trace_sample_digest` (all runs)
  and `canonical_trace_digest` (all complete-trace runs), rejecting valid-hex digest
  tampering, emptied trace samples, and single-field payload tampering.
- Exact trace-to-summary counter reconciliation on complete-trace runs.
- Strict planned vs observed fault accounting (`exact` mode requires 0 diff; `window` mode
  strictly bounded to `partition_heal_converge` with `observed == partition_drops >= 1`).
- Strict collection uniqueness (duplicate identity rows rejected) and workflow-mode
  matrix completeness (`--mode ci-smoke | pr-verify | full-1m`, rejecting missing or
  unexpected extra rows).
- Genuine seed divergence across rule expansions, schedule digests, and trace digests.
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

FNV_OFFSET_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF

OUTCOME_SPEC: dict[str, tuple[int, str]] = {
    "enqueued": (1, "none"),
    "delivered": (2, "none"),
    "applied_drop": (3, "none"),
    "applied_partition_drop": (4, "none"),
    "applied_delay": (5, "i64"),
    "applied_reorder": (6, "i64"),
    "applied_duplicate": (7, "i64"),
    "applied_crash": (8, "i32"),
    "applied_restart": (9, "i32"),
    "stale_id_rejected": (10, "i32"),
    "client_retry": (11, "i32"),
    "client_timeout": (12, "i32"),
    "guest_committed": (13, "i32"),
    "guest_idempotent_replay": (14, "i32"),
    "guest_recovered": (15, "i32"),
}

CORE_SCENARIOS = (
    "normal_req_resp",
    "resp_drop_retry_idempotent",
    "delay_reorder_duplicate",
    "partition_heal_converge",
    "crash_restart_recovery",
)

RecordKey = tuple[str, str, int, bool, int, int, str]


class AuditError(Exception):
    pass


def require(cond: bool, msg: str, ctx: str) -> None:
    if not cond:
        raise AuditError(f"[{ctx}] {msg}")


def fnv_mix_byte(h: int, b: int) -> int:
    return ((h ^ (b & 0xFF)) * FNV_PRIME) & MASK64


def fnv_mix_i32(h: int, v: int) -> int:
    u = v & 0xFFFFFFFF
    h = fnv_mix_byte(h, u & 0xFF)
    h = fnv_mix_byte(h, (u >> 8) & 0xFF)
    h = fnv_mix_byte(h, (u >> 16) & 0xFF)
    return fnv_mix_byte(h, (u >> 24) & 0xFF)


def fnv_mix_i64(h: int, v: int) -> int:
    u = v & MASK64
    return fnv_mix_i32(fnv_mix_i32(h, u & 0xFFFFFFFF), (u >> 32) & 0xFFFFFFFF)


def fnv_mix_str(h: int, s: str) -> int:
    h = fnv_mix_i32(h, len(s))
    for ch in s:
        h = fnv_mix_i32(h, ord(ch))
    return h


def compute_trace_digest(events: list[dict[str, Any]], ctx: str) -> str:
    """Independent pure-Python FNV-1a canonical trace digest matching machine/fault_sim.mbt."""
    h = FNV_OFFSET_BASIS
    for i, ev in enumerate(events):
        ec = f"{ctx}.trace[{i}]"
        out_label = ev["outcome"]
        require(out_label in OUTCOME_SPEC, f"unknown outcome label {out_label!r}", ec)
        tag, arg_kind = OUTCOME_SPEC[out_label]
        h = fnv_mix_i64(h, ev["event_id"])
        h = fnv_mix_i64(h, ev["logical_tick_ns"])
        h = fnv_mix_i32(h, ev["src_node"])
        h = fnv_mix_i32(h, ev["dst_node"])
        h = fnv_mix_i32(h, ev["op_id"])
        h = fnv_mix_i32(h, ev["seq"])
        h = fnv_mix_str(h, ev["target_site"])
        h = fnv_mix_i32(h, tag)
        if arg_kind == "i64":
            h = fnv_mix_i64(h, ev["outcome_arg"])
        elif arg_kind == "i32":
            h = fnv_mix_i32(h, ev["outcome_arg"])
    return f"0x{h:016x}"


def require_str(obj: dict[str, Any], key: str, ctx: str, *, non_empty: bool = True) -> str:
    require(key in obj, f"missing required string field '{key}'", ctx)
    val = obj[key]
    require(isinstance(val, str), f"field '{key}' must be str, got {type(val).__name__}", ctx)
    if non_empty:
        require(len(val.strip()) > 0, f"field '{key}' must be non-empty", ctx)
    return val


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
    return val.lower()


def record_identity_key(rec: dict[str, Any]) -> RecordKey:
    return (
        str(rec["bench"]),
        str(rec["scenario"]),
        int(rec["seed"]),
        bool(rec["fault_enabled"]),
        int(rec["total_guests"]),
        int(rec["active_guests"]),
        str(rec["backend"]),
    )


def expected_matrix_keys(mode: str) -> set[RecordKey]:
    keys: set[RecordKey] = set()
    if mode == "ci-smoke":
        for seed in (42, 101):
            for sc in CORE_SCENARIOS:
                for fault_on in (False, True):
                    keys.add(("fault-scenario", sc, seed, fault_on, 1, 1, "native"))
        return keys

    if mode in ("pr-verify", "full-1m"):
        for seed in (42, 101, 202):
            for sc in CORE_SCENARIOS:
                for fault_on in (False, True):
                    keys.add(("fault-scenario", sc, seed, fault_on, 1, 1, "native"))
        for n in (0, 1, 17, 1000, 10000, 100000):
            for fault_on in (False, True):
                keys.add(("fault-scale", "scale_all_active", 42, fault_on, n, n, "native"))
        keys.add(("fault-scale", "scale_all_active", 101, True, 1000, 1000, "native"))
        if mode == "full-1m":
            for act in (1000, 10000, 100000, 1000000):
                for fault_on in (False, True):
                    keys.add(("fault-scale", "scale_all_active", 42, fault_on, 1000000, act, "native"))
        return keys

    raise AuditError(f"[cli] unknown expected matrix mode: {mode!r}")


def audit_record(rec: dict[str, Any], ctx: str, *, require_replay: bool = True) -> None:
    require(isinstance(rec, dict), "record must be JSON object", ctx)
    sv = require_int(rec, "schema_version", ctx, min_val=1, max_val=100)
    require(sv == SCHEMA_VERSION, f"unsupported schema_version={sv}, expected {SCHEMA_VERSION}", ctx)
    require(rec.get("manifest_kind") == MANIFEST_KIND, f"unexpected manifest_kind={rec.get('manifest_kind')!r}", ctx)

    bench = require_str(rec, "bench", ctx)
    require(bench in ("fault-scenario", "fault-scale"), f"unexpected bench={bench!r}", ctx)
    sc = require_str(rec, "scenario", ctx)
    require_str(rec, "backend", ctx)
    require_str(rec, "toolchain", ctx)
    require_str(rec, "git_sha", ctx)
    require_str(rec, "base_sha", ctx)

    ok = require_bool(rec, "ok", ctx)
    oracle_ok = require_bool(rec, "oracle_ok", ctx)
    require(ok, "record reports ok=false", ctx)
    require(oracle_ok, "record reports oracle_ok=false", ctx)

    fault_enabled = require_bool(rec, "fault_enabled", ctx)
    full_ver = require_bool(rec, "full_verification", ctx)
    require(full_ver, "sample-only run cannot satisfy full verification contract", ctx)

    require_hex_digest(rec, "guest_elf_digest", ctx)
    require_hex_digest(rec, "fault_schedule_digest", ctx)
    canon_digest = require_hex_digest(rec, "canonical_trace_digest", ctx)
    sample_digest = require_hex_digest(rec, "trace_sample_digest", ctx)
    require_hex_digest(rec, "terminal_state_digest", ctx)

    rules_summary = rec.get("fault_rules_summary")
    require(
        isinstance(rules_summary, list) and all(isinstance(x, str) for x in rules_summary),
        "fault_rules_summary must be a list of strings",
        ctx,
    )

    require_int(rec, "seed", ctx, min_val=-MAX_I64, max_val=MAX_I64)
    final_tick = require_int(rec, "final_logical_tick_ns", ctx, min_val=0)

    total_guests = require_int(rec, "total_guests", ctx, min_val=0, max_val=MAX_GUESTS)
    active_guests = require_int(rec, "active_guests", ctx, min_val=0, max_val=total_guests)
    require_int(rec, "worker_count", ctx, min_val=1, max_val=1024)

    verified_unique = require_int(rec, "verified_unique_guests", ctx, min_val=0, max_val=total_guests)
    dup_visits = require_int(rec, "duplicate_visits", ctx, min_val=0)
    require(verified_unique == active_guests, f"verified_unique_guests ({verified_unique}) != active_guests ({active_guests})", ctx)
    require(dup_visits == 0, f"duplicate_visits must be 0, got {dup_visits}", ctx)

    issued = require_int(rec, "issued_ops", ctx, min_val=0)
    received = require_int(rec, "received_reqs", ctx, min_val=0)
    transport = require_int(rec, "transport_events", ctx, min_val=0)
    int_drops = require_int(rec, "intentional_drops", ctx, min_val=0)
    crashed_drops = require_int(rec, "crashed_endpoint_drops", ctx, min_val=0)
    part_drops = require_int(rec, "partition_drops", ctx, min_val=0)
    unexplained = require_int(rec, "unexplained_missing", ctx, min_val=0)
    int_dups = require_int(rec, "intentional_duplicates", ctx, min_val=0)
    delayed = require_int(rec, "delayed_events", ctx, min_val=0)
    reordered = require_int(rec, "reordered_events", ctx, min_val=0)
    double_commits = require_int(rec, "double_commits", ctx, min_val=0)
    retried = require_int(rec, "retried_ops", ctx, min_val=0)
    completed = require_int(rec, "completed_ops", ctx, min_val=0)
    timed_out = require_int(rec, "timed_out_ops", ctx, min_val=0)
    unique_commits = require_int(rec, "unique_commits", ctx, min_val=0)
    restarts = require_int(rec, "restarts_executed", ctx, min_val=0)
    stale = require_int(rec, "stale_id_rejections", ctx, min_val=0)

    planned_mode = require_str(rec, "planned_fault_mode", ctx)
    require(planned_mode in ("exact", "window"), f"invalid planned_fault_mode={planned_mode!r}", ctx)
    planned_faults = require_int(rec, "planned_faults", ctx, min_val=0)
    observed_faults = require_int(rec, "observed_faults_applied", ctx, min_val=0)
    planned_diff = require_int(rec, "planned_vs_observed_diff", ctx, min_val=-MAX_I64, max_val=MAX_I64)

    require(unexplained == 0, f"unexplained_missing must be 0, got {unexplained}", ctx)
    require(double_commits == 0, f"double_commits must be 0, got {double_commits}", ctx)
    require(completed + timed_out == issued, f"completed ({completed}) + timed_out ({timed_out}) != issued ({issued})", ctx)
    require(unique_commits == completed, f"unique_commits ({unique_commits}) != completed_ops ({completed})", ctx)
    require(planned_diff == observed_faults - planned_faults, f"planned_vs_observed_diff ({planned_diff}) != observed ({observed_faults}) - planned ({planned_faults})", ctx)

    # Exact component sum of observed faults applied
    expected_observed_sum = int_drops + part_drops + int_dups + delayed + reordered + restarts
    require(
        observed_faults == expected_observed_sum,
        f"observed_faults_applied ({observed_faults}) != component sum ({expected_observed_sum})",
        ctx,
    )

    # Strict planned vs observed contract (rejects unapplied planned faults!)
    if planned_mode == "exact":
        require(
            planned_faults == observed_faults and planned_diff == 0,
            f"exact planned_fault_mode requires planned ({planned_faults}) == observed ({observed_faults}), diff={planned_diff}",
            ctx,
        )
    else:
        require(
            fault_enabled and sc == "partition_heal_converge",
            f"window planned_fault_mode only permitted for fault-enabled partition_heal_converge, got {sc!r}",
            ctx,
        )
        require(planned_faults == 0, f"window mode expects planned_faults==0, got {planned_faults}", ctx)
        require(
            observed_faults == part_drops and part_drops >= 1,
            f"window mode expects observed ({observed_faults}) == partition_drops ({part_drops}) >= 1",
            ctx,
        )

    if not fault_enabled:
        require(observed_faults == 0 and planned_faults == 0, "fault_enabled=false must have 0 planned and observed faults", ctx)
        require(crashed_drops == 0 and restarts == 0 and timed_out == 0, "fault_enabled=false must have 0 crash drops/restarts/timeouts", ctx)
        require(len(rules_summary) == 0, "fault_enabled=false must have empty fault_rules_summary", ctx)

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

    # Trace completeness, sample bounds, monotonic ordering, and independent FNV-1a digest recomputation
    total_trace_events = require_int(rec, "total_trace_events", ctx, min_val=0)
    trace_complete = require_bool(rec, "trace_complete", ctx)
    sample = rec.get("trace_sample")
    require(isinstance(sample, list), "trace_sample must be a list", ctx)
    sample_count = require_int(rec, "trace_sample_count", ctx, min_val=0, max_val=TRACE_SAMPLE_CAP)
    sample_bytes = require_int(rec, "trace_sample_bytes", ctx, min_val=2)
    require(len(sample) == sample_count, f"trace_sample len ({len(sample)}) != trace_sample_count ({sample_count})", ctx)

    if issued > 0:
        require(total_trace_events >= issued, f"nonzero issued_ops ({issued}) requires total_trace_events >= issued, got {total_trace_events}", ctx)
        require(sample_count >= 1, f"nonzero issued_ops ({issued}) cannot have empty trace_sample", ctx)
        require(sample_bytes > 2, "nonzero trace_sample cannot report trace_sample_bytes <= 2", ctx)

    expected_sample_count = min(total_trace_events, TRACE_SAMPLE_CAP)
    require(
        sample_count == expected_sample_count,
        f"trace_sample_count ({sample_count}) != min(total_trace_events={total_trace_events}, {TRACE_SAMPLE_CAP})",
        ctx,
    )
    require(
        trace_complete == (total_trace_events <= TRACE_SAMPLE_CAP),
        f"trace_complete ({trace_complete}) inconsistent with total_trace_events ({total_trace_events})",
        ctx,
    )

    prev_eid = 0
    prev_tick = -1
    for i, ev in enumerate(sample):
        ec = f"{ctx}.trace[{i}]"
        require(isinstance(ev, dict), "trace event must be dict", ec)
        eid = require_int(ev, "event_id", ec, min_val=1)
        tick = require_int(ev, "logical_tick_ns", ec, min_val=0, max_val=final_tick)
        require_int(ev, "src_node", ec, min_val=-1, max_val=MAX_GUESTS)
        require_int(ev, "dst_node", ec, min_val=-1, max_val=MAX_GUESTS)
        require_int(ev, "op_id", ec, min_val=-1, max_val=MAX_GUESTS)
        require_int(ev, "seq", ec, min_val=0, max_val=1000)
        require_str(ev, "target_site", ec)
        out_label = require_str(ev, "outcome", ec)
        require(out_label in OUTCOME_SPEC, f"unknown outcome {out_label!r}", ec)
        require_int(ev, "outcome_arg", ec, min_val=-MAX_I64, max_val=MAX_I64)
        require(eid == prev_eid + 1, f"event_id={eid} must be contiguous (expected {prev_eid + 1})", ec)
        require(tick >= prev_tick, f"logical_tick_ns={tick} regressed (prev={prev_tick})", ec)
        prev_eid = eid
        prev_tick = tick

    # Independent pure-Python FNV-1a verification
    recomputed_sample = compute_trace_digest(sample, ctx)
    require(
        recomputed_sample == sample_digest,
        f"trace_sample_digest mismatch: manifest={sample_digest} vs recomputed={recomputed_sample}",
        ctx,
    )
    if trace_complete:
        require(
            recomputed_sample == canon_digest,
            f"canonical_trace_digest mismatch on complete trace: manifest={canon_digest} vs recomputed={recomputed_sample}",
            ctx,
        )
        # Reconcile trace-derived counts against manifest summary counters
        t_drops = sum(1 for e in sample if e["outcome"] == "applied_drop" and e["target_site"] == "transport:send")
        t_crashed = sum(1 for e in sample if e["outcome"] == "applied_drop" and e["target_site"] == "guest:crashed_drop")
        t_part = sum(1 for e in sample if e["outcome"] == "applied_partition_drop")
        t_delay = sum(1 for e in sample if e["outcome"] == "applied_delay")
        t_reorder = sum(1 for e in sample if e["outcome"] == "applied_reorder")
        t_dup = sum(1 for e in sample if e["outcome"] == "applied_duplicate")
        t_restart = sum(1 for e in sample if e["outcome"] == "applied_restart")
        t_stale = sum(1 for e in sample if e["outcome"] == "stale_id_rejected")
        t_retry = sum(1 for e in sample if e["outcome"] == "client_retry")
        t_timeout = sum(1 for e in sample if e["outcome"] == "client_timeout")
        require(t_drops == int_drops, f"trace transport drops ({t_drops}) != intentional_drops ({int_drops})", ctx)
        require(t_crashed == crashed_drops, f"trace crashed drops ({t_crashed}) != crashed_endpoint_drops ({crashed_drops})", ctx)
        require(t_part == part_drops, f"trace partition drops ({t_part}) != partition_drops ({part_drops})", ctx)
        require(t_delay == delayed, f"trace delays ({t_delay}) != delayed_events ({delayed})", ctx)
        require(t_reorder == reordered, f"trace reorders ({t_reorder}) != reordered_events ({reordered})", ctx)
        require(t_dup == int_dups, f"trace duplicates ({t_dup}) != intentional_duplicates ({int_dups})", ctx)
        require(t_restart == restarts, f"trace restarts ({t_restart}) != restarts_executed ({restarts})", ctx)
        require(t_stale == stale, f"trace stale rejections ({t_stale}) != stale_id_rejections ({stale})", ctx)
        require(t_retry == retried, f"trace retries ({t_retry}) != retried_ops ({retried})", ctx)
        require(t_timeout == timed_out, f"trace timeouts ({t_timeout}) != timed_out_ops ({timed_out})", ctx)
    else:
        require(
            canon_digest != sample_digest,
            f"truncated trace (total={total_trace_events}) must have canonical_trace_digest != trace_sample_digest",
            ctx,
        )
        require(
            canon_digest != "0x0000000000000000",
            "canonical_trace_digest cannot be zero sentinel",
            ctx,
        )

    # Scenario-specific checks for core 5 scenarios when fault_enabled=True
    if fault_enabled and sc == "resp_drop_retry_idempotent":
        require(int_drops >= 1 and delayed >= 1 and retried >= 1, "resp_drop_retry_idempotent requires >=1 drop, >=1 delay, >=1 retry", ctx)
    elif fault_enabled and sc == "delay_reorder_duplicate":
        require(int_dups >= 1 and delayed >= 1 and reordered >= 1, "delay_reorder_duplicate requires >=1 dup, >=1 delay, >=1 reorder", ctx)
    elif fault_enabled and sc == "partition_heal_converge":
        require(part_drops >= 1 and retried >= 1, "partition_heal_converge requires >=1 partition drop and >=1 retry", ctx)
    elif fault_enabled and sc == "crash_restart_recovery":
        require(restarts >= 1 and stale >= 1 and timed_out >= 1 and crashed_drops >= 1, "crash_restart_recovery requires restart, stale-id rejection, crash drop, and outage timeout", ctx)


def audit_seed_divergence(records: list[dict[str, Any]]) -> None:
    """When multiple distinct seeds exist for the same fault-enabled non-normal scenario,
    verify that expanded rules, schedule digest, and trace digest genuinely diverge."""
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
            rule_expansions = {tuple(r["fault_rules_summary"]) for r in group}
            require(
                len(rule_expansions) >= 2,
                f"distinct seeds {sorted(seeds)} produced identical expanded fault_rules_summary for {key}",
                "seed_divergence",
            )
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


def audit_collection(
    items: list[tuple[str, dict[str, Any]]],
    *,
    expected_mode: str | None = None,
    require_replay: bool = True,
) -> None:
    require(len(items) > 0, "no R006 fault-sim manifest records found", "collection")
    seen_keys: dict[RecordKey, str] = {}
    records: list[dict[str, Any]] = []
    for ctx, rec in items:
        audit_record(rec, ctx, require_replay=require_replay)
        key = record_identity_key(rec)
        require(
            key not in seen_keys,
            f"duplicate manifest record for key={key} (first seen at {seen_keys.get(key)})",
            ctx,
        )
        seen_keys[key] = ctx
        records.append(rec)

    audit_seed_divergence(records)

    if expected_mode is not None:
        exp_keys = expected_matrix_keys(expected_mode)
        actual_keys = set(seen_keys.keys())
        missing = sorted(exp_keys - actual_keys)
        extra = sorted(actual_keys - exp_keys)
        require(
            not missing,
            f"mode '{expected_mode}' missing {len(missing)} required record(s): first={missing[:3]}",
            "matrix_completeness",
        )
        require(
            not extra,
            f"mode '{expected_mode}' contains {len(extra)} unexpected extra record(s): first={extra[:3]}",
            "matrix_completeness",
        )


def load_jsonl_files(paths: list[pathlib.Path]) -> list[tuple[str, dict[str, Any]]]:
    loaded: list[tuple[str, dict[str, Any]]] = []
    for p in paths:
        require(p.exists(), f"input file does not exist: {p}", str(p))
        text = p.read_text(encoding="utf-8")
        for line_no, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if not s:
                continue
            ctx = f"{p.name}:{line_no}"
            try:
                rec = json.loads(s)
            except json.JSONDecodeError as exc:
                raise AuditError(f"[{ctx}] corrupted/invalid JSON line: {exc}") from exc
            require(isinstance(rec, dict), "JSONL line must decode to JSON object", ctx)
            require(
                rec.get("manifest_kind") == MANIFEST_KIND,
                f"unexpected non-R006 JSONL record manifest_kind={rec.get('manifest_kind')!r}",
                ctx,
            )
            loaded.append((ctx, rec))
    return loaded


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed auditor for R006 fault simulation JSONL results")
    ap.add_argument("--dir", type=pathlib.Path, help="Directory containing .jsonl result files")
    ap.add_argument("--file", type=pathlib.Path, action="append", default=[], help="Specific .jsonl file(s) to audit")
    ap.add_argument(
        "--mode",
        choices=("ci-smoke", "pr-verify", "full-1m"),
        default=None,
        help="Strict expected matrix completeness mode",
    )
    args = ap.parse_args(argv)

    paths: list[pathlib.Path] = list(args.file)
    if args.dir is not None:
        paths.extend(sorted(args.dir.glob("*.jsonl")))
    if not paths:
        print("AUDIT ERROR: no JSONL files provided", file=sys.stderr)
        return 2

    items = load_jsonl_files(paths)
    audit_collection(items, expected_mode=args.mode)
    mode_tag = f" [mode={args.mode}]" if args.mode else ""
    print(f"FAULT-SIM AUDIT PASS{mode_tag}: verified {len(items)} manifest record(s) across {len(paths)} file(s)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except AuditError as e:
        print(f"FAULT-SIM AUDIT FAIL: {e}", file=sys.stderr)
        sys.exit(1)
