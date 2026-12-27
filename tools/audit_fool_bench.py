#!/usr/bin/env python3
"""Strict standalone JSONL verdict and contract auditor for fool-persistent-bench.

Round 5 rules:
- Never uses `assert` for validation (safe under `python3 -O`).
- Never builds expected sets by globbing input files.
- Accepts `--mode standard|scale-1m`.
- Enforces schema_version == 5 on every `fool-scale` JSON record (rejects legacy v4
  and forbids ambiguous `used_threads`).
- Separately validates `auto` backend selection vs actual C CPU execution path
  (`cpu_requested_threads`, `cpu_thread_cap`, `cpu_serial_calls`, `cpu_parallel_calls`,
  `cpu_workers_created_total/max`, `cpu_worker_create_failures`,
  `cpu_caller_fallback_slices`, `cpu_effective_threads_max`, `cpu_stats_unit`),
  handling cpu-mt all-serial, all-parallel, fractional-tail-serial, and fallback cases.
- Validates LatencySampler state-machine invariants (`latency_unique_completed_samples`,
  `latency_sample_anomalies == 0`, `latency_sample_first_anomaly == ""`), coverage,
  and 4-bucket stratum balance.
- Fails non-zero on any missing/extra file, unknown line, missing field, duplicate case,
  wrong type (incl. bool for int), empty set, unexpected skip, or contract violation.
"""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import statistics
import sys
from typing import Any


class AuditError(RuntimeError):
    """Raised whenever any audit invariant fails."""


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AuditError(msg)


def require_dict(obj: Any, ctx: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise AuditError(f"{ctx}: expected JSON object, got {type(obj).__name__}")
    return obj


def require_bool(obj: dict[str, Any], key: str, ctx: str) -> bool:
    if key not in obj:
        raise AuditError(f"{ctx}: missing required field '{key}'")
    val = obj[key]
    if type(val) is not bool:
        raise AuditError(f"{ctx}: field '{key}' must be bool, got {type(val).__name__} ({val!r})")
    return val


def require_int(obj: dict[str, Any], key: str, ctx: str) -> int:
    if key not in obj:
        raise AuditError(f"{ctx}: missing required field '{key}'")
    val = obj[key]
    if type(val) is not int:
        raise AuditError(f"{ctx}: field '{key}' must be int, got {type(val).__name__} ({val!r})")
    return val


def require_nonneg_int(obj: dict[str, Any], key: str, ctx: str) -> int:
    val = require_int(obj, key, ctx)
    require(val >= 0, f"{ctx}: field '{key}' must be >= 0, got {val}")
    return val


def require_positive_int(obj: dict[str, Any], key: str, ctx: str) -> int:
    val = require_int(obj, key, ctx)
    require(val >= 1, f"{ctx}: field '{key}' must be >= 1, got {val}")
    return val


def require_int_list(obj: dict[str, Any], key: str, ctx: str, *, expected_len: int) -> list[int]:
    if key not in obj:
        raise AuditError(f"{ctx}: missing required field '{key}'")
    val = obj[key]
    if type(val) is not list:
        raise AuditError(f"{ctx}: field '{key}' must be list, got {type(val).__name__} ({val!r})")
    require(
        len(val) == expected_len,
        f"{ctx}: field '{key}' expected length {expected_len}, got {len(val)}",
    )
    out: list[int] = []
    for idx, elem in enumerate(val):
        if type(elem) is not int:
            raise AuditError(
                f"{ctx}: field '{key}[{idx}]' must be int, got {type(elem).__name__} ({elem!r})"
            )
        out.append(elem)
    return out


def require_str(obj: dict[str, Any], key: str, ctx: str) -> str:
    if key not in obj:
        raise AuditError(f"{ctx}: missing required field '{key}'")
    val = obj[key]
    if type(val) is not str:
        raise AuditError(f"{ctx}: field '{key}' must be str, got {type(val).__name__} ({val!r})")
    return val


def require_eq(actual: Any, expected: Any, label: str, ctx: str) -> None:
    if type(actual) is not type(expected) or actual != expected:
        raise AuditError(f"{ctx}: {label} expected {expected!r}, got {actual!r}")


SCALE_SCHEMA_VERSION: int = 5
LATENCY_SAMPLE_CAP: int = 10_000
LATENCY_SAMPLING_SEED: int = 20261226
STRATUM_BUCKET_COUNT: int = 4
STRATUM_TOLERANCE_AT_CAP: int = 10  # 2490..2510 for K=10000
CPU_MT_THREAD_CAP: int = 32
CPU_STATS_UNIT: str = "per_batch_eval_call_workers_exclude_caller"

REASON_EXPLICIT_OVERRIDE: str = "explicit_override"
REASON_AUTO_HEAVY_MT: str = "auto_heavy_parallel_cpu_threshold"
REASON_AUTO_DEFAULT_1T: str = "auto_default_verified_cpu_low_overhead"
VALID_SELECTION_REASONS: frozenset[str] = frozenset({
    REASON_EXPLICIT_OVERRIDE,
    REASON_AUTO_HEAVY_MT,
    REASON_AUTO_DEFAULT_1T,
})


STANDARD_REQUIRED_FILES: tuple[str, ...] = (
    "p0_all.jsonl",
    "p1.jsonl",
    "verify_neg.jsonl",
    "p5_mutant.jsonl",
    "wgsl_e2e.jsonl",
    "p3_scale.jsonl",
    "p3_mixed.jsonl",
    "p4_matrix.jsonl",
    "p5_branch.jsonl",
)

SCALE_1M_EXTRA_FILES: tuple[str, ...] = (
    "p3_1m_r3_wasm.jsonl",
    "p3_1m_r3_cpumt_wave.jsonl",
    "p3_1m_r3_cpumt_allsync.jsonl",
    "p3_1m_r10_cpumt.jsonl",
    "p3_1m_r100_cpumt.jsonl",
    "p0_1m_msh.jsonl",
)

IN_PROCESS_CPU_BACKENDS: frozenset[str] = frozenset({"cpu-1t", "cpu-mt", "mbt-ref"})

P0_ALL_EXPECTED_KEYS: tuple[tuple[str, str], ...] = (
    ("density", ""),
    ("level4", ""),
    ("isolation", ""),
    ("neg-controls", ""),
    ("full-sweep", "restore"),
    ("active-ratio", "seq"),
    ("active-ratio", "batch"),
    ("fork", ""),
    ("snapshot", ""),
    ("network", ""),
    ("lifecycle", ""),
)

P3_SCALE_EXPECTED: tuple[tuple[int, int, int, str, str, int], ...] = (
    (1, 3, 4096, "wasm-batch", "wave", 1),
    (17, 3, 4096, "wasm-batch", "wave", 1),
    (1024, 3, 4096, "wasm-batch", "wave", 1),
    (10000, 3, 4096, "wasm-batch", "wave", 1),
    (100000, 3, 4096, "wasm-batch", "wave", 1),
    (10000, 3, 333, "wasm-batch", "wave", 1),
)

SCALE_1M_FILES_EXPECTED: dict[str, tuple[int, int, int, str, str, int]] = {
    "p3_1m_r3_wasm.jsonl": (1_000_000, 3, 8192, "wasm-batch", "wave", 1),
    "p3_1m_r3_cpumt_wave.jsonl": (1_000_000, 3, 8192, "cpu-mt", "wave", 1),
    "p3_1m_r3_cpumt_allsync.jsonl": (1_000_000, 3, 8192, "cpu-mt", "all-sync", 1),
    "p3_1m_r10_cpumt.jsonl": (1_000_000, 10, 8192, "cpu-mt", "wave", 1),
    "p3_1m_r100_cpumt.jsonl": (1_000_000, 100, 8192, "cpu-mt", "wave", 1),
}

P4_BACKENDS: tuple[str, ...] = ("wasm-single", "wasm-batch", "cpu-1t", "cpu-mt", "mbt-ref")

P4_WORKLOADS: tuple[tuple[str, int, int, int], ...] = (
    ("light_b1", 256, 1, 1),
    ("light_b17", 256, 17, 1),
    ("light_b256", 1024, 256, 1),
    ("light_b333_frac", 1000, 333, 1),
    ("light_b4096", 4096, 4096, 1),
    ("heavy_b17", 256, 17, 256),
    ("heavy_b256", 1024, 256, 256),
    ("heavy_b333_frac", 1000, 333, 256),
    ("heavy_b4096", 4096, 4096, 256),
)

P4_EXCLUDED_PAIRS: frozenset[tuple[str, str]] = frozenset({
    ("light_b4096", "wasm-single"),
    ("heavy_b4096", "wasm-single"),
})

P4_TRIAL_IDS: tuple[int, ...] = (0, 1, 2, 3, 4)

P4_AUTO_SPECS: dict[str, tuple[int, int, int, int]] = {
    "auto_light": (1024, 3, 256, 1),
    "auto_heavy": (4096, 3, 4096, 256),
}


def expected_backend_selection(
    requested_backend: str,
    batch_size: int,
    iters: int,
    host_threads: int,
) -> tuple[str, str]:
    """Independent oracle matching `select_fool_backend` in bench_cli/fool_bench.mbt."""
    if requested_backend != "auto":
        return (requested_backend, REASON_EXPLICIT_OVERRIDE)
    if host_threads > 1 and batch_size >= host_threads * 64 and iters >= 32:
        return ("cpu-mt", REASON_AUTO_HEAVY_MT)
    return ("cpu-1t", REASON_AUTO_DEFAULT_1T)


def load_jsonl(path: pathlib.Path) -> list[dict[str, Any]]:
    require(path.is_file(), f"missing required file: {path.name}")
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    records: list[dict[str, Any]] = []
    for idx, raw in enumerate(raw_lines, start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError(f"{path.name}:{idx}: invalid JSON: {exc}") from exc
        records.append(require_dict(parsed, f"{path.name}:{idx}"))
    require(len(records) > 0, f"{path.name}: empty JSONL file")
    return records


def validate_timing_contract(obj: dict[str, Any], backend: str, ctx: str) -> None:
    compute_us = require_int(obj, "compute_us", ctx)
    ipc_overhead_us = require_int(obj, "ipc_overhead_us", ctx)
    split = require_str(obj, "transfer_readback_split", ctx)
    host_clock = require_str(obj, "host_clock", ctx)
    helper_clock = require_str(obj, "helper_clock", ctx)
    helper_timer_scope = require_str(obj, "helper_timer_scope", ctx)
    quantile_method = require_str(obj, "quantile_method", ctx)

    require(compute_us >= 0, f"{ctx}: compute_us must be >= 0, got {compute_us}")
    require(ipc_overhead_us >= 0, f"{ctx}: ipc_overhead_us must be >= 0, got {ipc_overhead_us}")
    if backend in IN_PROCESS_CPU_BACKENDS:
        require(
            ipc_overhead_us == 0,
            f"{ctx}: in-process CPU backend '{backend}' must have ipc_overhead_us == 0, got {ipc_overhead_us}",
        )
    require_eq(split, "unmeasured", "transfer_readback_split", ctx)
    require_eq(host_clock, "CLOCK_MONOTONIC", "host_clock", ctx)
    require(len(helper_clock) > 0, f"{ctx}: helper_clock must be non-empty")
    require(len(helper_timer_scope) > 0, f"{ctx}: helper_timer_scope must be non-empty")
    require_eq(quantile_method, "nearest_rank_ceil", "quantile_method", ctx)

    for forbidden in ("transfer_us", "readback_us"):
        if forbidden in obj:
            raise AuditError(
                f"{ctx}: synthetic field '{forbidden}' is forbidden under timing contract"
            )


def validate_backend_selection_contract(
    obj: dict[str, Any],
    *,
    ctx: str,
    requested_backend: str,
    batch_size: int,
    iters: int,
) -> tuple[str, int]:
    """Validates Round 5 schema_version, forbidden legacy fields, and backend selection."""
    schema_version = require_int(obj, "schema_version", ctx)
    require_eq(schema_version, SCALE_SCHEMA_VERSION, "schema_version", ctx)
    if "used_threads" in obj:
        raise AuditError(
            f"{ctx}: ambiguous legacy field 'used_threads' is forbidden in schema_version 5"
        )

    require_eq(require_str(obj, "requested_backend", ctx), requested_backend, "requested_backend", ctx)
    selected_backend = require_str(obj, "selected_backend", ctx)
    selection_reason = require_str(obj, "selection_reason", ctx)
    require(
        selection_reason in VALID_SELECTION_REASONS,
        f"{ctx}: invalid selection_reason {selection_reason!r}",
    )

    online_cpu_count = require_positive_int(obj, "online_cpu_count", ctx)
    host_threads = require_positive_int(obj, "host_threads", ctx)

    exp_backend, exp_reason = expected_backend_selection(
        requested_backend, batch_size, iters, host_threads
    )
    require_eq(selected_backend, exp_backend, "selected_backend", ctx)
    require_eq(selection_reason, exp_reason, "selection_reason", ctx)

    require(online_cpu_count >= 1, f"{ctx}: online_cpu_count must be >= 1, got {online_cpu_count}")
    return selected_backend, host_threads


def validate_cpu_execution_contract(
    obj: dict[str, Any],
    *,
    ctx: str,
    count: int,
    rounds: int,
    batch_size: int,
    selected_backend: str,
    host_threads: int,
) -> None:
    """Validates actual C-observed serial/parallel CPU execution stats independently of config."""
    req_threads = require_nonneg_int(obj, "cpu_requested_threads", ctx)
    thread_cap = require_nonneg_int(obj, "cpu_thread_cap", ctx)
    serial_calls = require_nonneg_int(obj, "cpu_serial_calls", ctx)
    parallel_calls = require_nonneg_int(obj, "cpu_parallel_calls", ctx)
    workers_total = require_nonneg_int(obj, "cpu_workers_created_total", ctx)
    workers_max = require_nonneg_int(obj, "cpu_workers_created_max", ctx)
    create_failures = require_nonneg_int(obj, "cpu_worker_create_failures", ctx)
    fallback_slices = require_nonneg_int(obj, "cpu_caller_fallback_slices", ctx)
    eff_threads_max = require_nonneg_int(obj, "cpu_effective_threads_max", ctx)
    stats_unit = require_str(obj, "cpu_stats_unit", ctx)
    require_eq(stats_unit, CPU_STATS_UNIT, "cpu_stats_unit", ctx)

    full_batches, rem = divmod(count, batch_size)
    batch_sizes: list[int] = [batch_size] * full_batches + ([rem] if rem > 0 else [])
    total_calls = rounds * len(batch_sizes)

    if selected_backend not in ("cpu-1t", "cpu-mt"):
        for fld, val in (
            ("cpu_requested_threads", req_threads),
            ("cpu_thread_cap", thread_cap),
            ("cpu_serial_calls", serial_calls),
            ("cpu_parallel_calls", parallel_calls),
            ("cpu_workers_created_total", workers_total),
            ("cpu_workers_created_max", workers_max),
            ("cpu_worker_create_failures", create_failures),
            ("cpu_caller_fallback_slices", fallback_slices),
            ("cpu_effective_threads_max", eff_threads_max),
        ):
            require_eq(val, 0, fld, ctx)
        return

    if selected_backend == "cpu-1t":
        require_eq(req_threads, 1, "cpu_requested_threads", ctx)
        require_eq(thread_cap, 1, "cpu_thread_cap", ctx)
        require_eq(serial_calls, total_calls, "cpu_serial_calls", ctx)
        require_eq(parallel_calls, 0, "cpu_parallel_calls", ctx)
        require_eq(workers_total, 0, "cpu_workers_created_total", ctx)
        require_eq(workers_max, 0, "cpu_workers_created_max", ctx)
        require_eq(create_failures, 0, "cpu_worker_create_failures", ctx)
        require_eq(fallback_slices, 0, "cpu_caller_fallback_slices", ctx)
        require_eq(
            eff_threads_max,
            1 if total_calls > 0 else 0,
            "cpu_effective_threads_max",
            ctx,
        )
        return

    # selected_backend == "cpu-mt"
    require_eq(req_threads, host_threads, "cpu_requested_threads", ctx)
    require_eq(thread_cap, CPU_MT_THREAD_CAP, "cpu_thread_cap", ctx)

    eff_cap = min(host_threads, CPU_MT_THREAD_CAP)
    exp_serial_per_round = 0
    exp_parallel_per_round = 0
    exp_worker_attempts_per_round = 0
    max_planned_workers_per_call = 0
    for c in batch_sizes:
        # Exact C order: threshold checked against uncapped host_threads BEFORE 32-cap.
        if host_threads <= 1 or c < host_threads * 64:
            exp_serial_per_round += 1
        else:
            exp_parallel_per_round += 1
            chunk = (c + eff_cap - 1) // eff_cap
            planned_slices = (c + chunk - 1) // chunk
            w_attempts = planned_slices - 1
            exp_worker_attempts_per_round += w_attempts
            if w_attempts > max_planned_workers_per_call:
                max_planned_workers_per_call = w_attempts

    exp_serial = exp_serial_per_round * rounds
    exp_parallel = exp_parallel_per_round * rounds
    exp_worker_attempts = exp_worker_attempts_per_round * rounds

    require_eq(serial_calls, exp_serial, "cpu_serial_calls", ctx)
    require_eq(parallel_calls, exp_parallel, "cpu_parallel_calls", ctx)
    require_eq(fallback_slices, create_failures, "cpu_caller_fallback_slices", ctx)

    if exp_parallel == 0:
        require_eq(workers_total, 0, "cpu_workers_created_total", ctx)
        require_eq(workers_max, 0, "cpu_workers_created_max", ctx)
        require_eq(create_failures, 0, "cpu_worker_create_failures", ctx)
        require_eq(
            eff_threads_max,
            1 if exp_serial > 0 else 0,
            "cpu_effective_threads_max",
            ctx,
        )
    else:
        require_eq(
            workers_total + create_failures,
            exp_worker_attempts,
            "cpu_workers_created_total + cpu_worker_create_failures",
            ctx,
        )
        require(
            workers_max <= max_planned_workers_per_call and workers_max <= eff_cap - 1,
            f"{ctx}: cpu_workers_created_max={workers_max} exceeds planned/cap max "
            f"({min(max_planned_workers_per_call, eff_cap - 1)})",
        )
        require(
            workers_max <= workers_total,
            f"{ctx}: cpu_workers_created_max={workers_max} > cpu_workers_created_total={workers_total}",
        )
        # Explicit pigeonhole and zero-failure checks (never `assert`, safe under `python3 -O`)
        # so tampered max=0/eff=1 cannot slip past non-zero parallel worker totals.
        require(
            workers_total <= parallel_calls * workers_max,
            f"{ctx}: cpu_workers_created_total={workers_total} exceeds "
            f"cpu_parallel_calls * cpu_workers_created_max "
            f"({parallel_calls} * {workers_max} = {parallel_calls * workers_max})",
        )
        if create_failures == 0:
            require_eq(
                workers_max,
                max_planned_workers_per_call,
                "cpu_workers_created_max (when cpu_worker_create_failures == 0)",
                ctx,
            )
        require(
            1 <= eff_threads_max <= eff_cap,
            f"{ctx}: cpu_effective_threads_max={eff_threads_max} outside [1, {eff_cap}]",
        )
        require_eq(
            eff_threads_max,
            1 + workers_max,
            "cpu_effective_threads_max (must equal 1 + cpu_workers_created_max)",
            ctx,
        )


def validate_latency_sample_contract(
    obj: dict[str, Any],
    *,
    ctx: str,
    count: int,
    rounds: int,
) -> None:
    """Validates Round 4/5 latency sampling completeness, state-machine invariants, and balance."""
    population = count * rounds
    expected_sample_count = min(population, LATENCY_SAMPLE_CAP)
    is_full_population = population <= LATENCY_SAMPLE_CAP

    expected_method = "full_population" if is_full_population else "stratified_logical_req_v1"
    expected_scope = "full_population" if is_full_population else "stratified_sample"

    require_eq(
        require_str(obj, "latency_sampling_method", ctx),
        expected_method,
        "latency_sampling_method",
        ctx,
    )
    require_eq(
        require_str(obj, "latency_quantile_scope", ctx),
        expected_scope,
        "latency_quantile_scope",
        ctx,
    )
    require_eq(
        require_int(obj, "latency_sampling_seed", ctx),
        LATENCY_SAMPLING_SEED,
        "latency_sampling_seed",
        ctx,
    )
    require_eq(
        require_int(obj, "latency_population_count", ctx),
        population,
        "latency_population_count",
        ctx,
    )
    sample_count = require_int(obj, "latency_sample_count", ctx)
    require_eq(sample_count, expected_sample_count, "latency_sample_count", ctx)
    require_eq(
        require_int(obj, "latency_obs_sample_count", ctx),
        sample_count,
        "latency_obs_sample_count",
        ctx,
    )
    require_eq(
        require_int(obj, "latency_unique_completed_samples", ctx),
        sample_count,
        "latency_unique_completed_samples",
        ctx,
    )
    require_eq(
        require_int(obj, "latency_sample_anomalies", ctx),
        0,
        "latency_sample_anomalies",
        ctx,
    )
    require_eq(
        require_str(obj, "latency_sample_first_anomaly", ctx),
        "",
        "latency_sample_first_anomaly",
        ctx,
    )

    round_min = require_int(obj, "latency_sampled_round_min", ctx)
    round_max = require_int(obj, "latency_sampled_round_max", ctx)
    distinct_rounds = require_int(obj, "latency_sampled_distinct_rounds", ctx)
    guest_min = require_int(obj, "latency_sampled_guest_min", ctx)
    guest_max = require_int(obj, "latency_sampled_guest_max", ctx)

    require(
        0 <= round_min <= round_max < rounds,
        f"{ctx}: invalid round range [{round_min}, {round_max}] for rounds={rounds}",
    )
    require(
        1 <= distinct_rounds <= rounds,
        f"{ctx}: invalid latency_sampled_distinct_rounds={distinct_rounds} for rounds={rounds}",
    )
    require(
        0 <= guest_min <= guest_max < count,
        f"{ctx}: invalid guest range [{guest_min}, {guest_max}] for count={count}",
    )

    if is_full_population:
        require_eq(round_min, 0, "latency_sampled_round_min", ctx)
        require_eq(round_max, rounds - 1, "latency_sampled_round_max", ctx)
        require_eq(distinct_rounds, rounds, "latency_sampled_distinct_rounds", ctx)
        require_eq(guest_min, 0, "latency_sampled_guest_min", ctx)
        require_eq(guest_max, count - 1, "latency_sampled_guest_max", ctx)
    else:
        require_eq(round_min, 0, "latency_sampled_round_min", ctx)
        require_eq(round_max, rounds - 1, "latency_sampled_round_max", ctx)
        if rounds <= LATENCY_SAMPLE_CAP:
            require_eq(distinct_rounds, rounds, "latency_sampled_distinct_rounds", ctx)
        if count >= 100 and sample_count >= 100:
            min_late_guest = (count * 9) // 10
            require(
                guest_max >= min_late_guest,
                f"{ctx}: latency_sampled_guest_max={guest_max} lacks late guest coverage "
                f"(expected >= {min_late_guest} for count={count})",
            )

    buckets = require_int_list(
        obj,
        "latency_sampled_stratum_buckets",
        ctx,
        expected_len=STRATUM_BUCKET_COUNT,
    )
    for idx, bval in enumerate(buckets):
        require(
            bval >= 0,
            f"{ctx}: latency_sampled_stratum_buckets[{idx}] must be >= 0, got {bval}",
        )
        if sample_count >= STRATUM_BUCKET_COUNT:
            require(
                bval >= 1,
                f"{ctx}: latency_sampled_stratum_buckets[{idx}] must be >= 1 when "
                f"sample_count={sample_count}, got {bval}",
            )
    require_eq(sum(buckets), sample_count, "sum(latency_sampled_stratum_buckets)", ctx)

    if sample_count >= STRATUM_BUCKET_COUNT:
        target = sample_count / STRATUM_BUCKET_COUNT
        tol = (
            STRATUM_TOLERANCE_AT_CAP
            if sample_count == LATENCY_SAMPLE_CAP
            else max(2, math.ceil(sample_count * 0.01))
        )
        for idx, bval in enumerate(buckets):
            require(
                abs(bval - target) <= tol,
                f"{ctx}: latency_sampled_stratum_buckets[{idx}]={bval} outside balanced range "
                f"[{target - tol:.1f}, {target + tol:.1f}] for sample_count={sample_count}",
            )


def validate_scale_record(
    obj: dict[str, Any],
    *,
    ctx: str,
    count: int,
    rounds: int,
    batch_size: int,
    requested_backend: str,
    exec_mode: str,
    iters: int,
    expected_selected_backend: str | None = None,
) -> str:
    require_eq(require_str(obj, "bench", ctx), "fool-scale", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
    require_eq(require_str(obj, "exec_mode", ctx), exec_mode, "exec_mode", ctx)
    require_eq(require_int(obj, "count", ctx), count, "count", ctx)
    require_eq(require_int(obj, "rounds", ctx), rounds, "rounds", ctx)
    require_eq(require_int(obj, "iters", ctx), iters, "iters", ctx)
    require_eq(require_int(obj, "batch_size", ctx), batch_size, "batch_size", ctx)

    selected_backend, host_threads = validate_backend_selection_contract(
        obj,
        ctx=ctx,
        requested_backend=requested_backend,
        batch_size=batch_size,
        iters=iters,
    )
    if expected_selected_backend is not None:
        require_eq(selected_backend, expected_selected_backend, "selected_backend", ctx)

    validate_cpu_execution_contract(
        obj,
        ctx=ctx,
        count=count,
        rounds=rounds,
        batch_size=batch_size,
        selected_backend=selected_backend,
        host_threads=host_threads,
    )

    expected_total = count * rounds
    require_eq(require_int(obj, "issued_reqs", ctx), expected_total, "issued_reqs", ctx)
    require_eq(require_int(obj, "result_matched", ctx), expected_total, "result_matched", ctx)
    require_eq(require_int(obj, "delivered_resps", ctx), expected_total, "delivered_resps", ctx)
    require_eq(
        require_int(obj, "guest_reflected_rounds", ctx),
        expected_total,
        "guest_reflected_rounds",
        ctx,
    )
    require_eq(require_int(obj, "unique_completed_ids", ctx), count, "unique_completed_ids", ctx)
    require_eq(require_int(obj, "alive_before", ctx), count, "alive_before", ctx)
    require_eq(require_int(obj, "alive_after", ctx), count, "alive_after", ctx)

    for zero_field in (
        "destroyed_during_run",
        "recreated_during_run",
        "duplicate_completions",
        "missing_completions",
        "failed",
    ):
        require_eq(require_int(obj, zero_field, ctx), 0, zero_field, ctx)

    require_eq(require_str(obj, "first_mismatch", ctx), "", "first_mismatch", ctx)
    require(require_int(obj, "total_us", ctx) >= 0, f"{ctx}: total_us must be >= 0")
    require(require_int(obj, "jobs_per_sec", ctx) >= 0, f"{ctx}: jobs_per_sec must be >= 0")
    require(require_int(obj, "wgsl_elements", ctx) >= 0, f"{ctx}: wgsl_elements must be >= 0")
    require(require_int(obj, "wgsl_dispatches", ctx) >= 0, f"{ctx}: wgsl_dispatches must be >= 0")

    validate_latency_sample_contract(obj, ctx=ctx, count=count, rounds=rounds)
    validate_timing_contract(obj, selected_backend, ctx)
    return selected_backend


def audit_p0_all(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    seen: set[tuple[str, str]] = set()
    for idx, obj in enumerate(records, start=1):
        ctx = f"{path.name}:{idx}"
        bench = require_str(obj, "bench", ctx)
        require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
        mode = ""
        if bench in ("full-sweep", "active-ratio"):
            mode = require_str(obj, "mode", ctx)
        key = (bench, mode)
        if key not in P0_ALL_EXPECTED_KEYS:
            raise AuditError(f"{ctx}: unexpected p0_all record key {key!r}")
        if key in seen:
            raise AuditError(f"{ctx}: duplicate p0_all record key {key!r}")
        seen.add(key)

    missing = set(P0_ALL_EXPECTED_KEYS) - seen
    if missing:
        raise AuditError(f"{path.name}: missing required p0_all cases: {sorted(missing)}")
    return len(records)


def audit_p0_1m_msh(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    require(len(records) == 1, f"{path.name}: expected exactly 1 record, got {len(records)}")
    obj = records[0]
    ctx = f"{path.name}:1"
    require_eq(require_str(obj, "bench", ctx), "full-sweep", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
    require_eq(require_int(obj, "count", ctx), 1_000_000, "count", ctx)
    require_eq(require_str(obj, "mode", ctx), "restore", "mode", ctx)
    require_eq(require_int(obj, "batch_size", ctx), 1000, "batch_size", ctx)
    require_eq(require_int(obj, "visited_unique", ctx), 1_000_000, "visited_unique", ctx)
    require_eq(require_int(obj, "duplicate_visits", ctx), 0, "duplicate_visits", ctx)
    require_eq(require_int(obj, "verified", ctx), 1_000_000, "verified", ctx)
    require_eq(require_int(obj, "failed", ctx), 0, "failed", ctx)
    return 1


def audit_p1(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    require(len(records) == 1, f"{path.name}: expected exactly 1 record, got {len(records)}")
    obj = records[0]
    ctx = f"{path.name}:1"
    require_eq(require_str(obj, "bench", ctx), "fool-p1", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
    require(require_int(obj, "template_pages", ctx) > 0, f"{ctx}: template_pages must be > 0")
    for bool_field in (
        "bad_sha_rejected",
        "missing_file_rejected",
        "crash_fail_closed",
        "eof_distinct_from_crash",
        "hang_timeout_reaped",
    ):
        require_eq(require_bool(obj, bool_field, ctx), True, bool_field, ctx)
    require_eq(require_int(obj, "g1_verified", ctx), 1, "g1_verified", ctx)
    require_eq(require_int(obj, "g1_reflected_rounds", ctx), 3, "g1_reflected_rounds", ctx)
    require_eq(require_int(obj, "g17_verified", ctx), 17, "g17_verified", ctx)
    require_eq(require_int(obj, "g17_reflected_rounds", ctx), 51, "g17_reflected_rounds", ctx)
    require_eq(require_int(obj, "alt_fn_verified", ctx), 17, "alt_fn_verified", ctx)
    return 1


def audit_verify_neg(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    require(len(records) == 1, f"{path.name}: expected exactly 1 record, got {len(records)}")
    obj = records[0]
    ctx = f"{path.name}:1"
    require_eq(require_str(obj, "bench", ctx), "fool-verify-neg", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
    for bool_field in (
        "caught_round2_corrupt",
        "caught_swap_two_guests",
        "caught_dup_missing_cancel",
        "caught_fake_done_only",
    ):
        require_eq(require_bool(obj, bool_field, ctx), True, bool_field, ctx)
    r2_msg = require_str(obj, "round2_first_mismatch", ctx)
    swap_msg = require_str(obj, "swap_first_mismatch", ctx)
    require("round=1" in r2_msg, f"{ctx}: round2_first_mismatch missing 'round=1': {r2_msg!r}")
    require(
        "result_mismatch" in swap_msg,
        f"{ctx}: swap_first_mismatch missing 'result_mismatch': {swap_msg!r}",
    )
    require(require_int(obj, "dup_count", ctx) > 0, f"{ctx}: dup_count must be > 0")
    require(require_int(obj, "missing_count", ctx) > 0, f"{ctx}: missing_count must be > 0")
    return 1


def audit_p5_mutant(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    require(len(records) == 1, f"{path.name}: expected exactly 1 record, got {len(records)}")
    obj = records[0]
    ctx = f"{path.name}:1"
    require_eq(require_str(obj, "bench", ctx), "fool-scale", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), False, "ok", ctx)
    require_eq(require_int(obj, "count", ctx), 17, "count", ctx)
    require_eq(require_int(obj, "rounds", ctx), 3, "rounds", ctx)
    require_eq(require_int(obj, "batch_size", ctx), 17, "batch_size", ctx)
    iters = require_int(obj, "iters", ctx)
    require_eq(require_str(obj, "exec_mode", ctx), "wave", "exec_mode", ctx)
    selected_backend, host_threads = validate_backend_selection_contract(
        obj,
        ctx=ctx,
        requested_backend="wasm-batch",
        batch_size=17,
        iters=iters,
    )
    require_eq(selected_backend, "wasm-batch", "selected_backend", ctx)
    validate_cpu_execution_contract(
        obj,
        ctx=ctx,
        count=17,
        rounds=3,
        batch_size=17,
        selected_backend=selected_backend,
        host_threads=host_threads,
    )
    require_eq(require_int(obj, "issued_reqs", ctx), 51, "issued_reqs", ctx)
    failed = require_int(obj, "failed", ctx)
    require(failed > 0, f"{ctx}: mutant failed count must be > 0, got {failed}")
    first_mismatch = require_str(obj, "first_mismatch", ctx)
    require(
        "result_mismatch" in first_mismatch,
        f"{ctx}: mutant must fail with 'result_mismatch' (not crash/startup), got {first_mismatch!r}",
    )
    validate_latency_sample_contract(obj, ctx=ctx, count=17, rounds=3)
    validate_timing_contract(obj, "wasm-batch", ctx)
    return 1


def audit_wgsl_e2e(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    require(len(records) == 1, f"{path.name}: expected exactly 1 record, got {len(records)}")
    obj = records[0]
    ctx = f"{path.name}:1"
    require_eq(require_str(obj, "bench", ctx), "fool-wgsl", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
    require_eq(require_int(obj, "count", ctx), 256, "count", ctx)
    require_eq(require_int(obj, "rounds", ctx), 3, "rounds", ctx)
    require_eq(require_int(obj, "batch_size", ctx), 256, "batch_size", ctx)
    expected_total = 256 * 3
    for fld in ("issued_reqs", "result_matched", "delivered_resps", "guest_reflected_rounds"):
        require_eq(require_int(obj, fld, ctx), expected_total, fld, ctx)
    require_eq(require_int(obj, "unique_completed_ids", ctx), 256, "unique_completed_ids", ctx)
    require_eq(require_int(obj, "failed", ctx), 0, "failed", ctx)

    adapter_class = require_str(obj, "adapter_class", ctx)
    require(
        adapter_class in ("software", "hardware", "unknown"),
        f"{ctx}: invalid adapter_class {adapter_class!r}",
    )
    wgsl_elements = require_int(obj, "wgsl_elements", ctx)
    wgsl_dispatches = require_int(obj, "wgsl_dispatches", ctx)
    ipc_calls = require_int(obj, "ipc_calls", ctx)
    require_eq(wgsl_elements, expected_total, "wgsl_elements", ctx)
    require_eq(wgsl_dispatches, 3, "wgsl_dispatches", ctx)
    require_eq(ipc_calls, 3, "ipc_calls", ctx)

    if adapter_class != "hardware":
        require_eq(
            require_str(obj, "hw_gpu_status", ctx),
            "unmeasured_no_hardware",
            "hw_gpu_status",
            ctx,
        )
        require_eq(require_bool(obj, "hw_fail_closed", ctx), True, "hw_fail_closed", ctx)
        require_eq(require_int(obj, "hw_rc", ctx), -30, "hw_rc", ctx)
    else:
        require_eq(require_str(obj, "hw_gpu_status", ctx), "measured", "hw_gpu_status", ctx)

    validate_timing_contract(obj, "gpu-webgpu", ctx)
    return 1


def audit_p3_scale(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    expected_set = set(P3_SCALE_EXPECTED)
    seen: set[tuple[int, int, int, str, str, int]] = set()
    for idx, obj in enumerate(records, start=1):
        ctx = f"{path.name}:{idx}"
        key = (
            require_int(obj, "count", ctx),
            require_int(obj, "rounds", ctx),
            require_int(obj, "batch_size", ctx),
            require_str(obj, "selected_backend", ctx),
            require_str(obj, "exec_mode", ctx),
            require_int(obj, "iters", ctx),
        )
        if key not in expected_set:
            raise AuditError(f"{ctx}: unexpected p3_scale case {key!r}")
        if key in seen:
            raise AuditError(f"{ctx}: duplicate p3_scale case {key!r}")
        seen.add(key)
        count, rounds, batch, backend, mode, iters = key
        validate_scale_record(
            obj,
            ctx=ctx,
            count=count,
            rounds=rounds,
            batch_size=batch,
            requested_backend=backend,
            exec_mode=mode,
            iters=iters,
            expected_selected_backend=backend,
        )
    missing = expected_set - seen
    if missing:
        raise AuditError(f"{path.name}: missing required p3_scale cases: {sorted(missing)}")
    return len(records)


def audit_p3_mixed(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    require(len(records) == 1, f"{path.name}: expected exactly 1 record, got {len(records)}")
    obj = records[0]
    ctx = f"{path.name}:1"
    require_eq(require_str(obj, "bench", ctx), "fool-mixed", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
    require_eq(require_int(obj, "count", ctx), 1024, "count", ctx)
    require_eq(require_int(obj, "rounds", ctx), 3, "rounds", ctx)
    require_eq(require_int(obj, "batch_size", ctx), 128, "batch_size", ctx)
    require_eq(require_int(obj, "verified", ctx), 1024, "verified", ctx)
    require_eq(require_int(obj, "failed", ctx), 0, "failed", ctx)
    require(require_int(obj, "batches_flushed", ctx) > 0, f"{ctx}: batches_flushed must be > 0")
    return 1


def audit_p5_branch(path: pathlib.Path) -> int:
    records = load_jsonl(path)
    require(len(records) == 1, f"{path.name}: expected exactly 1 record, got {len(records)}")
    obj = records[0]
    ctx = f"{path.name}:1"
    require_eq(require_str(obj, "bench", ctx), "fool-branch-demo", "bench", ctx)
    require_eq(require_bool(obj, "ok", ctx), True, "ok", ctx)
    require_eq(require_int(obj, "count", ctx), 256, "count", ctx)
    require_eq(require_bool(obj, "same_input_identical", ctx), True, "same_input_identical", ctx)
    require_eq(require_bool(obj, "peers_untouched", ctx), True, "peers_untouched", ctx)
    require_eq(
        require_bool(obj, "single_guest_failure_caught", ctx),
        True,
        "single_guest_failure_caught",
        ctx,
    )
    require_eq(
        require_int(obj, "single_guest_rerun_verified", ctx),
        1,
        "single_guest_rerun_verified",
        ctx,
    )
    return 1


def audit_p4_matrix(
    path: pathlib.Path,
) -> tuple[int, dict[tuple[str, str], dict[str, float]]]:
    records = load_jsonl(path)
    workload_spec = {label: (count, batch, iters) for (label, count, batch, iters) in P4_WORKLOADS}
    expected_trials: set[tuple[str, str, int]] = set()
    for label, _count, _batch, _iters in P4_WORKLOADS:
        for backend in P4_BACKENDS:
            if (label, backend) in P4_EXCLUDED_PAIRS:
                continue
            for tid in P4_TRIAL_IDS:
                expected_trials.add((label, backend, tid))

    seen_trials: set[tuple[str, str, int]] = set()
    seen_auto: set[str] = set()
    grouped_total_us: dict[tuple[str, str], list[int]] = {}
    grouped_compute_us: dict[tuple[str, str], list[int]] = {}
    grouped_ipc_us: dict[tuple[str, str], list[int]] = {}
    grouped_cpu_serial: dict[tuple[str, str], int] = {}
    grouped_cpu_parallel: dict[tuple[str, str], int] = {}

    for idx, obj in enumerate(records, start=1):
        ctx = f"{path.name}:{idx}"
        bench = require_str(obj, "bench", ctx)
        require_eq(bench, "fool-scale", "bench", ctx)
        workload = require_str(obj, "workload", ctx)
        trial = require_int(obj, "trial", ctx)
        req_backend = require_str(obj, "requested_backend", ctx)

        if workload in P4_AUTO_SPECS:
            if workload in seen_auto:
                raise AuditError(f"{ctx}: duplicate auto workload {workload!r}")
            count, rounds, batch, iters = P4_AUTO_SPECS[workload]
            require_eq(trial, 0, "trial", ctx)
            validate_scale_record(
                obj,
                ctx=ctx,
                count=count,
                rounds=rounds,
                batch_size=batch,
                requested_backend="auto",
                exec_mode="wave",
                iters=iters,
                expected_selected_backend=None,
            )
            seen_auto.add(workload)
        elif workload in workload_spec:
            key = (workload, req_backend, trial)
            if (workload, req_backend) in P4_EXCLUDED_PAIRS:
                raise AuditError(f"{ctx}: excluded P4 pair unexpectedly present: {(workload, req_backend)!r}")
            if key not in expected_trials:
                raise AuditError(f"{ctx}: unexpected P4 trial key {key!r}")
            if key in seen_trials:
                raise AuditError(f"{ctx}: duplicate P4 trial key {key!r}")
            count, batch, iters = workload_spec[workload]
            sel_backend = validate_scale_record(
                obj,
                ctx=ctx,
                count=count,
                rounds=3,
                batch_size=batch,
                requested_backend=req_backend,
                exec_mode="wave",
                iters=iters,
                expected_selected_backend=req_backend,
            )
            seen_trials.add(key)
            pair = (workload, sel_backend)
            grouped_total_us.setdefault(pair, []).append(require_int(obj, "total_us", ctx))
            grouped_compute_us.setdefault(pair, []).append(require_int(obj, "compute_us", ctx))
            grouped_ipc_us.setdefault(pair, []).append(require_int(obj, "ipc_overhead_us", ctx))
            grouped_cpu_serial[pair] = require_int(obj, "cpu_serial_calls", ctx)
            grouped_cpu_parallel[pair] = require_int(obj, "cpu_parallel_calls", ctx)
        else:
            raise AuditError(f"{ctx}: unknown P4 workload {workload!r}")

    missing_trials = expected_trials - seen_trials
    if missing_trials:
        raise AuditError(
            f"{path.name}: missing {len(missing_trials)} required P4 trials, e.g. {sorted(missing_trials)[:5]}"
        )
    missing_auto = set(P4_AUTO_SPECS) - seen_auto
    if missing_auto:
        raise AuditError(f"{path.name}: missing required P4 auto cases: {sorted(missing_auto)}")

    medians: dict[tuple[str, str], dict[str, float]] = {}
    for pair, vals in sorted(grouped_total_us.items()):
        require(len(vals) == len(P4_TRIAL_IDS), f"{path.name}: pair {pair} expected 5 trials, got {len(vals)}")
        medians[pair] = {
            "total_us": float(statistics.median(vals)),
            "compute_us": float(statistics.median(grouped_compute_us[pair])),
            "ipc_overhead_us": float(statistics.median(grouped_ipc_us[pair])),
            "cpu_serial_calls": float(grouped_cpu_serial[pair]),
            "cpu_parallel_calls": float(grouped_cpu_parallel[pair]),
        }
    return len(records), medians


def audit_directory(res_dir: pathlib.Path, mode: str) -> dict[str, Any]:
    require(mode in ("standard", "scale-1m"), f"invalid audit mode: {mode!r}")
    require(res_dir.is_dir(), f"results directory not found: {res_dir}")

    expected_files = list(STANDARD_REQUIRED_FILES)
    if mode == "scale-1m":
        expected_files.extend(SCALE_1M_EXTRA_FILES)
    expected_set = set(expected_files)

    actual_jsonl = {p.name for p in res_dir.iterdir() if p.is_file() and p.suffix == ".jsonl"}
    missing_files = sorted(expected_set - actual_jsonl)
    if missing_files:
        raise AuditError(f"missing required JSONL files for mode '{mode}': {missing_files}")
    extra_files = sorted(actual_jsonl - expected_set)
    if extra_files:
        raise AuditError(f"unexpected extra JSONL files for mode '{mode}': {extra_files}")

    per_file_counts: dict[str, int] = {}
    per_file_counts["p0_all.jsonl"] = audit_p0_all(res_dir / "p0_all.jsonl")
    per_file_counts["p1.jsonl"] = audit_p1(res_dir / "p1.jsonl")
    per_file_counts["verify_neg.jsonl"] = audit_verify_neg(res_dir / "verify_neg.jsonl")
    per_file_counts["p5_mutant.jsonl"] = audit_p5_mutant(res_dir / "p5_mutant.jsonl")
    per_file_counts["wgsl_e2e.jsonl"] = audit_wgsl_e2e(res_dir / "wgsl_e2e.jsonl")
    per_file_counts["p3_scale.jsonl"] = audit_p3_scale(res_dir / "p3_scale.jsonl")
    per_file_counts["p3_mixed.jsonl"] = audit_p3_mixed(res_dir / "p3_mixed.jsonl")
    p4_count, p4_medians = audit_p4_matrix(res_dir / "p4_matrix.jsonl")
    per_file_counts["p4_matrix.jsonl"] = p4_count
    per_file_counts["p5_branch.jsonl"] = audit_p5_branch(res_dir / "p5_branch.jsonl")

    if mode == "scale-1m":
        for fname, (count, rounds, batch, backend, exec_mode, iters) in SCALE_1M_FILES_EXPECTED.items():
            recs = load_jsonl(res_dir / fname)
            require(len(recs) == 1, f"{fname}: expected exactly 1 record, got {len(recs)}")
            validate_scale_record(
                recs[0],
                ctx=f"{fname}:1",
                count=count,
                rounds=rounds,
                batch_size=batch,
                requested_backend=backend,
                exec_mode=exec_mode,
                iters=iters,
                expected_selected_backend=backend,
            )
            per_file_counts[fname] = 1
        per_file_counts["p0_1m_msh.jsonl"] = audit_p0_1m_msh(res_dir / "p0_1m_msh.jsonl")

    total_records = sum(per_file_counts.values())
    return {
        "mode": mode,
        "files_verified": len(per_file_counts),
        "total_records": total_records,
        "per_file_counts": per_file_counts,
        "p4_medians": {f"{w}|{b}": vals for (w, b), vals in p4_medians.items()},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Strict JSONL auditor for fool-persistent-bench")
    parser.add_argument("--dir", required=True, help="Directory containing *.jsonl results")
    parser.add_argument(
        "--mode",
        required=True,
        choices=("standard", "scale-1m"),
        help="Execution mode (must match workflow execution mode)",
    )
    parser.add_argument(
        "--print-p4-summary",
        action="store_true",
        help="Print recomputed 5-trial P4 medians table",
    )
    args = parser.parse_args(argv)
    try:
        summary = audit_directory(pathlib.Path(args.dir), args.mode)
    except AuditError as exc:
        print(f"AUDIT FAILED: {exc}", file=sys.stderr)
        return 1

    print(
        f"Strict JSON audit PASSED: mode={summary['mode']} "
        f"files={summary['files_verified']} records={summary['total_records']}"
    )
    if args.print_p4_summary:
        print("=== Recomputed P4 5-Trial Medians (total_us / compute_us / ipc_overhead_us / cpu_ser:par) ===")
        for key, vals in sorted(summary["p4_medians"].items()):
            w, b = key.split("|", 1)
            print(
                f"  {w:16s} {b:12s} total_us={vals['total_us']:.0f} "
                f"compute_us={vals['compute_us']:.0f} ipc_overhead_us={vals['ipc_overhead_us']:.0f} "
                f"cpu_ser={vals['cpu_serial_calls']:.0f} cpu_par={vals['cpu_parallel_calls']:.0f}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
