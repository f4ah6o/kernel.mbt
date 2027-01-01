#!/usr/bin/env python3
"""Fail-closed normal-path A/B regression gate for kernel.mbt bench_cli.

Safe under `python3 -O` (never relies on `assert`).

Measurement protocol (per case, in config order):
  * warmup_per_binary invocations of each binary, alternating old/new order,
  * min_paired_trials paired measured trials, alternating old-first (even trial)
    and new-first (odd trial).
Every invocation is appended to the JSONL log with provenance (git sha, binary
sha256/size, runner identity, argv, raw stdout JSON, metric value).

Analysis is a pure importable function `analyze_records(records, config, expected)`
which fails closed on structural/condition problems and only returns PASS when all
of the predefined thresholds and uncertainty limits are satisfied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

AB_SCHEMA_VERSION = 1
PHASES = ("warmup", "measured")
BINARIES = ("old", "new")

# Two-sided 95% Student-t critical values, df = 1..60 (normal 1.96 above 60).
T_CRITICAL_95 = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
    26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
    31: 2.040, 32: 2.037, 33: 2.035, 34: 2.032, 35: 2.030,
    36: 2.028, 37: 2.026, 38: 2.024, 39: 2.023, 40: 2.021,
    41: 2.020, 42: 2.018, 43: 2.017, 44: 2.015, 45: 2.014,
    46: 2.013, 47: 2.012, 48: 2.011, 49: 2.010, 50: 2.009,
    51: 2.008, 52: 2.007, 53: 2.006, 54: 2.005, 55: 2.004,
    56: 2.003, 57: 2.002, 58: 2.002, 59: 2.001, 60: 2.000,
}
T_CRITICAL_NORMAL = 1.96


class MeasurementError(Exception):
    """Raised when an invocation cannot be measured safely."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def file_sha256_and_size(path: str) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _sha256_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def validate_config(config: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(config, dict):
        return ["config must be a JSON object"]
    if config.get("schema_version") != 1 or not _is_int(config.get("schema_version")):
        errors.append("schema_version must be integer 1")
    cases = config.get("cases")
    if not isinstance(cases, list) or not cases:
        errors.append("cases must be a non-empty list")
        cases = []
    seen_names: set[str] = set()
    for index, case in enumerate(cases):
        ctx = f"cases[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{ctx} must be an object")
            continue
        name = case.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"{ctx}.name must be a non-empty string")
        elif name in seen_names:
            errors.append(f"{ctx}.name duplicated: {name}")
        else:
            seen_names.add(name)
        args = case.get("args")
        if (
            not isinstance(args, list)
            or not args
            or any(not isinstance(item, str) or not item for item in args)
        ):
            errors.append(f"{ctx}.args must be a non-empty list of non-empty strings")
        metric = case.get("metric")
        if not isinstance(metric, str) or not metric:
            errors.append(f"{ctx}.metric must be a non-empty string")
        for key in ("regression_threshold_ratio", "min_effect_ratio"):
            value = case.get(key)
            if not _is_finite_number(value) or value <= 0:
                errors.append(f"{ctx}.{key} must be a positive finite number")
    warmup = config.get("warmup_per_binary")
    if not _is_int(warmup) or warmup < 0:
        errors.append("warmup_per_binary must be a non-negative integer")
    trials = config.get("min_paired_trials")
    if not _is_int(trials) or trials < 1:
        errors.append("min_paired_trials must be a positive integer")
    max_halfwidth = config.get("max_ci_halfwidth_log")
    if not _is_finite_number(max_halfwidth) or max_halfwidth <= 0:
        errors.append("max_ci_halfwidth_log must be a positive finite number")
    confidence = config.get("confidence_level")
    if not _is_finite_number(confidence) or abs(float(confidence) - 0.95) > 1e-12:
        errors.append("confidence_level must be 0.95 (the hardcoded t table is two-sided 95%)")
    resamples = config.get("bootstrap_resamples")
    if not _is_int(resamples) or resamples < 1:
        errors.append("bootstrap_resamples must be a positive integer")
    seed = config.get("bootstrap_seed")
    if not _is_int(seed):
        errors.append("bootstrap_seed must be an integer")
    return errors


def validate_expected(expected: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(expected, dict):
        return ["expected must be a mapping"]
    for key in ("base_sha", "head_sha"):
        value = expected.get(key)
        if not isinstance(value, str) or not value:
            errors.append(f"expected.{key} must be a non-empty string")
    for key in ("old_sha256", "new_sha256"):
        if not _sha256_hex(expected.get(key)):
            errors.append(f"expected.{key} must be a 64-character hex sha256")
    old_sha = expected.get("old_sha256")
    new_sha = expected.get("new_sha256")
    if isinstance(old_sha, str) and isinstance(new_sha, str) and old_sha == new_sha:
        errors.append("old and new executable sha256 must differ (condition mismatch)")
    return errors


def _read_cpu_model() -> str:
    candidates: dict[str, str] = {}
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                key, sep, value = line.partition(":")
                if not sep:
                    continue
                lowered = key.strip().lower()
                cleaned = value.strip()
                if cleaned and lowered in ("model name", "hardware", "processor"):
                    candidates.setdefault(lowered, cleaned)
    except OSError:
        pass
    for key in ("model name", "hardware", "processor"):
        if key in candidates:
            return candidates[key]
    fallback = platform.processor().strip()
    return fallback if fallback else "unknown"


def collect_runner_metadata() -> dict[str, Any]:
    uname = platform.uname()
    affinity: list[int] = []
    if hasattr(os, "sched_getaffinity"):
        try:
            affinity = sorted(int(cpu) for cpu in os.sched_getaffinity(0))
        except (OSError, AttributeError):
            affinity = []
    try:
        loadavg = [float(item) for item in os.getloadavg()]
    except (OSError, AttributeError):
        loadavg = []
    return {
        "hostname": socket.gethostname(),
        "system": uname.system,
        "release": uname.release,
        "machine": uname.machine,
        "cpu_model": _read_cpu_model(),
        "cpu_count": os.cpu_count() or 1,
        "affinity": affinity,
        "loadavg_before": loadavg,
        "timestamp_unix_ns": time.time_ns(),
    }


def _expected_order_index(trial: int, binary: str) -> int:
    if trial % 2 == 0:
        return 0 if binary == "old" else 1
    return 1 if binary == "old" else 0


def _invoke(
    case: dict[str, Any],
    binary: str,
    binary_path: str,
    git_sha: str,
    binary_sha256: str,
    binary_bytes: int,
    trial: int,
    phase: str,
    order_index: int,
) -> tuple[dict[str, Any], str | None]:
    runner = collect_runner_metadata()
    argv = [binary_path, *case["args"]]
    stdout_line = ""
    raw_obj: Any = None
    metric_value: Any = None
    ok = False
    error: str | None = None
    try:
        proc = subprocess.run(argv, capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        error = f"subprocess error: {exc}"
    else:
        lines = [line for line in (proc.stdout or "").splitlines() if line.strip()]
        if proc.returncode != 0:
            error = f"subprocess exited with code {proc.returncode}"
        elif len(lines) != 1:
            error = f"expected exactly one non-empty JSON line, got {len(lines)}"
        else:
            stdout_line = lines[0]
            try:
                raw_obj = json.loads(stdout_line)
            except (ValueError, TypeError) as exc:
                error = f"non-JSON output: {exc}"
            else:
                if not isinstance(raw_obj, dict):
                    error = "stdout JSON is not an object"
    metric = case["metric"]
    if error is None:
        ok = raw_obj.get("ok") is True
        if not ok:
            error = "ok is not true"
    if error is None:
        if metric not in raw_obj:
            error = f"missing metric field: {metric}"
        else:
            candidate = raw_obj[metric]
            if not _is_int(candidate):
                error = f"metric {metric} is not an int (got {type(candidate).__name__})"
            elif candidate <= 0:
                error = f"metric {metric} is not > 0 (got {candidate})"
            else:
                try:
                    finite = math.isfinite(float(candidate))
                except OverflowError:
                    finite = False
                if not finite:
                    error = f"metric {metric} is not finite"
                else:
                    metric_value = candidate
    record = {
        "ab_schema_version": AB_SCHEMA_VERSION,
        "case": case["name"],
        "metric": metric,
        "binary": binary,
        "git_sha": git_sha,
        "trial": trial,
        "phase": phase,
        "order_index": order_index,
        "argv": argv,
        "metric_value": metric_value,
        "ok": ok,
        "binary_sha256": binary_sha256,
        "binary_bytes": binary_bytes,
        "runner": runner,
        "raw_stdout_json": raw_obj,
        "raw_stdout": stdout_line,
        "error": error,
    }
    return record, error


def run_measurement(
    old_path: str,
    new_path: str,
    base_sha: str,
    head_sha: str,
    config: dict[str, Any],
    out_jsonl: str,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    old_sha256, old_bytes = file_sha256_and_size(old_path)
    new_sha256, new_bytes = file_sha256_and_size(new_path)
    expected = {
        "base_sha": base_sha,
        "head_sha": head_sha,
        "old_sha256": old_sha256,
        "new_sha256": new_sha256,
    }
    records: list[dict[str, Any]] = []
    warmup_count = int(config["warmup_per_binary"])
    trial_count = int(config["min_paired_trials"])
    target = Path(out_jsonl)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for case in config["cases"]:
            for phase, count in (("warmup", warmup_count), ("measured", trial_count)):
                for trial in range(count):
                    order = ["old", "new"] if trial % 2 == 0 else ["new", "old"]
                    for order_index, binary in enumerate(order):
                        if binary == "old":
                            binary_path = old_path
                            git_sha = base_sha
                            binary_sha256 = old_sha256
                            binary_bytes = old_bytes
                        else:
                            binary_path = new_path
                            git_sha = head_sha
                            binary_sha256 = new_sha256
                            binary_bytes = new_bytes
                        record, error = _invoke(
                            case=case,
                            binary=binary,
                            binary_path=binary_path,
                            git_sha=git_sha,
                            binary_sha256=binary_sha256,
                            binary_bytes=binary_bytes,
                            trial=trial,
                            phase=phase,
                            order_index=order_index,
                        )
                        records.append(record)
                        handle.write(json.dumps(record, sort_keys=True) + "\n")
                        handle.flush()
                        if error is not None:
                            raise MeasurementError(
                                f"{case['name']} {phase} trial {trial} {binary}: {error}"
                            )
    return records, expected


def _percentile(sorted_values: list[float], percentile: float) -> float:
    if not sorted_values:
        raise ValueError("percentile of empty list")
    rank = (len(sorted_values) - 1) * percentile / 100.0
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return sorted_values[int(rank)]
    weight = rank - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _compute_case_statistics(
    case_name: str,
    case: dict[str, Any],
    records: list[dict[str, Any]],
    config: dict[str, Any],
) -> dict[str, Any]:
    measured = [r for r in records if r["phase"] == "measured"]
    old_by_trial = {r["trial"]: r for r in measured if r["binary"] == "old"}
    new_by_trial = {r["trial"]: r for r in measured if r["binary"] == "new"}
    trials = sorted(old_by_trial)
    old_values = [int(old_by_trial[t]["metric_value"]) for t in trials]
    new_values = [int(new_by_trial[t]["metric_value"]) for t in trials]
    deltas = [new - old for old, new in zip(old_values, new_values)]
    ratios = [new / old for old, new in zip(old_values, new_values)]
    log_ratios = [math.log(ratio) for ratio in ratios]
    n = len(trials)
    median_old = statistics.median(old_values)
    median_new = statistics.median(new_values)
    median_delta = statistics.median(deltas)
    median_abs_delta = statistics.median([abs(delta) for delta in deltas])
    median_log_ratio = statistics.median(log_ratios)
    mean_log_ratio = statistics.fmean(log_ratios)
    median_ratio = math.exp(median_log_ratio)
    geometric_mean_ratio = math.exp(mean_log_ratio)
    mean_ratio = geometric_mean_ratio
    # Deterministic bootstrap percentile CI for the median log ratio.
    rng = random.Random(int(config["bootstrap_seed"]))
    resamples = int(config["bootstrap_resamples"])
    bootstrap_medians: list[float] = []
    for _ in range(resamples):
        sample = [log_ratios[rng.randrange(n)] for _ in range(n)]
        bootstrap_medians.append(statistics.median(sample))
    bootstrap_medians.sort()
    median_ci_log_low = _percentile(bootstrap_medians, 2.5)
    median_ci_log_high = _percentile(bootstrap_medians, 97.5)
    median_ci_halfwidth_log = (median_ci_log_high - median_ci_log_low) / 2.0
    # Student-t CI for the mean log ratio (two-sided 95%).
    degrees_of_freedom = n - 1
    t_critical = (
        T_CRITICAL_95.get(degrees_of_freedom, T_CRITICAL_NORMAL)
        if degrees_of_freedom <= 60
        else T_CRITICAL_NORMAL
    )
    sample_sd = statistics.stdev(log_ratios) if n >= 2 else 0.0
    standard_error = sample_sd / math.sqrt(n)
    mean_ci_log_low = mean_log_ratio - t_critical * standard_error
    mean_ci_log_high = mean_log_ratio + t_critical * standard_error
    mean_ci_halfwidth_log = (mean_ci_log_high - mean_ci_log_low) / 2.0
    warmup_records = [r for r in records if r["phase"] == "warmup"]
    return {
        "metric": case["metric"],
        "args": list(case["args"]),
        "n_pairs": n,
        "trials": trials,
        "old_values": old_values,
        "new_values": new_values,
        "orders": [
            "old_first" if trial % 2 == 0 else "new_first" for trial in trials
        ],
        "paired_deltas": deltas,
        "paired_ratios": ratios,
        "warmup_values": {
            "old": [r["metric_value"] for r in warmup_records if r["binary"] == "old"],
            "new": [r["metric_value"] for r in warmup_records if r["binary"] == "new"],
        },
        "median_old": median_old,
        "median_new": median_new,
        "median_delta": median_delta,
        "median_abs_delta": median_abs_delta,
        "median_log_ratio": median_log_ratio,
        "mean_log_ratio": mean_log_ratio,
        "median_ratio": median_ratio,
        "geometric_mean_ratio": geometric_mean_ratio,
        "mean_ratio": mean_ratio,
        "median_ci_log": [median_ci_log_low, median_ci_log_high],
        "median_ci_ratio": [math.exp(median_ci_log_low), math.exp(median_ci_log_high)],
        "median_ci_halfwidth_log": median_ci_halfwidth_log,
        "mean_ci_log": [mean_ci_log_low, mean_ci_log_high],
        "mean_ci_ratio": [math.exp(mean_ci_log_low), math.exp(mean_ci_log_high)],
        "mean_ci_halfwidth_log": mean_ci_halfwidth_log,
        "t_critical": t_critical,
        "degrees_of_freedom": degrees_of_freedom,
        "regression_threshold_ratio": float(case["regression_threshold_ratio"]),
        "min_effect_ratio": float(case["min_effect_ratio"]),
        "max_ci_halfwidth_log": float(config["max_ci_halfwidth_log"]),
        "confidence_level": float(config["confidence_level"]),
        "bootstrap_resamples": resamples,
        "bootstrap_seed": int(config["bootstrap_seed"]),
    }


def analyze_records(
    records: Any,
    config: Any,
    expected: Any,
) -> dict[str, Any]:
    """Pure fail-closed analysis of measured A/B records.

    Returns a report dict with `verdict` in {'PASS', 'FAIL'}. The function never
    mutates its inputs and never raises on malformed record data.
    """
    global_failures: list[str] = []
    config_errors = validate_config(config)
    expected_errors = validate_expected(expected)
    global_failures.extend(f"invalid_config: {item}" for item in config_errors)
    global_failures.extend(f"invalid_expected: {item}" for item in expected_errors)
    if config_errors or expected_errors:
        return {
            "ab_schema_version": AB_SCHEMA_VERSION,
            "verdict": "FAIL",
            "gate_pass": False,
            "cases": {},
            "structural_failures": global_failures,
            "reasons": [f"structural_failure: {item}" for item in global_failures],
        }
    cases_by_name = {case["name"]: case for case in config["cases"]}
    case_state: dict[str, dict[str, Any]] = {
        name: {"records": [], "failures": []} for name in cases_by_name
    }
    if not isinstance(records, list):
        global_failures.append("records must be a list")
        records = []
    seen_keys: set[tuple[str, int, str, str]] = set()
    runner_reference: dict[str, str] | None = None
    for index, record in enumerate(records):
        ctx = f"record[{index}]"
        if not isinstance(record, dict):
            global_failures.append(f"{ctx}: record is not an object")
            continue
        case_name = record.get("case")
        if not isinstance(case_name, str) or case_name not in cases_by_name:
            global_failures.append(f"{ctx}: unexpected case {case_name!r}")
            continue
        phase = record.get("phase")
        binary = record.get("binary")
        trial = record.get("trial")
        if phase not in PHASES:
            case_state[case_name]["failures"].append(f"{ctx}: invalid phase {phase!r}")
            continue
        if binary not in BINARIES:
            case_state[case_name]["failures"].append(f"{ctx}: invalid binary {binary!r}")
            continue
        if not _is_int(trial) or trial < 0:
            case_state[case_name]["failures"].append(f"{ctx}: invalid trial {trial!r}")
            continue
        key = (case_name, trial, binary, phase)
        if key in seen_keys:
            case_state[case_name]["failures"].append(
                f"{ctx}: duplicate (case,trial,binary,phase)={key!r}"
            )
            continue
        seen_keys.add(key)
        case_state[case_name]["records"].append(record)
        failures: list[str] = case_state[case_name]["failures"]
        case = cases_by_name[case_name]
        if record.get("ab_schema_version") != AB_SCHEMA_VERSION or not _is_int(
            record.get("ab_schema_version")
        ):
            failures.append(f"{ctx}: ab_schema_version must be 1")
        if record.get("metric") != case["metric"]:
            failures.append(
                f"{ctx}: metric {record.get('metric')!r} != expected {case['metric']!r}"
            )
        expected_git_sha = (
            expected["base_sha"] if binary == "old" else expected["head_sha"]
        )
        if record.get("git_sha") != expected_git_sha:
            failures.append(
                f"{ctx}: git_sha {record.get('git_sha')!r} != expected {expected_git_sha!r} for {binary}"
            )
        expected_binary_sha = (
            expected["old_sha256"] if binary == "old" else expected["new_sha256"]
        )
        if record.get("binary_sha256") != expected_binary_sha:
            failures.append(
                f"{ctx}: binary_sha256 mismatch for {binary}"
            )
        binary_bytes = record.get("binary_bytes")
        if not _is_int(binary_bytes) or binary_bytes <= 0:
            failures.append(f"{ctx}: binary_bytes must be a positive int")
        argv = record.get("argv")
        if (
            not isinstance(argv, list)
            or len(argv) < 2
            or any(not isinstance(item, str) for item in argv)
            or not argv[0]
            or argv[1:] != case["args"]
        ):
            failures.append(f"{ctx}: argv does not match expected args for case")
        order_index = record.get("order_index")
        expected_order = _expected_order_index(trial, binary)
        if not _is_int(order_index) or order_index not in (0, 1):
            failures.append(f"{ctx}: order_index must be 0 or 1")
        elif order_index != expected_order:
            failures.append(
                f"{ctx}: order_index {order_index} != expected {expected_order} for trial {trial} {binary}"
            )
        if record.get("ok") is not True:
            failures.append(f"{ctx}: ok is not true")
        metric_value = record.get("metric_value")
        if not _is_int(metric_value):
            failures.append(f"{ctx}: metric_value must be an int (got {metric_value!r})")
        elif metric_value <= 0:
            failures.append(f"{ctx}: metric_value must be > 0 (got {metric_value!r})")
        else:
            try:
                finite = math.isfinite(float(metric_value))
            except OverflowError:
                finite = False
            if not finite:
                failures.append(f"{ctx}: metric_value is not finite")
        raw_obj = record.get("raw_stdout_json")
        if not isinstance(raw_obj, dict):
            failures.append(f"{ctx}: raw_stdout_json must be a JSON object")
        else:
            if raw_obj.get("ok") is not True:
                failures.append(f"{ctx}: raw_stdout_json.ok is not true")
            raw_metric = raw_obj.get(case["metric"])
            if raw_metric != metric_value or not _is_int(raw_metric):
                failures.append(
                    f"{ctx}: raw_stdout_json metric does not match metric_value"
                )
        runner = record.get("runner")
        if not isinstance(runner, dict):
            failures.append(f"{ctx}: runner metadata must be an object")
        else:
            for field in ("hostname", "system", "release", "machine", "cpu_model"):
                if not isinstance(runner.get(field), str) or not runner.get(field):
                    failures.append(f"{ctx}: runner.{field} must be a non-empty string")
            if not _is_int(runner.get("cpu_count")) or runner.get("cpu_count") < 1:
                failures.append(f"{ctx}: runner.cpu_count must be a positive int")
            affinity = runner.get("affinity")
            if not isinstance(affinity, list) or any(
                not _is_int(cpu) for cpu in affinity
            ):
                failures.append(f"{ctx}: runner.affinity must be a list of ints")
            loadavg = runner.get("loadavg_before")
            if not isinstance(loadavg, list) or any(
                not _is_finite_number(item) for item in loadavg
            ):
                failures.append(f"{ctx}: runner.loadavg_before must be a list of numbers")
            timestamp = runner.get("timestamp_unix_ns")
            if not _is_int(timestamp) or timestamp < 0:
                failures.append(f"{ctx}: runner.timestamp_unix_ns must be a non-negative int")
            if (
                isinstance(runner.get("hostname"), str)
                and isinstance(runner.get("machine"), str)
                and isinstance(runner.get("cpu_model"), str)
            ):
                identity = {
                    "hostname": runner["hostname"],
                    "machine": runner["machine"],
                    "cpu_model": runner["cpu_model"],
                }
                if runner_reference is None:
                    runner_reference = identity
                elif identity != runner_reference:
                    global_failures.append(
                        f"{ctx}: runner condition mismatch {identity!r} != {runner_reference!r}"
                    )
    if runner_reference is None:
        global_failures.append("no runner metadata found in records")
    cases_report: dict[str, Any] = {}
    overall_reasons: list[str] = [f"structural_failure: {item}" for item in global_failures]
    all_cases_pass = True
    for case_name, case in cases_by_name.items():
        state = case_state[case_name]
        case_records = state["records"]
        failures = list(state["failures"])
        warmup_records = [r for r in case_records if r["phase"] == "warmup"]
        measured_records = [r for r in case_records if r["phase"] == "measured"]
        required_warmup = int(config["warmup_per_binary"])
        warmup_old = [r for r in warmup_records if r["binary"] == "old"]
        warmup_new = [r for r in warmup_records if r["binary"] == "new"]
        if len(warmup_old) < required_warmup:
            failures.append(
                f"warmup count for old is {len(warmup_old)} < {required_warmup}"
            )
        if len(warmup_new) < required_warmup:
            failures.append(
                f"warmup count for new is {len(warmup_new)} < {required_warmup}"
            )
        warmup_trials = sorted({r["trial"] for r in warmup_records})
        if warmup_trials != list(range(len(warmup_trials))):
            failures.append("warmup trial indices are not contiguous from 0")
        warmup_by_key = {
            (r["trial"], r["binary"]): r for r in warmup_records
        }
        for trial in warmup_trials:
            for binary in BINARIES:
                if (trial, binary) not in warmup_by_key:
                    failures.append(f"warmup trial {trial} missing binary {binary}")
        measured_old = [r for r in measured_records if r["binary"] == "old"]
        measured_new = [r for r in measured_records if r["binary"] == "new"]
        measured_trials = sorted({r["trial"] for r in measured_records})
        pair_count = len(measured_trials)
        min_pairs = int(config["min_paired_trials"])
        if pair_count < min_pairs:
            failures.append(f"measured pairs {pair_count} < min_paired_trials {min_pairs}")
        if measured_trials != list(range(pair_count)):
            failures.append("measured trial indices are not contiguous from 0")
        measured_by_key = {
            (r["trial"], r["binary"]): r for r in measured_records
        }
        for trial in measured_trials:
            for binary in BINARIES:
                if (trial, binary) not in measured_by_key:
                    failures.append(f"measured trial {trial} missing binary {binary}")
        if len(measured_old) != pair_count or len(measured_new) != pair_count:
            failures.append("measured trials do not contain both binaries exactly once")
        case_reasons: list[str] = [f"structural_failure: {item}" for item in failures]
        case_reasons.extend(
            f"structural_failure: {item}" for item in global_failures
        )
        stats: dict[str, Any] | None = None
        if not failures:
            stats = _compute_case_statistics(case_name, case, case_records, config)
            max_halfwidth = float(config["max_ci_halfwidth_log"])
            threshold = float(case["regression_threshold_ratio"])
            min_effect = float(case["min_effect_ratio"])
            if (
                stats["median_ci_halfwidth_log"] > max_halfwidth
                or stats["mean_ci_halfwidth_log"] > max_halfwidth
            ):
                case_reasons.append(
                    "uncertain_ci: "
                    f"median_ci_halfwidth_log={stats['median_ci_halfwidth_log']:.6f}, "
                    f"mean_ci_halfwidth_log={stats['mean_ci_halfwidth_log']:.6f}, "
                    f"max_ci_halfwidth_log={max_halfwidth:.6f}"
                )
            if (
                stats["median_ratio"] > threshold
                or stats["mean_ratio"] > threshold
            ):
                case_reasons.append(
                    "threshold_exceeded: "
                    f"median_ratio={stats['median_ratio']:.6f}, "
                    f"mean_ratio={stats['mean_ratio']:.6f}, "
                    f"threshold={threshold:.6f}"
                )
            if (
                stats["median_ci_ratio"][0] > min_effect
                or stats["mean_ci_ratio"][0] > min_effect
            ):
                case_reasons.append(
                    "significant_regression: "
                    f"median_ci_ratio_low={stats['median_ci_ratio'][0]:.6f}, "
                    f"mean_ci_ratio_low={stats['mean_ci_ratio'][0]:.6f}, "
                    f"min_effect_ratio={min_effect:.6f}"
                )
        case_verdict = "PASS" if not case_reasons else "FAIL"
        if case_verdict != "PASS":
            all_cases_pass = False
        case_report: dict[str, Any] = {
            "case": case_name,
            "metric": case["metric"],
            "args": list(case["args"]),
            "verdict": case_verdict,
            "failures": case_reasons,
        }
        if stats is not None:
            case_report.update(stats)
        else:
            case_report["n_pairs"] = pair_count
        cases_report[case_name] = case_report
        for reason in case_reasons:
            if reason not in overall_reasons:
                overall_reasons.append(reason)
    verdict = "PASS" if all_cases_pass and not global_failures else "FAIL"
    return {
        "ab_schema_version": AB_SCHEMA_VERSION,
        "verdict": verdict,
        "gate_pass": verdict == "PASS",
        "base_sha": expected["base_sha"],
        "head_sha": expected["head_sha"],
        "old_sha256": expected["old_sha256"],
        "new_sha256": expected["new_sha256"],
        "expected_case_set": list(cases_by_name),
        "warmup_per_binary": int(config["warmup_per_binary"]),
        "min_paired_trials": int(config["min_paired_trials"]),
        "max_ci_halfwidth_log": float(config["max_ci_halfwidth_log"]),
        "confidence_level": float(config["confidence_level"]),
        "bootstrap_resamples": int(config["bootstrap_resamples"]),
        "bootstrap_seed": int(config["bootstrap_seed"]),
        "structural_failures": global_failures,
        "cases": cases_report,
        "reasons": overall_reasons,
    }


def format_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"verdict: {report.get('verdict')}")
    lines.append(f"base_sha: {report.get('base_sha')}")
    lines.append(f"head_sha: {report.get('head_sha')}")
    lines.append(f"old_sha256: {report.get('old_sha256')}")
    lines.append(f"new_sha256: {report.get('new_sha256')}")
    for case_name, case in report.get("cases", {}).items():
        lines.append("")
        lines.append(f"case {case_name} (metric={case.get('metric')})")
        if "old_values" not in case:
            lines.append(f"  n_pairs={case.get('n_pairs')}")
            lines.append(f"  verdict: {case.get('verdict')}")
            for reason in case.get("failures", []):
                lines.append(f"  reason: {reason}")
            continue
        warmup = case.get("warmup_values", {})
        lines.append(f"  warmup old={warmup.get('old')} new={warmup.get('new')}")
        for index, trial in enumerate(case.get("trials", [])):
            old_value = case["old_values"][index]
            new_value = case["new_values"][index]
            delta = case["paired_deltas"][index]
            ratio = case["paired_ratios"][index]
            order = case.get("orders", [])[index]
            lines.append(
                f"  trial {trial:>3} order={order:<9} old={old_value} new={new_value} "
                f"delta={delta:+d} ratio={ratio:.6f}"
            )
        lines.append(f"  n_pairs={case['n_pairs']}")
        lines.append(
            f"  median old={case['median_old']} new={case['median_new']} "
            f"median_delta={case['median_delta']} median_abs_delta={case['median_abs_delta']}"
        )
        lines.append(
            f"  median_ratio={case['median_ratio']:.6f} "
            f"geometric_mean_ratio={case['geometric_mean_ratio']:.6f} "
            f"mean_log_ratio={case['mean_log_ratio']:.6f}"
        )
        lines.append(
            f"  95% CI median log=[{case['median_ci_log'][0]:.6f}, {case['median_ci_log'][1]:.6f}] "
            f"ratio=[{case['median_ci_ratio'][0]:.6f}, {case['median_ci_ratio'][1]:.6f}] "
            f"halfwidth_log={case['median_ci_halfwidth_log']:.6f}"
        )
        lines.append(
            f"  95% CI mean log=[{case['mean_ci_log'][0]:.6f}, {case['mean_ci_log'][1]:.6f}] "
            f"ratio=[{case['mean_ci_ratio'][0]:.6f}, {case['mean_ci_ratio'][1]:.6f}] "
            f"halfwidth_log={case['mean_ci_halfwidth_log']:.6f} t_crit={case['t_critical']:.3f}"
        )
        lines.append(
            f"  thresholds regression={case['regression_threshold_ratio']:.4f} "
            f"min_effect={case['min_effect_ratio']:.4f} "
            f"max_halfwidth_log={case['max_ci_halfwidth_log']:.4f} "
            f"confidence={case['confidence_level']}"
        )
        lines.append(f"  verdict: {case['verdict']}")
        for reason in case.get("failures", []):
            lines.append(f"  reason: {reason}")
    lines.append("")
    lines.append("reasons:")
    if report.get("reasons"):
        for reason in report["reasons"]:
            lines.append(f"  - {reason}")
    else:
        lines.append("  - none")
    lines.append(f"verdict: {report.get('verdict')}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed normal-path A/B regression gate for bench_cli"
    )
    parser.add_argument("--old", required=True, help="base bench_cli executable")
    parser.add_argument("--new", required=True, help="head bench_cli executable")
    parser.add_argument("--base-sha", required=True, help="base git sha")
    parser.add_argument("--head-sha", required=True, help="head git sha")
    parser.add_argument("--config", required=True, help="predefined gate config JSON")
    parser.add_argument("--out-jsonl", required=True, help="raw record JSONL output")
    parser.add_argument("--report", required=True, help="analysis report JSON output")
    args = parser.parse_args(argv)
    try:
        with open(args.config, "r", encoding="utf-8") as handle:
            config = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"measurement error: cannot load config: {exc}", file=sys.stderr)
        return 2
    config_errors = validate_config(config)
    if config_errors:
        for item in config_errors:
            print(f"measurement error: invalid config: {item}", file=sys.stderr)
        return 2
    try:
        records, expected = run_measurement(
            old_path=args.old,
            new_path=args.new,
            base_sha=args.base_sha,
            head_sha=args.head_sha,
            config=config,
            out_jsonl=args.out_jsonl,
        )
    except (OSError, MeasurementError) as exc:
        print(f"measurement error: {exc}", file=sys.stderr)
        return 2
    report = analyze_records(records, config, expected)
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(format_report(report))
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
