#!/usr/bin/env python3
"""Automated negative and positive tests for tools/audit_fool_bench.py (Round 5).

Runs cleanly under `python3 -O` and proves:
- All Round 3 & Round 4 audit failure classes remain intact.
- Strict schema_version == 5 enforcement (rejects legacy v4 and forbids ambiguous `used_threads`).
- LatencySampler state-machine fields: `latency_unique_completed_samples`,
  `latency_sample_anomalies == 0`, `latency_sample_first_anomaly == ""`.
- Environment-independent `auto` backend selection oracle AND separate actual C
  CPU execution-path verification (`cpu-1t`, `cpu-mt` all-serial / all-parallel /
  fractional-tail-serial, `pthread_create` failure + caller fallback, and rejection
  of fake parallelism, negative/missing/bool/inconsistent stats).
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import audit_fool_bench as audit


def make_stratum_buckets(sample_count: int) -> list[int]:
    q, r = divmod(sample_count, 4)
    return [q + (1 if i < r else 0) for i in range(4)]


def compute_expected_cpu_stats(
    *,
    count: int,
    rounds: int,
    batch_size: int,
    selected_backend: str,
    host_threads: int,
    worker_create_failures: int = 0,
) -> dict[str, int | str]:
    """Independent fixture helper matching C `fool_native_cpu_eval` execution rules."""
    full_batches, rem = divmod(count, batch_size)
    batch_sizes: list[int] = [batch_size] * full_batches + ([rem] if rem > 0 else [])
    total_calls = rounds * len(batch_sizes)

    if selected_backend not in ("cpu-1t", "cpu-mt"):
        return {
            "cpu_requested_threads": 0,
            "cpu_thread_cap": 0,
            "cpu_serial_calls": 0,
            "cpu_parallel_calls": 0,
            "cpu_workers_created_total": 0,
            "cpu_workers_created_max": 0,
            "cpu_worker_create_failures": 0,
            "cpu_caller_fallback_slices": 0,
            "cpu_effective_threads_max": 0,
            "cpu_stats_unit": audit.CPU_STATS_UNIT,
        }

    if selected_backend == "cpu-1t":
        return {
            "cpu_requested_threads": 1,
            "cpu_thread_cap": 1,
            "cpu_serial_calls": total_calls,
            "cpu_parallel_calls": 0,
            "cpu_workers_created_total": 0,
            "cpu_workers_created_max": 0,
            "cpu_worker_create_failures": 0,
            "cpu_caller_fallback_slices": 0,
            "cpu_effective_threads_max": 1 if total_calls > 0 else 0,
            "cpu_stats_unit": audit.CPU_STATS_UNIT,
        }

    # cpu-mt: threshold checked BEFORE 32-thread cap
    serial_per_round = 0
    parallel_per_round = 0
    worker_attempts_per_round = 0
    max_workers_per_call = 0
    eff_cap = min(host_threads, 32)
    for c in batch_sizes:
        if host_threads <= 1 or c < host_threads * 64:
            serial_per_round += 1
        else:
            parallel_per_round += 1
            chunk = (c + eff_cap - 1) // eff_cap
            planned_slices = (c + chunk - 1) // chunk
            w_attempts = planned_slices - 1
            worker_attempts_per_round += w_attempts
            if w_attempts > max_workers_per_call:
                max_workers_per_call = w_attempts

    serial_calls = serial_per_round * rounds
    parallel_calls = parallel_per_round * rounds
    total_attempts = worker_attempts_per_round * rounds
    created_total = max(0, total_attempts - worker_create_failures)
    if parallel_calls == 0:
        workers_max = 0
        eff_max = 1 if serial_calls > 0 else 0
    else:
        workers_max = min(max_workers_per_call, created_total)
        eff_max = 1 + workers_max

    return {
        "cpu_requested_threads": host_threads,
        "cpu_thread_cap": 32,
        "cpu_serial_calls": serial_calls,
        "cpu_parallel_calls": parallel_calls,
        "cpu_workers_created_total": created_total,
        "cpu_workers_created_max": workers_max,
        "cpu_worker_create_failures": worker_create_failures,
        "cpu_caller_fallback_slices": worker_create_failures,
        "cpu_effective_threads_max": eff_max,
        "cpu_stats_unit": audit.CPU_STATS_UNIT,
    }


def make_scale_record(
    *,
    count: int,
    rounds: int,
    batch_size: int,
    requested_backend: str,
    selected_backend: str | None = None,
    selection_reason: str | None = None,
    host_threads: int = 4,
    online_cpu_count: int | None = None,
    exec_mode: str = "wave",
    iters: int = 1,
    workload: str = "",
    trial: int = -1,
    ok: bool = True,
    total_us: int = 1000,
    compute_us: int = 500,
    ipc_overhead_us: int | None = None,
    first_mismatch: str = "",
    failed: int = 0,
    worker_create_failures: int = 0,
) -> dict:
    exp_sel, exp_reason = audit.expected_backend_selection(
        requested_backend, batch_size, iters, host_threads
    )
    if selected_backend is None:
        selected_backend = exp_sel
    if selection_reason is None:
        selection_reason = exp_reason
    if online_cpu_count is None:
        online_cpu_count = host_threads
    if ipc_overhead_us is None:
        ipc_overhead_us = 0 if selected_backend in audit.IN_PROCESS_CPU_BACKENDS else 500

    total = count * rounds
    is_full = total <= audit.LATENCY_SAMPLE_CAP
    sample_count = min(total, audit.LATENCY_SAMPLE_CAP)
    distinct_rounds = rounds if rounds <= sample_count else sample_count
    cpu_stats = compute_expected_cpu_stats(
        count=count,
        rounds=rounds,
        batch_size=batch_size,
        selected_backend=selected_backend,
        host_threads=host_threads,
        worker_create_failures=worker_create_failures,
    )
    rec = {
        "schema_version": audit.SCALE_SCHEMA_VERSION,
        "bench": "fool-scale",
        "ok": ok,
        "workload": workload or f"iters_{iters}_b{batch_size}",
        "trial": trial,
        "exec_mode": exec_mode,
        "count": count,
        "rounds": rounds,
        "iters": iters,
        "batch_size": batch_size,
        "requested_backend": requested_backend,
        "selected_backend": selected_backend,
        "selection_reason": selection_reason,
        "online_cpu_count": online_cpu_count,
        "host_threads": host_threads,
        "alive_before": count,
        "alive_after": count,
        "destroyed_during_run": 0,
        "recreated_during_run": 0,
        "issued_reqs": total,
        "result_matched": total if ok else 1,
        "delivered_resps": total,
        "guest_reflected_rounds": total if ok else 1,
        "unique_completed_ids": count,
        "duplicate_completions": 0,
        "missing_completions": 0,
        "failed": failed,
        "first_mismatch": first_mismatch,
        "wasm_calls": total if "wasm" in selected_backend else 0,
        "ipc_calls": 3 if "wasm" in selected_backend else 0,
        "wgsl_elements": 0,
        "wgsl_dispatches": 0,
        "total_us": total_us,
        "jobs_per_sec": 100000,
        "compute_us": compute_us,
        "ipc_overhead_us": ipc_overhead_us,
        "transfer_readback_split": "unmeasured",
        "host_clock": "CLOCK_MONOTONIC",
        "helper_clock": "CLOCK_MONOTONIC",
        "helper_timer_scope": "in_process_eval_including_thread_join",
        "quantile_method": "nearest_rank_ceil",
        "latency_sampling_method": "full_population" if is_full else "stratified_logical_req_v1",
        "latency_sampling_seed": audit.LATENCY_SAMPLING_SEED,
        "latency_population_count": total,
        "latency_sample_count": sample_count,
        "latency_obs_sample_count": sample_count,
        "latency_unique_completed_samples": sample_count,
        "latency_sample_anomalies": 0,
        "latency_sample_first_anomaly": "",
        "latency_quantile_scope": "full_population" if is_full else "stratified_sample",
        "latency_sampled_round_min": 0,
        "latency_sampled_round_max": rounds - 1,
        "latency_sampled_distinct_rounds": distinct_rounds,
        "latency_sampled_guest_min": 0,
        "latency_sampled_guest_max": count - 1,
        "latency_sampled_stratum_buckets": make_stratum_buckets(sample_count),
    }
    rec.update(cpu_stats)
    return rec


def write_jsonl(path: pathlib.Path, records: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def populate_valid_dir(root: pathlib.Path, mode: str, *, host_threads: int = 4) -> None:
    p0 = []
    for bench, submode in audit.P0_ALL_EXPECTED_KEYS:
        rec = {"bench": bench, "ok": True}
        if submode:
            rec["mode"] = submode
        p0.append(rec)
    write_jsonl(root / "p0_all.jsonl", p0)

    write_jsonl(
        root / "p1.jsonl",
        [
            {
                "bench": "fool-p1",
                "ok": True,
                "template_pages": 2,
                "bad_sha_rejected": True,
                "missing_file_rejected": True,
                "crash_fail_closed": True,
                "eof_distinct_from_crash": True,
                "hang_timeout_reaped": True,
                "g1_verified": 1,
                "g1_reflected_rounds": 3,
                "g17_verified": 17,
                "g17_reflected_rounds": 51,
                "alt_fn_verified": 17,
            }
        ],
    )

    write_jsonl(
        root / "verify_neg.jsonl",
        [
            {
                "bench": "fool-verify-neg",
                "ok": True,
                "caught_round2_corrupt": True,
                "round2_first_mismatch": "guest=3 round=1 result_mismatch",
                "caught_swap_two_guests": True,
                "swap_first_mismatch": "guest=0 round=0 result_mismatch",
                "caught_dup_missing_cancel": True,
                "dup_count": 1,
                "missing_count": 1,
                "caught_fake_done_only": True,
            }
        ],
    )

    write_jsonl(
        root / "p5_mutant.jsonl",
        [
            make_scale_record(
                count=17,
                rounds=3,
                batch_size=17,
                requested_backend="wasm-batch",
                selected_backend="wasm-batch",
                host_threads=host_threads,
                ok=False,
                failed=100,
                first_mismatch="guest=1 round=0 result_mismatch got=1 exp=2",
            )
        ],
    )

    write_jsonl(
        root / "wgsl_e2e.jsonl",
        [
            {
                "bench": "fool-wgsl",
                "ok": True,
                "adapter_class": "software",
                "hw_gpu_status": "unmeasured_no_hardware",
                "hw_fail_closed": True,
                "hw_rc": -30,
                "count": 256,
                "rounds": 3,
                "batch_size": 256,
                "issued_reqs": 768,
                "result_matched": 768,
                "delivered_resps": 768,
                "guest_reflected_rounds": 768,
                "unique_completed_ids": 256,
                "failed": 0,
                "wgsl_elements": 768,
                "wgsl_dispatches": 3,
                "ipc_calls": 3,
                "compute_us": 25000,
                "ipc_overhead_us": 20000,
                "transfer_readback_split": "unmeasured",
                "host_clock": "CLOCK_MONOTONIC",
                "helper_clock": "performance.now()",
                "helper_timer_scope": "webgpu_writeBuffer_dispatch_copy_mapAsync_unmap_includes_gpu_wait",
                "quantile_method": "nearest_rank_ceil",
            }
        ],
    )

    p3 = [
        make_scale_record(
            count=c,
            rounds=r,
            batch_size=b,
            requested_backend=be,
            selected_backend=be,
            host_threads=host_threads,
            exec_mode=m,
            iters=it,
        )
        for (c, r, b, be, m, it) in audit.P3_SCALE_EXPECTED
    ]
    write_jsonl(root / "p3_scale.jsonl", p3)

    write_jsonl(
        root / "p3_mixed.jsonl",
        [
            {
                "bench": "fool-mixed",
                "ok": True,
                "count": 1024,
                "rounds": 3,
                "batch_size": 128,
                "verified": 1024,
                "failed": 0,
                "batches_flushed": 48,
            }
        ],
    )

    p4 = []
    for label, count, batch, iters in audit.P4_WORKLOADS:
        for backend in audit.P4_BACKENDS:
            if (label, backend) in audit.P4_EXCLUDED_PAIRS:
                continue
            for tid in audit.P4_TRIAL_IDS:
                p4.append(
                    make_scale_record(
                        count=count,
                        rounds=3,
                        batch_size=batch,
                        requested_backend=backend,
                        selected_backend=backend,
                        host_threads=host_threads,
                        iters=iters,
                        workload=label,
                        trial=tid,
                        total_us=1000 + tid * 100,
                    )
                )
    for auto_label, (count, rounds, batch, iters) in audit.P4_AUTO_SPECS.items():
        p4.append(
            make_scale_record(
                count=count,
                rounds=rounds,
                batch_size=batch,
                requested_backend="auto",
                host_threads=host_threads,
                iters=iters,
                workload=auto_label,
                trial=0,
            )
        )
    write_jsonl(root / "p4_matrix.jsonl", p4)

    write_jsonl(
        root / "p5_branch.jsonl",
        [
            {
                "bench": "fool-branch-demo",
                "ok": True,
                "count": 256,
                "same_input_identical": True,
                "peers_untouched": True,
                "single_guest_failure_caught": True,
                "single_guest_rerun_verified": 1,
            }
        ],
    )

    if mode == "scale-1m":
        for fname, (c, r, b, be, m, it) in audit.SCALE_1M_FILES_EXPECTED.items():
            write_jsonl(
                root / fname,
                [
                    make_scale_record(
                        count=c,
                        rounds=r,
                        batch_size=b,
                        requested_backend=be,
                        selected_backend=be,
                        host_threads=host_threads,
                        exec_mode=m,
                        iters=it,
                    )
                ],
            )
        write_jsonl(
            root / "p0_1m_msh.jsonl",
            [
                {
                    "bench": "full-sweep",
                    "ok": True,
                    "count": 1_000_000,
                    "mode": "restore",
                    "batch_size": 1000,
                    "visited_unique": 1_000_000,
                    "duplicate_visits": 0,
                    "verified": 1_000_000,
                    "failed": 0,
                }
            ],
        )


class AuditFoolBenchTests(unittest.TestCase):
    # --- Round 3 & 4 regressions (kept intact) ---

    def test_valid_standard_and_scale_1m_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "standard")
            summary = audit.audit_directory(root, "standard")
            self.assertEqual(summary["files_verified"], 9)
            self.assertEqual(summary["total_records"], 240)
            self.assertEqual(summary["p4_medians"]["light_b17|wasm-batch"]["total_us"], 1200.0)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "scale-1m")
            summary = audit.audit_directory(root, "scale-1m")
            self.assertEqual(summary["files_verified"], 15)
            self.assertEqual(summary["total_records"], 246)

    def test_neg1_missing_required_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "scale-1m")
            (root / "p3_1m_r100_cpumt.jsonl").unlink()
            with self.assertRaises(audit.AuditError):
                audit.audit_directory(root, "scale-1m")

    def test_neg2_stripped_ok_field_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "standard")
            recs = audit.load_jsonl(root / "p1.jsonl")
            del recs[0]["ok"]
            write_jsonl(root / "p1.jsonl", recs)
            with self.assertRaises(audit.AuditError):
                audit.audit_directory(root, "standard")

    def test_neg3_duplicate_valid_line_replacing_other_case_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "standard")
            recs = audit.load_jsonl(root / "p3_scale.jsonl")
            recs[-1] = dict(recs[0])
            write_jsonl(root / "p3_scale.jsonl", recs)
            with self.assertRaises(audit.AuditError):
                audit.audit_directory(root, "standard")

    def test_neg4_counter_mutated_by_one_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "scale-1m")
            recs = audit.load_jsonl(root / "p3_1m_r3_wasm.jsonl")
            recs[0]["result_matched"] -= 1
            write_jsonl(root / "p3_1m_r3_wasm.jsonl", recs)
            with self.assertRaises(audit.AuditError):
                audit.audit_directory(root, "scale-1m")

    def test_neg5_wrong_backend_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "scale-1m")
            recs = audit.load_jsonl(root / "p3_1m_r3_wasm.jsonl")
            recs[0]["selected_backend"] = "cpu-mt"
            write_jsonl(root / "p3_1m_r3_wasm.jsonl", recs)
            with self.assertRaises(audit.AuditError):
                audit.audit_directory(root, "scale-1m")

    def test_neg6_mutant_failing_from_startup_crash_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "standard")
            write_jsonl(
                root / "p5_mutant.jsonl",
                [{"bench": "fool-scale", "ok": False, "error": "wasm helper start failed rc=-1"}],
            )
            with self.assertRaises(audit.AuditError):
                audit.audit_directory(root, "standard")

    def test_neg7_synthetic_transfer_readback_split_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            populate_valid_dir(root, "standard")
            recs = audit.load_jsonl(root / "wgsl_e2e.jsonl")
            recs[0]["transfer_us"] = 10000
            write_jsonl(root / "wgsl_e2e.jsonl", recs)
            with self.assertRaises(audit.AuditError):
                audit.audit_directory(root, "standard")

    def test_r4_auto_heavy_across_host_thread_counts(self) -> None:
        cases = (
            (1, "cpu-1t", audit.REASON_AUTO_DEFAULT_1T),
            (2, "cpu-mt", audit.REASON_AUTO_HEAVY_MT),
            (4, "cpu-mt", audit.REASON_AUTO_HEAVY_MT),
            (64, "cpu-mt", audit.REASON_AUTO_HEAVY_MT),
            (65, "cpu-1t", audit.REASON_AUTO_DEFAULT_1T),
            (128, "cpu-1t", audit.REASON_AUTO_DEFAULT_1T),
        )
        for ht, exp_backend, exp_reason in cases:
            with self.subTest(host_threads=ht):
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    populate_valid_dir(root, "standard", host_threads=ht)
                    audit.audit_directory(root, "standard")

                self.assertEqual(
                    audit.expected_backend_selection("auto", 4096, 256, ht),
                    (exp_backend, exp_reason),
                )

                flipped_be = "cpu-1t" if exp_backend == "cpu-mt" else "cpu-mt"
                flipped_rec = make_scale_record(
                    count=4096,
                    rounds=3,
                    batch_size=4096,
                    requested_backend="auto",
                    selected_backend=flipped_be,
                    selection_reason=exp_reason,
                    host_threads=ht,
                    iters=256,
                )
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        flipped_rec,
                        ctx=f"flip_be_ht{ht}",
                        count=4096,
                        rounds=3,
                        batch_size=4096,
                        requested_backend="auto",
                        exec_mode="wave",
                        iters=256,
                    )

                flipped_reason = (
                    audit.REASON_AUTO_DEFAULT_1T
                    if exp_reason == audit.REASON_AUTO_HEAVY_MT
                    else audit.REASON_AUTO_HEAVY_MT
                )
                flipped_reason_rec = make_scale_record(
                    count=4096,
                    rounds=3,
                    batch_size=4096,
                    requested_backend="auto",
                    selected_backend=exp_backend,
                    selection_reason=flipped_reason,
                    host_threads=ht,
                    iters=256,
                )
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        flipped_reason_rec,
                        ctx=f"flip_reason_ht{ht}",
                        count=4096,
                        rounds=3,
                        batch_size=4096,
                        requested_backend="auto",
                        exec_mode="wave",
                        iters=256,
                    )

    def test_r4_auto_threshold_boundaries(self) -> None:
        # host_threads=4 -> batch threshold is 256, iters threshold is 32
        for batch, iters, exp_be in (
            (255, 32, "cpu-1t"),
            (256, 32, "cpu-mt"),
            (257, 32, "cpu-mt"),
            (256, 31, "cpu-1t"),
            (256, 32, "cpu-mt"),
            (256, 33, "cpu-mt"),
        ):
            with self.subTest(batch_size=batch, iters=iters):
                rec = make_scale_record(
                    count=1024,
                    rounds=3,
                    batch_size=batch,
                    requested_backend="auto",
                    host_threads=4,
                    iters=iters,
                )
                sel = audit.validate_scale_record(
                    rec,
                    ctx=f"b{batch}_i{iters}",
                    count=1024,
                    rounds=3,
                    batch_size=batch,
                    requested_backend="auto",
                    exec_mode="wave",
                    iters=iters,
                )
                self.assertEqual(sel, exp_be)

    def test_r4_neg_thread_fields_invalid_rejected(self) -> None:
        base_kwargs = dict(
            count=4096,
            rounds=3,
            batch_size=4096,
            requested_backend="auto",
            host_threads=4,
            iters=256,
        )
        mutations = (
            ("host_threads_zero", {"host_threads": 0}),
            ("host_threads_neg", {"host_threads": -1}),
            ("host_threads_bool", {"host_threads": True}),
            ("online_cpu_zero", {"online_cpu_count": 0}),
            ("online_cpu_bool", {"online_cpu_count": True}),
            (
                "explicit_fake_reason",
                {"requested_backend": "cpu-mt", "selection_reason": audit.REASON_AUTO_HEAVY_MT},
            ),
        )
        for name, patch in mutations:
            with self.subTest(name=name):
                rec = make_scale_record(**base_kwargs)
                rec.update(patch)
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        rec,
                        ctx=name,
                        count=4096,
                        rounds=3,
                        batch_size=4096,
                        requested_backend=rec["requested_backend"],
                        exec_mode="wave",
                        iters=256,
                    )

    def test_r4_neg_head_biased_and_incomplete_latency_samples_rejected(self) -> None:
        mutations = (
            ("distinct_rounds_short", {"latency_sampled_distinct_rounds": 99}),
            ("round_max_short", {"latency_sampled_round_max": 98}),
            ("round_min_nonzero", {"latency_sampled_round_min": 1}),
            ("head_biased_buckets", {"latency_sampled_stratum_buckets": [10000, 0, 0, 0]}),
            ("imbalanced_buckets", {"latency_sampled_stratum_buckets": [2520, 2480, 2500, 2500]}),
            ("bucket_sum_mismatch", {"latency_sampled_stratum_buckets": [2500, 2500, 2500, 2499]}),
            ("bucket_bool_elem", {"latency_sampled_stratum_buckets": [True, 3333, 3333, 3333]}),
            ("obs_sample_mismatch", {"latency_obs_sample_count": 9999}),
            ("guest_max_early", {"latency_sampled_guest_max": 10000}),
            ("wrong_seed", {"latency_sampling_seed": 12345}),
            ("wrong_method_for_large", {"latency_sampling_method": "full_population"}),
            ("wrong_scope_for_large", {"latency_quantile_scope": "full_population"}),
        )
        for name, patch in mutations:
            with self.subTest(name=name):
                rec = make_scale_record(
                    count=1_000_000,
                    rounds=100,
                    batch_size=8192,
                    requested_backend="cpu-mt",
                    host_threads=4,
                    iters=1,
                )
                rec.update(patch)
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        rec,
                        ctx=name,
                        count=1_000_000,
                        rounds=100,
                        batch_size=8192,
                        requested_backend="cpu-mt",
                        exec_mode="wave",
                        iters=1,
                    )

    # --- Round 5: schema v5, CPU execution paths & sampler anomaly enforcement ---

    def test_r5_schema_version_5_and_forbid_used_threads(self) -> None:
        for mutation in ("missing", "v4", "v6", "bool", "str", "legacy_used_threads"):
            with self.subTest(mutation=mutation):
                rec = make_scale_record(
                    count=1024,
                    rounds=3,
                    batch_size=256,
                    requested_backend="cpu-1t",
                    iters=1,
                )
                if mutation == "missing":
                    del rec["schema_version"]
                elif mutation == "v4":
                    rec["schema_version"] = 4
                elif mutation == "v6":
                    rec["schema_version"] = 6
                elif mutation == "bool":
                    rec["schema_version"] = True
                elif mutation == "str":
                    rec["schema_version"] = "5"
                elif mutation == "legacy_used_threads":
                    rec["used_threads"] = 1
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        rec,
                        ctx=f"schema_{mutation}",
                        count=1024,
                        rounds=3,
                        batch_size=256,
                        requested_backend="cpu-1t",
                        exec_mode="wave",
                        iters=1,
                    )

    def test_r5_cpu_mt_all_serial_all_parallel_and_fractional_tail_pass(self) -> None:
        # 1) All batches serial: explicit cpu-mt, host_threads=4, batch_size=17 (< 256)
        rec_serial = make_scale_record(
            count=256,
            rounds=3,
            batch_size=17,
            requested_backend="cpu-mt",
            host_threads=4,
            iters=1,
        )
        self.assertEqual(rec_serial["cpu_serial_calls"], 48)  # 16 batches/round * 3
        self.assertEqual(rec_serial["cpu_parallel_calls"], 0)
        self.assertEqual(rec_serial["cpu_workers_created_total"], 0)
        self.assertEqual(rec_serial["cpu_effective_threads_max"], 1)
        audit.validate_scale_record(
            rec_serial,
            ctx="cpu_mt_all_serial",
            count=256,
            rounds=3,
            batch_size=17,
            requested_backend="cpu-mt",
            exec_mode="wave",
            iters=1,
        )

        # 2) All batches serial due to uncapped threshold check BEFORE 32-cap:
        # host_threads=65, batch_size=4096 (< 65 * 64 = 4160)
        rec_65_serial = make_scale_record(
            count=4096,
            rounds=3,
            batch_size=4096,
            requested_backend="cpu-mt",
            host_threads=65,
            iters=256,
        )
        self.assertEqual(rec_65_serial["cpu_serial_calls"], 3)
        self.assertEqual(rec_65_serial["cpu_parallel_calls"], 0)
        audit.validate_scale_record(
            rec_65_serial,
            ctx="cpu_mt_65_serial",
            count=4096,
            rounds=3,
            batch_size=4096,
            requested_backend="cpu-mt",
            exec_mode="wave",
            iters=256,
        )

        # 3) All batches parallel: count=1024, batch_size=256, host_threads=4
        rec_par = make_scale_record(
            count=1024,
            rounds=3,
            batch_size=256,
            requested_backend="cpu-mt",
            host_threads=4,
            iters=256,
        )
        self.assertEqual(rec_par["cpu_serial_calls"], 0)
        self.assertEqual(rec_par["cpu_parallel_calls"], 12)
        self.assertEqual(rec_par["cpu_workers_created_total"], 36)
        self.assertEqual(rec_par["cpu_effective_threads_max"], 4)
        audit.validate_scale_record(
            rec_par,
            ctx="cpu_mt_all_parallel",
            count=1024,
            rounds=3,
            batch_size=256,
            requested_backend="cpu-mt",
            exec_mode="wave",
            iters=256,
        )

        # 4) Fractional tail batch serial while full batches parallel:
        # count=1000, batch_size=333 (333, 333, 333 parallel + 1 serial per round)
        rec_frac = make_scale_record(
            count=1000,
            rounds=3,
            batch_size=333,
            requested_backend="cpu-mt",
            host_threads=4,
            iters=1,
        )
        self.assertEqual(rec_frac["cpu_parallel_calls"], 9)
        self.assertEqual(rec_frac["cpu_serial_calls"], 3)
        audit.validate_scale_record(
            rec_frac,
            ctx="cpu_mt_frac_tail",
            count=1000,
            rounds=3,
            batch_size=333,
            requested_backend="cpu-mt",
            exec_mode="wave",
            iters=1,
        )

        # 5) Parallel path with pthread_create failures + caller fallback slices
        rec_fallback = make_scale_record(
            count=1024,
            rounds=3,
            batch_size=256,
            requested_backend="cpu-mt",
            host_threads=4,
            iters=256,
            worker_create_failures=5,
        )
        self.assertEqual(rec_fallback["cpu_workers_created_total"], 31)
        self.assertEqual(rec_fallback["cpu_worker_create_failures"], 5)
        self.assertEqual(rec_fallback["cpu_caller_fallback_slices"], 5)
        audit.validate_scale_record(
            rec_fallback,
            ctx="cpu_mt_fallback",
            count=1024,
            rounds=3,
            batch_size=256,
            requested_backend="cpu-mt",
            exec_mode="wave",
            iters=256,
        )

    def test_r5_neg_cpu_stats_fake_parallel_and_inconsistent_rejected(self) -> None:
        mutations = (
            # Fake parallel claims on an all-serial cpu-mt run (batch=17, ht=4)
            ("fake_parallel_call", 256, 17, "cpu-mt", 4, {"cpu_serial_calls": 0, "cpu_parallel_calls": 48}),
            ("fake_workers_on_serial", 256, 17, "cpu-mt", 4, {"cpu_workers_created_total": 3}),
            ("fake_effective_threads_on_serial", 256, 17, "cpu-mt", 4, {"cpu_effective_threads_max": 4}),
            # Exceeding 32-thread cap
            ("workers_exceed_cap", 4096, 4096, "cpu-mt", 32, {"cpu_workers_created_max": 32}),
            ("effective_exceed_cap", 4096, 4096, "cpu-mt", 32, {"cpu_effective_threads_max": 33}),
            # Fallback mismatch
            ("fallback_mismatch", 1024, 256, "cpu-mt", 4, {"cpu_worker_create_failures": 2, "cpu_caller_fallback_slices": 1}),
            # Negative / bool / wrong unit / non-zero on wasm
            ("negative_serial", 1024, 256, "cpu-1t", 4, {"cpu_serial_calls": -1}),
            ("bool_parallel", 1024, 256, "cpu-mt", 4, {"cpu_parallel_calls": True}),
            ("bad_stats_unit", 1024, 256, "cpu-mt", 4, {"cpu_stats_unit": "unknown"}),
            ("wasm_nonzero_cpu", 1024, 256, "wasm-batch", 4, {"cpu_serial_calls": 1}),
        )
        for name, count, batch, be, ht, patch in mutations:
            with self.subTest(name=name):
                rec = make_scale_record(
                    count=count,
                    rounds=3,
                    batch_size=batch,
                    requested_backend=be,
                    host_threads=ht,
                    iters=1,
                )
                rec.update(patch)
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        rec,
                        ctx=name,
                        count=count,
                        rounds=3,
                        batch_size=batch,
                        requested_backend=be,
                        exec_mode="wave",
                        iters=1,
                    )

    def test_r5_neg_sampler_anomalies_and_unique_completed_rejected(self) -> None:
        mutations = (
            ("anomaly_nonzero", {"latency_sample_anomalies": 1}),
            ("anomaly_negative", {"latency_sample_anomalies": -1}),
            ("anomaly_bool", {"latency_sample_anomalies": False}),
            ("first_anomaly_nonempty", {"latency_sample_first_anomaly": "dup_deliver"}),
            ("unique_completed_short", {"latency_unique_completed_samples": 9999}),
            ("unique_completed_missing", {"__del__": "latency_unique_completed_samples"}),
            ("anomalies_missing", {"__del__": "latency_sample_anomalies"}),
            ("first_anomaly_missing", {"__del__": "latency_sample_first_anomaly"}),
        )
        for name, patch in mutations:
            with self.subTest(name=name):
                rec = make_scale_record(
                    count=1_000_000,
                    rounds=100,
                    batch_size=8192,
                    requested_backend="cpu-mt",
                    host_threads=4,
                    iters=1,
                )
                if "__del__" in patch:
                    del rec[patch["__del__"]]
                else:
                    rec.update(patch)
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        rec,
                        ctx=name,
                        count=1_000_000,
                        rounds=100,
                        batch_size=8192,
                        requested_backend="cpu-mt",
                        exec_mode="wave",
                        iters=1,
                    )

    def test_r5_neg_workers_max_pigeonhole_and_zero_failure_planned_max_rejected(self) -> None:
        # Repro of blocking audit gap: count=1024, rounds=3, batch_size=256, host_threads=4
        # (parallel_calls=12, workers_total=36, failures=0, fallback=0) tampered to max=0/eff=1.
        cases = (
            (
                "ci_repro_fail0_max0_eff1",
                1024,
                256,
                {"cpu_workers_created_max": 0, "cpu_effective_threads_max": 1},
            ),
            (
                "fail0_underreported_max2_eff3",
                1024,
                256,
                {"cpu_workers_created_max": 2, "cpu_effective_threads_max": 3},
            ),
            (
                "fail0_max3_mismatched_eff1",
                1024,
                256,
                {"cpu_workers_created_max": 3, "cpu_effective_threads_max": 1},
            ),
            (
                "partial_fail5_violates_pigeonhole_max2",
                1024,
                256,
                {
                    "cpu_workers_created_total": 31,
                    "cpu_worker_create_failures": 5,
                    "cpu_caller_fallback_slices": 5,
                    "cpu_workers_created_max": 2,
                    "cpu_effective_threads_max": 3,
                },
            ),
            (
                "partial_fail12_violates_pigeonhole_max1",
                1024,
                256,
                {
                    "cpu_workers_created_total": 24,
                    "cpu_worker_create_failures": 12,
                    "cpu_caller_fallback_slices": 12,
                    "cpu_workers_created_max": 1,
                    "cpu_effective_threads_max": 2,
                },
            ),
            (
                "partial_fail35_single_worker_max0",
                1024,
                256,
                {
                    "cpu_workers_created_total": 1,
                    "cpu_worker_create_failures": 35,
                    "cpu_caller_fallback_slices": 35,
                    "cpu_workers_created_max": 0,
                    "cpu_effective_threads_max": 1,
                },
            ),
            (
                "all_fail36_nonzero_max1",
                1024,
                256,
                {
                    "cpu_workers_created_total": 0,
                    "cpu_worker_create_failures": 36,
                    "cpu_caller_fallback_slices": 36,
                    "cpu_workers_created_max": 1,
                    "cpu_effective_threads_max": 2,
                },
            ),
            (
                "frac_tail_fail0_max0_eff1",
                1000,
                333,
                {"cpu_workers_created_max": 0, "cpu_effective_threads_max": 1},
            ),
            (
                "frac_tail_fail0_max2_eff3",
                1000,
                333,
                {"cpu_workers_created_max": 2, "cpu_effective_threads_max": 3},
            ),
        )
        for name, count, batch, patch in cases:
            with self.subTest(name=name):
                rec = make_scale_record(
                    count=count,
                    rounds=3,
                    batch_size=batch,
                    requested_backend="cpu-mt",
                    host_threads=4,
                    iters=1,
                )
                rec.update(patch)
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        rec,
                        ctx=name,
                        count=count,
                        rounds=3,
                        batch_size=batch,
                        requested_backend="cpu-mt",
                        exec_mode="wave",
                        iters=1,
                    )

    def test_r5_pos_legitimate_partial_and_full_worker_create_failures_pass(self) -> None:
        # Legitimate pthread_create failure combinations for count=1024, rounds=3, batch=256, ht=4
        # (parallel_calls=12, planned_worker_attempts=36, max_planned_workers_per_call=3).
        valid_cases = (
            ("even_partial_fail12_max2", 24, 12, 2, 3),
            ("skewed_partial_fail12_max3", 24, 12, 3, 4),
            ("single_worker_created_fail35_max1", 1, 35, 1, 2),
            ("all_workers_failed_fail36_max0", 0, 36, 0, 1),
        )
        for name, total_w, fails, max_w, eff_max in valid_cases:
            with self.subTest(name=name):
                rec = make_scale_record(
                    count=1024,
                    rounds=3,
                    batch_size=256,
                    requested_backend="cpu-mt",
                    host_threads=4,
                    iters=1,
                    worker_create_failures=fails,
                )
                rec["cpu_workers_created_total"] = total_w
                rec["cpu_worker_create_failures"] = fails
                rec["cpu_caller_fallback_slices"] = fails
                rec["cpu_workers_created_max"] = max_w
                rec["cpu_effective_threads_max"] = eff_max
                audit.validate_scale_record(
                    rec,
                    ctx=name,
                    count=1024,
                    rounds=3,
                    batch_size=256,
                    requested_backend="cpu-mt",
                    exec_mode="wave",
                    iters=1,
                )

    def test_r5_neg_missing_required_cpu_field_rejected(self) -> None:
        required_cpu_fields = (
            "cpu_requested_threads",
            "cpu_thread_cap",
            "cpu_serial_calls",
            "cpu_parallel_calls",
            "cpu_workers_created_total",
            "cpu_workers_created_max",
            "cpu_worker_create_failures",
            "cpu_caller_fallback_slices",
            "cpu_effective_threads_max",
            "cpu_stats_unit",
        )
        for fld in required_cpu_fields:
            with self.subTest(missing_field=fld):
                rec = make_scale_record(
                    count=1024,
                    rounds=3,
                    batch_size=256,
                    requested_backend="cpu-mt",
                    host_threads=4,
                    iters=1,
                )
                del rec[fld]
                with self.assertRaises(audit.AuditError):
                    audit.validate_scale_record(
                        rec,
                        ctx=f"missing_{fld}",
                        count=1024,
                        rounds=3,
                        batch_size=256,
                        requested_backend="cpu-mt",
                        exec_mode="wave",
                        iters=1,
                    )


if __name__ == "__main__":
    unittest.main()
