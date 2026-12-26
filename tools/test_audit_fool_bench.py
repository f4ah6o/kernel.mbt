#!/usr/bin/env python3
"""Automated negative and positive tests for tools/audit_fool_bench.py (Round 4).

Runs cleanly under `python3 -O` and proves:
- All Round 3 audit failure classes remain intact.
- Environment-independent `auto` backend selection oracle across host_threads
  in {1, 2, 4, 64, 65, 128} and threshold boundaries (batch_size, iters).
- Strict schema_version == 4 enforcement and rejection of legacy/missing fields.
- Thread count validation (positive int, non-bool, used_threads consistency).
- Latency sample completeness, coverage, and 4-bucket stratum balance (anti-head-bias).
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
    used_threads: int | None = None,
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
    if used_threads is None:
        used_threads = min(host_threads, 32) if selected_backend == "cpu-mt" else 1
    if ipc_overhead_us is None:
        ipc_overhead_us = 0 if selected_backend in audit.IN_PROCESS_CPU_BACKENDS else 500

    total = count * rounds
    is_full = total <= audit.LATENCY_SAMPLE_CAP
    sample_count = min(total, audit.LATENCY_SAMPLE_CAP)
    distinct_rounds = rounds if rounds <= sample_count else sample_count
    return {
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
        "used_threads": used_threads,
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
        "latency_quantile_scope": "full_population" if is_full else "stratified_sample",
        "latency_sampled_round_min": 0,
        "latency_sampled_round_max": rounds - 1,
        "latency_sampled_distinct_rounds": distinct_rounds,
        "latency_sampled_guest_min": 0,
        "latency_sampled_guest_max": count - 1,
        "latency_sampled_stratum_buckets": make_stratum_buckets(sample_count),
    }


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
    # --- Round 3 regressions (kept intact) ---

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

    # --- Round 4: environment-independent auto backend oracle ---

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

                # Verify exact oracle return
                self.assertEqual(
                    audit.expected_backend_selection("auto", 4096, 256, ht),
                    (exp_backend, exp_reason),
                )

                # Flipping selected_backend MUST fail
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

                # Flipping selection_reason MUST fail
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

    # --- Round 4: schema version & thread count negatives ---

    def test_r4_neg_schema_version_missing_or_wrong_rejected(self) -> None:
        for mutation in ("missing", "v3", "v5", "bool", "str"):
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
                elif mutation == "v3":
                    rec["schema_version"] = 3
                elif mutation == "v5":
                    rec["schema_version"] = 5
                elif mutation == "bool":
                    rec["schema_version"] = True
                elif mutation == "str":
                    rec["schema_version"] = "4"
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
            ("used_threads_mismatch_mt", {"used_threads": 1}),
            ("used_threads_bool", {"used_threads": True}),
            ("explicit_fake_reason", {"requested_backend": "cpu-mt", "selection_reason": audit.REASON_AUTO_HEAVY_MT}),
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

    # --- Round 4: latency sample completeness & anti-head-bias negatives ---

    def test_r4_neg_head_biased_and_incomplete_latency_samples_rejected(self) -> None:
        def make_1m_r100() -> dict:
            return make_scale_record(
                count=1_000_000,
                rounds=100,
                batch_size=8192,
                requested_backend="cpu-mt",
                host_threads=4,
                iters=1,
            )

        # Baseline passes
        audit.validate_scale_record(
            make_1m_r100(),
            ctx="baseline_1m_r100",
            count=1_000_000,
            rounds=100,
            batch_size=8192,
            requested_backend="cpu-mt",
            exec_mode="wave",
            iters=1,
        )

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
                rec = make_1m_r100()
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

    def test_r4_neg_missing_new_required_field_rejected(self) -> None:
        required_new_fields = (
            "schema_version",
            "online_cpu_count",
            "host_threads",
            "used_threads",
            "selection_reason",
            "latency_sampling_method",
            "latency_sampling_seed",
            "latency_population_count",
            "latency_sample_count",
            "latency_obs_sample_count",
            "latency_quantile_scope",
            "latency_sampled_round_min",
            "latency_sampled_round_max",
            "latency_sampled_distinct_rounds",
            "latency_sampled_guest_min",
            "latency_sampled_guest_max",
            "latency_sampled_stratum_buckets",
        )
        for fld in required_new_fields:
            with self.subTest(missing_field=fld):
                rec = make_scale_record(
                    count=1024,
                    rounds=3,
                    batch_size=256,
                    requested_backend="cpu-1t",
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
                        requested_backend="cpu-1t",
                        exec_mode="wave",
                        iters=1,
                    )


if __name__ == "__main__":
    unittest.main()
