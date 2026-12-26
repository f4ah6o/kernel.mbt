#!/usr/bin/env python3
"""Automated negative and positive tests for tools/audit_fool_bench.py.

Runs cleanly under `python3 -O` and proves every Round 3 audit failure class
(missing file, stripped `ok`, duplicate line replacing another case, counter off by 1,
wrong backend, mutant failing for non-result_mismatch cause, synthetic transfer_us).
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import audit_fool_bench as audit


def make_scale_record(
    *,
    count: int,
    rounds: int,
    batch_size: int,
    requested_backend: str,
    selected_backend: str,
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
    if ipc_overhead_us is None:
        ipc_overhead_us = 0 if selected_backend in audit.IN_PROCESS_CPU_BACKENDS else 500
    total = count * rounds
    return {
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
    }


def write_jsonl(path: pathlib.Path, records: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def populate_valid_dir(root: pathlib.Path, mode: str) -> None:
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
                        iters=iters,
                        workload=label,
                        trial=tid,
                        total_us=1000 + tid * 100,
                    )
                )
    for auto_label, (count, rounds, batch, iters, exp_sel) in audit.P4_AUTO_EXPECTED.items():
        p4.append(
            make_scale_record(
                count=count,
                rounds=rounds,
                batch_size=batch,
                requested_backend="auto",
                selected_backend=exp_sel,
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


if __name__ == "__main__":
    unittest.main()
