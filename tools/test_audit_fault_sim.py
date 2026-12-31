#!/usr/bin/env python3
"""Fail-closed negative & positive unit tests for tools/audit_fault_sim.py.
Designed to run under `python3 -O -m unittest tools/test_audit_fault_sim.py -v`.
Covers all 5 independent-review P1-2 negative controls plus schema/matrix/overflow checks.
"""

import copy
import json
import pathlib
import tempfile
import unittest

import tools.audit_fault_sim as afs


def make_valid_record(**overrides):
    trace_sample = [
        {
            "event_id": 1,
            "logical_tick_ns": 1000000,
            "src_node": 0,
            "dst_node": 1,
            "op_id": 1,
            "seq": 1,
            "target_site": "transport:enqueue",
            "outcome": "enqueued",
            "outcome_arg": 0,
        },
        {
            "event_id": 2,
            "logical_tick_ns": 2000000,
            "src_node": 0,
            "dst_node": 1,
            "op_id": 1,
            "seq": 1,
            "target_site": "transport:deliver",
            "outcome": "delivered",
            "outcome_arg": 0,
        },
        {
            "event_id": 3,
            "logical_tick_ns": 2000000,
            "src_node": 1,
            "dst_node": 0,
            "op_id": 1,
            "seq": 1,
            "target_site": "transport:send",
            "outcome": "applied_drop",
            "outcome_arg": 0,
        },
        {
            "event_id": 4,
            "logical_tick_ns": 9000000,
            "src_node": 0,
            "dst_node": 1,
            "op_id": 1,
            "seq": 2,
            "target_site": "client:retry",
            "outcome": "client_retry",
            "outcome_arg": 2,
        },
        {
            "event_id": 5,
            "logical_tick_ns": 18000000,
            "src_node": 0,
            "dst_node": 1,
            "op_id": 2,
            "seq": 1,
            "target_site": "transport:send",
            "outcome": "applied_delay",
            "outcome_arg": 345678,
        },
    ]
    if "trace_sample" in overrides:
        trace_sample = overrides["trace_sample"]
    digest = afs.compute_trace_digest(trace_sample, "fixture") if trace_sample else f"0x{afs.FNV_OFFSET_BASIS:016x}"
    rec = {
        "schema_version": 1,
        "manifest_kind": "kernel_mbt_fault_sim_v1",
        "bench": "fault-scenario",
        "ok": True,
        "scenario": "resp_drop_retry_idempotent",
        "seed": 42,
        "backend": "native",
        "toolchain": "moon 0.1.20261218",
        "git_sha": "493e45ff5df8b885faa9c39ed489a82d6b1e2728",
        "base_sha": "455ef52b2ec1353261727dc43dd392c9dd35d676",
        "fault_enabled": True,
        "guest_elf_digest": "0x3bea8bfe26405c7b",
        "fault_schedule_digest": "0x1111222233334444",
        "fault_rules_summary": ["r1:drop@node=0,op=1,seq=1,dir=2,plan=1", "r2:delay(345678)@node=1,op=2,seq=1,dir=1,plan=1"],
        "canonical_trace_digest": digest,
        "trace_sample_digest": digest,
        "total_trace_events": len(trace_sample),
        "trace_complete": True,
        "terminal_state_digest": "0x5555666677778888",
        "final_logical_tick_ns": 25000000,
        "total_guests": 1,
        "active_guests": 1,
        "worker_count": 1,
        "full_verification": True,
        "verified_unique_guests": 1,
        "duplicate_visits": 0,
        "issued_ops": 2,
        "received_reqs": 3,
        "transport_events": 6,
        "intentional_drops": 1,
        "crashed_endpoint_drops": 0,
        "partition_drops": 0,
        "unexplained_missing": 0,
        "intentional_duplicates": 0,
        "delayed_events": 1,
        "reordered_events": 0,
        "double_commits": 0,
        "retried_ops": 1,
        "completed_ops": 2,
        "timed_out_ops": 0,
        "unique_commits": 2,
        "planned_fault_mode": "exact",
        "planned_faults": 2,
        "observed_faults_applied": 2,
        "planned_vs_observed_diff": 0,
        "restarts_executed": 0,
        "stale_id_rejections": 0,
        "oracle_ok": True,
        "replay_runs": 2,
        "replay_trace_digest_match": True,
        "replay_state_digest_match": True,
        "replay_outcomes_match": True,
        "wall_ms": 2,
        "logical_ops_per_sec": 1000,
        "transport_events_per_sec": 3000,
        "rss_peak_kib": 8192,
        "trace_sample_count": len(trace_sample),
        "trace_sample_bytes": len(json.dumps(trace_sample)),
        "trace_sample": trace_sample,
    }
    rec.update(overrides)
    return rec


class TestAuditFaultSim(unittest.TestCase):
    def test_valid_record_passes(self):
        afs.audit_record(make_valid_record(), "valid")

    # P1-2 Neg 1: valid-hex tampered canonical_trace_digest
    def test_p1_2_neg1_valid_hex_tampered_digest_rejected(self):
        rec = make_valid_record(canonical_trace_digest="0x0000000000000000")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec, "p1_2_neg1")

    # P1-2 Neg 2: nonzero 2-operation record with empty trace_sample
    def test_p1_2_neg2_empty_trace_sample_on_nonzero_ops_rejected(self):
        rec = make_valid_record(
            trace_sample=[],
            trace_sample_count=0,
            trace_sample_bytes=0,
            total_trace_events=0,
        )
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec, "p1_2_neg2")

    # P1-2 Neg 3: single-field event payload tamper (op_id=999999)
    def test_p1_2_neg3_event_payload_tamper_rejected(self):
        rec = make_valid_record()
        rec["trace_sample"][1]["op_id"] = 999999
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec, "p1_2_neg3")

    # P1-2 Neg 4: unapplied planned faults (planned=99, observed=1, diff=-98)
    def test_p1_2_neg4_planned_vs_observed_mismatch_rejected(self):
        rec = make_valid_record(
            planned_faults=99,
            observed_faults_applied=1,
            planned_vs_observed_diff=-98,
        )
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec, "p1_2_neg4")

    # P1-2 Neg 5: CLI input with 2 duplicate (seed, scenario) rows & missing matrix
    def test_p1_2_neg5_cli_duplicate_and_missing_matrix_rejected(self):
        rec = make_valid_record()
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "dup.jsonl"
            p.write_text(json.dumps(rec) + "\n" + json.dumps(rec) + "\n", encoding="utf-8")
            # Duplicate rejected even without --mode
            with self.assertRaises(afs.AuditError):
                afs.main(["--file", str(p)])
            # Missing matrix rejected with --mode ci-smoke
            p_single = pathlib.Path(td) / "single.jsonl"
            p_single.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            with self.assertRaises(afs.AuditError):
                afs.main(["--file", str(p_single), "--mode", "ci-smoke"])

    def test_neg_missing_and_duplicate_cancellation_rejected(self):
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(unexplained_missing=1), "missing")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(double_commits=1), "double_commit")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(duplicate_visits=1), "dup_visit")

    def test_neg_out_of_order_trace_ticks_and_event_ids_rejected(self):
        rec = make_valid_record()
        rec["trace_sample"][1]["logical_tick_ns"] = 500000
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec, "regressed_tick")
        rec2 = make_valid_record()
        rec2["trace_sample"][1]["event_id"] = 1
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec2, "non_inc_eid")

    def test_neg_seed_divergence_requires_rule_expansion_difference(self):
        r1 = make_valid_record(seed=42)
        r2 = copy.deepcopy(r1)
        r2["seed"] = 99
        r2["fault_schedule_digest"] = "0x9999888877776666"
        r2["canonical_trace_digest"] = "0xfeedfacecafebeef"
        # Same fault_rules_summary despite different digests MUST fail
        with self.assertRaises(afs.AuditError):
            afs.audit_seed_divergence([r1, r2])
        # Distinct expanded rules + digests MUST pass
        r2["fault_rules_summary"] = ["r1:drop@node=0,op=1,seq=1,dir=2,plan=1", "r2:delay(777777)@node=1,op=2,seq=1,dir=1,plan=1"]
        afs.audit_seed_divergence([r1, r2])

    def test_neg_limits_negative_overflow_and_bool_as_int_rejected(self):
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(active_guests=2, total_guests=1), "active_gt_total")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(total_guests=-1), "neg_total")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(total_guests=99_999_999), "overflow_total")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(issued_ops=True), "bool_as_int")

    def test_neg_sample_only_and_corrupted_jsonl_rejected(self):
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(full_verification=False), "sample_only")
        with tempfile.TemporaryDirectory() as td:
            bad = pathlib.Path(td) / "corrupt.jsonl"
            bad.write_text("{not-json}\n", encoding="utf-8")
            with self.assertRaises(afs.AuditError):
                afs.load_jsonl_files([bad])


if __name__ == "__main__":
    unittest.main()
