#!/usr/bin/env python3
"""Fail-closed negative & positive unit tests for tools/audit_fault_sim.py.
Designed to run under `python3 -O -m unittest tools/test_audit_fault_sim.py -v`.
"""

import copy
import unittest

import tools.audit_fault_sim as afs


def make_valid_record(**overrides):
    rec = {
        "schema_version": 1,
        "manifest_kind": "kernel_mbt_fault_sim_v1",
        "bench": "fault-scenario",
        "ok": True,
        "scenario": "resp_drop_retry_idempotent",
        "seed": 42,
        "backend": "native",
        "fault_enabled": True,
        "guest_elf_digest": "0x0123456789abcdef",
        "fault_schedule_digest": "0x1111222233334444",
        "canonical_trace_digest": "0xaaaabbbbccccdddd",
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
        "partition_drops": 0,
        "unexplained_missing": 0,
        "intentional_duplicates": 0,
        "double_commits": 0,
        "retried_ops": 1,
        "completed_ops": 2,
        "timed_out_ops": 0,
        "unique_commits": 2,
        "planned_faults": 1,
        "observed_faults_applied": 1,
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
        "trace_sample_count": 2,
        "trace_sample_bytes": 200,
        "trace_sample": [
            {
                "event_id": 1,
                "logical_tick_ns": 1000000,
                "src_node": 0,
                "dst_node": 1,
                "op_id": 1,
                "seq": 1,
                "target_site": "transport:enqueue",
                "outcome": "enqueued",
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
            },
        ],
    }
    rec.update(overrides)
    return rec


class TestAuditFaultSim(unittest.TestCase):
    def test_valid_record_passes(self):
        afs.audit_record(make_valid_record(), "valid")

    def test_neg_tampered_digest_rejected(self):
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(canonical_trace_digest="not-hex"), "bad_digest")

    def test_neg_missing_and_duplicate_cancellation_rejected(self):
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(unexplained_missing=1), "missing")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(double_commits=1), "double_commit")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(duplicate_visits=1), "dup_visit")

    def test_neg_missing_observed_fault_count_and_diff_mismatch_rejected(self):
        rec = make_valid_record()
        del rec["observed_faults_applied"]
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec, "missing_obs")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(planned_vs_observed_diff=5), "bad_diff")

    def test_neg_out_of_order_trace_ticks_and_event_ids_rejected(self):
        rec = make_valid_record()
        rec["trace_sample"][1]["logical_tick_ns"] = 500000  # regressed tick
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec, "regressed_tick")
        rec2 = make_valid_record()
        rec2["trace_sample"][1]["event_id"] = 1  # non-increasing event_id
        with self.assertRaises(afs.AuditError):
            afs.audit_record(rec2, "non_inc_eid")

    def test_neg_seed_divergence_enforced(self):
        r1 = make_valid_record(seed=42)
        r2 = copy.deepcopy(r1)
        r2["seed"] = 99
        # Identical schedule/trace digest for two distinct seeds MUST fail
        with self.assertRaises(afs.AuditError):
            afs.audit_seed_divergence([r1, r2])
        # Distinct digests MUST pass
        r2["fault_schedule_digest"] = "0x9999888877776666"
        r2["canonical_trace_digest"] = "0xfeedfacecafebeef"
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

    def test_neg_sample_only_rejected_as_full_verification(self):
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(full_verification=False), "sample_only")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(
                make_valid_record(total_guests=1000, active_guests=1000, verified_unique_guests=100),
                "partial_verified",
            )

    def test_neg_replay_mismatch_rejected(self):
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(replay_runs=1), "single_run")
        with self.assertRaises(afs.AuditError):
            afs.audit_record(make_valid_record(replay_trace_digest_match=False), "replay_mismatch")


if __name__ == "__main__":
    unittest.main()
