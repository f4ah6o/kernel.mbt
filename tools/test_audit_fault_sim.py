#!/usr/bin/env python3
"""Fail-closed negative & positive unit tests for tools/audit_fault_sim.py.
Designed to run under `python3 -O -m unittest tools/test_audit_fault_sim.py -v`.
Covers all 5 independent-review P1-2 negative controls plus schema/matrix/overflow checks.
"""

import copy
import hashlib
import json
import pathlib
import struct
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


def _pack_event(
    site_code, outcome_tag, payload, src, dst, op_id, seq, event_id, tick, arg
) -> bytes:
    raw = bytearray(80)
    raw[0] = 1
    raw[1] = site_code
    raw[2] = outcome_tag
    raw[3] = len(payload)
    struct.pack_into("<iiiiIqqq", raw, 4, src, dst, op_id, seq, 0, event_id, tick, arg)
    raw[48 : 48 + len(payload)] = payload
    return bytes(raw)


def _pack_guest(idx, op_id, key, val, acc, first_deliver, t_send) -> bytes:
    raw = bytearray(80)
    raw[0] = 2
    raw[1] = 1
    raw[2] = 1
    raw[3] = 0
    struct.pack_into("<iiiIIiiqq", raw, 4, idx, op_id, key, val, acc, 0, 1, first_deliver, t_send)
    return bytes(raw)


def make_stream_fixture(total: int = 70, active: int = 70, seed: int = 42):
    """Build a tiny, fully deterministic off-mode stream matching the producer."""
    stride = afs.pick_coprime_stride(total)
    offset = (seed & 0x7FFFFFFF) % total if total > 1 else 0
    h = afs.FNV_OFFSET_BASIS
    term = afs.FNV_OFFSET_BASIS
    records: list[bytes] = []
    sample: list[dict] = []
    eid = 0
    sample_h = afs.FNV_OFFSET_BASIS
    final_tick = 0
    for k in range(active):
        idx = (k * stride + offset) % total
        op_id = idx + 1
        key = (idx & 0xFFFF) + 1
        val = (((idx * 2654435761) & 0xFFFFFFFF) ^ (seed & 0xFFFFFFFF)) & 0xFFFFFFFF
        acc = afs.oracle_kv_mix(afs.KV_INIT_STATE_ACC, op_id, key, val)
        t_send = final_tick
        req = struct.pack("<IIIIII", afs.KV_TAG_REQ, op_id, 1, key, val, 0)
        resp = struct.pack("<IIIIIII", afs.KV_TAG_RESP, op_id, 1, 0, val, 1, acc)
        events = [
            (2, 1, req, 0, idx, op_id, 1, t_send, 0),
            (4, 2, req, 0, idx, op_id, 1, t_send + 1_000_000, 0),
            (2, 1, resp, idx, 0, op_id, 1, t_send + 1_000_000, 0),
            (4, 2, resp, idx, 0, op_id, 1, t_send + 2_000_000, 0),
        ]
        for site, otag, payload, src, dst, op, seq, tick, arg in events:
            eid += 1
            records.append(_pack_event(site, otag, payload, src, dst, op, seq, eid, tick, arg))
            site_name = afs.STREAM_SITE_BY_CODE[site]
            out_name = afs.OUTCOME_BY_TAG[otag]
            h = afs.fnv_mix_i64(h, eid)
            h = afs.fnv_mix_i64(h, tick)
            h = afs.fnv_mix_i32(h, src)
            h = afs.fnv_mix_i32(h, dst)
            h = afs.fnv_mix_i32(h, op)
            h = afs.fnv_mix_i32(h, seq)
            h = afs.fnv_mix_str(h, site_name)
            h = afs.fnv_mix_i32(h, otag)
            if eid == afs.TRACE_SAMPLE_CAP:
                sample_h = h
            if eid <= afs.TRACE_SAMPLE_CAP:
                sample.append(
                    {
                        "event_id": eid,
                        "logical_tick_ns": tick,
                        "src_node": src,
                        "dst_node": dst,
                        "op_id": op,
                        "seq": seq,
                        "target_site": site_name,
                        "outcome": out_name,
                        "outcome_arg": arg,
                    }
                )
        records.append(_pack_guest(idx, op_id, key, val, acc, t_send + 1_000_000, t_send))
        term = ((term ^ acc) * afs.FNV_PRIME) & afs.MASK64
        final_tick = t_send + 2_000_000
    total_events = active * 4
    rec = make_valid_record(
        bench="fault-scale",
        scenario="scale_all_active",
        seed=seed,
        fault_enabled=False,
        guest_elf_digest=afs.EXPECTED_GUEST_ELF_DIGEST,
        fault_schedule_digest=f"0x{afs.FNV_OFFSET_BASIS:016x}",
        fault_rules_summary=[],
        canonical_trace_digest=f"0x{h:016x}",
        trace_sample_digest=f"0x{sample_h:016x}",
        terminal_state_digest=f"0x{term:016x}",
        total_trace_events=total_events,
        trace_complete=False,
        trace_sample_count=len(sample),
        trace_sample_bytes=len(json.dumps(sample)),
        trace_sample=sample,
        final_logical_tick_ns=final_tick,
        total_guests=total,
        active_guests=active,
        verified_unique_guests=active,
        issued_ops=active,
        received_reqs=active,
        transport_events=active * 2,
        completed_ops=active,
        unique_commits=active,
        timed_out_ops=0,
        intentional_drops=0,
        partition_drops=0,
        intentional_duplicates=0,
        delayed_events=0,
        reordered_events=0,
        retried_ops=0,
        planned_faults=0,
        observed_faults_applied=0,
        planned_vs_observed_diff=0,
        planned_fault_mode="exact",
        replay_runs=2,
        replay_trace_digest_match=True,
        replay_state_digest_match=True,
        replay_outcomes_match=True,
        trace_stream_schema=1,
        trace_stream_file="fixture.fstream",
        trace_stream_bytes=0,
        trace_stream_sha256="0" * 64,
        trace_stream_records=len(records),
    )
    header = {
        "type": "header",
        "stream_schema": 1,
        "bench": "fault-scale",
        "scenario": "scale_all_active",
        "seed": seed,
        "fault_enabled": False,
        "total_guests": total,
        "active_guests": active,
        "backend": "native",
        "git_sha": rec["git_sha"],
        "base_sha": rec["base_sha"],
        "toolchain": rec["toolchain"],
        "guest_elf_digest": rec["guest_elf_digest"],
        "declared_replay_runs": 2,
        "planned_faults": 0,
    }
    footer = {
        "type": "terminal",
        "canonical_trace_digest": rec["canonical_trace_digest"],
        "trace_sample_digest": rec["trace_sample_digest"],
        "terminal_state_digest": rec["terminal_state_digest"],
        "final_logical_tick_ns": final_tick,
        "total_trace_events": total_events,
        "issued_ops": active,
        "received_reqs": active,
        "transport_events": active * 2,
        "intentional_drops": 0,
        "partition_drops": 0,
        "intentional_duplicates": 0,
        "delayed_events": 0,
        "reordered_events": 0,
        "retried_ops": 0,
        "completed_ops": active,
        "unique_commits": active,
        "planned_faults": 0,
        "observed_faults_applied": 0,
        "records_before_footer": len(records),
        "guest_records": active,
    }
    body = (
        afs.STREAM_MAGIC
        + (json.dumps(header, separators=(",", ":")) + "\n").encode()
        + b"".join(records)
        + (json.dumps(footer, separators=(",", ":")) + "\n").encode()
    )
    rec["trace_stream_bytes"] = len(body)
    rec["trace_stream_sha256"] = hashlib.sha256(body).hexdigest()
    return rec, body


class TestFaultStreamEvidence(unittest.TestCase):
    def test_scale_schedule_oracle_matches_producer_known_values(self):
        sched = afs.expected_scale_schedule(1000, 1000, 42, True, "known")
        self.assertEqual(sched["schedule_digest"], "0x3b5838b694c55bfc")
        self.assertEqual(sched["planned_faults"], 48)
        self.assertEqual(sched["planned_drops"], 17)
        self.assertEqual(sched["planned_dups"], 16)
        self.assertEqual(sched["planned_delays"], 15)

    def test_stream_positive_passes_and_single_mutations_rejected(self):
        rec, body = make_stream_fixture()
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            p = d / rec["trace_stream_file"]
            p.write_bytes(body)
            afs.audit_record(rec, "stream_valid", stream_dir=d)
            data_offset = len(afs.STREAM_MAGIC) + len(json.dumps({
                "type": "header",
                "stream_schema": 1,
                "bench": "fault-scale",
                "scenario": "scale_all_active",
                "seed": 42,
                "fault_enabled": False,
                "total_guests": 70,
                "active_guests": 70,
                "backend": "native",
                "git_sha": rec["git_sha"],
                "base_sha": rec["base_sha"],
                "toolchain": rec["toolchain"],
                "guest_elf_digest": rec["guest_elf_digest"],
                "declared_replay_runs": 2,
                "planned_faults": 0,
            }, separators=(",", ":"))) + 1
            records_count = int(rec["trace_stream_records"])
            footer_start = data_offset + records_count * 80

            def check_rejected(mutated_body: bytes, new_rec: dict):
                new_rec = copy.deepcopy(new_rec)
                new_rec["trace_stream_bytes"] = len(mutated_body)
                new_rec["trace_stream_sha256"] = hashlib.sha256(mutated_body).hexdigest()
                p.write_bytes(mutated_body)
                with self.assertRaises(afs.AuditError):
                    afs.audit_record(new_rec, "stream_tamper", stream_dir=d)

            # middle event field tamper
            m = bytearray(body)
            m[data_offset + 40 * 80 + 24] ^= 1
            check_rejected(bytes(m), rec)
            # payload tamper
            m = bytearray(body)
            m[data_offset + 40 * 80 + 52] ^= 1
            check_rejected(bytes(m), rec)
            # tail event tamper
            m = bytearray(body)
            m[data_offset + (records_count - 2) * 80 + 48] ^= 0xFF
            check_rejected(bytes(m), rec)
            # missing event record
            m = body[: data_offset + 40 * 80] + body[data_offset + 41 * 80 :]
            r2 = copy.deepcopy(rec)
            r2["trace_stream_records"] = records_count - 1
            r2["total_trace_events"] = int(rec["total_trace_events"]) - 1
            check_rejected(m, r2)
            # duplicate event record
            m = body[: data_offset + 41 * 80] + body[data_offset + 40 * 80 :]
            r2 = copy.deepcopy(rec)
            r2["trace_stream_records"] = records_count + 1
            r2["total_trace_events"] = int(rec["total_trace_events"]) + 1
            check_rejected(m, r2)
            # reordered adjacent events
            a = body[data_offset + 40 * 80 : data_offset + 41 * 80]
            b = body[data_offset + 41 * 80 : data_offset + 42 * 80]
            m = body[: data_offset + 40 * 80] + b + a + body[data_offset + 42 * 80 :]
            check_rejected(m, rec)
            # guest result tamper
            m = bytearray(body)
            m[footer_start - 80 + 20] ^= 1
            check_rejected(bytes(m), rec)
            # footer terminal digest tamper
            m = bytearray(body)
            idx = m.rfind(b'"terminal_state_digest":"')
            pos = idx + len(b'"terminal_state_digest":"0x')
            m[pos] = ord("1") if m[pos] != ord("1") else ord("2")
            check_rejected(bytes(m), rec)
            # manifest-only digest tamper
            p.write_bytes(body)
            for field in ("canonical_trace_digest", "terminal_state_digest", "fault_schedule_digest"):
                bad = copy.deepcopy(rec)
                bad[field] = f"0x{(int(bad[field], 16) ^ 1) or 1:016x}"
                with self.assertRaises(afs.AuditError):
                    afs.audit_record(bad, "manifest_tamper", stream_dir=d)
            bad = copy.deepcopy(rec)
            bad["trace_stream_sha256"] = "0" * 64
            with self.assertRaises(afs.AuditError):
                afs.audit_record(bad, "sha_tamper", stream_dir=d)
            bad = copy.deepcopy(rec)
            bad["trace_stream_bytes"] = int(rec["trace_stream_bytes"]) + 1
            with self.assertRaises(afs.AuditError):
                afs.audit_record(bad, "bytes_tamper", stream_dir=d)


if __name__ == "__main__":
    unittest.main()
