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
import hashlib
import json
import math
import pathlib
import struct
import sys
from typing import Any

SCHEMA_VERSION = 1
MANIFEST_KIND = "kernel_mbt_fault_sim_v1"
MAX_I64 = (1 << 63) - 1
MAX_GUESTS = 10_000_000
TRACE_SAMPLE_CAP = 256

STREAM_SCHEMA_VERSION = 1
STREAM_MAGIC = b"KMBT_FAULT_STREAM_V1\n"
STREAM_RECORD_BYTES = 80
STREAM_MAX_PAYLOAD = 32

EXPECTED_GUEST_ELF_DIGEST = "0x3bea8bfe26405c7b"

KV_TAG_REQ = 0x00020001
KV_TAG_RESP = 0x00020002
KV_INIT_STATE_ACC = 0x13579BDF
KV_REQ_BYTES = 24
KV_RESP_BYTES = 28
KV_FLAG_NORMAL = 0

STREAM_SITE_BY_CODE = {
    1: "transport:send",
    2: "transport:enqueue",
    3: "transport:enqueue_dup",
    4: "transport:deliver",
    5: "client:retry",
}
EVENT_STRUCT = struct.Struct("<BBBBiiiiIqqq32s")
GUEST_STRUCT = struct.Struct("<BBBBiiiIIiiqq32s")
if EVENT_STRUCT.size != STREAM_RECORD_BYTES or GUEST_STRUCT.size != STREAM_RECORD_BYTES:
    raise RuntimeError("internal stream record layout size mismatch")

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

OUTCOME_BY_TAG = {tag: label for label, (tag, _arg) in OUTCOME_SPEC.items()}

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


# ---------------------------------------------------------------------------
# Independent scale-schedule oracle (re-derived from seed/params, never read
# from producer manifest fields) and streaming evidence verification.
# ---------------------------------------------------------------------------


_STRIDE_CACHE: dict[int, int] = {}


def pick_coprime_stride(n: int) -> int:
    if n <= 2:
        return 1
    cached = _STRIDE_CACHE.get(n)
    if cached is not None:
        return cached
    s = n * 618 // 1000
    if s < 1:
        s = 1
    while math.gcd(s, n) != 1:
        s += 1
        if s >= n:
            s = 1
    _STRIDE_CACHE[n] = s
    return s


def scale_guest_fault_spec(idx: int, seed: int, fault_enabled: bool) -> tuple[int, int]:
    if not fault_enabled:
        return (0, 0)
    mix = (((idx + 1) * 0x9E3779B97F4A7C15) & MASK64) ^ (seed & MASK64)
    bucket = (mix >> 16) & 63
    if bucket == 0:
        return (1, 0)
    if bucket == 1:
        return (2, 500_000 + ((mix >> 24) & 0x3FFFF))
    if bucket == 2:
        return (3, 250_000 + ((mix >> 24) & 0x3FFFF))
    return (0, 0)


def scale_guest_index(k: int, stride: int, offset: int, eff_total: int) -> int:
    if eff_total > 0:
        return (k * stride + offset) % eff_total
    return 0


def expected_scale_schedule(
    total_guests: int,
    active_guests: int,
    seed: int,
    fault_enabled: bool,
    ctx: str,
) -> dict[str, Any]:
    eff_total = total_guests if total_guests >= 0 else 0
    eff_active = active_guests if active_guests >= 0 else 0
    if eff_active > eff_total:
        eff_active = eff_total
    stride = pick_coprime_stride(eff_total)
    offset = ((seed & 0x7FFFFFFF) % eff_total) if eff_total > 1 else 0
    h = FNV_OFFSET_BASIS
    planned_drops = 0
    planned_dups = 0
    planned_delays = 0
    summary: list[str] = []
    for k in range(eff_active):
        idx = scale_guest_index(k, stride, offset, eff_total)
        fmode, farg = scale_guest_fault_spec(idx, seed, fault_enabled)
        if fmode == 0:
            continue
        h = fnv_mix_i64(h, idx)
        h = fnv_mix_i64(h, fmode)
        h = fnv_mix_i64(h, farg)
        if fmode == 1:
            planned_drops += 1
            if len(summary) < 8:
                summary.append(f"idx={idx}:resp_drop")
        elif fmode == 2:
            planned_dups += 1
            if len(summary) < 8:
                summary.append(f"idx={idx}:dup({farg})")
        elif fmode == 3:
            planned_delays += 1
            if len(summary) < 8:
                summary.append(f"idx={idx}:delay({farg})")
    return {
        "eff_total": eff_total,
        "eff_active": eff_active,
        "stride": stride,
        "offset": offset,
        "schedule_digest": f"0x{h:016x}",
        "planned_faults": planned_drops + planned_dups + planned_delays,
        "planned_drops": planned_drops,
        "planned_dups": planned_dups,
        "planned_delays": planned_delays,
        "rules_summary": summary,
    }


def oracle_kv_mix(state_acc: int, op_id: int, key: int, value: int) -> int:
    mix = (op_id & 0xFFFFFFFF) ^ (key & 0xFFFFFFFF) ^ (value & 0xFFFFFFFF)
    return ((state_acc ^ mix) + 0x9E3779B9) & 0xFFFFFFFF


def expected_guest_state(
    k: int,
    stride: int,
    offset: int,
    eff_total: int,
    seed: int,
    fault_enabled: bool,
) -> tuple[int, int, int, int, int, int, int]:
    idx = scale_guest_index(k, stride, offset, eff_total)
    op_id = idx + 1
    key = (idx & 0xFFFF) + 1
    val = (((idx & 0xFFFFFFFF) * 2654435761) & 0xFFFFFFFF) ^ (seed & 0xFFFFFFFF)
    expected_acc = oracle_kv_mix(KV_INIT_STATE_ACC, op_id, key, val)
    fmode, farg = scale_guest_fault_spec(idx, seed, fault_enabled)
    return (idx, op_id, key, val, expected_acc, fmode, farg)


def _read_exact(f: Any, n: int, ctx: str, what: str) -> bytes:
    data = f.read(n)
    require(len(data) == n, f"stream truncated while reading {what} (expected {n} bytes, got {len(data)})", ctx)
    return data


def audit_stream_evidence(
    rec: dict[str, Any],
    ctx: str,
    stream_dir: pathlib.Path | None,
) -> None:
    """Independently verify the full sequential evidence stream of a truncated
    (bounded-sample) run: schedule oracle, every event/payload/guest result,
    canonical/sample/terminal digests, counters, ordering, uniqueness, bytes+sha.
    Processes the stream incrementally; never holds the full trace in memory."""
    require(stream_dir is not None, "truncated trace record has no source directory to resolve stream evidence", ctx)
    stream_schema = require_int(rec, "trace_stream_schema", ctx, min_val=1, max_val=100)
    require(stream_schema == STREAM_SCHEMA_VERSION, f"unsupported trace_stream_schema={stream_schema}", ctx)
    stream_file = require_str(rec, "trace_stream_file", ctx)
    require(
        "/" not in stream_file and "\\" not in stream_file and ".." not in stream_file,
        f"trace_stream_file must be a plain basename, got {stream_file!r}",
        ctx,
    )
    stream_bytes_manifest = require_int(rec, "trace_stream_bytes", ctx, min_val=1)
    stream_sha_manifest = require_str(rec, "trace_stream_sha256", ctx)
    require(
        len(stream_sha_manifest) == 64 and all(c in "0123456789abcdefABCDEF" for c in stream_sha_manifest),
        f"trace_stream_sha256 must be 64 hex chars, got {stream_sha_manifest!r}",
        ctx,
    )
    stream_sha_manifest = stream_sha_manifest.lower()
    stream_records_manifest = require_int(rec, "trace_stream_records", ctx, min_val=1)
    path = stream_dir / stream_file
    require(path.is_file(), f"trace stream evidence file not found: {path}", ctx)

    seed = int(rec["seed"])
    fault_enabled = bool(rec["fault_enabled"])
    total_guests = int(rec["total_guests"])
    active_guests = int(rec["active_guests"])
    expected_sched = expected_scale_schedule(total_guests, active_guests, seed, fault_enabled, ctx)
    require(
        rec["fault_schedule_digest"] == expected_sched["schedule_digest"],
        f"fault_schedule_digest mismatch: manifest={rec['fault_schedule_digest']} vs independently generated={expected_sched['schedule_digest']}",
        ctx,
    )
    require(
        rec["planned_faults"] == expected_sched["planned_faults"],
        f"planned_faults ({rec['planned_faults']}) != independently generated ({expected_sched['planned_faults']})",
        ctx,
    )
    require(
        list(rec["fault_rules_summary"]) == expected_sched["rules_summary"],
        f"fault_rules_summary mismatch vs independently generated schedule: manifest={rec['fault_rules_summary'][:2]} expected={expected_sched['rules_summary'][:2]}",
        ctx,
    )
    require(
        rec["guest_elf_digest"].lower() == EXPECTED_GUEST_ELF_DIGEST,
        f"guest_elf_digest {rec['guest_elf_digest']!r} != expected fixture digest {EXPECTED_GUEST_ELF_DIGEST}",
        ctx,
    )

    stride = expected_sched["stride"]
    offset = expected_sched["offset"]
    eff_total = expected_sched["eff_total"]

    h = FNV_OFFSET_BASIS
    sample_h = FNV_OFFSET_BASIS
    event_count = 0
    guests_seen = 0
    term_digest = FNV_OFFSET_BASIS
    sample_prefix: list[tuple[Any, ...]] = []
    prev_eid = 0
    prev_tick = -1
    max_tick = -1
    outcome_counts: dict[str, int] = {}
    total_received_reqs = 0
    total_transport_events = 0
    total_int_drops = 0
    total_part_drops = 0
    total_dups = 0
    total_delays = 0
    total_reorders = 0
    total_retries = 0
    total_completed = 0
    total_unique_commits = 0
    total_observed_faults = 0

    # Per-current-guest expectations/counters
    exp_state = expected_guest_state(0, stride, offset, eff_total, seed, fault_enabled)
    g_events = 0
    g_counts: dict[str, int] = {}
    g_status = {0: 0, 1: 0}
    g_delay_arg = -1

    hasher = hashlib.sha256()
    bytes_read = 0
    with path.open("rb") as f:
        magic = f.readline()
        require(magic == STREAM_MAGIC, f"bad stream magic {magic!r}", ctx)
        hasher.update(magic)
        bytes_read += len(magic)
        header_raw = f.readline()
        require(header_raw.endswith(b"\n"), "stream header line missing newline", ctx)
        hasher.update(header_raw)
        bytes_read += len(header_raw)
        try:
            header = json.loads(header_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuditError(f"[{ctx}] invalid stream header JSON: {exc}") from exc
        require(isinstance(header, dict) and header.get("type") == "header", "stream header must be JSON object with type=header", ctx)
        require(header.get("stream_schema") == STREAM_SCHEMA_VERSION, "stream header schema mismatch", ctx)
        require(header.get("bench") == "fault-scale", "stream header bench mismatch", ctx)
        require(header.get("scenario") == "scale_all_active", "stream header scenario mismatch", ctx)
        require(header.get("seed") == seed, "stream header seed mismatch vs manifest", ctx)
        require(header.get("fault_enabled") == fault_enabled, "stream header fault_enabled mismatch vs manifest", ctx)
        require(header.get("total_guests") == total_guests, "stream header total_guests mismatch vs manifest", ctx)
        require(header.get("active_guests") == active_guests, "stream header active_guests mismatch vs manifest", ctx)
        require(header.get("backend") == rec["backend"], "stream header backend mismatch vs manifest", ctx)
        require(header.get("git_sha") == rec["git_sha"], "stream header git_sha mismatch vs manifest", ctx)
        require(header.get("base_sha") == rec["base_sha"], "stream header base_sha mismatch vs manifest", ctx)
        require(header.get("toolchain") == rec["toolchain"], "stream header toolchain mismatch vs manifest", ctx)
        require(
            str(header.get("guest_elf_digest", "")).lower() == EXPECTED_GUEST_ELF_DIGEST,
            "stream header guest_elf_digest mismatch",
            ctx,
        )
        require(header.get("declared_replay_runs") == rec["replay_runs"], "stream header declared_replay_runs mismatch", ctx)
        require(
            header.get("planned_faults") == expected_sched["planned_faults"],
            "stream header planned_faults mismatch vs independent schedule",
            ctx,
        )

        for rec_idx in range(stream_records_manifest):
            raw = _read_exact(f, STREAM_RECORD_BYTES, ctx, f"record {rec_idx}")
            hasher.update(raw)
            bytes_read += STREAM_RECORD_BYTES
            rtype = raw[0]
            if rtype == 1:
                (
                    _t,
                    site_code,
                    outcome_tag,
                    plen,
                    src_node,
                    dst_node,
                    op_id,
                    seq,
                    reserved,
                    event_id,
                    tick,
                    outcome_arg,
                    payload32,
                ) = EVENT_STRUCT.unpack_from(raw, 0)
                require(reserved == 0, f"event record {rec_idx} reserved field must be 0", ctx)
                require(site_code in STREAM_SITE_BY_CODE, f"event {event_id} unknown site_code={site_code}", ctx)
                site = STREAM_SITE_BY_CODE[site_code]
                require(outcome_tag in OUTCOME_BY_TAG, f"event {event_id} unknown outcome_tag={outcome_tag}", ctx)
                outcome = OUTCOME_BY_TAG[outcome_tag]
                require(plen <= KV_RESP_BYTES, f"event {event_id} payload_len={plen} exceeds max KV frame", ctx)
                require(all(b == 0 for b in payload32[plen:]), f"event {event_id} has non-zero payload padding", ctx)
                payload = payload32[:plen]
                require(event_id == prev_eid + 1, f"event_id={event_id} not contiguous (expected {prev_eid + 1})", ctx)
                require(tick >= prev_tick, f"event {event_id} tick {tick} regressed below {prev_tick}", ctx)
                require(tick >= 0, f"event {event_id} negative tick", ctx)
                prev_eid = event_id
                prev_tick = tick
                if tick > max_tick:
                    max_tick = tick
                idx, exp_op_id, exp_key, exp_val, exp_acc, fmode, farg = exp_state
                require(op_id == exp_op_id, f"event {event_id} op_id={op_id} != expected guest op_id={exp_op_id}", ctx)

                if site == "client:retry":
                    require(outcome == "client_retry", f"event {event_id} client:retry has outcome {outcome}", ctx)
                    require(plen == 0, f"event {event_id} client:retry must have empty payload", ctx)
                    require(seq == 2 and outcome_arg == 2, f"event {event_id} retry seq/arg mismatch", ctx)
                    require(src_node == 0 and dst_node == idx, f"event {event_id} retry endpoints mismatch", ctx)
                else:
                    require(plen in (KV_REQ_BYTES, KV_RESP_BYTES), f"event {event_id} site {site} requires 24/28-byte payload, got {plen}", ctx)
                    tag = int.from_bytes(payload[0:4], "little")
                    p_op = int.from_bytes(payload[4:8], "little")
                    p_seq = int.from_bytes(payload[8:12], "little")
                    if plen == KV_REQ_BYTES:
                        require(tag == KV_TAG_REQ, f"event {event_id} req payload tag {tag:#x} invalid", ctx)
                        p_key = int.from_bytes(payload[12:16], "little")
                        p_val = int.from_bytes(payload[16:20], "little")
                        p_flags = int.from_bytes(payload[20:24], "little")
                        require(p_op == exp_op_id and p_key == exp_key and p_val == exp_val, f"event {event_id} req payload fields mismatch independent guest oracle", ctx)
                        require(p_flags == KV_FLAG_NORMAL, f"event {event_id} req flags {p_flags} != normal", ctx)
                        require(p_seq == seq and seq in (1, 2), f"event {event_id} req seq mismatch", ctx)
                        require(src_node == 0 and dst_node == idx, f"event {event_id} req endpoints mismatch", ctx)
                    else:
                        require(tag == KV_TAG_RESP, f"event {event_id} resp payload tag {tag:#x} invalid", ctx)
                        p_status = int.from_bytes(payload[12:16], "little")
                        p_val = int.from_bytes(payload[16:20], "little")
                        p_commits = int.from_bytes(payload[20:24], "little")
                        p_acc = int.from_bytes(payload[24:28], "little")
                        require(p_op == exp_op_id and p_seq == seq, f"event {event_id} resp op/seq mismatch", ctx)
                        require(p_val == exp_val and p_acc == exp_acc, f"event {event_id} resp value/state_acc mismatch independent oracle", ctx)
                        require(p_status in (0, 1), f"event {event_id} resp status {p_status} invalid", ctx)
                        require(p_commits == 1, f"event {event_id} resp commit_count {p_commits} != 1", ctx)
                        require(src_node == idx and dst_node == 0, f"event {event_id} resp endpoints mismatch", ctx)
                        if site != "transport:deliver":
                            g_status[p_status] += 1

                if site == "transport:send":
                    require(
                        outcome in ("applied_drop", "applied_partition_drop", "applied_delay", "applied_reorder", "applied_duplicate"),
                        f"event {event_id} invalid outcome {outcome} for transport:send",
                        ctx,
                    )
                elif site in ("transport:enqueue", "transport:enqueue_dup"):
                    require(outcome == "enqueued", f"event {event_id} {site} outcome must be enqueued", ctx)
                elif site == "transport:deliver":
                    require(outcome in ("delivered", "applied_partition_drop"), f"event {event_id} deliver outcome {outcome} invalid", ctx)
                require(outcome_arg == 0 or outcome in ("applied_delay", "applied_reorder", "applied_duplicate", "client_retry", "applied_crash", "applied_restart", "stale_id_rejected", "client_timeout", "guest_committed", "guest_idempotent_replay", "guest_recovered"), f"event {event_id} unexpected outcome_arg {outcome_arg} for {outcome}", ctx)

                if outcome == "applied_delay":
                    require(fmode == 3, f"event {event_id} applied_delay on non-delay guest fmode={fmode}", ctx)
                    require(farg <= outcome_arg < farg + 1000, f"event {event_id} delay arg {outcome_arg} outside [farg={farg}, farg+1000)", ctx)
                    g_delay_arg = outcome_arg
                elif outcome == "applied_duplicate":
                    require(fmode == 2, f"event {event_id} applied_duplicate on non-duplicate guest fmode={fmode}", ctx)
                    require(farg <= outcome_arg < farg + 500, f"event {event_id} dup arg {outcome_arg} outside [farg={farg}, farg+500)", ctx)
                elif outcome == "applied_drop":
                    require(fmode == 1, f"event {event_id} applied_drop on non-drop guest fmode={fmode}", ctx)
                elif outcome == "applied_reorder":
                    raise AuditError(f"[{ctx}] event {event_id}: unexpected applied_reorder in scale stream")

                outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1
                g_counts[outcome] = g_counts.get(outcome, 0) + 1
                g_events += 1
                if outcome == "enqueued":
                    total_transport_events += 1
                elif outcome in ("applied_drop", "applied_partition_drop") and site == "transport:send":
                    total_transport_events += 1
                if outcome == "delivered" and plen == KV_REQ_BYTES:
                    total_received_reqs += 1
                if outcome == "applied_drop":
                    total_int_drops += 1
                if outcome == "applied_partition_drop":
                    total_part_drops += 1
                if outcome == "applied_duplicate":
                    total_dups += 1
                if outcome == "applied_delay":
                    total_delays += 1
                if outcome == "applied_reorder":
                    total_reorders += 1
                if outcome == "client_retry":
                    total_retries += 1
                if outcome in ("applied_drop", "applied_partition_drop", "applied_delay", "applied_reorder", "applied_duplicate"):
                    total_observed_faults += 1

                # Canonical FNV-1a recomputation over the exact stream event
                h = fnv_mix_i64(h, event_id)
                h = fnv_mix_i64(h, tick)
                h = fnv_mix_i32(h, src_node)
                h = fnv_mix_i32(h, dst_node)
                h = fnv_mix_i32(h, op_id)
                h = fnv_mix_i32(h, seq)
                h = fnv_mix_str(h, site)
                h = fnv_mix_i32(h, outcome_tag)
                if OUTCOME_SPEC[outcome][1] == "i64":
                    h = fnv_mix_i64(h, outcome_arg)
                elif OUTCOME_SPEC[outcome][1] == "i32":
                    h = fnv_mix_i32(h, outcome_arg)
                event_count += 1
                if event_count == TRACE_SAMPLE_CAP:
                    sample_h = h
                if event_count <= TRACE_SAMPLE_CAP:
                    sample_prefix.append(
                        {
                            "event_id": event_id,
                            "logical_tick_ns": tick,
                            "src_node": src_node,
                            "dst_node": dst_node,
                            "op_id": op_id,
                            "seq": seq,
                            "target_site": site,
                            "outcome": outcome,
                            "outcome_arg": outcome_arg,
                        }
                    )
            elif rtype == 2:
                (
                    _t,
                    guest_ok_b,
                    commits_b,
                    replays_b,
                    idx,
                    g_op_id,
                    g_key,
                    g_val,
                    g_acc,
                    g_retried,
                    g_reqs,
                    g_first_deliver,
                    g_t_send,
                    pad,
                ) = GUEST_STRUCT.unpack_from(raw, 0)
                require(all(b == 0 for b in pad), f"guest record {guests_seen} has non-zero padding", ctx)
                require(guests_seen < active_guests, f"guest record {guests_seen} exceeds active_guests={active_guests}", ctx)
                exp_idx, exp_op, exp_key, exp_val, exp_acc, fmode, farg = exp_state
                require(idx == exp_idx, f"guest[{guests_seen}] idx={idx} != expected deterministic idx={exp_idx}", ctx)
                require(g_op_id == exp_op, f"guest[{guests_seen}] op_id mismatch", ctx)
                require(g_key == exp_key, f"guest[{guests_seen}] key mismatch", ctx)
                require(g_val == exp_val, f"guest[{guests_seen}] val mismatch independent oracle", ctx)
                require(g_acc == exp_acc, f"guest[{guests_seen}] expected_acc mismatch independent oracle", ctx)
                require(guest_ok_b == 1, f"guest[{guests_seen}] guest_ok={guest_ok_b} != 1", ctx)
                require(commits_b == 1, f"guest[{guests_seen}] guest_commits={commits_b} != 1", ctx)
                exp_replays = 1 if fmode in (1, 2) else 0
                exp_retried = 1 if fmode == 1 else 0
                exp_reqs = 2 if fmode in (1, 2) else 1
                require(replays_b == exp_replays, f"guest[{guests_seen}] guest_replays={replays_b} != expected {exp_replays} for fmode={fmode}", ctx)
                require(g_retried == exp_retried, f"guest[{guests_seen}] retried={g_retried} != expected {exp_retried}", ctx)
                require(g_reqs == exp_reqs, f"guest[{guests_seen}] guest_reqs={g_reqs} != expected {exp_reqs}", ctx)
                require(g_t_send >= 0 and g_first_deliver >= 0, f"guest[{guests_seen}] negative timing", ctx)
                if fmode == 3:
                    require(g_delay_arg >= 0, f"guest[{guests_seen}] delayed guest missing applied_delay event", ctx)
                    require(
                        g_first_deliver == g_t_send + 1_000_000 + g_delay_arg,
                        f"guest[{guests_seen}] first_deliver_ns {g_first_deliver} != t_send+base_latency+delay ({g_t_send}+1000000+{g_delay_arg})",
                        ctx,
                    )
                else:
                    require(
                        g_first_deliver == g_t_send + 1_000_000,
                        f"guest[{guests_seen}] first_deliver_ns {g_first_deliver} != t_send+base_latency ({g_t_send}+1000000)",
                        ctx,
                    )

                expected_g_counts = {
                    0: {"enqueued": 2, "delivered": 2},
                    1: {"enqueued": 3, "delivered": 3, "applied_drop": 1, "client_retry": 1},
                    2: {"enqueued": 4, "delivered": 4, "applied_duplicate": 1},
                    3: {"enqueued": 2, "delivered": 2, "applied_delay": 1},
                }[fmode]
                require(
                    g_counts == expected_g_counts,
                    f"guest[{guests_seen}] per-guest event outcome counts {g_counts} != expected {expected_g_counts} for fmode={fmode}",
                    ctx,
                )
                require(
                    g_events == sum(expected_g_counts.values()),
                    f"guest[{guests_seen}] event count {g_events} != expected {sum(expected_g_counts.values())}",
                    ctx,
                )
                exp_status0 = 1
                exp_status1 = 1 if fmode in (1, 2) else 0
                require(
                    g_status[0] == exp_status0 and g_status[1] == exp_status1,
                    f"guest[{guests_seen}] response status counts {g_status} != expected ({exp_status0},{exp_status1})",
                    ctx,
                )

                if guest_ok_b == 1:
                    total_completed += 1
                    term_digest = ((term_digest ^ exp_acc) * FNV_PRIME) & MASK64
                if commits_b == 1:
                    total_unique_commits += 1
                guests_seen += 1
                g_events = 0
                g_counts = {}
                g_status = {0: 0, 1: 0}
                g_delay_arg = -1
                if guests_seen < active_guests:
                    exp_state = expected_guest_state(guests_seen, stride, offset, eff_total, seed, fault_enabled)
            else:
                raise AuditError(f"[{ctx}] unknown stream record type {rtype} at record {rec_idx}")

        require(guests_seen == active_guests, f"stream guest records {guests_seen} != active_guests {active_guests}", ctx)
        require(event_count == rec["total_trace_events"], f"stream event count {event_count} != manifest total_trace_events {rec['total_trace_events']}", ctx)
        require(event_count > TRACE_SAMPLE_CAP, "truncated stream must contain more than sample cap events", ctx)
        if event_count < TRACE_SAMPLE_CAP:
            sample_h = h

        footer_raw = f.read()
        require(len(footer_raw) > 0 and footer_raw.endswith(b"\n"), "stream footer line missing newline", ctx)
        require(footer_raw.count(b"\n") == 1, "stream footer must be exactly one line", ctx)
        hasher.update(footer_raw)
        bytes_read += len(footer_raw)
        try:
            footer = json.loads(footer_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuditError(f"[{ctx}] invalid stream footer JSON: {exc}") from exc
        require(isinstance(footer, dict) and footer.get("type") == "terminal", "stream footer must be terminal JSON object", ctx)

    require(bytes_read == stream_bytes_manifest, f"stream bytes {bytes_read} != manifest trace_stream_bytes {stream_bytes_manifest}", ctx)
    actual_sha = hasher.hexdigest()
    require(actual_sha == stream_sha_manifest, f"stream sha256 {actual_sha} != manifest trace_stream_sha256 {stream_sha_manifest}", ctx)
    require(event_count + guests_seen == stream_records_manifest, f"stream record count {event_count + guests_seen} != manifest trace_stream_records {stream_records_manifest}", ctx)

    recomputed_canon = f"0x{h:016x}"
    recomputed_sample = f"0x{sample_h:016x}"
    recomputed_term = f"0x{term_digest:016x}"
    require(recomputed_canon == rec["canonical_trace_digest"], f"canonical_trace_digest mismatch: manifest={rec['canonical_trace_digest']} vs recomputed={recomputed_canon}", ctx)
    require(recomputed_sample == rec["trace_sample_digest"], f"trace_sample_digest mismatch: manifest={rec['trace_sample_digest']} vs recomputed={recomputed_sample}", ctx)
    require(recomputed_term == rec["terminal_state_digest"], f"terminal_state_digest mismatch: manifest={rec['terminal_state_digest']} vs recomputed={recomputed_term}", ctx)

    require(footer.get("canonical_trace_digest") == recomputed_canon, f"stream footer canonical digest mismatch: {footer.get('canonical_trace_digest')} != {recomputed_canon}", ctx)
    require(footer.get("trace_sample_digest") == recomputed_sample, f"stream footer sample digest mismatch: {footer.get('trace_sample_digest')} != {recomputed_sample}", ctx)
    require(footer.get("terminal_state_digest") == recomputed_term, f"stream footer terminal digest mismatch: {footer.get('terminal_state_digest')} != {recomputed_term}", ctx)
    require(footer.get("final_logical_tick_ns") == rec["final_logical_tick_ns"], f"stream footer final_logical_tick_ns {footer.get('final_logical_tick_ns')} != manifest {rec['final_logical_tick_ns']}", ctx)
    require(rec["final_logical_tick_ns"] >= max_tick, f"manifest final_logical_tick_ns {rec['final_logical_tick_ns']} < last event tick {max_tick}", ctx)
    require(footer.get("total_trace_events") == event_count, f"stream footer total_trace_events mismatch", ctx)
    require(footer.get("issued_ops") == active_guests, "stream footer issued_ops mismatch", ctx)
    require(footer.get("received_reqs") == total_received_reqs == rec["received_reqs"], f"received_reqs mismatch: recomputed={total_received_reqs} footer={footer.get('received_reqs')} manifest={rec['received_reqs']}", ctx)
    require(footer.get("transport_events") == total_transport_events == rec["transport_events"], f"transport_events mismatch: recomputed={total_transport_events} footer={footer.get('transport_events')} manifest={rec['transport_events']}", ctx)
    require(footer.get("intentional_drops") == total_int_drops == rec["intentional_drops"], f"intentional_drops mismatch: recomputed={total_int_drops} footer={footer.get('intentional_drops')} manifest={rec['intentional_drops']}", ctx)
    require(footer.get("partition_drops") == total_part_drops == rec["partition_drops"], f"partition_drops mismatch: recomputed={total_part_drops}", ctx)
    require(footer.get("intentional_duplicates") == total_dups == rec["intentional_duplicates"], f"intentional_duplicates mismatch: recomputed={total_dups}", ctx)
    require(footer.get("delayed_events") == total_delays == rec["delayed_events"], f"delayed_events mismatch: recomputed={total_delays}", ctx)
    require(footer.get("reordered_events") == total_reorders == rec["reordered_events"], f"reordered_events mismatch: recomputed={total_reorders}", ctx)
    require(footer.get("retried_ops") == total_retries == rec["retried_ops"], f"retried_ops mismatch: recomputed={total_retries}", ctx)
    require(footer.get("completed_ops") == total_completed == rec["completed_ops"], f"completed_ops mismatch: recomputed={total_completed}", ctx)
    require(footer.get("unique_commits") == total_unique_commits == rec["unique_commits"], f"unique_commits mismatch: recomputed={total_unique_commits}", ctx)
    require(footer.get("planned_faults") == expected_sched["planned_faults"] == rec["planned_faults"], "planned_faults mismatch vs independent schedule", ctx)
    require(footer.get("observed_faults_applied") == total_observed_faults == rec["observed_faults_applied"], f"observed_faults_applied mismatch: recomputed={total_observed_faults}", ctx)
    require(total_observed_faults == expected_sched["planned_faults"], f"observed faults {total_observed_faults} != independent planned {expected_sched['planned_faults']}", ctx)
    require(total_int_drops == expected_sched["planned_drops"], f"observed drops {total_int_drops} != planned drops {expected_sched['planned_drops']}", ctx)
    require(total_dups == expected_sched["planned_dups"], f"observed dups {total_dups} != planned dups {expected_sched['planned_dups']}", ctx)
    require(total_delays == expected_sched["planned_delays"], f"observed delays {total_delays} != planned delays {expected_sched['planned_delays']}", ctx)
    require(footer.get("records_before_footer") == stream_records_manifest, "stream footer records_before_footer mismatch", ctx)
    require(footer.get("guest_records") == active_guests, "stream footer guest_records mismatch", ctx)

    # The bounded sample must be exactly the first 256 stream events.
    sample = rec["trace_sample"]
    require(len(sample) == TRACE_SAMPLE_CAP, f"truncated record trace_sample len {len(sample)} != {TRACE_SAMPLE_CAP}", ctx)
    for i in range(TRACE_SAMPLE_CAP):
        ev = sample[i]
        exp_ev = sample_prefix[i]
        for key, val in exp_ev.items():
            require(ev.get(key) == val, f"manifest trace_sample[{i}].{key}={ev.get(key)!r} != stream prefix {val!r}", ctx)


def audit_record(
    rec: dict[str, Any],
    ctx: str,
    *,
    require_replay: bool = True,
    stream_dir: pathlib.Path | None = None,
) -> None:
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
    require(
        str(rec["guest_elf_digest"]).lower() == EXPECTED_GUEST_ELF_DIGEST,
        f"guest_elf_digest {rec['guest_elf_digest']!r} != expected fixture digest {EXPECTED_GUEST_ELF_DIGEST}",
        ctx,
    )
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
    require(rec["seed"] in (42, 101, 202), f"seed {rec['seed']} outside approved R006 seed matrix", ctx)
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
        # Full independent audit of every actual send/receive/fault action,
        # payload, guest result, schedule and terminal state from the stream.
        audit_stream_evidence(rec, ctx, stream_dir)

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
    items: list[Any],
    *,
    expected_mode: str | None = None,
    require_replay: bool = True,
    expected_identity: dict[str, str] | None = None,
) -> None:
    require(len(items) > 0, "no R006 fault-sim manifest records found", "collection")
    seen_keys: dict[RecordKey, str] = {}
    records: list[dict[str, Any]] = []
    for item in items:
        if len(item) == 3:
            ctx, rec, base_dir = item
        else:
            ctx, rec = item
            base_dir = None
        audit_record(rec, ctx, require_replay=require_replay, stream_dir=base_dir)
        if expected_identity is not None:
            for field in ("git_sha", "base_sha", "toolchain"):
                exp_val = expected_identity.get(field)
                if exp_val is not None:
                    require(
                        rec[field] == exp_val,
                        f"provenance mismatch: {field}={rec[field]!r} != expected {exp_val!r}",
                        ctx,
                    )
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


def load_jsonl_files(paths: list[pathlib.Path]) -> list[tuple[str, dict[str, Any], pathlib.Path]]:
    loaded: list[tuple[str, dict[str, Any], pathlib.Path]] = []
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
            loaded.append((ctx, rec, p.resolve().parent))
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
    ap.add_argument("--expected-git-sha", default=None, help="Require every record git_sha to equal this exact HEAD SHA")
    ap.add_argument("--expected-base-sha", default=None, help="Require every record base_sha to equal this exact base SHA")
    ap.add_argument("--expected-toolchain", default=None, help="Require every record toolchain to equal this exact string")
    args = ap.parse_args(argv)

    paths: list[pathlib.Path] = list(args.file)
    if args.dir is not None:
        paths.extend(sorted(args.dir.glob("*.jsonl")))
    if not paths:
        print("AUDIT ERROR: no JSONL files provided", file=sys.stderr)
        return 2

    items = load_jsonl_files(paths)
    expected_identity = {
        "git_sha": args.expected_git_sha,
        "base_sha": args.expected_base_sha,
        "toolchain": args.expected_toolchain,
    }
    audit_collection(
        items,
        expected_mode=args.mode,
        expected_identity=expected_identity,
    )
    mode_tag = f" [mode={args.mode}]" if args.mode else ""
    print(f"FAULT-SIM AUDIT PASS{mode_tag}: verified {len(items)} manifest record(s) across {len(paths)} file(s)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except AuditError as e:
        print(f"FAULT-SIM AUDIT FAIL: {e}", file=sys.stderr)
        sys.exit(1)
