#!/usr/bin/env python3
"""Generate real-artifact mutation negatives for the R006 fault stream auditor.

Given an artifact directory (or manifest JSONL) containing a real 1,000,000-guest
fault-scale record plus its .fstream evidence file, this tool:
  1. audits the unmodified record and requires PASS (exit 0),
  2. creates a series of single-field / single-record mutations (manifest
     digests, HEAD/base, byte count, stream sha, tail/middle events, payload,
     missing/duplicate/reordered records, guest result, footer terminal,
     planned/observed accounting, ELF digest, sample digest),
  3. audits each mutated copy with `python3 -O tools/audit_fault_sim.py` and
     requires a non-zero exit for every single one.

It never substitutes a small synthetic fixture: the target must have
total_guests == active_guests == 1_000_000 and a truncated trace stream larger
than 100 MiB. Safe under python3 -O.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
from typing import Any

STREAM_RECORD_BYTES = 80
MASK64 = 0xFFFFFFFFFFFFFFFF


class MutationError(Exception):
    pass


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise MutationError(msg)


def load_manifest_records(path: pathlib.Path) -> list[tuple[str, dict[str, Any]]]:
    records: list[tuple[str, dict[str, Any]]] = []
    text = path.read_text(encoding="utf-8")
    for line_no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s:
            continue
        rec = json.loads(s)
        records.append((f"{path.name}:{line_no}", rec))
    return records


def find_target_1m(records: list[tuple[str, dict[str, Any]]], want_fault: bool) -> tuple[str, dict[str, Any]]:
    candidates: list[tuple[str, dict[str, Any]]] = []
    for ctx, rec in records:
        if (
            rec.get("bench") == "fault-scale"
            and rec.get("total_guests") == 1_000_000
            and rec.get("active_guests") == 1_000_000
            and rec.get("trace_complete") is False
            and bool(rec.get("fault_enabled")) == want_fault
        ):
            candidates.append((ctx, rec))
    require(len(candidates) >= 1, f"no real 1M active fault-scale record with fault_enabled={want_fault} found")
    return candidates[0]


def audit_cmd(repo_root: pathlib.Path, manifest: pathlib.Path, git_sha: str, base_sha: str, toolchain: str) -> list[str]:
    return [
        sys.executable,
        "-O",
        str(repo_root / "tools" / "audit_fault_sim.py"),
        "--file",
        str(manifest),
        "--expected-git-sha",
        git_sha,
        "--expected-base-sha",
        base_sha,
        "--expected-toolchain",
        toolchain,
    ]


def run_audit(cmd: list[str], cwd: pathlib.Path) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=str(cwd), text=True, capture_output=True)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def sha256_file(path: pathlib.Path) -> tuple[int, str]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return size, h.hexdigest()


def parse_stream_layout(path: pathlib.Path) -> tuple[int, int]:
    """Return (data_offset, footer_offset) for a valid stream file."""
    with path.open("rb") as f:
        magic = f.readline()
        require(magic == b"KMBT_FAULT_STREAM_V1\n", "unexpected stream magic")
        header = f.readline()
        require(header.endswith(b"\n"), "stream header missing newline")
        data_offset = f.tell()
        f.seek(0, 2)
        file_size = f.tell()
        f.seek(max(0, file_size - 4096))
        tail = f.read()
        idx = tail.rfind(b"{\"type\":\"terminal\"")
        require(idx >= 0, "terminal footer not found in stream tail")
        footer_offset = file_size - len(tail) + idx
    require(footer_offset > data_offset, "invalid stream layout")
    require((footer_offset - data_offset) % STREAM_RECORD_BYTES == 0, "record region not aligned to 80-byte records")
    return data_offset, footer_offset


def mutate_stream_file(
    src: pathlib.Path,
    dst: pathlib.Path,
    rec: dict[str, Any],
    mutation: str,
) -> None:
    data_offset, footer_offset = parse_stream_layout(src)
    records = (footer_offset - data_offset) // STREAM_RECORD_BYTES
    events = int(rec["total_trace_events"])
    guests = int(rec["active_guests"])
    require(records == events + guests, f"stream record count {records} != events+guests {events + guests}")

    def event_index_at_or_after(start: int) -> int:
        with src.open("rb") as f:
            for idx in range(max(0, start), records):
                f.seek(data_offset + idx * STREAM_RECORD_BYTES)
                if f.read(1) == b"\x01":
                    return idx
        raise MutationError("no event record found at/after requested index")

    with src.open("rb") as fin, dst.open("wb") as fout:
        if mutation == "stream_event_missing":
            drop_idx = event_index_at_or_after(records // 2)
            fin.seek(0)
            fout.write(fin.read(data_offset + drop_idx * STREAM_RECORD_BYTES))
            fin.seek(data_offset + (drop_idx + 1) * STREAM_RECORD_BYTES)
            while True:
                chunk = fin.read(1 << 20)
                if not chunk:
                    break
                fout.write(chunk)
            return
        if mutation == "stream_event_duplicated":
            dup_idx = event_index_at_or_after(records // 2)
            fin.seek(0)
            fout.write(fin.read(data_offset + (dup_idx + 1) * STREAM_RECORD_BYTES))
            fin.seek(data_offset + dup_idx * STREAM_RECORD_BYTES)
            fout.write(fin.read(STREAM_RECORD_BYTES))
            fin.seek(data_offset + (dup_idx + 1) * STREAM_RECORD_BYTES)
            while True:
                chunk = fin.read(1 << 20)
                if not chunk:
                    break
                fout.write(chunk)
            return
        if mutation == "stream_event_reordered":
            idx_a = event_index_at_or_after(records // 2)
            with src.open("rb") as ftmp:
                idx_b = idx_a + 1
                while idx_b < records:
                    ftmp.seek(data_offset + idx_b * STREAM_RECORD_BYTES)
                    if ftmp.read(1) == b"\x01":
                        break
                    idx_b += 1
            require(idx_b < records, "no second event record for reorder mutation")
            fin.seek(0)
            fout.write(fin.read(data_offset + idx_a * STREAM_RECORD_BYTES))
            fin.seek(data_offset + idx_b * STREAM_RECORD_BYTES)
            raw_b = fin.read(STREAM_RECORD_BYTES)
            fin.seek(data_offset + idx_a * STREAM_RECORD_BYTES)
            raw_a = fin.read(STREAM_RECORD_BYTES)
            fout.write(raw_b)
            fin.seek(data_offset + (idx_a + 1) * STREAM_RECORD_BYTES)
            fout.write(fin.read((idx_b - idx_a - 1) * STREAM_RECORD_BYTES))
            fout.write(raw_a)
            fin.seek(data_offset + (idx_b + 1) * STREAM_RECORD_BYTES)
            while True:
                chunk = fin.read(1 << 20)
                if not chunk:
                    break
                fout.write(chunk)
            return

        # In-place single-record mutations: copy whole file then patch bytes.
        fin.seek(0)
        while True:
            chunk = fin.read(1 << 20)
            if not chunk:
                break
            fout.write(chunk)

    if mutation == "stream_tail_event_mutated":
        target_idx = event_index_at_or_after(records - 2)
        patch_offset = data_offset + target_idx * STREAM_RECORD_BYTES + 48  # payload byte
        with dst.open("r+b") as f:
            f.seek(patch_offset)
            b = f.read(1)
            f.seek(patch_offset)
            f.write(bytes([b[0] ^ 0xFF]))
        return
    if mutation == "stream_middle_event_mutated":
        target_idx = event_index_at_or_after(records // 2)
        patch_offset = data_offset + target_idx * STREAM_RECORD_BYTES + 24  # event_id low byte
        with dst.open("r+b") as f:
            f.seek(patch_offset)
            b = f.read(1)
            f.seek(patch_offset)
            f.write(bytes([b[0] ^ 0x01]))
        return
    if mutation == "stream_middle_payload_mutated":
        target_idx = event_index_at_or_after(records // 2)
        patch_offset = data_offset + target_idx * STREAM_RECORD_BYTES + 52  # payload[4] (op_id byte)
        with dst.open("r+b") as f:
            f.seek(patch_offset)
            b = f.read(1)
            f.seek(patch_offset)
            f.write(bytes([b[0] ^ 0x01]))
        return
    if mutation == "stream_guest_result_mutated":
        target_idx = None
        with dst.open("rb") as f:
            for idx in range(records // 2, records):
                f.seek(data_offset + idx * STREAM_RECORD_BYTES)
                if f.read(1) == b"\x02":
                    target_idx = idx
                    break
        require(target_idx is not None, "no guest result record found")
        patch_offset = data_offset + target_idx * STREAM_RECORD_BYTES + 20  # expected_acc low byte
        with dst.open("r+b") as f:
            f.seek(patch_offset)
            b = f.read(1)
            f.seek(patch_offset)
            f.write(bytes([b[0] ^ 0x01]))
        return
    if mutation == "stream_footer_terminal_mutated":
        with dst.open("r+b") as f:
            f.seek(footer_offset)
            footer_raw = f.read()
            footer = json.loads(footer_raw.decode("utf-8"))
            old = footer["terminal_state_digest"]
            new_val = f"0x{(int(old, 16) ^ 1):016x}"
            require(new_val != old, "footer terminal mutation did not change digest")
            footer["terminal_state_digest"] = new_val
            new_raw = (json.dumps(footer, separators=(",", ":")) + "\n").encode("utf-8")
            f.seek(footer_offset)
            f.write(new_raw)
            f.truncate()
        return
    raise MutationError(f"unknown stream mutation {mutation}")



def _mutate_planned(r: dict[str, Any]) -> None:
    obs = int(r["observed_faults_applied"])
    planned = int(r["planned_faults"]) + 1
    r["planned_faults"] = planned
    r["planned_vs_observed_diff"] = obs - planned


def _mutate_observed(r: dict[str, Any]) -> None:
    obs = int(r["observed_faults_applied"]) + 1
    planned = int(r["planned_faults"])
    r["observed_faults_applied"] = obs
    r["intentional_drops"] = int(r["intentional_drops"]) + 1
    r["planned_vs_observed_diff"] = obs - planned


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--artifact-dir", type=pathlib.Path, required=True, help="Directory with manifest JSONL + .fstream files")
    ap.add_argument("--manifest", type=pathlib.Path, default=None, help="Manifest JSONL path (default: <artifact-dir>/scale_1m.jsonl)")
    ap.add_argument("--fault-mode", choices=("on", "off"), default="on", help="Which real 1M record to mutate")
    ap.add_argument("--out-summary", type=pathlib.Path, default=None)
    ap.add_argument("--jobs", type=int, default=4, help="Parallel negative audits (each is an independent subprocess)")
    args = ap.parse_args(argv)

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    manifest_path = args.manifest if args.manifest is not None else args.artifact_dir / "scale_1m.jsonl"
    require(manifest_path.is_file(), f"manifest not found: {manifest_path}")
    records = load_manifest_records(manifest_path)
    ctx, target = find_target_1m(records, args.fault_mode == "on")
    stream_file = str(target["trace_stream_file"])
    src_stream = manifest_path.resolve().parent / stream_file
    require(src_stream.is_file(), f"target stream file not found: {src_stream}")
    src_bytes, src_sha = sha256_file(src_stream)
    require(src_bytes == int(target["trace_stream_bytes"]), "original stream bytes != manifest trace_stream_bytes")
    require(src_sha == str(target["trace_stream_sha256"]).lower(), "original stream sha256 != manifest trace_stream_sha256")
    require(src_bytes > 100 * 1024 * 1024, f"target stream {src_bytes} bytes is not a real 1M-scale evidence file (>100 MiB required)")

    git_sha = str(target["git_sha"])
    base_sha = str(target["base_sha"])
    toolchain = str(target["toolchain"])
    print(f"REAL-1M TARGET: {ctx} seed={target['seed']} fault={target['fault_enabled']} events={target['total_trace_events']} stream={stream_file} bytes={src_bytes} sha256={src_sha}")

    summary: dict[str, Any] = {
        "artifact_manifest": str(manifest_path),
        "target_context": ctx,
        "target": {
            "seed": target["seed"],
            "fault_enabled": target["fault_enabled"],
            "total_guests": target["total_guests"],
            "active_guests": target["active_guests"],
            "total_trace_events": target["total_trace_events"],
            "stream_file": stream_file,
            "stream_bytes": src_bytes,
            "stream_sha256": src_sha,
            "git_sha": git_sha,
            "base_sha": base_sha,
            "toolchain": toolchain,
            "canonical_trace_digest": target["canonical_trace_digest"],
            "trace_sample_digest": target["trace_sample_digest"],
            "terminal_state_digest": target["terminal_state_digest"],
            "fault_schedule_digest": target["fault_schedule_digest"],
            "planned_faults": target["planned_faults"],
            "observed_faults_applied": target["observed_faults_applied"],
        },
        "positive": {},
        "negatives": [],
    }

    manifest_mutations = [
        ("canonical_digest_nonzero", lambda r: r.__setitem__("canonical_trace_digest", f"0x{(int(r['canonical_trace_digest'], 16) ^ 1) or 1:016x}")),
        ("terminal_state_digest", lambda r: r.__setitem__("terminal_state_digest", f"0x{(int(r['terminal_state_digest'], 16) ^ 1) or 1:016x}")),
        ("fault_schedule_digest", lambda r: r.__setitem__("fault_schedule_digest", f"0x{(int(r['fault_schedule_digest'], 16) ^ 1) or 1:016x}")),
        ("trace_sample_digest", lambda r: r.__setitem__("trace_sample_digest", f"0x{(int(r['trace_sample_digest'], 16) ^ 1) or 1:016x}")),
        ("git_sha_head", lambda r: r.__setitem__("git_sha", "deadbeef" * 5)),
        ("base_sha", lambda r: r.__setitem__("base_sha", "feedface" * 5)),
        ("guest_elf_digest", lambda r: r.__setitem__("guest_elf_digest", f"0x{(int(r['guest_elf_digest'], 16) ^ 1) or 1:016x}")),
        ("stream_bytes", lambda r: r.__setitem__("trace_stream_bytes", int(r["trace_stream_bytes"]) + 1)),
        ("stream_sha256", lambda r: r.__setitem__("trace_stream_sha256", ("0" if r["trace_stream_sha256"][0] != "0" else "1") + r["trace_stream_sha256"][1:])),
        ("planned_faults_mismatch", lambda r: _mutate_planned(r)),
        ("observed_faults_mismatch", lambda r: _mutate_observed(r)),
        ("trace_sample_event_tamper", lambda r: r["trace_sample"][100].__setitem__("op_id", int(r["trace_sample"][100]["op_id"]) + 1)),
    ]
    stream_mutations = [
        "stream_tail_event_mutated",
        "stream_middle_event_mutated",
        "stream_middle_payload_mutated",
        "stream_event_missing",
        "stream_event_duplicated",
        "stream_event_reordered",
        "stream_guest_result_mutated",
        "stream_footer_terminal_mutated",
    ]

    with tempfile.TemporaryDirectory(prefix="r006_neg_") as td:
        tmp = pathlib.Path(td)
        orig_dir = tmp / "positive"
        orig_dir.mkdir()
        orig_manifest = orig_dir / "manifest.jsonl"
        orig_manifest.write_text(json.dumps(target) + "\n", encoding="utf-8")
        (orig_dir / stream_file).symlink_to(src_stream)
        code, out, err = run_audit(audit_cmd(repo_root, orig_manifest, git_sha, base_sha, toolchain), repo_root)
        print(f"POSITIVE original: exit={code} {out or err}")
        summary["positive"] = {"exit_code": code, "stdout": out, "stderr": err, "passed": code == 0}
        require(code == 0, f"original real 1M artifact failed audit: {err or out}")

        def run_one(job: tuple[str, str, dict[str, Any] | None]) -> dict[str, Any]:
            name, kind, mutated_in = job
            d = tmp / name
            d.mkdir()
            mutated = json.loads(json.dumps(target)) if mutated_in is None else mutated_in
            dst_stream = d / stream_file
            if kind == "stream":
                mutate_stream_file(src_stream, dst_stream, target, name)
                new_bytes, new_sha = sha256_file(dst_stream)
                mutated["trace_stream_bytes"] = new_bytes
                mutated["trace_stream_sha256"] = new_sha
                if name == "stream_event_missing":
                    mutated["trace_stream_records"] = int(mutated["trace_stream_records"]) - 1
                    mutated["total_trace_events"] = int(mutated["total_trace_events"]) - 1
                elif name == "stream_event_duplicated":
                    mutated["trace_stream_records"] = int(mutated["trace_stream_records"]) + 1
                    mutated["total_trace_events"] = int(mutated["total_trace_events"]) + 1
            else:
                dst_stream.symlink_to(src_stream)
            mpath = d / "manifest.jsonl"
            mpath.write_text(json.dumps(mutated) + "\n", encoding="utf-8")
            code, out, err = run_audit(audit_cmd(repo_root, mpath, git_sha, base_sha, toolchain), repo_root)
            rejected = code != 0
            msg = (err or out).splitlines()[0] if (err or out) else ""
            print(f"NEGATIVE {name}: exit={code} rejected={rejected} :: {msg}", flush=True)
            if kind == "stream":
                dst_stream.unlink(missing_ok=True)
            return {"name": name, "kind": kind, "exit_code": code, "rejected": rejected, "message": msg}

        jobs: list[tuple[str, str, dict[str, Any] | None]] = []
        for name, mutator in manifest_mutations:
            mutated = json.loads(json.dumps(target))
            mutator(mutated)
            jobs.append((name, "manifest", mutated))
        for name in stream_mutations:
            jobs.append((name, "stream", None))

        all_rejected = True
        jobs_count = max(1, args.jobs)
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs_count) as pool:
            results = list(pool.map(run_one, jobs))
        for item in results:
            summary["negatives"].append(item)
            all_rejected = all_rejected and bool(item["rejected"])

    summary["all_negatives_rejected"] = all_rejected
    summary["negative_count"] = len(summary["negatives"])
    if args.out_summary is not None:
        args.out_summary.parent.mkdir(parents=True, exist_ok=True)
        args.out_summary.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if not all_rejected:
        print("MUTATION NEGATIVE SUITE FAIL: at least one mutated artifact was accepted", file=sys.stderr)
        return 1
    print(f"MUTATION NEGATIVE SUITE PASS: positive PASS + {len(summary['negatives'])} real-1M negatives rejected")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except MutationError as exc:
        print(f"MUTATION SUITE ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
