#!/usr/bin/env python3
"""Normalizer and strict comparator for Linux vs kernel.mbt conformance traces."""
import argparse
import json
import sys


def compare_step(ref_step: dict, dut_step: dict, path: str) -> list[str]:
    diffs = []
    if ref_step.get("op") != dut_step.get("op"):
        diffs.append(f"{path}: op mismatch ref={ref_step.get('op')} dut={dut_step.get('op')}")
        return diffs
    if ref_step.get("status") != dut_step.get("status"):
        diffs.append(f"{path}: status mismatch ref={ref_step.get('status')} dut={dut_step.get('status')} (ref={ref_step}, dut={dut_step})")
        return diffs
    if ref_step.get("status") == "err":
        if ref_step.get("errno") != dut_step.get("errno"):
            diffs.append(f"{path}: errno mismatch ref={ref_step.get('errno')} dut={dut_step.get('errno')}")
    else:
        for key in ("ret", "data_hex", "path"):
            if key in ref_step or key in dut_step:
                if ref_step.get(key) != dut_step.get(key):
                    diffs.append(f"{path}: {key} mismatch ref={ref_step.get(key)!r} dut={dut_step.get(key)!r}")
        if "events" in ref_step or "events" in dut_step:
            revs = ref_step.get("events", [])
            devs = dut_step.get("events", [])
            if revs != devs:
                diffs.append(f"{path}: events mismatch ref={revs!r} dut={devs!r}")
    return diffs


def compare_traces(ref_doc: dict, dut_doc: dict) -> dict:
    ref_map = {s["id"]: s for s in ref_doc.get("scenarios", [])}
    dut_map = {s["id"]: s for s in dut_doc.get("scenarios", [])}
    diffs = []
    matched = 0
    for sid in sorted(set(ref_map) | set(dut_map)):
        if sid not in dut_map:
            diffs.append(f"{sid}: missing in dut")
            continue
        if sid not in ref_map:
            diffs.append(f"{sid}: missing in ref")
            continue
        rsteps = ref_map[sid].get("steps", [])
        dsteps = dut_map[sid].get("steps", [])
        if len(rsteps) != len(dsteps):
            diffs.append(f"{sid}: step count mismatch ref={len(rsteps)} dut={len(dsteps)}")
            continue
        sdiffs = []
        for idx, (rs, ds) in enumerate(zip(rsteps, dsteps)):
            sdiffs.extend(compare_step(rs, ds, f"{sid}[{idx}]"))
        if sdiffs:
            diffs.extend(sdiffs)
        else:
            matched += 1
    return {
        "total": len(set(ref_map) | set(dut_map)),
        "matched": matched,
        "mismatched": len(diffs),
        "diffs": diffs,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("ref_json")
    ap.add_argument("dut_json")
    args = ap.parse_args()
    with open(args.ref_json) as f:
        ref = json.load(f)
    with open(args.dut_json) as f:
        dut = json.load(f)
    report = compare_traces(ref, dut)
    print(json.dumps(report, indent=2))
    return 0 if report["mismatched"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
