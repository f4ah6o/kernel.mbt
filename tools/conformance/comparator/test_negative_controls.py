#!/usr/bin/env python3
"""Negative-control tests verifying compare.py catches 8 distinct mismatch classes."""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare import compare_traces


BASE = {
    "runner": "linux",
    "platform": "linux",
    "scenarios": [
        {
            "id": "S1",
            "domain": "FD",
            "steps": [
                {"op": "write", "status": "ok", "ret": 4},
                {"op": "read", "status": "ok", "ret": 4, "data_hex": "61626364"},
                {"op": "open_err", "status": "err", "errno": "ENOENT"},
                {"op": "epoll_wait", "status": "ok", "ret": 1, "events": [{"data": 1, "mask": ["EPOLLIN"]}]},
            ],
        }
    ],
}


def assert_catches(name: str, mutate) -> None:
    dut = copy.deepcopy(BASE)
    mutate(dut)
    rep = compare_traces(BASE, dut)
    if rep["mismatched"] == 0:
        raise AssertionError(f"Negative control {name} was NOT caught!")
    print(f"PASS negative control: {name} -> {rep['diffs'][0]}")


def main() -> int:
    assert compare_traces(BASE, copy.deepcopy(BASE))["mismatched"] == 0
    assert_catches("NC-1_wrong_errno", lambda d: d["scenarios"][0]["steps"][2].update(errno="EBADF"))
    assert_catches("NC-2_wrong_ret", lambda d: d["scenarios"][0]["steps"][0].update(ret=3))
    assert_catches("NC-3_wrong_bytes", lambda d: d["scenarios"][0]["steps"][1].update(data_hex="61626365"))
    assert_catches("NC-4_ok_vs_err", lambda d: d["scenarios"][0]["steps"][2].update(status="ok", ret=0))
    assert_catches("NC-5_wrong_event_mask", lambda d: d["scenarios"][0]["steps"][3]["events"][0].update(mask=["EPOLLOUT"]))
    assert_catches("NC-6_missing_step", lambda d: d["scenarios"][0]["steps"].pop())
    assert_catches("NC-7_extra_step", lambda d: d["scenarios"][0]["steps"].append({"op": "close", "status": "ok", "ret": 0}))
    assert_catches("NC-8_missing_scenario", lambda d: d["scenarios"].clear())
    print("All 8 negative controls PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
