# Linux Differential Conformance

## Components

- `tools/conformance/schema/scenario.schema.json`: portable JSON scenario schema
- `tools/conformance/schema/result.schema.json`: normalized trace result schema
- `tools/conformance/reference/linux_runner.py`: M6 Round 1 10-case Linux runner (10/10 PASS)
- `tools/conformance/reference/run_linux.py`: M6 Round 2 JSON scenario runner on real Linux
- `tools/conformance/comparator/compare.py`: strict step-by-step trace comparator
- `tools/conformance/comparator/test_negative_controls.py`: 8 negative controls (8/8 PASS)
- `tools/conformance/scenarios/core_m6r2.json`: 7 executable cross-subsystem core scenarios

## Negative Controls Verified

All 8 negative-control mutations are rejected by `compare.py`:
`NC-1_wrong_errno`, `NC-2_wrong_ret`, `NC-3_wrong_bytes`, `NC-4_ok_vs_err`,
`NC-5_wrong_event_mask`, `NC-6_missing_step`, `NC-7_extra_step`, `NC-8_missing_scenario`.

## Real Linux Baseline Run

Executed on `Linux-6.12.105+-x86_64-with-glibc2.36` (Python 3.11.2):
- `linux_runner.py`: 10/10 PASS
- `run_linux.py core_m6r2.json`: 7/7 scenarios executed cleanly with expected Linux errnos
  (`EBADF`, `ENOENT` on deleted `cwd`, `ENOENT` on `EPOLL_CTL_DEL(dup)`).
