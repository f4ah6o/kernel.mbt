# Density, Full-Sweep & Active-Ratio Benchmarks (`docs/performance/density.md`)

## Test Host, Commit & Toolchain

- **Measured Commit**: `acc08cff28d6f8e77e2de3dbc4ae08e4a28e0bfe` (merged `main` after Phase 8A/8B/8C, Phase 9/9B, Phase 10, Phase 11)
- **OS / Kernel**: `Linux ace 6.12.105+ #1 SMP x86_64 GNU/Linux`
- **Hardware**: 2 vCPU, 7.76 GiB RAM (`8,333,774,848 B`, `~6.78 GiB` available), 0 B Swap
- **Toolchain**: `moon 0.1.20261207 (454d7df 2026-12-07)`, `--release --target native`
- **Memory Accounting**: Direct `/proc/self/status` (`VmRSS`, `VmHWM`) and `/proc/self/smaps_rollup` (`Pss`) via `bench_cli/rss_stub.c`
- **Verification**: All runs executed with `--check --json` (fail-closed exit code, strict `/bin/msh` boot check, two-command `write /tmp/id <tag>` + `cat /tmp/id` line-framed stdout check, and independent VFS `read_file("/tmp/id")` verification)

## Measured Density Sweep (Level 3: Booted `/bin/msh` Blocked on `PtyRead(0)`)

| `N` | Template Boot | Unique Template Pages | Create Wall | RSS Delta | PSS Delta | VmHWM | RSS / Machine | Logical Shared Mappings | Private Pages | Empty 1,000 Rounds CPU |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 10,000 | 77 µs | 3 (12 KiB) | 19 ms | 33,208 KiB | 33,368 KiB | 34,020 KiB | **3.32 KiB** | 30,000 | 0 | 3 µs (`~3 ns/round`) |
| 100,000 | 75 µs | 3 (12 KiB) | 282 ms | 331,724 KiB | 331,888 KiB | 332,548 KiB | **3.31 KiB** | 300,000 | 0 | 4 µs (`~4 ns/round`) |
| **1,000,000** | **71 µs** | **3 (12 KiB)** | **8,752 ms** | **3,314,224 KiB (3.16 GiB)** | **3,314,452 KiB** | **3,315,040 KiB** | **3.31 KiB** | **3,000,000** | **0** | **5 µs (`~5 ns/round`)** |

*Terminology & Accounting Notes:*
- **Logical Shared Mappings vs. Unique Backing Pages**: `3,000,000` is the sum of shared page-table entries across 1,000,000 machines; all of them reference the same **3 unique 4 KiB physical backing pages (12 KiB)** frozen in `MachineTemplate`.
- **Empty Scheduler Call Overhead**: `5 µs` CPU (`9 µs` wall) measures 1,000 direct `MachinePool::run_round()` calls when `ready_count == 0` (`~5 ns/call`), not continuous host OS event-loop idle CPU.
- **Extrapolation Arithmetic**: Linear extrapolation of 1,000,000 idle machines (`3,314,224 KiB`) to 2,000,000 machines is `3,314,224 × 2 / 1,048,576 ≈ 6.32 GiB` (correcting an earlier `6.67 GiB` typo for `3,337,280 × 2 / 1,048,576 ≈ 6.37 GiB`).

## Level 4 Verification (100 Active Machines Evenly Spaced Across Pool)

| Pool `N` | Active | Verified | Isolation | Create Wall | Active Wall | Resume p50 | Resume p95 | Resume p99 | Private Pages | CoW Faults | RSS After Active |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 10,000 | 100 | 100/100 | PASS | 19 ms | 1 ms | 16 µs | 27 µs | 57 µs | 100 | 100 | 34,204 KiB |
| 100,000 | 100 | 100/100 | PASS | 201 ms | 3 ms | 35 µs | 67 µs | 87 µs | 100 | 100 | 334,832 KiB |
| **1,000,000** | **100** | **100/100** | **PASS** | **9,148 ms** | **3 ms** | **31 µs** | **68 µs** | **113 µs** | **100** | **100** | **3,338,476 KiB** |

## Phase 10: Full-Sweep Verification (Coprime Bijection + 1-Bit Visited Bitset)

| Pool `N` | Mode | Batch | Visited Unique | Verified | Create Wall | Sweep Wall | Throughput | p50 / p95 / p99 | RSS Idle Delta | RSS End Delta | VmHWM | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1,000,000** | **`restore`** | **1,000** | **1,000,000** | **1,000,000** | **8,091 ms** | **35,498 ms** | **28,170 /s** | **21 / 33 / 40 µs** | **3,337,692 KiB** | **3,337,880 KiB** | **3,346,456 KiB (3.19 GiB)** | **PASS** |
| 100,000 | `readonly` | — | 100,000 | 100,000 | 224 ms | 1,939 ms | 51,563 /s | 12 / 27 / 36 µs | 334,080 KiB | 930,072 KiB | 931,592 KiB | PASS |
| 10,000 | `persistent` | — | 10,000 | 10,000 | 19 ms | 194 ms | 51,359 /s | 17 / 25 / 31 µs | 33,440 KiB | 109,036 KiB | 109,852 KiB | PASS |
| 100,000 | `persistent` | — | 100,000 | 100,000 | 191 ms | 2,468 ms | 40,514 /s | 18 / 36 / 48 µs | 334,068 KiB | 1,088,340 KiB | 1,089,864 KiB | PASS |
| 1,000,000 | `readonly` | — | — | — | — | — | — | — | — | — | OOM (`exit -9`) | Host RAM limit |

*Why `1,000,000 readonly` OOMs without restore on a 7.76 GiB / 0 Swap host*: Even though `echo` leaves `overlay_clean == true`, executing `/bin/msh` writes to the RV32 guest stack (1 private 4 KiB CoW page) and allocates PTY ring buffers, adding **+5.96 KiB/machine** (measured at 100K). Across 1,000,000 machines without restore, `3.18 GiB + 5.68 GiB ≈ 8.86 GiB` exceeds the 7.76 GiB host RAM. Similarly, 1,000,000 simultaneously dirty `persistent` machines (`+7.54 KiB/machine`) would require `~10.37 GiB`. In `restore` mode (batch 1,000), all **1,000,000 / 1,000,000** machines are independently resumed, mutated, verified (`cat` + `read_file`), and restored within **3.19 GiB VmHWM**.

## Phase 11: Active-Ratio Sweep (Single-Process Cooperative Execution: `seq` vs `batch`)

*Note: All executions run in a single native host thread (cooperative scheduling, not multi-core parallel execution).*

| Pool `N` | Active | Active % | Mode | Verified | Active Wall | Throughput | p50 / p95 / p99 | Extra Active RSS | Extra / Active | VmHWM |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1,000,000 | 100 | 0.01% | `seq` | 100/100 | 3 ms | 27,673 /s | 32 / 65 / 73 µs | +760 KiB | +7.60 KiB | 3,339,276 KiB |
| 1,000,000 | 1,000 | 0.10% | `batch` | 1,000/1,000 | 46 ms | 21,337 /s | 45 / 45 / 45 µs | +7,592 KiB | +7.59 KiB | 3,346,108 KiB |
| 1,000,000 | 10,000 | 1.00% | `batch` | 10,000/10,000 | 425 ms | 23,477 /s | 40 / 45 / 45 µs | +75,624 KiB | +7.56 KiB | 3,414,140 KiB |
| **1,000,000** | **100,000** | **10.0%** | **`batch`** | **100,000/100,000** | **3,700 ms** | **27,025 /s** | **36 / 40 / 52 µs** | **+755,844 KiB** | **+7.55 KiB** | **4,094,348 KiB (3.90 GiB)** |
| 100,000 | 100,000 | 100.0% | `seq` | 100,000/100,000 | 3,163 ms | 31,609 /s | 20 / 63 / 82 µs | +753,456 KiB | +7.53 KiB | 1,090,632 KiB |
| 100,000 | 100,000 | 100.0% | `batch` | 100,000/100,000 | 1,667 ms | 59,971 /s | 13 / 15 / 17 µs | +753,488 KiB | +7.53 KiB | 1,090,632 KiB |
