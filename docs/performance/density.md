# Density Benchmarks (`docs/performance/density.md`)

## Test Host & Toolchain

- **OS / Kernel**: `Linux ace 6.12.105+ #1 SMP x86_64 GNU/Linux`
- **Hardware**: 2 vCPU, 7.8 GiB RAM (6.5 GiB available), 0 B Swap
- **Toolchain**: `moon 0.1.20261207 (454d7df 2026-12-07)`, `--release --target native`
- **Memory Accounting**: Direct `/proc/self/status` (`VmRSS`, `VmHWM`) and `/proc/self/smaps_rollup` (`Pss`) via `bench_cli/rss_stub.c`

## Before vs. After (Pre-CoW Baseline vs. CoW `MachineTemplate`)

| Metric (Level 3 booted `/bin/msh` ELF32) | Baseline (`755d7fc7`, Pre-CoW) | Current (`machine/`, CoW) | Improvement |
| :--- | :--- | :--- | :--- |
| Max tested in single process (6.5 GiB avail) | 376 (capped >1.6 GiB) | **1,000,000** (3.18 GiB RSS) | **2,660×** |
| RSS per idle `msh` machine | 4,255 KiB (4.16 MiB) | **3.34 KiB** | **1,274×** |
| Creation time per machine (at max N) | 8.07 ms/machine (N=376) | **5.90 µs/machine** (N=1M; **2.43 µs** at N=100K) | **~1,368×** |
| 10,000 machines creation time | N/A (OOM; extrapolated ~80 s) | **25 ms** (measured) | **PASS (<5 s target)** |
| 10,000 machines RSS delta | N/A (OOM; extrapolated ~41.6 GiB) | **33,388 KiB (32.6 MiB)** (measured) | **PASS (<1 GiB target)** |
| Idle scheduler CPU (1,000 rounds, 1M blocked) | N/A | **3 µs total (~3 ns/round, 0.00% CPU)** | **PASS (<1% target)** |
| Level 4 resume latency (p95, 100 active) | N/A | **23 µs** (N=10K) / **71 µs** (N=1M) | **PASS (<50 ms target)** |

## Full Measured Density Sweep (Level 3: Booted `/bin/msh` Blocked on `read(0)`)

| `N` | Template Boot | Create Wall | Create CPU | RSS Delta | PSS Delta | VmHWM | RSS / Machine | Shared Pages | Private Pages | Idle 1,000 Rounds CPU |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 86 µs | <1 ms | <1 ms | 0 KiB | 180 KiB | 764 KiB | — | 3 | 0 | 2 µs |
| 10 | 52 µs | <1 ms | <1 ms | 28 KiB | 216 KiB | 804 KiB | 2.80 KiB | 30 | 0 | 2 µs |
| 100 | 50 µs | <1 ms | <1 ms | 324 KiB | 504 KiB | 1,096 KiB | 3.24 KiB | 300 | 0 | 2 µs |
| 1,000 | 46 µs | 2 ms | 2 ms | 3,324 KiB | 3,504 KiB | 4,096 KiB | 3.32 KiB | 3,000 | 0 | 2 µs |
| 10,000 | 50 µs | 25 ms | 25 ms | 33,388 KiB | 33,568 KiB | 34,156 KiB | 3.34 KiB | 30,000 | 0 | 2 µs |
| 100,000 | 68 µs | 243 ms | 243 ms | 333,820 KiB | 334,008 KiB | 334,596 KiB | 3.34 KiB | 300,000 | 0 | 2 µs |
| 500,000 | 84 µs | 3,157 ms | 3,156 ms | 1,668,616 KiB | 1,668,732 KiB | 1,669,384 KiB | 3.34 KiB | 1,500,000 | 0 | 3 µs |
| **1,000,000** | **88 µs** | **5,903 ms** | **5,901 ms** | **3,337,280 KiB** | **3,337,464 KiB** | **3,338,048 KiB** | **3.34 KiB** | **3,000,000** | **0** | **3 µs** |

## Full Measured Level 4 Sweep (Independently Resumable & Isolated `msh` Shells)

100 shells evenly spaced across `0..N-1` receive `write /tmp/id m<idx>\ncat /tmp/id\n`, resume independently, mutate private FS & RAM, and are verified against both stdout and untouched-neighbor isolation (`read_file("/tmp/id") == Err` and `private_pages == 0`):

| Pool `N` | Active | Verified | Isolation | Create Wall | Active Wall | Resume p50 | Resume p95 | Resume p99 | Private Pages | CoW Faults | RSS After Active |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 10,000 | 100 | 100/100 | PASS | 23 ms | 1 ms | 14 µs | 23 µs | 36 µs | 100 | 100 | 34,384 KiB |
| 100,000 | 100 | 100/100 | PASS | 236 ms | 2 ms | 18 µs | 27 µs | 46 µs | 100 | 100 | 336,932 KiB |
| **1,000,000** | **100** | **100/100** | **PASS** | **3,767 ms** | **3 ms** | **29 µs** | **71 µs** | **97 µs** | **100** | **100** | **3,361,540 KiB** |

*Note: All numbers above are directly measured on the host. Extrapolation to 2,000,000 machines (~6.67 GiB) exceeds this host's 6.5 GiB available RAM without swap.*
