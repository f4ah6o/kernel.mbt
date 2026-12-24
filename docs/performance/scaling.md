# Scaling, Latency & Lifecycle Reclamation (`docs/performance/scaling.md`)

## Linearity of Memory Footprint

Across 4 orders of magnitude (`N = 100` to `N = 1,000,000`), RSS scales strictly linearly at **3.34 KiB per Level 3 `msh` machine** (`3.24 KiB` at N=100, `3.32 KiB` at N=1,000, `3.34 KiB` at N=10,000 through N=1,000,000), confirming zero O(N²) overhead and zero per-machine page duplication.

## Operation Latency Distributions (Native `--release`)

| Operation | Sample Size | p50 | p95 | p99 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MachineTemplate::fork()` | 10,000 | **732 ns** | **881 ns** | **1,103 ns** | Sub-microsecond fork without OS `fork()` |
| `Machine::snapshot()` | 1,000 | **190 ns** | **297 ns** | — | O(1) CoW freeze |
| `Machine::restore()` | 1,000 | **1,842 ns** | **2,454 ns** | — | 1,000/1,000 `state_digest()` verified |
| Level 4 resume (N=10,000 pool) | 100 | **14 µs** | **23 µs** | **36 µs** | Full `write` + `cat` syscall roundtrip in `msh` |
| Level 4 resume (N=1,000,000 pool) | 100 | **29 µs** | **71 µs** | **97 µs** | Evenly spaced across 1M slots |
| `VirtualNetwork` (10K nodes, 100K msgs) | 100,000 | — | — | — | **13.55 ms** total wall time (~7.38M msgs/s) |

## Lifecycle Memory Reclamation (`bench_cli lifecycle 10000 5`)

Creating and destroying 10,000 `msh` machines across 5 consecutive rounds confirms MoonBit's Perceus reference counting reclaims memory cleanly with zero unbounded leak:

| Round | Wall Time | `alive` After Destroy | `VmRSS` | `VmHWM` |
| :--- | :--- | :--- | :--- | :--- |
| Start | — | 0 | 768 KiB | 768 KiB |
| Round 0 | 36 ms | 0 | 34,520 KiB | 34,520 KiB |
| Round 1 | 24 ms | 0 | 34,560 KiB | 34,560 KiB |
| Round 2 | 23 ms | 0 | 34,576 KiB | 34,576 KiB |
| Round 3 | 21 ms | 0 | 34,576 KiB | 34,576 KiB |
| Round 4 | 20 ms | 0 | 34,576 KiB | 34,576 KiB |
