# Scaling, Latency & Lifecycle Reclamation (`docs/performance/scaling.md`)

Measured on `acc08cff28d6f8e77e2de3dbc4ae08e4a28e0bfe` (Linux x86_64, 2 vCPU, 7.76 GiB RAM, 0 B Swap, `moon 0.1.20261207`, `--release --target native`, all runs `--check --json`).

## Linearity of Memory Footprint

Across 2 orders of magnitude (`N = 10,000` to `N = 1,000,000`), idle RSS scales linearly at **3.31–3.32 KiB per Level 3 `msh` machine** (`3.32 KiB` at N=10,000, `3.31 KiB` at N=100,000, `3.31 KiB` at N=1,000,000), with `0` private pages and `3` unique physical 4 KiB template pages shared across all instances.

When machines resume and mutate guest RAM + VFS (`write /tmp/id <tag>` + `cat /tmp/id`), incremental RSS scales linearly at **+7.53 to +7.60 KiB per active machine** (`1` private 4 KiB stack page + CoW VFS overlay + PTY ring buffers).

## Operation Latency Distributions (Native `--release`)

| Operation | Sample Size | p50 | p95 | p99 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MachineTemplate::fork()` | 10,000 | **504 ns** | **645 ns** | **687 ns** | Owned snapshot fork without OS `fork()` (`12 ms` wall) |
| `Machine::snapshot()` | 1,000 | **460 ns** | **584 ns** | — | Immutable owned CoW snapshot |
| `Machine::restore()` | 1,000 | **1,628 ns** | **1,868 ns** | — | 1,000/1,000 `state_digest()` + VFS verified |
| Level 4 resume (N=10,000 pool) | 100 | **16 µs** | **27 µs** | **57 µs** | 2-cmd `write` + `cat` + line-framed + `read_file` |
| Level 4 resume (N=100,000 pool) | 100 | **35 µs** | **67 µs** | **87 µs** | 2-cmd `write` + `cat` + line-framed + `read_file` |
| Level 4 resume (N=1,000,000 pool) | 100 | **31 µs** | **68 µs** | **113 µs** | Evenly spaced across 1M slots (`100/100` PASS) |
| Full-sweep `restore` (N=1,000,000) | 1,000,000 | **21 µs** | **33 µs** | **40 µs** | **1,000,000/1,000,000** verified in `35.50 s` (`28,170 /s`, `3.19 GiB` VmHWM) |
| `VirtualNetwork` (10K nodes, 100K msgs) | 100,000 | — | — | — | **13.44 ms** total wall time (`100,000/100,000` delivered, ~7.44M msgs/s) |
| `lifecycle` (10,000 × 5 rounds) | 50,000 | — | — | — | **121 ms** total wall time, `0` leaked slots (`VmHWM = 65,952 KiB`) |
