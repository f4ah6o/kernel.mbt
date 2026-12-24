# Reproducing Density & Scaling Benchmarks (`docs/performance/reproduction.md`)

## Prerequisites

- Linux x86_64 or aarch64 host (uses `/proc/self/status` and `/proc/self/smaps_rollup` for exact RSS/PSS/HWM)
- MoonBit toolchain (`moon 0.1.20261207` or newer)
- For 1,000,000-machine runs: at least **4 GiB free RAM** (3.18 GiB peak RSS measured)

## Build

```bash
moon check --deny-warn --target native
moon check --deny-warn --target js
moon check --deny-warn --target wasm-gc
moon test --target native
moon test --target js
moon test --target wasm-gc
moon build --release --target native bench_cli
```

## Run Benchmarks

```bash
BIN=./_build/native/release/build/bench_cli/bench_cli.exe

# Fast CI smoke check (all subcommands at small N)
$BIN all

# Level 3 density sweep (booted /bin/msh blocked on read(0))
for N in 1 10 100 1000 10000 100000 500000 1000000; do
  $BIN density $N
done

# Level 4 independent resume & CoW isolation verification
$BIN level4 10000 100
$BIN level4 100000 100
$BIN level4 1000000 100

# Micro-latencies & lifecycle reclamation
$BIN fork 10000
$BIN snapshot 1000
$BIN network 10000 100000
$BIN lifecycle 10000 5
```
