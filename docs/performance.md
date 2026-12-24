# Performance & Binary Size (M6 Round 2)

Measured with `moon 0.1.20261207` on `native --release` and release browser builds.

## Native Benchmarks (`kernel/bench_test.mbt`)

| Benchmark | M6 Round 1 (`8783a9b`) | M6 Round 2 | Delta |
| --- | ---: | ---: | ---: |
| `getpid` single syscall | 20.00 ns | **18.31 ns** | −8.5% |
| `dispatch_batch` (64×) | 959.19 ns | **949.53 ns** | −1.0% |
| MemFS 4 KiB cycle | 492.27 ns | 520.63 ns | +5.8% |
| `RingPipe` 64 KiB | 3.01 µs | 3.11 µs | +3.3% |
| `posix_spawn`+`exit_group`+`wait4` | 417.99 ns | 501.63 ns | +20.0% (`FsContext` + `cwd_ino` retain/release) |
| `mmap2`+`munmap` 64 KiB | 1.36 µs | 1.39 µs | +2.2% |
| `epoll_pwait` (8 pipe FDs) | 286.94 ns | **232.30 ns** | **−19.0%** (`Array` + direct `ofd.kind`) |
| ELF32 load (4 KiB PT_LOAD) | 427.06 ns | **393.76 ns** | −7.8% |
| `futex` wait+wake | 119.05 ns | 121.69 ns | +2.2% |
| Worker Bridge 64 B | 95.09 ns | **94.04 ns** | −1.1% |
| Loopback `AF_UNIX` 64 KiB | 3.28 µs | **3.10 µs** | −5.5% |

## Browser Artifact Sizes

| Artifact | Raw (8783a9b) | Raw (M6R2) | gzip -9 | brotli -q 11 |
| --- | ---: | ---: | ---: | ---: |
| `browser.js` | 505,403 B | **501,966 B** | 61,353 B | 47,523 B |
| `browser.wasm` | 109,207 B | 110,154 B | 42,140 B | 35,054 B |
