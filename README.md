# f4ah6o/kernel.mbt

Lightweight, high-throughput **Linux-ABI microkernel** written in Pure MoonBit for browser (JS / Wasm-GC), edge, and native sandboxes.

Unlike full Linux kernel emulators (100% compatibility, heavier boot/runtime) or desktop GUI browser OSes, `kernel.mbt` targets **sub-microsecond syscall dispatch, ultra-fast CLI/compiler/data-pipeline execution, and deterministic native testing** from a single MoonBit codebase.

## Architecture (M1 + M2 + M3 + M4 + M5)

- **`abi/`**: Linux `riscv32` / `asm-generic` 32-bit `long` ABI (unmodified `musl` / `wasm32` compatible) with binary encoders for `statx`, `stat64`, `dirent64`, `timespec64`, `utsname`, `winsize`, and `epoll_event`, socket/signal/SharedArrayBuffer Worker Bridge constants, plus target-specialized `blit_bytes`, `blit_from_bytes`, and `zero_bytes` (`Uint8Array.set`/`fill` on JS; 4 KiB `zero_page` `FixedArray::unsafe_blit` on native/Wasm).
- **`mem/`**: Flat zero-copy `GuestMem` linear memory abstraction plus `VmaAllocator` coalescing free-list virtual memory manager (`mmap2`, `munmap` with full/partial splits & tail-trimming, `mprotect`, `mremap`, anonymous-mmap zero-fill).
- **`vfs/`**: Generational Arena-based `MemFs` with O(1) inode indexing, dentry path cache, path normalization (`.`, `..`), and zero-copy `read_at` / `write_at`.
- **`proc/`**: Zero-shift power-of-2 `RingPipe` (64 KiB default), `EpollInstance` interest table with refcounting + `EPOLLET` edge-triggering + `EPOLLONESHOT` disarm/re-arm, `FutexTable` wait-queue (`FUTEX_WAIT`/`WAKE`/`BITSET`/`REQUEUE`), loopback `AF_UNIX`/`AF_INET` `Socket` arena backed by `RingPipe`, POSIX `SignalState` (pending/blocked masks & dispositions), `FdEntry` table with `dirfd` path tracking, and `posix_spawn` / `clone` (`CLONE_THREAD` / `CLONE_CHILD_CLEARTID`) `ProcTable`.
- **`loader/`**: Pure MoonBit ELF32 (`PT_LOAD` mapping, `.bss` zero-fill, 16-byte aligned Linux initial stack with `argc`/`argv`/`envp`/`auxv`) and WebAssembly binary (`.wasm` section/memory/export/start) loader.
- **`kernel/`**: Pure state-machine syscall dispatcher (`StepResult::Done | Blocked | Exited`) covering ~65 Linux syscalls (including full `dirfd` `*at` resolution, `fchdir`, `epoll`, blocking `ppoll`, `futex`, `clone`, `execve`, loopback `AF_UNIX`/`AF_INET` sockets `socket`/`socketpair`/`bind`/`listen`/`accept`/`accept4`/`connect`/`sendto`/`recvfrom`/`shutdown`/`getsockname`/`getpeername`/`setsockopt`/`getsockopt`, and POSIX signals `rt_sigaction`/`rt_sigprocmask`/`rt_sigpending`/`rt_sigreturn`), 64-byte `vDSO` sync, `io_uring`-style `dispatch_batch`, and zero-copy 64-byte SharedArrayBuffer / Worker Bridge slot protocol (`poll_bridge_slot`).
- **`exec/`**: Pure MoonBit **RV32IMAC** user-space execution engine (`Rv32Cpu`) supporting RV32I, M multiply/divide, A atomics (`LR.W`/`SC.W`/`AMO*.W`), and C 16-bit compressed instructions, executing loaded ELF32 binaries directly on `GuestMem` with fuel-bounded cooperative scheduling (`step_budget`), zero-allocation `ECALL` trapping, and POSIX signal frame delivery + embedded `rt_sigreturn` trampoline.
- **`proc/` (PTY)** & **`kernel/` (PTY)**: Pseudo-terminal subsystem (`/dev/ptmx`, `/dev/pts/<id>`) with Linux line discipline (`ICANON`, `ECHO`, `ONLCR`, `ICRNL`, `ISIG` Ctrl-C `SIGINT`) and `ioctl` (`TIOCGWINSZ`/`TIOCSWINSZ`, `TCGETS`/`TCSETS*`, `TIOCGPGRP`/`TIOCSPGRP`, `TIOCGPTN`/`TIOCSPTLCK`, `FIONREAD`).
- **`browser/` & `demo/` (`gh-pages`)**: Browser ES Module (`#export_name` foreign library) & `SharedArrayBuffer` runtime facade (`BrowserRuntime`), embedded `clang`-compiled `rv32imac` static ELF32 mini-shell (`/bin/msh`, 3.6 KiB), and an interactive Web Worker + `SharedArrayBuffer` browser demo auto-deployed to the `gh-pages` branch via `.github/workflows/pages.yml`.

## Benchmark Targets & Measured Results

Measured with `moon bench --release` (`moon 0.1.20261207`, `moonc v1.0.0-rc2`, Node v18.20.4):

| Benchmark | Target | Native (`--release`) | JS (`--release`) |
| :--- | :--- | :--- | :--- |
| `getpid` single syscall | `< 50 ns` / `< 200 ns` | **18.72 ns** | **18.61 ns** |
| `dispatch_batch` (64× `getpid`) | `< 1.5 µs` | **1.03 µs** (16.1 ns/op) | **735.78 ns** (11.5 ns/op) |
| MemFS `openat` + `pwrite64(4K)` + `pread64(4K)` + `close` | `< 2 µs` | **531.22 ns** | **789.07 ns** |
| `RingPipe` 64 KiB write + read | `< 10 µs` | **3.33 µs** (~19.7 GB/s) | **3.56 µs** (~18.4 GB/s) |
| Loopback `AF_UNIX` `socketpair` 64 KiB `sendto` + `recvfrom` | `< 10 µs` | **3.36 µs** (~19.5 GB/s) | **3.42 µs** (~19.2 GB/s) |
| `posix_spawn` + `exit_group` + `wait4` | `< 5 µs` | **461.73 ns** | **476.71 ns** |
| `mmap2` + `munmap` 64 KiB free-list cycle (with zero-fill) | `< 5 µs` | **1.55 µs** (~42.3 GB/s) | **1.48 µs** (~44.3 GB/s) |
| `epoll_pwait` (8 watched pipe FDs) | `< 1 µs` | **153.68 ns** | **788.31 ns** |
| ELF32 `load_elf32` + initial stack (4 KiB `PT_LOAD` + 4 KiB `.bss`) | `< 10 µs` | **446.64 ns** | **3.71 µs** |
| `futex` wait + wake + `drain_woken` roundtrip | `< 500 ns` | **139.51 ns** | **131.05 ns** |
| Worker Bridge 64B slot `getpid` roundtrip | `< 2 µs` | **96.76 ns** | **1.30 µs** |
| RV32IM tight loop (3,004 instructions) | `< 50 µs` / `< 250 µs` | **21.27 µs** (~141 MIPS) | **197.55 µs** (~15.2 MIPS) |
| RV32C compressed 16-bit tight loop (3,003 instructions) | `< 100 µs` / `< 600 µs` | **73.39 µs** (~40.9 MIPS) | **540.01 µs** (~5.6 MIPS) |

## Massive Linux-Compatible Environments (`machine/`)

**Spawn Linux-compatible environments like goroutines.** `kernel.mbt` can host **1,000,000 independently resumable Linux-ABI `msh` shell environments in a single native process** using ~3.18 GiB RSS (**3.34 KiB/machine**, a **1,274×** reduction vs. the pre-CoW 4.16 MiB/machine baseline):

- **Sparse 4 KiB CoW `GuestMem` (`mem/`)**: Zero-page deduplication, register-resident Software TLB (`exec/rv32_paged.mbt`), and O(1) page-table cloning with 0 private pages until first guest write.
- **Shared `ImmutableRootFs` + CoW `MemFs` Overlay (`vfs/`)**: Read-only base rootfs shared across all instances; private overlay allocated lazily on first write.
- **Lazy Resources (`proc/`)**: `RingPipe` starts at 0 bytes and grows lazily from 256 B; `SignalState` is allocated on demand.
- **First-Class `Machine`, `MachineTemplate`, `MachineSnapshot`, `MachinePool`, `VirtualNetwork` (`machine/`)**: Boot once, freeze into a `MachineTemplate`, fork in **~732 ns (p50)**, snapshot in **~190 ns (p50)**, schedule with O(1) `ReadyRing` + O(log N) `TimerHeap` (**0.00% idle CPU**, ~3 ns per idle round at 1,000,000 blocked machines), and simulate deterministic virtual networks.

### Measured Native Release Density (Level 3 / Level 4 `msh` ELF32 Shells)

Measured on Linux x86_64 (2 vCPU, 7.8 GiB RAM, `moon 0.1.20261207`, `--release --target native`):

| Machines (`N`) | Creation Wall Time | RSS Delta | RSS / Machine | Idle 1,000 Rounds CPU | Level 4 Resume (p50 / p95 / p99, 100 active) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1,000 | 2 ms | 3,324 KiB (3.25 MiB) | **3.32 KiB** | 2 µs | — |
| 10,000 | 25 ms | 33,388 KiB (32.6 MiB) | **3.34 KiB** | 2 µs | 14 µs / 23 µs / 36 µs (`100/100` PASS) |
| 100,000 | 243 ms | 333,820 KiB (326.0 MiB) | **3.34 KiB** | 2 µs | 18 µs / 27 µs / 46 µs (`100/100` PASS) |
| 500,000 | 3,157 ms | 1,668,616 KiB (1.59 GiB) | **3.34 KiB** | 3 µs | — |
| **1,000,000** | **5,903 ms** (3,767 ms in L4) | **3,337,280 KiB (3.18 GiB)** | **3.34 KiB** | **3 µs** | **29 µs / 71 µs / 97 µs** (`100/100` PASS) |

See [`docs/architecture/`](docs/architecture/) and [`docs/performance/`](docs/performance/) for full architectural design and reproduction instructions.

## Quick Start

```bash
moon check --deny-warn --target native
moon check --deny-warn --target js
moon check --deny-warn --target wasm-gc
moon test --target native
moon test --target js
moon test --target wasm-gc
moon bench --release --target native
moon bench --release --target js
moon build --release --target native bench_cli
./_build/native/release/build/bench_cli/bench_cli.exe density 10000
./_build/native/release/build/bench_cli/bench_cli.exe level4 10000 100
```
