# f4ah6o/kernel.mbt

Lightweight, high-throughput **Linux-ABI microkernel** written in Pure MoonBit for browser (JS / Wasm-GC), edge, and native sandboxes.

Unlike full Linux kernel emulators (100% compatibility, heavier boot/runtime) or desktop GUI browser OSes, `kernel.mbt` targets **sub-microsecond syscall dispatch, ultra-fast CLI/compiler/data-pipeline execution, and deterministic native testing** from a single MoonBit codebase.

## Milestone 1 (M1) Architecture

- **`abi/`**: Linux `riscv32` / `asm-generic` 32-bit `long` ABI (unmodified `musl` / `wasm32` compatible) with binary encoders for `statx`, `stat64`, `dirent64`, `timespec64`, `utsname`, and `winsize`, plus target-specialized `blit_bytes` (`Uint8Array.prototype.set` on JS, `FixedArray::unsafe_blit` on native/Wasm).
- **`mem/`**: Flat zero-copy `GuestMem` linear memory abstraction with bounds-checked LE accessors and 4 KiB page-aligned growth (`brk`, `mmap2`, `munmap`, `mremap`).
- **`vfs/`**: Generational Arena-based `MemFs` with O(1) inode indexing, dentry path cache, path normalization (`.`, `..`), and zero-copy `read_at` / `write_at`.
- **`proc/`**: Zero-shift power-of-2 `RingPipe` (64 KiB default) with reader/writer refcounting, `FdEntry` table (`dup`, `dup3`, `fcntl64`), and lightweight `posix_spawn`-style `ProcTable` (`spawn`, `exit_group`, `wait4`, `kill`) without heavy `fork()` memory cloning.
- **`kernel/`**: Pure state-machine syscall dispatcher (`StepResult::Done | Blocked | Exited`) covering ~36 core Linux syscalls, `vDSO` 64-byte shared page sync (`sync_vdso`), and `io_uring`-style `dispatch_batch`.

## Milestone 1 Benchmark Targets & Measured Results

Measured with `moon bench --release` (`moon 0.1.20261207`, `moonc v1.0.0-rc2`, Node v18.20.4):

| Benchmark | M1 Target | Native (`--release`) | JS (`--release`) |
| :--- | :--- | :--- | :--- |
| `getpid` single syscall | `< 50 ns` (native) / `< 200 ns` (JS) | **18.15 ns** | **17.62 ns** |
| `dispatch_batch` (64× `getpid`) | `< 1.5 µs` | **789.04 ns** (12.3 ns/op) | **685.55 ns** (10.7 ns/op) |
| MemFS `openat` + `pwrite64(4K)` + `pread64(4K)` + `close` | `< 2 µs` | **488.76 ns** | **674.67 ns** |
| `RingPipe` 64 KiB write + read | `< 10 µs` | **3.00 µs** (~21.8 GB/s) | **3.09 µs** (~21.2 GB/s) |
| `posix_spawn` + `exit_group` + `wait4` | `< 5 µs` | **276.16 ns** | **312.91 ns** |

> On the JS target, specializing `abi.blit_bytes` onto `Uint8Array.prototype.set(src.subarray(...), dst_off)` accelerated 64 KiB `RingPipe` roundtrips from **1.72 ms → 3.09 µs (556×)** and 4 KiB MemFS roundtrips from **160.09 µs → 674.67 ns (237×)**.

## Quick Start

```bash
moon check --deny-warn --target native
moon check --deny-warn --target js
moon test --target native
moon test --target js
moon test --target wasm-gc
moon bench --release --target native
moon bench --release --target js
```
