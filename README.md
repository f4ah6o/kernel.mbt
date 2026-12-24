# f4ah6o/kernel.mbt

Lightweight, high-throughput **Linux-ABI microkernel** written in Pure MoonBit for browser (JS / Wasm-GC), edge, and native sandboxes.

Unlike full Linux kernel emulators (100% compatibility, heavier boot/runtime) or desktop GUI browser OSes, `kernel.mbt` targets **sub-microsecond syscall dispatch, ultra-fast CLI/compiler/data-pipeline execution, and deterministic native testing** from a single MoonBit codebase.

## Architecture (M1 + M2)

- **`abi/`**: Linux `riscv32` / `asm-generic` 32-bit `long` ABI (unmodified `musl` / `wasm32` compatible) with binary encoders for `statx`, `stat64`, `dirent64`, `timespec64`, `utsname`, `winsize`, and `epoll_event`, plus target-specialized `blit_bytes`, `blit_from_bytes`, and `zero_bytes` (`Uint8Array.set`/`fill` on JS; 4 KiB `zero_page` `FixedArray::unsafe_blit` on native/Wasm).
- **`mem/`**: Flat zero-copy `GuestMem` linear memory abstraction plus `VmaAllocator` coalescing free-list virtual memory manager (`mmap2`, `munmap` with full/partial splits & tail-trimming, `mprotect`, `mremap`, anonymous-mmap zero-fill).
- **`vfs/`**: Generational Arena-based `MemFs` with O(1) inode indexing, dentry path cache, path normalization (`.`, `..`), and zero-copy `read_at` / `write_at`.
- **`proc/`**: Zero-shift power-of-2 `RingPipe` (64 KiB default), `EpollInstance` interest table with refcounting, `FdEntry` table with `dirfd` path tracking (`dup`, `dup3`, `fcntl64`, `O_CLOEXEC`), and lightweight `posix_spawn`-style `ProcTable`.
- **`loader/`**: Pure MoonBit ELF32 (`PT_LOAD` mapping, `.bss` zero-fill, 16-byte aligned Linux initial stack with `argc`/`argv`/`envp`/`auxv`) and WebAssembly binary (`.wasm` section/memory/export/start) loader.
- **`kernel/`**: Pure state-machine syscall dispatcher (`StepResult::Done | Blocked | Exited`) covering ~42 Linux syscalls (including full `dirfd` `*at` resolution, `fchdir`, `epoll_create1`/`epoll_ctl`/`epoll_pwait`, blocking `ppoll`, `execve`), 64-byte `vDSO` sync, and `io_uring`-style `dispatch_batch`.

## Benchmark Targets & Measured Results

Measured with `moon bench --release` (`moon 0.1.20261207`, `moonc v1.0.0-rc2`, Node v18.20.4):

| Benchmark | Target | Native (`--release`) | JS (`--release`) |
| :--- | :--- | :--- | :--- |
| `getpid` single syscall | `< 50 ns` / `< 200 ns` | **17.00 ns** | **18.51 ns** |
| `dispatch_batch` (64× `getpid`) | `< 1.5 µs` | **792.52 ns** (12.4 ns/op) | **669.57 ns** (10.5 ns/op) |
| MemFS `openat` + `pwrite64(4K)` + `pread64(4K)` + `close` | `< 2 µs` | **484.07 ns** | **757.14 ns** |
| `RingPipe` 64 KiB write + read | `< 10 µs` | **3.17 µs** (~20.7 GB/s) | **3.42 µs** (~19.2 GB/s) |
| `posix_spawn` + `exit_group` + `wait4` | `< 5 µs` | **314.78 ns** | **324.27 ns** |
| `mmap2` + `munmap` 64 KiB free-list cycle (with zero-fill) | `< 5 µs` | **1.34 µs** (~48.9 GB/s) | **1.41 µs** (~46.5 GB/s) |
| `epoll_pwait` (8 watched pipe FDs) | `< 1 µs` | **157.82 ns** | **680.94 ns** |
| ELF32 `load_elf32` + initial stack (4 KiB `PT_LOAD` + 4 KiB `.bss`) | `< 10 µs` | **384.53 ns** | **3.41 µs** |

> Specializing `abi.blit_bytes`, `abi.blit_from_bytes`, and `abi.zero_bytes` accelerated 64 KiB `RingPipe` on JS by **556×**, 64 KiB `mmap`/`munmap` zero-fill on native by **16.2×** (21.75 µs → 1.34 µs), and 4 KiB ELF32 loading by **15.9×** on native (6.13 µs → 384.53 ns) and **38.7×** on JS (131.88 µs → 3.41 µs).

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
```
