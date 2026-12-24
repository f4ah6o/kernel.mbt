# Baseline Performance & Memory Density Report (Phase 0)

## Measurement Environment

- **Commit**: `755d7fc7d56ce6e32f12d913adf40838b12c4d7d` (`main` prior to massive-machines architecture)
- **Host OS / Arch**: `Linux 6.12.105+ x86_64`
- **CPU / RAM**: 2 vCPU, 7.8 GiB RAM (6.5 GiB available, 0 B swap)
- **Toolchain**: `moon 0.1.20261207 (454d7df 2026-12-07)`, `--target native --release`
- **RSS Measurement**: Linux `/proc/self/status` (`VmRSS`, `VmHWM`) via native C stub in benchmark harness (production kernel remains 100% Pure MoonBit)

## Measured Baseline (Pre-CoW Flat Memory)

### Level 0: Empty `Kernel::new()`

| Count (N) | Creation Time | Time / Machine | RSS Before | RSS After | RSS Delta | RSS / Machine | VmHWM |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 24 µs | 24.0 µs | 544 KiB | 648 KiB | 104 KiB | 104.0 KiB | 648 KiB |
| 10 | 24 µs | 2.4 µs | 548 KiB | 664 KiB | 116 KiB | 11.6 KiB | 664 KiB |
| 100 | 93 µs | 0.93 µs | 480 KiB | 732 KiB | 252 KiB | 2.52 KiB | 732 KiB |
| 1,000 | 1,048 µs | 1.05 µs | 480 KiB | 2,036 KiB | 1,556 KiB | **1.56 KiB** | 2,036 KiB |

### Level 3: Booted `msh` (`BrowserRuntime::new()` + `boot_msh()`, blocked on `PtyRead`)

| Count (N) | Creation Time | Time / Machine | RSS Before | RSS After | RSS Delta | RSS / Machine | VmHWM |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 4,232 µs | 4.23 ms | 480 KiB | 6,984 KiB | 6,504 KiB | 6,504 KiB | 6,984 KiB |
| 10 | 29,511 µs | 2.95 ms | 484 KiB | 45,184 KiB | 44,700 KiB | 4,470 KiB (4.37 MiB) | 45,184 KiB |
| 100 | 265,755 µs | 2.66 ms | 420 KiB | 428,080 KiB | 427,660 KiB | 4,277 KiB (4.18 MiB) | 428,080 KiB |
| 376 (capped at 1.6 GiB) | 3,034,318 µs | 8.07 ms | 548 KiB | 1,600,264 KiB | 1,599,716 KiB | **4,255 KiB (4.16 MiB)** | 1,602,268 KiB |

At the baseline footprint of **~4.16 MiB / Level-3 machine**, a 6.5 GiB host OOMs around ~1,500 machines—making 10,000 environments impossible without architectural changes.

## Memory Breakdown & Allocation Hotspots

| Component | Baseline Cost / Machine | Root Cause | Planned Fix |
| --- | ---: | --- | --- |
| `GuestMem` | **4,096 KiB** (96.3%) | `load_image` sets `stack_top = 0x3f0000`, forcing `grow_to` to allocate a flat 4 MiB `FixedArray[Byte]` eagerly | Phase 1: Sparse 4 KiB pages + shared zero page + CoW (`~8 KiB` shared + `4–8 KiB` private for `msh`) |
| `Pty` | **128 KiB** (3.0%) | `Pty::new()` eagerly allocates two 64 KiB `RingPipe` buffers | Phase 2: Lazy `RingPipe` growth (`0 -> 256 -> ... -> 64 KiB`) |
| `MemFs` | **~6 KiB** (0.14%) | Each instance copies `/bin/msh` (3,636 B) and directory tree | Phase 2: Shared `ImmutableRootFs` + sparse `OverlayFs` |
| `SignalState` | **~1.5 KiB** (0.04%) | Eager 64-entry `FixedArray[SigAction]` | Phase 2: Lazy `FixedArray[SigAction]?` allocated on first `rt_sigaction` |
| `Kernel` + `ProcTable` + `Rv32Cpu` | **~2 KiB** (0.05%) | Base structs, `FdTable`, `regs[32]` | Phase 2–3: Compact lazy maps & `MachineTemplate` sharing |

## Target Budget (Phase 1–4)

- **10,000 Level 3/4 `msh` machines**: `< 1 GiB` total RSS (`< 64 KiB` / machine, stretch `< 16 KiB` / machine), `< 5 s` creation time, `< 1%` idle CPU, p95 wakeup+resume latency `< 50 ms`.
