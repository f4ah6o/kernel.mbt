# Machines, Templates & Execution Engine (`machine/`)

## Overview

`Machine` is the first-class execution unit of `kernel.mbt` ("spawn Linux-compatible environments like goroutines"). Each `Machine` bundles:

- **`Kernel`** (`kernel/`): Linux-ABI syscall dispatcher backed by a shared `ImmutableRootFs` + lazy CoW `MemFs` overlay, `ProcTable`, `FdTable`, `FsContext`, `Pty`, `EpollInstance`, `FutexTable`, and loopback sockets.
- **`GuestMem`** (`mem/`): Sparse 4 KiB Copy-on-Write guest address space with zero-page deduplication.
- **`ExecEngine`** (`machine/engine.mbt`): Trait decoupling `Machine` from any specific ISA; `Rv32Engine` implements `ExecEngine` over `exec/Rv32Cpu` (RV32IMAC).
- **`VirtualClock` & `DeterministicRng`**: Deterministic time and entropy per machine.

## Machine Density Levels (Level 0–5)

To keep density claims honest and comparable, `kernel.mbt` classifies environments into six levels:

| Level | Description | Implemented & Measured |
| :--- | :--- | :--- |
| **Level 0** | Empty `Kernel::new()` / `Machine::new()` (no ELF loaded) | Yes (`~1.56 KiB` pre-CoW baseline) |
| **Level 1** | `Machine::from_rootfs(rootfs)` sharing an `ImmutableRootFs` | Yes |
| **Level 2** | ELF32 loaded (`PT_LOAD` + initial Linux stack), not yet stepped | Yes |
| **Level 3** | Real RV32IMAC ELF32 (`/bin/msh`) booted to interactive prompt and blocked on `read(0)` | **Yes — 1,000,000 in 3.18 GiB RSS (3.34 KiB/machine)** |
| **Level 4** | Level 3 pool where arbitrary machines independently resume, execute syscalls (`write`/`cat`), mutate private RAM/FS, and preserve strict CoW isolation | **Yes — 100/100 verified in 1,000,000-machine pool (p50=29 µs, p95=71 µs, p99=97 µs)** |
| **Level 5** | Multi-process shell + active background jobs + persistent virtual network traffic per machine | Partially implemented (`VirtualNetwork` + `clone`/`execve` verified; 1M active-network stress not yet measured) |

## Boot-Once / Fork-Many (`MachineTemplate`)

1. Build an `ImmutableRootFs` with `/bin/msh` (3,636-byte clang-compiled RV32IMAC static ELF32).
2. Boot one prototype `Machine` via `boot_elf("/bin/msh", ...)` until it blocks on `PtyRead(0)`.
   - `Rv32Cpu::step_budget` leaves `pc` pointing at the blocking `ECALL` instruction, so resuming any fork after `feed_input` seamlessly re-executes the `read(0)` syscall.
3. Freeze with `MachineTemplate::freeze(proto)` — captures 3 committed 4 KiB pages, CPU registers, VMA mappings, and `ImmutableRootFs`.
4. Spawn children with `MachineTemplate::fork()` or `MachinePool::spawn_from_template()` in **~732 ns (p50)** with **0 private RAM pages** until first guest write.
