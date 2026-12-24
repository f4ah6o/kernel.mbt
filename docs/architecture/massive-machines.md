# Massive Linux-Compatible Environments Architecture

## Vision

**Spawn Linux environments like goroutines.**

`kernel.mbt` aims to make a Linux ABI-compatible execution environment a lightweight, first-class MoonBit object that can be created, forked via Copy-on-Write, paused, resumed, snapshotted, restored, and destroyed in a single host process—targeting Native first for maximum density and throughput while preserving full Browser JS and Wasm-GC portability with a Pure MoonBit core.

## Machine Maturity Levels

To keep measurements honest and unambiguous, we classify environments into six concrete levels:

| Level | Description |
| --- | --- |
| **Level 0** | Empty `Kernel::new()` / `Machine` skeleton with no guest binary loaded |
| **Level 1** | Loaded ELF image (`GuestMem` + `Rv32Cpu` + `Kernel` + rootfs), not yet executed |
| **Level 2** | Process booted, executed syscalls, and exited |
| **Level 3** | Booted Linux shell (`msh`) blocked waiting for input (`Blocked(PtyRead(_))`) |
| **Level 4** | Level 3 environment resumed independently with unique input, executing commands and writing private state without leaking to siblings |
| **Level 5** | Full-featured BusyBox / musl interactive session |

Our primary density target is **Level 3 / Level 4**: real booted `msh` Linux ABI environments blocked on PTY input that can each be resumed independently.

## Core Design Principles

1. **Zero Global Mutable State in Core**: All kernel packages (`abi/`, `mem/`, `vfs/`, `proc/`, `loader/`, `exec/`, `kernel/`, `machine/`) hold zero global mutable state so arbitrary numbers of independent machines coexist safely in one process.
2. **Sparse Copy-on-Write `GuestMem` (4 KiB Pages)**:
   - Hybrid `Flat(FixedArray[Byte])` (preserving zero-copy JS `SharedArrayBuffer` / legacy paths) and `Paged(PagedMem)` (sparse 4 KiB pages + shared read-only zero page + flat CoW page map).
   - `fork_cow()` marks committed pages shared without copying page bytes; multi-generation forks (`T -> A -> B`) never build deep parent lookup chains.
   - `Rv32Cpu::step_budget_paged` uses a zero-allocation, register-resident Software TLB (0 extra bytes on `Rv32Cpu`) with generation-counter invalidation.
3. **Immutable Shared RootFS + Per-Machine Overlay**:
   - Base binaries (e.g. `/bin/msh`) and read-only system files live in a single immutable `ImmutableRootFs` shared across all machines.
   - Each machine owns a sparse `OverlayFs` storing only dirty files, created directories, and whiteouts (copy-up on first write).
4. **Lazy Resource Allocation**:
   - `RingPipe`, `Pty`, `Socket`, `SignalState`, and `FdTable` defer allocating buffers/tables until first actual use, shrinking idle per-machine kernel overhead from >130 KiB to a few KiB.
5. **Execution Engine Abstraction (`ExecEngine`)**:
   - `Machine` depends on an execution engine abstraction rather than hardcoding `Rv32Cpu`, keeping a clean path for future `unwasm` AOT execution.
6. **Event-Driven Cooperative Scheduler (`MachinePool`)**:
   - O(1) ring-buffer ready queue + O(log N) timer min-heap + event-driven wakeup (zero polling of idle/blocked machines).
   - Generational `MachineId` handles to prevent use-after-free on slot reuse.
7. **Determinism & Virtual Network**:
   - Optional `VirtualClock` + `DeterministicRng` + state digest for reproducible simulation.
   - Sparse O(N) `VirtualNetwork` switch supporting latency, packet loss, partition, and recovery without N×N allocation.

## Phased Rollout

- **Phase 0**: Baseline measurement & architecture specification (this document + `docs/performance/baseline.md`).
- **Phase 1**: Sparse `GuestMem`, Copy-on-Write, Software TLB, and Flat-vs-Sparse differential verification.
- **Phase 2**: `ImmutableRootFs` + `OverlayFs` + lazy `RingPipe`/`Pty`/`Socket`/`SignalState`.
- **Phase 3**: `machine/` package (`ExecEngine`, `Machine`, `MachineTemplate`, `MachineSnapshot`).
- **Phase 4**: Cooperative scheduler (`MachinePool`, O(1) ready queue, O(log N) timer heap, fairness).
- **Phase 5–6**: Deterministic execution (`VirtualClock`, `DeterministicRng`, digest) + `VirtualNetwork`.
- **Phase 7**: Native benchmark CLI (`bench_cli/`), 1K/10K/max-feasible density measurements, and CI regression guards.
