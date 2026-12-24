# Snapshots & Copy-on-Write Restore (`machine/snapshot.mbt`)

## Mechanism

`Machine::snapshot()` freezes the full execution state of a `Machine` into an immutable `MachineSnapshot` backed by `MachineTemplate`:

- **Memory**: `GuestMem::snapshot()` (O(committed pages), shares existing 4 KiB frames read-only without copying page payloads).
- **Filesystem**: `MemFs::freeze_to_rootfs()` merges any dirty overlay writes into an `ImmutableRootFs`, or reuses the base `ImmutableRootFs` in O(1) when the overlay is clean.
- **CPU & VMA**: Copies the 32 RV32 registers, `pc`, `lr_addr`, `instret`, and active VMA mappings (`VmaAllocator::copy_from`).
- **Kernel & Time**: Captures `VirtualClock`, `DeterministicRng` state, PTY dimensions, and process prototype.

`Machine::restore(snap)` resets guest memory, VFS overlay, CPU registers, and kernel state back to the exact captured point, verified by 64-bit `state_digest()` equality.

## Measured Native Release Latency

Measured with `bench_cli snapshot 1000` (after writing `/tmp/s0` inside `msh`, mutating `/tmp/dirty`, restoring, and verifying `state_digest()` on every iteration):

- **Snapshot**: **p50 = 190 ns**, **p95 = 297 ns**
- **Restore**: **p50 = 1,842 ns (1.84 µs)**, **p95 = 2,454 ns (2.45 µs)**
- **Digest Verification**: **1,000 / 1,000 exact matches**
