# Snapshots & Copy-on-Write Restore (`machine/snapshot.mbt`)

## Mechanism (Phase 8A & 8B Owned Immutable Snapshots)

`Machine::try_snapshot()` and `MachineTemplate::try_freeze()` capture the full execution state of a `Machine` into immutable, self-contained snapshot structures with **zero shared mutable references** across machines or snapshots:

- **Memory**: `GuestMem::snapshot()` shares existing 4 KiB frames read-only without copying page payloads (`0` private pages until first guest write).
- **Filesystem**: `MemFs::freeze_to_rootfs()` merges dirty overlay writes into an `ImmutableRootFs`, or reuses the base `ImmutableRootFs` in O(1) when the overlay is clean.
- **Process, VMA & Signals**: `ProcTableSnapshot`, `ProcessSnapshot`, `VmaSnapshot`, `SignalSnapshot` (keeping `actions: None` when unused for zero eager allocation), `FsContextSnapshot` (`cwd`, `cwd_ino`, `root_ino`, `umask`), `brk_base`/`brk_cur`, `tls`, `clear_child_tid`, and `robust_list_head`.
- **FD / OFD / PTY / Pipe Fidelity**: `FdTableSnapshot`, `OpenFileSnapshot`, `PtySnapshot`, `RingPipeSnapshot`. Preserves open FD numbers, file/dir offsets, open flags, per-FD `O_CLOEXEC`, non-PTY stdio (`StdioIn`/`StdioOut`/`StdioErr`), intra-machine `dup`/`dup2` OFD aliasing via local `ofd_id` (zero cross-machine sharing), PTY `m2s`/`s2m`/`canon_buf`/termios/winsize/`pgid`/refcounts, and pipe unread buffers + generation counters.
- **CPU, Clocks & RNG**: Copies RV32 registers, `pc`, `lr_addr`, `instret`, `realtime_ns`, `monotonic_ns`, `fs.clock_sec`, and `rng_state`.

## Explicit Capability Boundaries (`try_snapshot()` / `snapshot_capabilities()`)

Instead of silently dropping unsupported kernel state, `try_snapshot()` and `try_freeze()` fail closed with `SnapshotError` when any of the following are present:

| Condition | Returned `SnapshotError` | Rationale |
| :--- | :--- | :--- |
| `> 1` live process in `ProcTable` | `MultipleProcesses` | Single-process machine snapshot scope |
| Open loopback `AF_UNIX`/`AF_INET` sockets | `OpenSockets` | Socket peer graph not serialized |
| Open `epoll` instances | `OpenEpoll` | Epoll interest table not serialized |
| Cross-process shared `FdTable` | `SharedFdTable` | Thread-group shared tables rejected |
| Cross-process shared `FsContext` | `SharedFsContext` | Thread-group shared FS context rejected |
| Active `futex` waiters | `ActiveFutexWaiters` | Blocked futex wait queues rejected |
| Unrecognized FD kind | `UnsupportedFdKind` | Fail-closed forward safety |

## Measured Native Release Latency (`acc08cf`, `--release --target native`)

Measured with `bench_cli snapshot 1000 --check --json` (after writing `/tmp/s0` inside `msh`, mutating `/tmp/dirty`, restoring, and verifying both full `state_digest()` equality and absence of `/tmp/dirty` on every iteration):

- **Snapshot**: **p50 = 460 ns**, **p95 = 584 ns**
- **Restore**: **p50 = 1,628 ns (1.63 µs)**, **p95 = 1,868 ns (1.87 µs)**
- **Verification**: **1,000 / 1,000 exact matches**
