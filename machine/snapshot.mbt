///|
/// Point-in-time CoW `MachineSnapshot` supporting O(committed_pages) capture
/// and deterministic full-state rollback (`restore`) of guest RAM, filesystem,
/// CPU registers, process metadata, FD tables/OFD aliasing, pipes, PTY queues,
/// signal state, VMA mappings, and virtual clock / RNG.

///|
/// Explicit error returned by `try_snapshot` / `try_freeze` when a machine
/// holds runtime state outside the supported single-process snapshot scope.
#derive(Debug, Eq)
pub(all) enum SnapshotError {
  MultipleProcesses(Int32)
  OpenSockets(Int32)
  OpenEpoll(Int32)
  SharedFdTable(Int32)
  SharedFsContext(Int32)
  ActiveFutexWaiters(Int32)
  UnsupportedFdKind(String)
}

///|
/// Machine-readable capability matrix for snapshot / restore semantics.
#derive(Debug, Eq)
pub(all) struct SnapshotCapabilities {
  single_process : Bool
  process_state : Bool
  fd_table : Bool
  ofd_aliasing : Bool
  pipes : Bool
  pty_queues : Bool
  sockets : Bool
  epoll : Bool
  multi_process : Bool
}

///|
/// Query the exact state categories supported by `Machine::try_snapshot` / `restore`.
pub fn Machine::snapshot_capabilities() -> SnapshotCapabilities {
  {
    single_process: true,
    process_state: true,
    fd_table: true,
    ofd_aliasing: true,
    pipes: true,
    pty_queues: true,
    sockets: false,
    epoll: false,
    multi_process: false,
  }
}

///|
pub struct MachineSnapshot {
  template : MachineTemplate
}

///|
/// Capture a point-in-time Copy-on-Write snapshot of `self`, returning `Err`
/// if unsupported state (e.g., multiple live processes, sockets, epoll) is present.
pub fn Machine::try_snapshot(
  self : Machine,
) -> Result[MachineSnapshot, SnapshotError] {
  match MachineTemplate::try_freeze(self) {
    Ok(template) => Ok({ template, })
    Err(e) => Err(e)
  }
}

///|
/// Capture a point-in-time Copy-on-Write snapshot of `self`.
/// Aborts if unsupported state is present; prefer `try_snapshot` for explicit handling.
pub fn Machine::snapshot(self : Machine) -> MachineSnapshot {
  match self.try_snapshot() {
    Ok(s) => s
    Err(_e) => abort("Machine::snapshot failed: unsupported state")
  }
}

///|
/// Number of 4 KiB guest pages captured in this snapshot.
pub fn MachineSnapshot::committed_pages(self : MachineSnapshot) -> Int32 {
  self.template.committed_pages()
}

///|
/// Materialize a new independent `Machine` from a snapshot.
pub fn Machine::from_snapshot(snap : MachineSnapshot) -> Machine {
  snap.template.fork()
}

///|
/// Roll `self` back to the exact state captured in `snap` (guest memory,
/// filesystem overlay, CPU registers, process metadata, FD table & OFD aliasing,
/// pipes, PTY queues/termios/pgid, signal state, VMA mappings, clock/RNG).
pub fn Machine::restore(self : Machine, snap : MachineSnapshot) -> Unit {
  let t = snap.template
  self.guest.restore(t.mem_snap)
  let fs = @vfs.MemFs::from_rootfs(t.rootfs)
  fs.set_clock_sec(t.fs_clock_sec)
  let kernel = build_kernel_from_snapshot(
    fs,
    t.realtime_ns,
    t.monotonic_ns,
    t.rng_state,
    t.tty_rows,
    t.tty_cols,
    t.proc_snap,
  )
  self.kernel = kernel
  self.init_pid = t.init_pid
  self.pty_id = t.pty_id
  self.engine.restore_regs(t.regs, t.pc, t.lr_addr, t.instret)
  self.state = t.state
}
