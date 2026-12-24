///|
/// Frozen pre-booted `MachineTemplate` for O(committed_pages) CoW spawning.
/// Boot `/bin/msh` (or any ELF32 workload) once to a blocked prompt (Level 3),
/// call `MachineTemplate::freeze(machine)` (or `try_freeze`), and spawn
/// independent environments with `template.fork()` sharing read-only memory
/// pages and the immutable rootfs with zero mutable reference aliasing.

///|
pub struct MachineTemplate {
  mem_snap : @mem.MemSnapshot
  rootfs : @vfs.ImmutableRootFs
  fs_clock_sec : Int64
  regs : FixedArray[Int32]
  pc : Int32
  lr_addr : Int32
  instret : Int64
  realtime_ns : Int64
  monotonic_ns : Int64
  rng_state : Int64
  tty_rows : Int32
  tty_cols : Int32
  init_pid : Int32
  pty_id : Int32
  proc_snap : @proc.ProcTableSnapshot
  state : MachineState
}

///|
fn map_proc_snap_error(e : @proc.ProcSnapshotError) -> SnapshotError {
  match e {
    MultipleProcesses(n) => SnapshotError::MultipleProcesses(n)
    OpenSockets(n) => SnapshotError::OpenSockets(n)
    OpenEpoll(n) => SnapshotError::OpenEpoll(n)
    SharedFdTable(n) => SnapshotError::SharedFdTable(n)
    SharedFsContext(n) => SnapshotError::SharedFsContext(n)
    ActiveFutexWaiters(n) => SnapshotError::ActiveFutexWaiters(n)
    UnsupportedFdKind(k) => SnapshotError::UnsupportedFdKind(k)
  }
}

///|
/// Fallible freeze of a booted `Machine` into an immutable owned `MachineTemplate`.
/// Rejects unsupported runtime states (multi-process, open sockets/epoll,
/// shared FD/FsContext tables, active futex waiters) instead of silently dropping them.
pub fn MachineTemplate::try_freeze(
  machine : Machine,
) -> Result[MachineTemplate, SnapshotError] {
  let proc_snap = match machine.kernel.procs.try_snapshot() {
    Ok(s) => s
    Err(e) => return Err(map_proc_snap_error(e))
  }
  let mem_snap = machine.guest.snapshot()
  let rootfs = machine.kernel.fs.freeze_to_rootfs()
  let regs = machine.engine.snapshot_regs()
  Ok({
    mem_snap,
    rootfs,
    fs_clock_sec: machine.kernel.fs.clock_sec(),
    regs,
    pc: machine.engine.cpu.pc,
    lr_addr: machine.engine.cpu.lr_addr,
    instret: machine.engine.cpu.instret,
    realtime_ns: machine.kernel.realtime_ns(),
    monotonic_ns: machine.kernel.monotonic_ns(),
    rng_state: machine.kernel.rng_state(),
    tty_rows: machine.kernel.tty_rows,
    tty_cols: machine.kernel.tty_cols,
    init_pid: machine.init_pid,
    pty_id: machine.pty_id,
    proc_snap,
    state: machine.state,
  })
}

///|
/// Freeze a booted `Machine` into an immutable owned `MachineTemplate`.
/// Aborts if the machine contains unsupported snapshot state; use `try_freeze`
/// to handle unsupported states explicitly.
pub fn MachineTemplate::freeze(machine : Machine) -> MachineTemplate {
  match MachineTemplate::try_freeze(machine) {
    Ok(t) => t
    Err(_e) => abort("MachineTemplate::freeze failed: unsupported state")
  }
}

///|
/// Number of 4 KiB guest pages captured in this template.
pub fn MachineTemplate::committed_pages(self : MachineTemplate) -> Int32 {
  self.mem_snap.pages.length()
}

///|
/// Number of nodes in the shared immutable rootfs.
pub fn MachineTemplate::rootfs_nodes(self : MachineTemplate) -> Int32 {
  self.rootfs.node_count()
}

///|
/// Captured `MachineState` (typically `Blocked(PtyRead(0))` for Level 3 shells).
pub fn MachineTemplate::state(self : MachineTemplate) -> MachineState {
  self.state
}

///|
/// Spawn a brand-new independent `Machine` from this template using Copy-on-Write
/// guest memory, a clean zero-copy `MemFs` overlay, and owned process/FD/PTY/pipe state.
pub fn MachineTemplate::fork(
  self : MachineTemplate,
  rng_seed_override~ : Int64? = None,
) -> Machine {
  let guest = @mem.GuestMem::from_snapshot(self.mem_snap)
  let fs = @vfs.MemFs::from_rootfs(self.rootfs)
  fs.set_clock_sec(self.fs_clock_sec)
  let seed = match rng_seed_override {
    Some(s) => if s == 0L { 1L } else { s }
    None => self.rng_state
  }
  let kernel = build_kernel_from_snapshot(
    fs,
    self.realtime_ns,
    self.monotonic_ns,
    seed,
    self.tty_rows,
    self.tty_cols,
    self.proc_snap,
  )
  let regs = FixedArray::makei(32, fn(i) { self.regs[i] })
  let engine : Rv32Engine = {
    cpu: { regs, pc: self.pc, lr_addr: self.lr_addr, instret: self.instret, },
  }
  {
    kernel,
    guest,
    engine,
    init_pid: self.init_pid,
    pty_id: self.pty_id,
    state: self.state,
  }
}
