///|
/// Frozen pre-booted `MachineTemplate` for O(committed_pages) CoW spawning.
/// Boot `/bin/msh` (or any ELF32 workload) once to a blocked prompt (Level 3),
/// call `MachineTemplate::freeze(machine)`, and spawn thousands of independent
/// environments with `template.fork()` sharing read-only memory pages and the
/// immutable rootfs with zero ELF re-parsing and zero boot instructions.

///|
pub struct MachineTemplate {
  mem_snap : @mem.MemSnapshot
  rootfs : @vfs.ImmutableRootFs
  regs : FixedArray[Int32]
  pc : Int32
  lr_addr : Int32
  instret : Int64
  realtime_ns : Int64
  monotonic_ns : Int64
  rng_state : Int64
  tty_rows : Int32
  tty_cols : Int32
  proc_proto : @proc.Process?
  pty_proto : @proc.Pty?
  state : MachineState
}

///|
/// Freeze a booted `Machine` into an immutable `MachineTemplate`.
/// All committed guest memory pages become shared CoW snapshots, and the
/// filesystem is frozen into a shared `ImmutableRootFs`.
pub fn MachineTemplate::freeze(machine : Machine) -> MachineTemplate {
  let mem_snap = machine.guest.snapshot()
  let rootfs = machine.kernel.fs.freeze_to_rootfs()
  let regs = machine.engine.snapshot_regs()
  let proc_proto = if machine.init_pid >= 0 {
    machine.kernel.procs.get(machine.init_pid)
  } else {
    None
  }
  let pty_proto = if machine.pty_id >= 0 {
    machine.kernel.procs.get_pty(machine.pty_id)
  } else {
    None
  }
  {
    mem_snap,
    rootfs,
    regs,
    pc: machine.engine.cpu.pc,
    lr_addr: machine.engine.cpu.lr_addr,
    instret: machine.engine.cpu.instret,
    realtime_ns: machine.kernel.realtime_ns(),
    monotonic_ns: machine.kernel.monotonic_ns(),
    rng_state: machine.kernel.rng_state(),
    tty_rows: machine.kernel.tty_rows,
    tty_cols: machine.kernel.tty_cols,
    proc_proto,
    pty_proto,
    state: machine.state,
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
/// guest memory and a clean zero-copy `MemFs` overlay.
pub fn MachineTemplate::fork(
  self : MachineTemplate,
  rng_seed_override~ : Int64? = None,
) -> Machine {
  let guest = @mem.GuestMem::from_snapshot(self.mem_snap)
  let fs = @vfs.MemFs::from_rootfs(self.rootfs)
  fs.set_clock_sec(self.realtime_ns / 1_000_000_000L)
  let seed = match rng_seed_override {
    Some(s) => if s == 0L { 1L } else { s }
    None => self.rng_state
  }
  let (kernel, init_pid, pty_id) = build_cloned_kernel(
    fs,
    self.realtime_ns,
    self.monotonic_ns,
    seed,
    self.tty_rows,
    self.tty_cols,
    self.proc_proto,
    self.pty_proto,
  )
  let regs = FixedArray::makei(32, fn(i) { self.regs[i] })
  let engine : Rv32Engine = {
    cpu: { regs, pc: self.pc, lr_addr: self.lr_addr, instret: self.instret, },
  }
  { kernel, guest, engine, init_pid, pty_id, state: self.state, }
}
