///|
/// Point-in-time CoW `MachineSnapshot` supporting O(committed_pages) capture
/// and deterministic full-state rollback (`restore`) of guest RAM, filesystem,
/// CPU registers, process metadata, and virtual clock / RNG.

///|
pub struct MachineSnapshot {
  template : MachineTemplate
}

///|
/// Capture a point-in-time Copy-on-Write snapshot of `self`.
pub fn Machine::snapshot(self : Machine) -> MachineSnapshot {
  { template: MachineTemplate::freeze(self), }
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
/// filesystem overlay, CPU registers, process metadata, PTY state, clock/RNG).
pub fn Machine::restore(self : Machine, snap : MachineSnapshot) -> Unit {
  let t = snap.template
  self.guest.restore(t.mem_snap)
  let fs = @vfs.MemFs::from_rootfs(t.rootfs)
  fs.set_clock_sec(t.realtime_ns / 1_000_000_000L)
  let (kernel, init_pid, pty_id) = build_cloned_kernel(
    fs,
    t.realtime_ns,
    t.monotonic_ns,
    t.rng_state,
    t.tty_rows,
    t.tty_cols,
    t.proc_proto,
    t.pty_proto,
  )
  self.kernel = kernel
  self.init_pid = init_pid
  self.pty_id = pty_id
  self.engine.restore_regs(t.regs, t.pc, t.lr_addr, t.instret)
  self.state = t.state
}
