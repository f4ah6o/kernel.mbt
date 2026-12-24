///|
/// Self-contained lightweight Linux-ABI Machine object.
/// Combines a sparse Copy-on-Write `GuestMem`, a `Kernel` with shared
/// `ImmutableRootFs` + per-machine CoW `MemFs` overlay, an `Rv32Engine`,
/// and lifecycle / I/O / fork / snapshot operations.

///|
pub const DEFAULT_MEM_SIZE : Int32 = 4 * 1024 * 1024

///|
#derive(Debug, Eq)
pub(all) enum MachineState {
  Created
  Running
  Blocked(@proc.WaitReason)
  Sleeping(Int64)
  Exited(Int32)
  Faulted(Int32, Int32)
  Destroyed
}

///|
#derive(Debug, Eq)
pub(all) struct MachineStats {
  logical_bytes : Int32
  committed_pages : Int32
  shared_pages : Int32
  private_pages : Int32
  dirty_pages : Int32
  cow_faults : Int64
  overlay_clean : Bool
  instret : Int64
}

///|
pub struct Machine {
  mut kernel : @kernel.Kernel
  mut guest : @mem.GuestMem
  mut engine : Rv32Engine
  mut init_pid : Int32
  mut pty_id : Int32
  mut state : MachineState
}

///|
pub fn Machine::new(
  mem_size~ : Int32 = DEFAULT_MEM_SIZE,
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
  rng_seed~ : Int64 = 0x2545_F491_4F6C_DD1DL,
) -> Machine {
  {
    kernel: @kernel.Kernel::new(realtime_ns~, rng_seed~),
    guest: @mem.GuestMem::new_sparse(mem_size),
    engine: Rv32Engine::new(),
    init_pid: -1,
    pty_id: -1,
    state: Created,
  }
}

///|
/// Construct a machine backed by a shared read-only `ImmutableRootFs`.
pub fn Machine::from_rootfs(
  rootfs : @vfs.ImmutableRootFs,
  mem_size~ : Int32 = DEFAULT_MEM_SIZE,
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
  rng_seed~ : Int64 = 0x2545_F491_4F6C_DD1DL,
) -> Machine {
  {
    kernel: @kernel.Kernel::with_rootfs(rootfs, realtime_ns~, rng_seed~),
    guest: @mem.GuestMem::new_sparse(mem_size),
    engine: Rv32Engine::new(),
    init_pid: -1,
    pty_id: -1,
    state: Created,
  }
}

///|
pub fn Machine::state(self : Machine) -> MachineState {
  self.state
}

///|
pub fn Machine::init_pid(self : Machine) -> Int32 {
  self.init_pid
}

///|
pub fn Machine::pty_id(self : Machine) -> Int32 {
  self.pty_id
}

///|
pub fn Machine::kernel(self : Machine) -> @kernel.Kernel {
  self.kernel
}

///|
pub fn Machine::guest(self : Machine) -> @mem.GuestMem {
  self.guest
}

///|
pub fn Machine::engine(self : Machine) -> Rv32Engine {
  self.engine
}

///|
pub fn Machine::stats(self : Machine) -> MachineStats {
  let ms = self.guest.stats()
  {
    logical_bytes: ms.logical_bytes,
    committed_pages: ms.committed_pages,
    shared_pages: ms.shared_pages,
    private_pages: ms.private_pages,
    dirty_pages: ms.dirty_pages,
    cow_faults: ms.cow_faults,
    overlay_clean: self.kernel.fs.is_overlay_clean(),
    instret: self.engine.instret(),
  }
}

///|
/// Spawn an ELF32 binary from `self.kernel.fs` (optionally attached to a PTY)
/// and run up to `boot_budget` instructions (e.g. until shell prompt blocks).
pub fn Machine::boot_elf(
  self : Machine,
  path : String,
  argv : Array[String],
  envp : Array[String],
  attach_pty~ : Bool = true,
  rows~ : Int32 = 24,
  cols~ : Int32 = 80,
  boot_budget~ : Int32 = 50000,
) -> Result[Int32, Int32] {
  let pid = self.kernel.spawn()
  match self.kernel.exec_image(pid, self.guest, path, argv, envp) {
    Ok(_) => ()
    Err(e) => {
      self.kernel.procs.exit_proc(pid, 127)
      return Err(e)
    }
  }
  if attach_pty {
    let pty_id = self.kernel.create_pty(rows~, cols~)
    match self.kernel.attach_pty_stdio(pid, pty_id) {
      Ok(_) => self.pty_id = pty_id
      Err(e) => return Err(e)
    }
  }
  match self.kernel.procs.get(pid) {
    Some(p) => {
      self.engine = Rv32Engine::from_process(p)
      self.init_pid = pid
      self.state = Running
    }
    None => return Err(@abi.ESRCH)
  }
  if boot_budget > 0 {
    let _ = self.step_budget(boot_budget)
  }
  Ok(pid)
}

///|
/// Step the machine by up to `budget` guest instructions and update `self.state`.
pub fn Machine::step_budget(self : Machine, budget : Int32) -> @exec.RunOutcome {
  if self.init_pid < 0 {
    return @exec.RunOutcome::Fault(@exec.FAULT_FETCH, 0)
  }
  match self.state {
    Exited(code) => return @exec.RunOutcome::Exited(code)
    Faulted(kind, addr) => return @exec.RunOutcome::Fault(kind, addr)
    Destroyed => return @exec.RunOutcome::Exited(-1)
    _ => ()
  }
  let outcome = self.engine.step_budget(
    self.kernel,
    self.init_pid,
    self.guest,
    budget,
  )
  match outcome {
    Yielded => self.state = Running
    Blocked(reason) => self.state = Blocked(reason)
    Exited(code) => self.state = Exited(code)
    Fault(kind, addr) => self.state = Faulted(kind, addr)
  }
  outcome
}

///|
/// Deliver raw bytes to the machine's PTY master (or stdin if no PTY is attached).
/// Marks a blocked machine as `Running` so it can be stepped immediately.
pub fn Machine::feed_input(self : Machine, data : Bytes) -> Int32 {
  if data.length() == 0 {
    return 0
  }
  let n = if self.pty_id >= 0 {
    self.kernel.pty_master_input(self.pty_id, data)
  } else {
    match self.kernel.procs.get(self.init_pid) {
      Some(p) => {
        p.set_stdin(data)
        data.length()
      }
      None => 0
    }
  }
  if n > 0 {
    match self.state {
      Blocked(_) | Sleeping(_) => self.state = Running
      _ => ()
    }
  }
  n
}

///|
/// Drain available output bytes from the machine's PTY master (or stdout).
pub fn Machine::drain_output(self : Machine) -> Bytes {
  if self.pty_id >= 0 {
    self.kernel.pty_master_drain(self.pty_id)
  } else {
    match self.kernel.procs.get(self.init_pid) {
      Some(p) => p.take_stdout()
      None => b""
    }
  }
}

///|
/// Feed ASCII/UTF-8 command string, step up to `budget` instructions, and return drained output.
pub fn Machine::interact(
  self : Machine,
  input : String,
  budget~ : Int32 = 200000,
) -> String {
  if input.length() > 0 {
    let _ = self.feed_input(str_to_bytes(input))
  }
  let _ = self.step_budget(budget)
  bytes_to_str(self.drain_output())
}

///|
/// Write a file directly into the machine's CoW `MemFs` overlay.
pub fn Machine::write_file(
  self : Machine,
  path : String,
  data : Bytes,
) -> Result[Unit, Int32] {
  let norm = @vfs.normalize_path("/", path)
  match self.kernel.fs.write_file_bytes(norm, data) {
    Ok(_) => Ok(())
    Err(e) => Err(e)
  }
}

///|
/// Read a file from the machine's `MemFs` (zero-copy for unmodified base files).
pub fn Machine::read_file(
  self : Machine,
  path : String,
) -> Result[Bytes, Int32] {
  let norm = @vfs.normalize_path("/", path)
  match self.kernel.fs.resolve(norm) {
    Ok(ino) => self.kernel.fs.read_bytes_ref(ino)
    Err(e) => Err(e)
  }
}

///|
/// Release guest memory pages and mark the machine destroyed so host GC can reclaim memory.
pub fn Machine::destroy(self : Machine) -> Unit {
  self.state = Destroyed
  self.guest = @mem.GuestMem::new_sparse(0)
  self.init_pid = -1
  self.pty_id = -1
}

///|
/// Helper: clone the single-process state + PTY configuration into a fresh kernel
/// backed by `fs` (clean CoW overlay). Keeps per-machine allocation minimal.
fn build_cloned_kernel(
  fs : @vfs.MemFs,
  realtime_ns : Int64,
  monotonic_ns : Int64,
  rng_state : Int64,
  tty_rows : Int32,
  tty_cols : Int32,
  src_proc : @proc.Process?,
  src_pty : @proc.Pty?,
) -> (@kernel.Kernel, Int32, Int32) {
  let kernel = @kernel.Kernel::from_memfs(
    fs,
    realtime_ns~,
    monotonic_ns~,
    rng_seed=rng_state,
    tty_rows~,
    tty_cols~,
  )
  let mut pid : Int32 = -1
  let mut pty_id : Int32 = -1
  match src_proc {
    Some(sp) => {
      pid = kernel.spawn(
        ppid=sp.ppid,
        cwd=sp.fs_ctx.cwd,
        brk_base=sp.brk_base,
        mmap_base=sp.vma.mmap_base,
      )
      match kernel.procs.get(pid) {
        Some(dp) => {
          dp.brk_cur = sp.brk_cur
          dp.entry_pc = sp.entry_pc
          dp.stack_sp = sp.stack_sp
          dp.tls = sp.tls
          dp.state = sp.state
          dp.clear_child_tid = sp.clear_child_tid
          dp.robust_list_head = sp.robust_list_head
          dp.fs_ctx.umask = sp.fs_ctx.umask
          dp.signals.blocked = sp.signals.blocked
          dp.signals.pending = sp.signals.pending
          dp.signals.actions = match sp.signals.actions {
            None => None
            Some(a) => Some(FixedArray::makei(a.length(), fn(i) { a[i] }))
          }
          dp.vma.copy_from(sp.vma)
        }
        None => ()
      }
      match src_pty {
        Some(sp_pty) => {
          pty_id = kernel.create_pty(rows=sp_pty.rows, cols=sp_pty.cols)
          match kernel.procs.get_pty(pty_id) {
            Some(dp_pty) => {
              dp_pty.iflag = sp_pty.iflag
              dp_pty.oflag = sp_pty.oflag
              dp_pty.cflag = sp_pty.cflag
              dp_pty.lflag = sp_pty.lflag
              dp_pty.pgid = sp_pty.pgid
              dp_pty.locked = sp_pty.locked
              for i = 0; i < sp_pty.cc.length(); i = i + 1 {
                dp_pty.cc[i] = sp_pty.cc[i]
              }
            }
            None => ()
          }
          let _ = kernel.attach_pty_stdio(pid, pty_id)
        }
        None => ()
      }
    }
    None => ()
  }
  (kernel, pid, pty_id)
}

///|
/// Fork this machine using Copy-on-Write guest memory (`GuestMem::fork_cow`)
/// and a Copy-on-Write filesystem overlay (`MemFs::fork_cow`).
/// Never uses host OS `fork()`.
pub fn Machine::fork(
  self : Machine,
  rng_seed_override~ : Int64? = None,
) -> Machine {
  let child_guest = self.guest.fork_cow()
  let child_fs = self.kernel.fs.fork_cow()
  let seed = match rng_seed_override {
    Some(s) => if s == 0L { 1L } else { s }
    None => self.kernel.rng_state()
  }
  let src_proc = if self.init_pid >= 0 {
    self.kernel.procs.get(self.init_pid)
  } else {
    None
  }
  let src_pty = if self.pty_id >= 0 {
    self.kernel.procs.get_pty(self.pty_id)
  } else {
    None
  }
  let (child_kernel, child_pid, child_pty) = build_cloned_kernel(
    child_fs,
    self.kernel.realtime_ns(),
    self.kernel.monotonic_ns(),
    seed,
    self.kernel.tty_rows,
    self.kernel.tty_cols,
    src_proc,
    src_pty,
  )
  {
    kernel: child_kernel,
    guest: child_guest,
    engine: self.engine.clone_engine(),
    init_pid: child_pid,
    pty_id: child_pty,
    state: self.state,
  }
}

///|
pub fn str_to_bytes(s : String) -> Bytes {
  let out : Array[Byte] = Array(capacity=s.length())
  for i = 0; i < s.length(); i = i + 1 {
    let cp = s[i].to_int()
    if cp < 0x80 {
      out.push(cp.to_byte())
    } else if cp < 0x800 {
      out.push((0xC0 | (cp >> 6)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      out.push((0xE0 | (cp >> 12)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
pub fn bytes_to_str(b : Bytes) -> String {
  let sb = StringBuilder()
  for i = 0; i < b.length(); i = i + 1 {
    sb.write_char(b[i].to_int().unsafe_to_char())
  }
  sb.to_string()
}
