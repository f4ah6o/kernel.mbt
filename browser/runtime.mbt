///|
/// Browser ES Module & SharedArrayBuffer Runtime Facade.
/// Orchestrates `Kernel`, `GuestMem`, `Rv32Cpu` instances, and the 64-byte
/// Worker Bridge control slot for Web Worker / browser OS embedding.

///|
pub struct BrowserRuntime {
  kernel : @core.Kernel
  guest : @mem.GuestMem
  cpus : Map[Int32, @exec.Rv32Cpu]
  slot_addr : Int32
}

///|
pub fn BrowserRuntime::new(
  mem_size~ : Int32 = 2 * 1024 * 1024,
  slot_addr~ : Int32 = 0x1000,
) -> BrowserRuntime {
  {
    kernel: @core.Kernel::new(),
    guest: @mem.GuestMem::new(mem_size),
    cpus: Map([]),
    slot_addr,
  }
}

///|
/// Whether the current host runtime exposes `SharedArrayBuffer` and `Atomics`.
pub fn BrowserRuntime::sab_supported(self : BrowserRuntime) -> Bool {
  ignore(self)
  sab_is_supported()
}

///|
/// Write a file (e.g., ELF32 executable or fixture) into the in-memory `MemFs`.
pub fn BrowserRuntime::write_file(
  self : BrowserRuntime,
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
/// Spawn a process, load an ELF32 binary from `MemFs`, and attach an `Rv32Cpu`.
pub fn BrowserRuntime::spawn_elf(
  self : BrowserRuntime,
  path : String,
  argv : Array[String],
  envp : Array[String],
  stdin~ : Bytes = b"",
) -> Result[Int32, Int32] {
  let pid = self.kernel.spawn()
  match self.kernel.procs.get(pid) {
    Some(p) => if stdin.length() > 0 { p.set_stdin(stdin) }
    None => return Err(@abi.ESRCH)
  }
  match self.kernel.exec_image(pid, self.guest, path, argv, envp) {
    Ok(_) => ()
    Err(e) => {
      self.kernel.procs.exit_proc(pid, 127)
      return Err(e)
    }
  }
  match self.kernel.procs.get(pid) {
    Some(p) => {
      self.cpus[pid] = @exec.Rv32Cpu::from_process(p)
      Ok(pid)
    }
    None => Err(@abi.ESRCH)
  }
}

///|
/// Step an RV32IMAC process by up to `budget` instructions.
pub fn BrowserRuntime::step_process(
  self : BrowserRuntime,
  pid : Int32,
  budget~ : Int32 = 100000,
) -> @exec.RunOutcome {
  match self.cpus.get(pid) {
    Some(cpu) => cpu.step_budget(self.kernel, pid, self.guest, budget)
    None => @exec.RunOutcome::Fault(@exec.FAULT_FETCH, 0)
  }
}

///|
/// Poll the 64-byte SharedArrayBuffer bridge slot once, waking any waiting Worker
/// via `Atomics.notify` on JS targets. Returns `1` if a request was handled, else `0`.
pub fn BrowserRuntime::poll_bridge(self : BrowserRuntime) -> Int32 {
  if !self.kernel.poll_bridge_slot(self.guest, self.slot_addr) {
    return 0
  }
  let _ = sab_notify_slot(self.guest, self.slot_addr, 1)
  1
}

///|
/// Submit a syscall through the 64-byte SharedArrayBuffer slot, poll the kernel,
/// and return `(state, ret_or_reason, detail)`.
pub fn BrowserRuntime::submit_bridge_syscall(
  self : BrowserRuntime,
  pid : Int32,
  req : @core.SyscallReq,
) -> (Int32, Int32, Int32) {
  let _ = @core.encode_bridge_submit(self.guest, self.slot_addr, pid, req)
  let _ = self.poll_bridge()
  @core.decode_bridge_response(self.guest, self.slot_addr)
}

///|
pub fn BrowserRuntime::take_stdout(self : BrowserRuntime, pid : Int32) -> Bytes {
  match self.kernel.procs.get(pid) {
    Some(p) => p.take_stdout()
    None => b""
  }
}

///|
pub fn BrowserRuntime::take_stderr(self : BrowserRuntime, pid : Int32) -> Bytes {
  match self.kernel.procs.get(pid) {
    Some(p) => p.take_stderr()
    None => b""
  }
}
