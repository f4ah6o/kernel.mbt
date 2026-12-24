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

///|
fn string_to_utf8_bytes(s : String) -> Bytes {
  let out : Array[Byte] = []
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
fn bytes_to_ascii_string(b : Bytes) -> String {
  let sb = StringBuilder()
  for i = 0; i < b.length(); i = i + 1 {
    sb.write_char(b[i].to_int().unsafe_to_char())
  }
  sb.to_string()
}

///|
/// Write a UTF-8 text file into `MemFs`.
pub fn BrowserRuntime::write_file_text(
  self : BrowserRuntime,
  path : String,
  content : String,
) -> Result[Unit, Int32] {
  self.write_file(path, string_to_utf8_bytes(content))
}

///|
/// Read a file from `MemFs` as a string.
pub fn BrowserRuntime::read_file_text(
  self : BrowserRuntime,
  path : String,
) -> Result[String, Int32] {
  let norm = @vfs.normalize_path("/", path)
  let ino = match self.kernel.fs.resolve(norm) {
    Ok(i) => i
    Err(e) => return Err(e)
  }
  let size = self.kernel.fs.file_size(ino)
  if size <= 0 {
    return Ok("")
  }
  let buf = FixedArray::make(size, b'\x00')
  match self.kernel.fs.read_at(ino, 0, buf, 0, size) {
    Ok(n) => {
      let sb = StringBuilder()
      for i = 0; i < n; i = i + 1 {
        sb.write_char(buf[i].to_int().unsafe_to_char())
      }
      Ok(sb.to_string())
    }
    Err(e) => Err(e)
  }
}

///|
/// List directory entries in `MemFs` as `Array[String]` (directories suffixed with `/`).
pub fn BrowserRuntime::list_dir(
  self : BrowserRuntime,
  path : String,
) -> Result[Array[String], Int32] {
  let norm = @vfs.normalize_path("/", path)
  let ino = match self.kernel.fs.resolve(norm) {
    Ok(i) => i
    Err(e) => return Err(e)
  }
  match self.kernel.fs.readdir(ino) {
    Ok(entries) => {
      let out : Array[String] = []
      for item in entries {
        let (_, dtype, name) = item
        if name == "." || name == ".." {
          continue
        }
        if dtype == @abi.DT_DIR {
          out.push(name + "/")
        } else {
          out.push(name)
        }
      }
      Ok(out)
    }
    Err(e) => Err(e)
  }
}

///|
/// Mount `/bin/msh` (prebuilt `rv32imac` ELF32 mini-shell) + `/etc/motd`, allocate a PTY,
/// spawn `/bin/msh` attached to the PTY, and step until the initial prompt is ready.
/// Returns `Ok((pid, pty_id))`.
pub fn BrowserRuntime::boot_msh(
  self : BrowserRuntime,
  rows~ : Int32 = 24,
  cols~ : Int32 = 80,
) -> Result[(Int32, Int32), Int32] {
  let _ = self.kernel.fs.mkdir("/bin", 0o755)
  let _ = self.kernel.fs.mkdir("/etc", 0o755)
  let _ = self.kernel.fs.mkdir("/tmp", 0o755)
  let _ = self.write_file("/bin/msh", msh_elf_bytes())
  let _ = self.write_file_text(
    "/etc/motd", "Welcome to kernel.mbt (Pure MoonBit Linux-ABI Microkernel)\n",
  )
  let pty_id = self.kernel.create_pty(rows~, cols~)
  let pid = match
    self.spawn_elf("/bin/msh", ["/bin/msh"], [
      "PATH=/bin", "TERM=xterm-256color",
    ]) {
    Ok(p) => p
    Err(e) => return Err(e)
  }
  match self.kernel.attach_pty_stdio(pid, pty_id) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  let _ = self.step_process(pid, budget=50000)
  Ok((pid, pty_id))
}

///|
/// Feed terminal input to a PTY-attached process, step its `Rv32Cpu`, and return drained PTY output.
pub fn BrowserRuntime::pty_interact(
  self : BrowserRuntime,
  pid : Int32,
  pty_id : Int32,
  input : String,
  budget~ : Int32 = 200000,
) -> String {
  if input.length() > 0 {
    let _ = self.kernel.pty_master_input(pty_id, string_to_utf8_bytes(input))
  }
  let _ = self.step_process(pid, budget~)
  bytes_to_ascii_string(self.kernel.pty_master_drain(pty_id))
}

///|
/// Drain any pending PTY output as a string.
pub fn BrowserRuntime::pty_drain_text(
  self : BrowserRuntime,
  pty_id : Int32,
) -> String {
  bytes_to_ascii_string(self.kernel.pty_master_drain(pty_id))
}
