///|
/// Pure State-Machine Linux-ABI Microkernel Dispatcher.
/// Separates syscall semantics from host blocking (SAB Atomics vs Async Promise vs Native test).

///|
#derive(Debug, Eq)
pub(all) enum StepResult {
  Done(Int32)
  Blocked(@proc.WaitReason)
  Exited(Int32)
}

///|
/// Batch syscall request entry (io_uring-style submission entry).
#derive(Debug, Eq)
pub(all) struct SyscallReq {
  nr : Int32
  a0 : Int32
  a1 : Int32
  a2 : Int32
  a3 : Int32
  a4 : Int32
  a5 : Int32
}

///|
pub struct Kernel {
  fs : @vfs.MemFs
  procs : @proc.ProcTable
  mut realtime_ns : Int64
  mut monotonic_ns : Int64
  mut rng_state : Int64
  mut tty_rows : Int32
  mut tty_cols : Int32
}

///|
pub fn Kernel::new(
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
  rng_seed~ : Int64 = 0x2545_F491_4F6C_DD1DL,
) -> Kernel {
  let fs = @vfs.MemFs::new()
  fs.set_clock_sec(realtime_ns / 1_000_000_000L)
  {
    fs,
    procs: @proc.ProcTable::new(),
    realtime_ns,
    monotonic_ns: 0L,
    rng_state: if rng_seed == 0L {
      1L
    } else {
      rng_seed
    },
    tty_rows: 24,
    tty_cols: 80,
  }
}

///|
/// Construct a kernel backed by a shared read-only `ImmutableRootFs` with a
/// lazy per-kernel copy-on-write overlay (`MemFs::from_rootfs`).
pub fn Kernel::with_rootfs(
  rootfs : @vfs.ImmutableRootFs,
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
  rng_seed~ : Int64 = 0x2545_F491_4F6C_DD1DL,
) -> Kernel {
  let fs = @vfs.MemFs::from_rootfs(rootfs)
  fs.set_clock_sec(realtime_ns / 1_000_000_000L)
  {
    fs,
    procs: @proc.ProcTable::new(),
    realtime_ns,
    monotonic_ns: 0L,
    rng_state: if rng_seed == 0L {
      1L
    } else {
      rng_seed
    },
    tty_rows: 24,
    tty_cols: 80,
  }
}

///|
/// Construct a kernel from an existing `MemFs` (e.g., from `MemFs::fork_cow()`).
pub fn Kernel::from_memfs(
  fs : @vfs.MemFs,
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
  monotonic_ns~ : Int64 = 0L,
  rng_seed~ : Int64 = 0x2545_F491_4F6C_DD1DL,
  tty_rows~ : Int32 = 24,
  tty_cols~ : Int32 = 80,
) -> Kernel {
  fs.set_clock_sec(realtime_ns / 1_000_000_000L)
  {
    fs,
    procs: @proc.ProcTable::new(),
    realtime_ns,
    monotonic_ns,
    rng_state: if rng_seed == 0L {
      1L
    } else {
      rng_seed
    },
    tty_rows,
    tty_cols,
  }
}

///|
/// Construct a kernel from an existing `MemFs` and a pre-built `ProcTable`
/// (used by owned snapshot restore and CoW template fork so FD tables,
/// pipes, PTY queues, and process metadata are preserved without clobbering).
pub fn Kernel::from_memfs_and_procs(
  fs : @vfs.MemFs,
  procs : @proc.ProcTable,
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
  monotonic_ns~ : Int64 = 0L,
  rng_seed~ : Int64 = 0x2545_F491_4F6C_DD1DL,
  tty_rows~ : Int32 = 24,
  tty_cols~ : Int32 = 80,
) -> Kernel {
  {
    fs,
    procs,
    realtime_ns,
    monotonic_ns,
    rng_state: if rng_seed == 0L {
      1L
    } else {
      rng_seed
    },
    tty_rows,
    tty_cols,
  }
}

///|
pub fn Kernel::realtime_ns(self : Kernel) -> Int64 {
  self.realtime_ns
}

///|
pub fn Kernel::monotonic_ns(self : Kernel) -> Int64 {
  self.monotonic_ns
}

///|
pub fn Kernel::rng_state(self : Kernel) -> Int64 {
  self.rng_state
}

///|
pub fn Kernel::set_clock(
  self : Kernel,
  realtime_ns : Int64,
  monotonic_ns : Int64,
) -> Unit {
  self.realtime_ns = realtime_ns
  self.monotonic_ns = monotonic_ns
  self.fs.set_clock_sec(realtime_ns / 1_000_000_000L)
}

///|
pub fn Kernel::set_rng_state(self : Kernel, state : Int64) -> Unit {
  self.rng_state = if state == 0L { 1L } else { state }
}

///|
pub fn Kernel::set_tty_size(self : Kernel, rows : Int32, cols : Int32) -> Unit {
  self.tty_rows = rows
  self.tty_cols = cols
}

///|
pub fn Kernel::advance_clock(self : Kernel, delta_ns : Int64) -> Unit {
  if delta_ns > 0L {
    self.realtime_ns = self.realtime_ns + delta_ns
    self.monotonic_ns = self.monotonic_ns + delta_ns
    self.fs.set_clock_sec(self.realtime_ns / 1_000_000_000L)
  }
}

///|
pub fn Kernel::spawn(
  self : Kernel,
  ppid~ : Int32 = 0,
  cwd~ : String = "/",
  brk_base~ : Int32 = 0x10000,
  mmap_base~ : Int32 = 0x400000,
) -> Int32 {
  let pid = self.procs.spawn(ppid~, cwd~, brk_base~, mmap_base~)
  let ino = match self.fs.resolve(cwd) {
    Ok(i) => i
    Err(_) => 0
  }
  match self.procs.get(pid) {
    Some(p) => {
      p.fs_ctx.cwd_ino = ino
      self.fs.retain_inode(ino)
    }
    None => ()
  }
  pid
}

///|
/// Drain all pending woken futex waiter PIDs into `out` (for host `Atomics.notify` / scheduler).
pub fn Kernel::drain_woken(self : Kernel, out : Array[Int32]) -> Int32 {
  self.procs.futexes.drain_woken(out)
}

///|
/// Release any inodes whose last `OpenFileDescription` was closed.
fn Kernel::drain_closed_inodes(self : Kernel) -> Unit {
  if self.procs.closed_inodes.is_empty() {
    return
  }
  for ino in self.procs.closed_inodes {
    self.fs.release_inode(ino)
  }
  self.procs.closed_inodes.clear()
}

///|
/// Populate the 64-byte vDSO fast-path page in guest memory so guest shims can
/// read `pid`, `ppid`, `realtime_ns`, and `monotonic_ns` without kernel roundtrips.
pub fn Kernel::sync_vdso(
  self : Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  vdso_addr : Int32,
) -> Bool {
  if !guest.in_bounds(vdso_addr, @abi.VDSO_PAGE_SIZE) {
    return false
  }
  let p = match self.procs.get(pid) {
    Some(proc) => proc
    None => return false
  }
  // [0..4): pid, [4..8): ppid, [8..16): realtime_ns, [16..24): monotonic_ns
  let _ = guest.write_u32(vdso_addr + 0, p.pid)
  let _ = guest.write_u32(vdso_addr + 4, p.ppid)
  let _ = guest.write_u64(vdso_addr + 8, self.realtime_ns)
  let _ = guest.write_u64(vdso_addr + 16, self.monotonic_ns)
  true
}

///|
/// Load an ELF32 or WebAssembly executable from `MemFs` into `guest` for process `pid`.
/// Closes `O_CLOEXEC` descriptors, resets VMA mappings, and updates `entry_pc` / `stack_sp` / `brk`.
pub fn Kernel::exec_image(
  self : Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  path : String,
  argv : Array[String],
  envp : Array[String],
) -> Result[@loader.BinaryFormat, Int32] {
  let proc = match self.procs.get(pid) {
    Some(p) => p
    None => return Err(@abi.ESRCH)
  }
  let abs = @vfs.normalize_path(proc.fs_ctx.cwd, path)
  let ino = match self.fs.resolve(abs) {
    Ok(i) => i
    Err(e) => return Err(e)
  }
  if self.fs.is_dir(ino) {
    return Err(@abi.EACCES)
  }
  let size = self.fs.file_size(ino)
  if size <= 0 {
    return Err(@abi.ENOEXEC)
  }
  let img = match self.fs.read_bytes_ref(ino) {
    Ok(b) => b
    Err(e) => return Err(e)
  }
  let loaded = match @loader.load_image(img, guest, argv, envp) {
    Ok(f) => f
    Err(e) => return Err(e)
  }
  self.procs.close_cloexec(pid)
  self.drain_closed_inodes()
  proc.vma.reset()
  proc.signals.reset_for_exec()
  match loaded {
    Elf32(elf) => {
      proc.brk_base = elf.brk_base
      proc.brk_cur = elf.brk_base
      proc.entry_pc = elf.entry
      proc.stack_sp = elf.stack_sp
    }
    Wasm(_) => {
      proc.entry_pc = 0
      proc.stack_sp = 0
    }
  }
  Ok(loaded)
}

///|
fn Kernel::next_rand64(self : Kernel) -> Int64 {
  let mut x = self.rng_state
  x = x ^ (x >> 12)
  x = x ^ (x << 25)
  x = x ^ (x >> 27)
  self.rng_state = x
  x * 0x2545_F491_4F6C_DD1DL
}

///|
/// Resolve a path relative to `AT_FDCWD` or an open directory FD (`dirfd`)
/// using inode identity so lookups survive directory renames.
fn Kernel::resolve_at_abs(
  self : Kernel,
  proc : @proc.Process,
  dirfd : Int32,
  path : String,
) -> Result[String, Int32] {
  if path.length() == 0 {
    return Err(@abi.ENOENT)
  }
  if path[0] == '/' {
    return Ok(@vfs.normalize_path("/", path))
  }
  let base_ino = if dirfd == @abi.AT_FDCWD {
    proc.fs_ctx.cwd_ino
  } else {
    match proc.get_fd(dirfd) {
      Some(entry) =>
        match entry.desc.kind {
          Directory(ino) => ino
          _ => return Err(@abi.ENOTDIR)
        }
      None => return Err(@abi.EBADF)
    }
  }
  match self.fs.resolve_parent_from_ino(base_ino, path) {
    Ok((parent_ino, name)) =>
      match self.fs.path_for_ino(parent_ino) {
        Ok(parent_path) =>
          if parent_path == "/" {
            Ok("/" + name)
          } else {
            Ok(parent_path + "/" + name)
          }
        Err(e) => Err(e)
      }
    Err(e) =>
      // Allow "." / ".." / "/" to resolve directly if parent_from_ino rejected them
      match self.fs.resolve_from_ino(base_ino, path) {
        Ok(ino) => self.fs.path_for_ino(ino)
        Err(_) => Err(e)
      }
  }
}

///|
/// Read a NUL-terminated array of C-string pointers from `guest` (for `execve` argv/envp).
fn read_cstr_array(
  guest : @mem.GuestMem,
  arr_addr : Int32,
  max_items~ : Int32 = 256,
) -> Result[Array[String], Int32] {
  let out : Array[String] = []
  if arr_addr == 0 {
    return Ok(out)
  }
  for i = 0; i < max_items; i = i + 1 {
    let ptr = match guest.read_u32(arr_addr + i * 4) {
      Some(p) => p
      None => return Err(@abi.EFAULT)
    }
    if ptr == 0 {
      return Ok(out)
    }
    match guest.read_cstr(ptr) {
      Some(s) => out.push(s)
      None => return Err(@abi.EFAULT)
    }
  }
  Ok(out)
}

///|
/// Return `(read_gen, write_gen)` readiness generation counters for an `FdKind`.
fn Kernel::kind_gens(self : Kernel, kind : @proc.FdKind) -> (Int32, Int32) {
  match kind {
    PipeRead(id) | PipeWrite(id) =>
      match self.procs.get_pipe(id) {
        Some(p) => (p.read_gen, p.write_gen)
        None => (0, 0)
      }
    Socket(id) =>
      match self.procs.get_socket(id) {
        Some(s) => {
          let wgen = match s.state {
            Connected(peer_id) =>
              match self.procs.get_socket(peer_id) {
                Some(peer) => peer.rx.write_gen
                None => 0
              }
            _ => 0
          }
          (s.rx.read_gen, wgen)
        }
        None => (0, 0)
      }
    PtyMaster(id) =>
      match self.procs.get_pty(id) {
        Some(pty) => (pty.s2m.read_gen, pty.m2s.write_gen)
        None => (0, 0)
      }
    PtySlave(id) =>
      match self.procs.get_pty(id) {
        Some(pty) => (pty.m2s.read_gen, pty.s2m.write_gen)
        None => (0, 0)
      }
    _ => (0, 0)
  }
}

///|
/// Evaluate readiness bitmask (`POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLNVAL`) for an `FdKind`.
fn Kernel::kind_readiness(
  self : Kernel,
  proc : @proc.Process,
  kind : @proc.FdKind,
  requested : Int32,
) -> Int32 {
  match kind {
    RegularFile(_) | Directory(_) => requested & (@abi.POLLIN | @abi.POLLOUT)
    StdioOut | StdioErr => requested & @abi.POLLOUT
    StdioIn =>
      if proc.stdin_pos < proc.stdin_data.length() {
        requested & @abi.POLLIN
      } else {
        0
      }
    PipeRead(id) =>
      match self.procs.get_pipe(id) {
        Some(p) => {
          let mut rev = 0
          if p.readable_bytes() > 0 {
            rev = rev | (requested & @abi.POLLIN)
          }
          if p.writers <= 0 {
            rev = rev | @abi.POLLHUP
          }
          rev
        }
        None => @abi.POLLNVAL
      }
    PipeWrite(id) =>
      match self.procs.get_pipe(id) {
        Some(p) =>
          if p.readers <= 0 {
            @abi.POLLERR
          } else if p.writable_bytes() > 0 {
            requested & @abi.POLLOUT
          } else {
            0
          }
        None => @abi.POLLNVAL
      }
    Epoll(_) => 0
    Socket(id) => self.socket_readiness(id, requested)
    PtyMaster(id) => self.pty_readiness(true, id, requested)
    PtySlave(id) => self.pty_readiness(false, id, requested)
  }
}

///|
/// Evaluate readiness bitmask (`POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLNVAL`) for `fd`.
fn Kernel::fd_readiness(
  self : Kernel,
  proc : @proc.Process,
  fd : Int32,
  requested : Int32,
) -> Int32 {
  if fd < 0 {
    return 0
  }
  match proc.get_fd(fd) {
    None => @abi.POLLNVAL
    Some(entry) => self.kind_readiness(proc, entry.desc.kind, requested)
  }
}

///|
fn Kernel::sys_read_fd(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  buf_addr : Int32,
  count : Int32,
  explicit_offset : Int32?,
) -> StepResult {
  if count < 0 {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if !guest.in_bounds(buf_addr, count) {
    return Done(@abi.neg_errno(@abi.EFAULT))
  }
  let entry = match proc.get_fd(fd) {
    Some(e) => e
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match entry.desc.kind {
    StdioIn => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      let avail = proc.stdin_data.length() - proc.stdin_pos
      if avail <= 0 || count == 0 {
        return Done(0)
      }
      let n = if count < avail { count } else { avail }
      let _ = guest.write_from(buf_addr, proc.stdin_data, proc.stdin_pos, n)
      proc.stdin_pos = proc.stdin_pos + n
      Done(n)
    }
    StdioOut | StdioErr | Epoll(_) => Done(@abi.neg_errno(@abi.EBADF))
    Directory(_) => Done(@abi.neg_errno(@abi.EISDIR))
    RegularFile(ino) => {
      if (entry.desc.flags & @abi.O_ACCMODE) == @abi.O_WRONLY {
        return Done(@abi.neg_errno(@abi.EBADF))
      }
      let off = match explicit_offset {
        Some(o) => o
        None => entry.desc.offset
      }
      let mut cur_off = off
      match
        guest_stream_read(guest, buf_addr, count, fn(buf, boff, len) {
          match self.fs.read_at(ino, cur_off, buf, boff, len) {
            Ok(n) => {
              cur_off = cur_off + n
              Ok(n)
            }
            Err(e) => Err(e)
          }
        }) {
        Ok(n) => {
          if explicit_offset is None {
            entry.desc.offset = entry.desc.offset + n
          }
          Done(n)
        }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    PipeRead(pipe_id) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      let pipe = match self.procs.get_pipe(pipe_id) {
        Some(p) => p
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      match
        guest_stream_read(guest, buf_addr, count, fn(buf, off, len) {
          pipe.read_into(buf, off, len)
        }) {
        Ok(n) => Done(n)
        Err(e) =>
          if e == @abi.EAGAIN && (entry.desc.flags & @abi.O_NONBLOCK) == 0 {
            Blocked(PipeRead(pipe_id))
          } else {
            Done(@abi.neg_errno(e))
          }
      }
    }
    PipeWrite(_) => Done(@abi.neg_errno(@abi.EBADF))
    Socket(sid) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      self.socket_read(
        sid,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        count,
      )
    }
    PtyMaster(id) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      self.pty_read(
        true,
        id,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        count,
      )
    }
    PtySlave(id) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      self.pty_read(
        false,
        id,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        count,
      )
    }
  }
}

///|
fn Kernel::sys_write_fd(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  buf_addr : Int32,
  count : Int32,
  explicit_offset : Int32?,
) -> StepResult {
  if count < 0 {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if !guest.in_bounds(buf_addr, count) {
    return Done(@abi.neg_errno(@abi.EFAULT))
  }
  let entry = match proc.get_fd(fd) {
    Some(e) => e
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match entry.desc.kind {
    StdioOut => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      let _ = guest.with_read_page_slices(buf_addr, count, fn(page, off, len) {
        proc.push_stdout(page, off, len)
        Ok(len)
      })
      Done(count)
    }
    StdioErr => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      let _ = guest.with_read_page_slices(buf_addr, count, fn(page, off, len) {
        proc.push_stderr(page, off, len)
        Ok(len)
      })
      Done(count)
    }
    StdioIn | PipeRead(_) | Epoll(_) => Done(@abi.neg_errno(@abi.EBADF))
    Directory(_) => Done(@abi.neg_errno(@abi.EISDIR))
    RegularFile(ino) => {
      if (entry.desc.flags & @abi.O_ACCMODE) == @abi.O_RDONLY {
        return Done(@abi.neg_errno(@abi.EBADF))
      }
      let off = match explicit_offset {
        Some(o) => o
        None =>
          if (entry.desc.flags & @abi.O_APPEND) != 0 {
            self.fs.file_size(ino)
          } else {
            entry.desc.offset
          }
      }
      let mut cur_off = off
      match
        guest_stream_write(guest, buf_addr, count, fn(buf, boff, len) {
          match self.fs.write_at(ino, cur_off, buf, boff, len) {
            Ok(n) => {
              cur_off = cur_off + n
              Ok(n)
            }
            Err(e) => Err(e)
          }
        }) {
        Ok(n) => {
          if explicit_offset is None {
            entry.desc.offset = off + n
          }
          Done(n)
        }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    PipeWrite(pipe_id) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      let pipe = match self.procs.get_pipe(pipe_id) {
        Some(p) => p
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      match
        guest_stream_write(guest, buf_addr, count, fn(buf, off, len) {
          pipe.write_from(buf, off, len)
        }) {
        Ok(n) => Done(n)
        Err(e) =>
          if e == @abi.EAGAIN && (entry.desc.flags & @abi.O_NONBLOCK) == 0 {
            Blocked(PipeWrite(pipe_id))
          } else {
            Done(@abi.neg_errno(e))
          }
      }
    }
    Socket(sid) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      self.socket_write(
        sid,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        count,
      )
    }
    PtyMaster(id) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      self.pty_write(
        true,
        id,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        count,
      )
    }
    PtySlave(id) => {
      if explicit_offset is Some(_) {
        return Done(@abi.neg_errno(@abi.ESPIPE))
      }
      self.pty_write(
        false,
        id,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        count,
      )
    }
  }
}

///|
/// Execute a single Linux riscv32 syscall for process `pid`.
pub fn Kernel::dispatch(
  self : Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  nr : Int32,
  a0 : Int32,
  a1 : Int32,
  a2 : Int32,
  a3 : Int32,
  a4 : Int32,
  a5 : Int32,
) -> StepResult {
  let proc = match self.procs.get(pid) {
    Some(p) => p
    None => return Done(@abi.neg_errno(@abi.ESRCH))
  }
  match nr {
    @abi.SYS_GETPID => Done(proc.tgid)
    @abi.SYS_GETPPID => Done(proc.ppid)
    @abi.SYS_GETTID => Done(proc.pid)
    @abi.SYS_GETUID | @abi.SYS_GETEUID | @abi.SYS_GETGID | @abi.SYS_GETEGID =>
      Done(0)
    @abi.SYS_SET_TID_ADDRESS => {
      proc.clear_child_tid = a0
      Done(proc.pid)
    }
    @abi.SYS_SET_ROBUST_LIST => {
      proc.robust_list_head = a0
      Done(0)
    }
    @abi.SYS_SCHED_YIELD => Done(0)
    @abi.SYS_FUTEX => {
      let uaddr = a0
      let op = a1 & @abi.FUTEX_CMD_MASK
      let val = a2
      let val2 = a3
      let uaddr2 = a4
      let val3 = a5
      if (uaddr & 3) != 0 || !guest.in_bounds(uaddr, 4) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      match op {
        @abi.FUTEX_WAIT | @abi.FUTEX_WAIT_BITSET => {
          let bitset = if op == @abi.FUTEX_WAIT_BITSET {
            val3
          } else {
            @abi.FUTEX_BITSET_MATCH_ANY
          }
          if bitset == 0 {
            return Done(@abi.neg_errno(@abi.EINVAL))
          }
          let cur = guest.read_u32(uaddr).unwrap_or(0)
          if cur != val {
            Done(@abi.neg_errno(@abi.EAGAIN))
          } else {
            self.procs.futexes.enqueue(uaddr, pid, bitset)
            Blocked(Futex(uaddr))
          }
        }
        @abi.FUTEX_WAKE | @abi.FUTEX_WAKE_BITSET => {
          let bitset = if op == @abi.FUTEX_WAKE_BITSET {
            val3
          } else {
            @abi.FUTEX_BITSET_MATCH_ANY
          }
          if bitset == 0 {
            return Done(@abi.neg_errno(@abi.EINVAL))
          }
          Done(self.procs.futexes.wake(uaddr, val, bitset))
        }
        @abi.FUTEX_REQUEUE | @abi.FUTEX_CMP_REQUEUE => {
          if (uaddr2 & 3) != 0 || !guest.in_bounds(uaddr2, 4) {
            return Done(@abi.neg_errno(@abi.EFAULT))
          }
          if op == @abi.FUTEX_CMP_REQUEUE {
            let cur = guest.read_u32(uaddr).unwrap_or(0)
            if cur != val3 {
              return Done(@abi.neg_errno(@abi.EAGAIN))
            }
          }
          Done(self.procs.futexes.requeue(uaddr, uaddr2, val, val2))
        }
        _ => Done(@abi.neg_errno(@abi.ENOSYS))
      }
    }
    @abi.SYS_CLONE => {
      let flags = a0
      let child_stack = a1
      let ptid_addr = a2
      let tls = a3
      let ctid_addr = a4
      match self.procs.clone_proc(pid, flags, child_stack, tls) {
        Ok(tid) => {
          if (flags & @abi.CLONE_FS) == 0 {
            match self.procs.get(tid) {
              Some(child) =>
                if child.fs_ctx.cwd_ino >= 0 {
                  self.fs.retain_inode(child.fs_ctx.cwd_ino)
                }
              None => ()
            }
          }
          if (flags & @abi.CLONE_PARENT_SETTID) != 0 && ptid_addr != 0 {
            if !guest.write_u32(ptid_addr, tid) {
              return Done(@abi.neg_errno(@abi.EFAULT))
            }
          }
          if (flags & @abi.CLONE_CHILD_SETTID) != 0 && ctid_addr != 0 {
            if !guest.write_u32(ctid_addr, tid) {
              return Done(@abi.neg_errno(@abi.EFAULT))
            }
          }
          if (flags & @abi.CLONE_CHILD_CLEARTID) != 0 && ctid_addr != 0 {
            match self.procs.get(tid) {
              Some(child) => child.clear_child_tid = ctid_addr
              None => ()
            }
          }
          Done(tid)
        }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_TKILL => self.send_signal(a0, a1)
    @abi.SYS_TGKILL => {
      let tgid = a0
      let tid = a1
      let sig = a2
      match self.procs.get(tid) {
        Some(target) =>
          if target.tgid != tgid {
            Done(@abi.neg_errno(@abi.ESRCH))
          } else {
            self.send_signal(tid, sig)
          }
        None => Done(@abi.neg_errno(@abi.ESRCH))
      }
    }
    @abi.SYS_RT_SIGACTION => self.sys_rt_sigaction(proc, guest, a0, a1, a2, a3)
    @abi.SYS_RT_SIGPROCMASK =>
      self.sys_rt_sigprocmask(proc, guest, a0, a1, a2, a3)
    @abi.SYS_RT_SIGPENDING => self.sys_rt_sigpending(proc, guest, a0, a1)
    @abi.SYS_RT_SIGRETURN => Done(0)
    @abi.SYS_EXIT | @abi.SYS_EXIT_GROUP => {
      if proc.clear_child_tid != 0 && guest.in_bounds(proc.clear_child_tid, 4) {
        let _ = guest.write_u32(proc.clear_child_tid, 0)
        let _ = self.procs.futexes.wake(
          proc.clear_child_tid,
          1,
          @abi.FUTEX_BITSET_MATCH_ANY,
        )
      }
      self.procs.exit_proc(pid, a0)
      self.drain_closed_inodes()
      Exited(a0 & 0xff)
    }
    @abi.SYS_KILL => self.send_signal(a0, a1)
    @abi.SYS_WAIT4 => {
      let target_pid = a0
      let wstatus_addr = a1
      let options = a2
      match self.procs.reap_child(pid, target_pid) {
        Ok(Some((child_pid, wstatus))) => {
          if wstatus_addr != 0 {
            if !guest.write_u32(wstatus_addr, wstatus) {
              return Done(@abi.neg_errno(@abi.EFAULT))
            }
          }
          Done(child_pid)
        }
        Ok(None) =>
          if (options & @abi.WNOHANG) != 0 {
            Done(0)
          } else {
            Blocked(WaitChild(target_pid))
          }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_EXECVE => {
      let path = match guest.read_cstr(a0) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let argv = match read_cstr_array(guest, a1) {
        Ok(xs) => xs
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let envp = match read_cstr_array(guest, a2) {
        Ok(xs) => xs
        Err(e) => return Done(@abi.neg_errno(e))
      }
      match self.exec_image(pid, guest, path, argv, envp) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_BRK => {
      let req = a0
      if req == 0 || req < proc.brk_base {
        return Done(proc.brk_cur)
      }
      if req > proc.vma.next_addr() {
        return Done(proc.brk_cur)
      }
      if !guest.grow_to(req) {
        return Done(proc.brk_cur)
      }
      proc.brk_cur = req
      Done(proc.brk_cur)
    }
    @abi.SYS_MMAP2 =>
      match proc.vma.mmap(guest, a1, prot=a2) {
        Ok(base) => Done(base)
        Err(e) => Done(@abi.neg_errno(e))
      }
    @abi.SYS_MUNMAP =>
      match proc.vma.munmap(a0, a1) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    @abi.SYS_MREMAP =>
      match proc.vma.mremap(guest, a0, a1, a2) {
        Ok(new_base) => Done(new_base)
        Err(e) => Done(@abi.neg_errno(e))
      }
    @abi.SYS_MPROTECT =>
      match proc.vma.mprotect(a0, a1, a2) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    @abi.SYS_GETCWD => {
      let buf_addr = a0
      let size = a1
      let cur_path = match self.fs.path_for_ino(proc.fs_ctx.cwd_ino) {
        Ok(p) => {
          proc.fs_ctx.cwd = p
          p
        }
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let needed = cur_path.length() + 1
      if size < needed {
        return Done(@abi.neg_errno(@abi.ERANGE))
      }
      if !guest.write_cstr(buf_addr, cur_path) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      Done(needed)
    }
    @abi.SYS_CHDIR => {
      let path = match guest.read_cstr(a0) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let abs = match self.resolve_at_abs(proc, @abi.AT_FDCWD, path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      match self.fs.resolve(abs) {
        Ok(ino) =>
          if self.fs.is_dir(ino) {
            let old_ino = proc.fs_ctx.cwd_ino
            if old_ino != ino {
              self.fs.retain_inode(ino)
              proc.fs_ctx.cwd_ino = ino
              if old_ino >= 0 {
                self.fs.release_inode(old_ino)
              }
            }
            proc.fs_ctx.cwd = abs
            Done(0)
          } else {
            Done(@abi.neg_errno(@abi.ENOTDIR))
          }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_FCHDIR => {
      let entry = match proc.get_fd(a0) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      match entry.desc.kind {
        Directory(ino) =>
          if self.fs.is_dir(ino) {
            match self.fs.path_for_ino(ino) {
              Ok(p) => {
                let old_ino = proc.fs_ctx.cwd_ino
                if old_ino != ino {
                  self.fs.retain_inode(ino)
                  proc.fs_ctx.cwd_ino = ino
                  if old_ino >= 0 {
                    self.fs.release_inode(old_ino)
                  }
                }
                proc.fs_ctx.cwd = p
                Done(0)
              }
              Err(e) => Done(@abi.neg_errno(e))
            }
          } else {
            Done(@abi.neg_errno(@abi.ENOTDIR))
          }
        _ => Done(@abi.neg_errno(@abi.ENOTDIR))
      }
    }
    @abi.SYS_MKDIRAT => {
      let path = match guest.read_cstr(a1) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let abs = match self.resolve_at_abs(proc, a0, path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      match self.fs.mkdir(abs, a2) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_UNLINKAT => {
      let path = match guest.read_cstr(a1) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let abs = match self.resolve_at_abs(proc, a0, path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let remove_dir = (a2 & @abi.AT_REMOVEDIR) != 0
      match self.fs.unlink(abs, remove_dir) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_RENAMEAT2 => {
      let old_path = match guest.read_cstr(a1) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let new_path = match guest.read_cstr(a3) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let old_abs = match self.resolve_at_abs(proc, a0, old_path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let new_abs = match self.resolve_at_abs(proc, a2, new_path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      match self.fs.rename_flags(old_abs, new_abs, a4) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_FACCESSAT => {
      let path = match guest.read_cstr(a1) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let abs = match self.resolve_at_abs(proc, a0, path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      match self.fs.resolve(abs) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_OPENAT => {
      let path = match guest.read_cstr(a1) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let abs = match self.resolve_at_abs(proc, a0, path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let flags = a2
      let mode = a3
      match self.try_open_pty_device(proc, abs, flags) {
        Some(res) => return res
        None => ()
      }
      match self.fs.open(abs, flags, mode) {
        Ok((ino, kind)) => {
          let fd_kind : @proc.FdKind = match kind {
            File => RegularFile(ino)
            Dir => Directory(ino)
          }
          let entry = self.procs.new_fd_entry(
            fd_kind,
            flags,
            cloexec=(flags & @abi.O_CLOEXEC) != 0,
          )
          self.fs.retain_inode(ino)
          match proc.alloc_fd(entry) {
            Ok(fd) => Done(fd)
            Err(e) => {
              self.procs.release_fd(entry)
              self.drain_closed_inodes()
              Done(@abi.neg_errno(e))
            }
          }
        }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_CLOSE =>
      match self.procs.close_fd(pid, a0) {
        Ok(_) => {
          self.drain_closed_inodes()
          Done(0)
        }
        Err(e) => Done(@abi.neg_errno(e))
      }
    @abi.SYS_DUP => {
      let entry = match proc.get_fd(a0) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      let cloned = self.procs.dup_fd_entry(entry, cloexec=false)
      match proc.alloc_fd(cloned) {
        Ok(new_fd) => Done(new_fd)
        Err(e) => {
          self.procs.release_fd(cloned)
          Done(@abi.neg_errno(e))
        }
      }
    }
    @abi.SYS_DUP3 => {
      let old_fd = a0
      let new_fd = a1
      let flags = a2
      if old_fd == new_fd || (flags & @abi.O_CLOEXEC.lnot()) != 0 {
        return Done(@abi.neg_errno(@abi.EINVAL))
      }
      let entry = match proc.get_fd(old_fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      let cloned = self.procs.dup_fd_entry(
        entry,
        cloexec=(flags & @abi.O_CLOEXEC) != 0,
      )
      match proc.set_fd(new_fd, cloned) {
        Ok(prev) => {
          match prev {
            Some(old_entry) => {
              self.procs.release_fd(old_entry)
              self.drain_closed_inodes()
            }
            None => ()
          }
          Done(new_fd)
        }
        Err(e) => {
          self.procs.release_fd(cloned)
          Done(@abi.neg_errno(e))
        }
      }
    }
    @abi.SYS_FCNTL64 => {
      let fd = a0
      let cmd = a1
      let arg = a2
      let entry = match proc.get_fd(fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      match cmd {
        @abi.F_GETFD => Done(if entry.cloexec { @abi.FD_CLOEXEC } else { 0 })
        @abi.F_SETFD => {
          entry.cloexec = (arg & @abi.FD_CLOEXEC) != 0
          Done(0)
        }
        @abi.F_GETFL => Done(entry.desc.flags)
        @abi.F_SETFL => {
          entry.desc.flags = (entry.desc.flags & @abi.F_SETFL_MASK.lnot()) |
            (arg & @abi.F_SETFL_MASK)
          Done(0)
        }
        @abi.F_DUPFD | @abi.F_DUPFD_CLOEXEC => {
          if arg < 0 {
            return Done(@abi.neg_errno(@abi.EINVAL))
          }
          let cloned = self.procs.dup_fd_entry(
            entry,
            cloexec=cmd == @abi.F_DUPFD_CLOEXEC,
          )
          match proc.alloc_fd(cloned, min_fd=arg) {
            Ok(nfd) => Done(nfd)
            Err(e) => {
              self.procs.release_fd(cloned)
              Done(@abi.neg_errno(e))
            }
          }
        }
        _ => Done(@abi.neg_errno(@abi.EINVAL))
      }
    }
    @abi.SYS_PIPE2 => {
      let pipefd_addr = a0
      let flags = a1
      if (flags & (@abi.O_CLOEXEC | @abi.O_NONBLOCK).lnot()) != 0 {
        return Done(@abi.neg_errno(@abi.EINVAL))
      }
      if !guest.in_bounds(pipefd_addr, 8) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let pipe_id = self.procs.create_pipe()
      let cloexec = (flags & @abi.O_CLOEXEC) != 0
      let nonblock = flags & @abi.O_NONBLOCK
      let r_entry = self.procs.new_fd_entry(
        PipeRead(pipe_id),
        @abi.O_RDONLY | nonblock,
        cloexec~,
      )
      let w_entry = self.procs.new_fd_entry(
        PipeWrite(pipe_id),
        @abi.O_WRONLY | nonblock,
        cloexec~,
      )
      let rfd = match proc.alloc_fd(r_entry) {
        Ok(fd) => fd
        Err(e) => {
          self.procs.release_fd(r_entry)
          self.procs.release_fd(w_entry)
          return Done(@abi.neg_errno(e))
        }
      }
      let wfd = match proc.alloc_fd(w_entry) {
        Ok(fd) => fd
        Err(e) => {
          let _ = self.procs.close_fd(pid, rfd)
          self.procs.release_fd(w_entry)
          return Done(@abi.neg_errno(e))
        }
      }
      let _ = guest.write_u32(pipefd_addr, rfd)
      let _ = guest.write_u32(pipefd_addr + 4, wfd)
      Done(0)
    }
    @abi.SYS_EPOLL_CREATE1 => {
      let flags = a0
      if (flags & @abi.EPOLL_CLOEXEC.lnot()) != 0 {
        return Done(@abi.neg_errno(@abi.EINVAL))
      }
      let ep_id = self.procs.create_epoll()
      let entry = self.procs.new_fd_entry(
        Epoll(ep_id),
        0,
        cloexec=(flags & @abi.EPOLL_CLOEXEC) != 0,
      )
      match proc.alloc_fd(entry) {
        Ok(fd) => Done(fd)
        Err(e) => {
          self.procs.release_fd(entry)
          Done(@abi.neg_errno(e))
        }
      }
    }
    @abi.SYS_EPOLL_CTL => {
      let epfd = a0
      let op = a1
      let target_fd = a2
      let event_addr = a3
      if epfd == target_fd {
        return Done(@abi.neg_errno(@abi.EINVAL))
      }
      let ep_id = match proc.get_fd(epfd) {
        Some(e) =>
          match e.desc.kind {
            Epoll(id) => id
            _ => return Done(@abi.neg_errno(@abi.EINVAL))
          }
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      let ep = match self.procs.get_epoll(ep_id) {
        Some(inst) => inst
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      let target_entry = match proc.get_fd(target_fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      ep.prune_closed()
      match op {
        @abi.EPOLL_CTL_ADD => {
          if !guest.in_bounds(event_addr, @abi.EPOLL_EVENT_SIZE) {
            return Done(@abi.neg_errno(@abi.EFAULT))
          }
          let (events, data) = guest_read_struct(
            guest,
            event_addr,
            @abi.EPOLL_EVENT_SIZE,
            fn(buf, off) { @abi.decode_epoll_event(buf, off) },
          )
          let (rgen, wgen) = self.kind_gens(target_entry.desc.kind)
          match
            ep.add(
              target_fd,
              target_entry.desc,
              events,
              data,
              read_gen=rgen,
              write_gen=wgen,
            ) {
            Ok(_) => Done(0)
            Err(e) => Done(@abi.neg_errno(e))
          }
        }
        @abi.EPOLL_CTL_MOD => {
          if !guest.in_bounds(event_addr, @abi.EPOLL_EVENT_SIZE) {
            return Done(@abi.neg_errno(@abi.EFAULT))
          }
          let (events, data) = guest_read_struct(
            guest,
            event_addr,
            @abi.EPOLL_EVENT_SIZE,
            fn(buf, off) { @abi.decode_epoll_event(buf, off) },
          )
          match ep.modify(target_fd, target_entry.desc.id, events, data) {
            Ok(_) => Done(0)
            Err(e) => Done(@abi.neg_errno(e))
          }
        }
        @abi.EPOLL_CTL_DEL =>
          match ep.remove(target_fd, target_entry.desc.id) {
            Ok(_) => Done(0)
            Err(e) => Done(@abi.neg_errno(e))
          }
        _ => Done(@abi.neg_errno(@abi.EINVAL))
      }
    }
    @abi.SYS_EPOLL_PWAIT => {
      let epfd = a0
      let events_addr = a1
      let maxevents = a2
      let timeout_ms = a3
      if maxevents <= 0 {
        return Done(@abi.neg_errno(@abi.EINVAL))
      }
      if !guest.in_bounds(events_addr, maxevents * @abi.EPOLL_EVENT_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let ep_id = match proc.get_fd(epfd) {
        Some(e) =>
          match e.desc.kind {
            Epoll(id) => id
            _ => return Done(@abi.neg_errno(@abi.EINVAL))
          }
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      let ep = match self.procs.get_epoll(ep_id) {
        Some(inst) => inst
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      ep.prune_closed()
      let n = ep.interests.length()
      let mut count = 0
      let mut next_cursor = ep.poll_cursor
      if n > 0 {
        let start = if ep.poll_cursor >= 0 && ep.poll_cursor < n {
          ep.poll_cursor
        } else {
          0
        }
        for step = 0; step < n; step = step + 1 {
          if count >= maxevents {
            break
          }
          let idx = (start + step) % n
          let interest = ep.interests[idx]
          if interest.ofd.refs <= 0 {
            continue
          }
          let rev = self.kind_readiness(
            proc,
            interest.ofd.kind,
            interest.events,
          )
          let delivered = if rev == @abi.POLLNVAL {
            interest.armed = false
            0
          } else {
            let (rgen, wgen) = self.kind_gens(interest.ofd.kind)
            interest.poll_event_gen(rev, rgen, wgen)
          }
          if delivered != 0 {
            guest_write_struct(
              guest,
              events_addr + count * @abi.EPOLL_EVENT_SIZE,
              @abi.EPOLL_EVENT_SIZE,
              fn(buf, off) {
                @abi.encode_epoll_event(buf, off, delivered, interest.data)
              },
            )
            count = count + 1
            next_cursor = (idx + 1) % n
          }
        }
      }
      ep.poll_cursor = next_cursor
      if count == 0 && timeout_ms != 0 {
        Blocked(EpollWait(epfd))
      } else {
        Done(count)
      }
    }
    @abi.SYS_READ => self.sys_read_fd(proc, guest, a0, a1, a2, None)
    @abi.SYS_WRITE => self.sys_write_fd(proc, guest, a0, a1, a2, None)
    @abi.SYS_PREAD64 => self.sys_read_fd(proc, guest, a0, a1, a2, Some(a3))
    @abi.SYS_PWRITE64 => self.sys_write_fd(proc, guest, a0, a1, a2, Some(a3))
    @abi.SYS_READV => {
      let fd = a0
      let iov_addr = a1
      let iovcnt = a2
      if iovcnt < 0 || !guest.in_bounds(iov_addr, iovcnt * 8) {
        return Done(@abi.neg_errno(@abi.EINVAL))
      }
      let mut total = 0
      for i = 0; i < iovcnt; i = i + 1 {
        let base = guest.read_u32(iov_addr + i * 8).unwrap_or(0)
        let len = guest.read_u32(iov_addr + i * 8 + 4).unwrap_or(0)
        if len == 0 {
          continue
        }
        match self.sys_read_fd(proc, guest, fd, base, len, None) {
          Done(n) =>
            if n < 0 {
              return if total > 0 { Done(total) } else { Done(n) }
            } else {
              total = total + n
              if n < len {
                return Done(total)
              }
            }
          Blocked(reason) =>
            return if total > 0 { Done(total) } else { Blocked(reason) }
          Exited(c) => return Exited(c)
        }
      }
      Done(total)
    }
    @abi.SYS_WRITEV => {
      let fd = a0
      let iov_addr = a1
      let iovcnt = a2
      if iovcnt < 0 || !guest.in_bounds(iov_addr, iovcnt * 8) {
        return Done(@abi.neg_errno(@abi.EINVAL))
      }
      let mut total = 0
      for i = 0; i < iovcnt; i = i + 1 {
        let base = guest.read_u32(iov_addr + i * 8).unwrap_or(0)
        let len = guest.read_u32(iov_addr + i * 8 + 4).unwrap_or(0)
        if len == 0 {
          continue
        }
        match self.sys_write_fd(proc, guest, fd, base, len, None) {
          Done(n) =>
            if n < 0 {
              return if total > 0 { Done(total) } else { Done(n) }
            } else {
              total = total + n
              if n < len {
                return Done(total)
              }
            }
          Blocked(reason) =>
            return if total > 0 { Done(total) } else { Blocked(reason) }
          Exited(c) => return Exited(c)
        }
      }
      Done(total)
    }
    @abi.SYS_LSEEK => {
      let fd = a0
      let off = a1
      let whence = a2
      let entry = match proc.get_fd(fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      match entry.desc.kind {
        RegularFile(ino) => {
          let base = match whence {
            @abi.SEEK_SET => 0
            @abi.SEEK_CUR => entry.desc.offset
            @abi.SEEK_END => self.fs.file_size(ino)
            _ => return Done(@abi.neg_errno(@abi.EINVAL))
          }
          let next = base + off
          if next < 0 {
            return Done(@abi.neg_errno(@abi.EINVAL))
          }
          entry.desc.offset = next
          Done(next)
        }
        Directory(_) =>
          if whence == @abi.SEEK_SET && off >= 0 {
            entry.desc.offset = off
            Done(off)
          } else {
            Done(@abi.neg_errno(@abi.EINVAL))
          }
        _ => Done(@abi.neg_errno(@abi.ESPIPE))
      }
    }
    @abi.SYS_FTRUNCATE64 => {
      let fd = a0
      let length = a1
      let entry = match proc.get_fd(fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      match entry.desc.kind {
        RegularFile(ino) => {
          if (entry.desc.flags & @abi.O_ACCMODE) == @abi.O_RDONLY {
            return Done(@abi.neg_errno(@abi.EINVAL))
          }
          match self.fs.truncate(ino, length) {
            Ok(_) => Done(0)
            Err(e) => Done(@abi.neg_errno(e))
          }
        }
        _ => Done(@abi.neg_errno(@abi.EINVAL))
      }
    }
    @abi.SYS_FSTAT64 => {
      let fd = a0
      let stat_addr = a1
      if !guest.in_bounds(stat_addr, @abi.STAT64_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let entry = match proc.get_fd(fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      let st : @abi.FileStat = match entry.desc.kind {
        RegularFile(ino) | Directory(ino) =>
          match self.fs.stat_inode(ino) {
            Ok(s) => s
            Err(e) => return Done(@abi.neg_errno(e))
          }
        StdioIn | StdioOut | StdioErr =>
          {
            ino: fd + 1,
            mode: @abi.S_IFCHR | 0o620,
            nlink: 1,
            size: 0,
            blksize: @abi.PAGE_SIZE,
            blocks: 0,
            atime_sec: 0L,
            mtime_sec: 0L,
            ctime_sec: 0L,
          }
        PipeRead(id) | PipeWrite(id) =>
          {
            ino: 0x10000 + id,
            mode: @abi.S_IFIFO | 0o600,
            nlink: 1,
            size: 0,
            blksize: @abi.PAGE_SIZE,
            blocks: 0,
            atime_sec: 0L,
            mtime_sec: 0L,
            ctime_sec: 0L,
          }
        Epoll(id) =>
          {
            ino: 0x20000 + id,
            mode: 0o600,
            nlink: 1,
            size: 0,
            blksize: @abi.PAGE_SIZE,
            blocks: 0,
            atime_sec: 0L,
            mtime_sec: 0L,
            ctime_sec: 0L,
          }
        Socket(id) =>
          {
            ino: 0x30000 + id,
            mode: @abi.S_IFSOCK | 0o777,
            nlink: 1,
            size: 0,
            blksize: @abi.PAGE_SIZE,
            blocks: 0,
            atime_sec: 0L,
            mtime_sec: 0L,
            ctime_sec: 0L,
          }
        PtyMaster(id) | PtySlave(id) =>
          {
            ino: 0x40000 + id,
            mode: @abi.S_IFCHR | 0o620,
            nlink: 1,
            size: 0,
            blksize: @abi.PAGE_SIZE,
            blocks: 0,
            atime_sec: 0L,
            mtime_sec: 0L,
            ctime_sec: 0L,
          }
      }
      guest_write_struct(guest, stat_addr, @abi.STAT64_SIZE, fn(buf, off) {
        @abi.encode_stat64(buf, off, st)
      })
      Done(0)
    }
    @abi.SYS_NEWFSTATAT => {
      let stat_addr = a2
      let flags = a3
      if !guest.in_bounds(stat_addr, @abi.STAT64_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let path = match guest.read_cstr(a1) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      if path.length() == 0 && (flags & @abi.AT_EMPTY_PATH) != 0 {
        return self.dispatch(
          pid,
          guest,
          @abi.SYS_FSTAT64,
          a0,
          stat_addr,
          0,
          0,
          0,
          0,
        )
      }
      let abs = match self.resolve_at_abs(proc, a0, path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let ino = match self.fs.resolve(abs) {
        Ok(i) => i
        Err(e) => return Done(@abi.neg_errno(e))
      }
      match self.fs.stat_inode(ino) {
        Ok(st) => {
          guest_write_struct(guest, stat_addr, @abi.STAT64_SIZE, fn(buf, off) {
            @abi.encode_stat64(buf, off, st)
          })
          Done(0)
        }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_STATX => {
      let flags = a2
      let statx_addr = a4
      if !guest.in_bounds(statx_addr, @abi.STATX_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let path = match guest.read_cstr(a1) {
        Some(s) => s
        None => return Done(@abi.neg_errno(@abi.EFAULT))
      }
      if path.length() == 0 && (flags & @abi.AT_EMPTY_PATH) != 0 {
        match proc.get_fd(a0) {
          Some(entry) =>
            match entry.desc.kind {
              RegularFile(ino) | Directory(ino) =>
                return match self.fs.stat_inode(ino) {
                  Ok(st) => {
                    guest_write_struct(guest, statx_addr, @abi.STATX_SIZE, fn(
                      buf,
                      off,
                    ) {
                      @abi.encode_statx(buf, off, st)
                    })
                    Done(0)
                  }
                  Err(e) => Done(@abi.neg_errno(e))
                }
              _ => return Done(@abi.neg_errno(@abi.EINVAL))
            }
          None => return Done(@abi.neg_errno(@abi.EBADF))
        }
      }
      let abs = match self.resolve_at_abs(proc, a0, path) {
        Ok(p) => p
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let ino = match self.fs.resolve(abs) {
        Ok(i) => i
        Err(e) => return Done(@abi.neg_errno(e))
      }
      match self.fs.stat_inode(ino) {
        Ok(st) => {
          guest_write_struct(guest, statx_addr, @abi.STATX_SIZE, fn(buf, off) {
            @abi.encode_statx(buf, off, st)
          })
          Done(0)
        }
        Err(e) => Done(@abi.neg_errno(e))
      }
    }
    @abi.SYS_GETDENTS64 => {
      let fd = a0
      let dirp = a1
      let count = a2
      if count < 0 || !guest.in_bounds(dirp, count) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let entry = match proc.get_fd(fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      let ino = match entry.desc.kind {
        Directory(i) => i
        _ => return Done(@abi.neg_errno(@abi.ENOTDIR))
      }
      let items = match self.fs.readdir(ino) {
        Ok(xs) => xs
        Err(e) => return Done(@abi.neg_errno(e))
      }
      let mut written = 0
      while entry.desc.offset < items.length() {
        let (child_ino, d_type, name) = items[entry.desc.offset]
        let name_bytes = FixedArray::make(name.length(), b'\x00')
        for i = 0; i < name.length(); i = i + 1 {
          name_bytes[i] = (name[i].to_int() & 0xff).to_byte()
        }
        let name_b = Bytes::from_array(name_bytes)
        let rem = count - written
        let rec_len = match guest.try_write_slice(dirp + written, rem) {
          Some((buf, off)) =>
            @abi.encode_dirent64(
              buf,
              off,
              rem,
              child_ino,
              entry.desc.offset + 1,
              d_type,
              name_b,
            )
          None => {
            let need = (19 + name_b.length() + 1 + 7) & -8
            if need > rem {
              0
            } else {
              let tmp = FixedArray::make(need, b'\x00')
              let rl = @abi.encode_dirent64(
                tmp,
                0,
                need,
                child_ino,
                entry.desc.offset + 1,
                d_type,
                name_b,
              )
              if rl > 0 {
                let _ = guest.write_from(dirp + written, tmp, 0, rl)
              }
              rl
            }
          }
        }
        if rec_len == 0 {
          if written == 0 {
            return Done(@abi.neg_errno(@abi.EINVAL))
          }
          break
        }
        written = written + rec_len
        entry.desc.offset = entry.desc.offset + 1
      }
      Done(written)
    }
    @abi.SYS_IOCTL => {
      let fd = a0
      let req = a1
      let argp = a2
      let entry = match proc.get_fd(fd) {
        Some(e) => e
        None => return Done(@abi.neg_errno(@abi.EBADF))
      }
      match entry.desc.kind {
        StdioIn | StdioOut | StdioErr =>
          match req {
            @abi.TIOCGWINSZ => {
              if !guest.in_bounds(argp, @abi.WINSIZE_SIZE) {
                return Done(@abi.neg_errno(@abi.EFAULT))
              }
              guest_write_struct(guest, argp, @abi.WINSIZE_SIZE, fn(buf, off) {
                @abi.encode_winsize(buf, off, self.tty_rows, self.tty_cols)
              })
              Done(0)
            }
            @abi.TCGETS => Done(0)
            _ => Done(@abi.neg_errno(@abi.ENOTTY))
          }
        PtyMaster(id) => self.pty_ioctl(true, id, req, argp, guest)
        PtySlave(id) => self.pty_ioctl(false, id, req, argp, guest)
        _ => Done(@abi.neg_errno(@abi.ENOTTY))
      }
    }
    @abi.SYS_PPOLL => {
      let fds_addr = a0
      let nfds = a1
      let tmo_addr = a2
      if nfds < 0 || !guest.in_bounds(fds_addr, nfds * 8) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let mut ready = 0
      for i = 0; i < nfds; i = i + 1 {
        let base = fds_addr + i * 8
        let fd = guest.read_u32(base).unwrap_or(-1)
        let events = guest.read_u16(base + 4).unwrap_or(0)
        let revents = self.fd_readiness(proc, fd, events)
        let _ = guest.write_u16(base + 6, revents)
        if revents != 0 {
          ready = ready + 1
        }
      }
      if ready == 0 {
        if tmo_addr == 0 {
          return Blocked(Poll(nfds))
        }
        if !guest.in_bounds(tmo_addr, @abi.TIMESPEC64_SIZE) {
          return Done(@abi.neg_errno(@abi.EFAULT))
        }
        let sec = guest.read_u64(tmo_addr).unwrap_or(0L)
        let nsec = guest.read_u64(tmo_addr + 8).unwrap_or(0L)
        if sec > 0L || nsec > 0L {
          return Blocked(Poll(nfds))
        }
      }
      Done(ready)
    }
    @abi.SYS_CLOCK_GETTIME64 => {
      let clk_id = a0
      let tp_addr = a1
      if !guest.in_bounds(tp_addr, @abi.TIMESPEC64_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let ns = match clk_id {
        @abi.CLOCK_REALTIME => self.realtime_ns
        @abi.CLOCK_MONOTONIC => self.monotonic_ns
        _ => return Done(@abi.neg_errno(@abi.EINVAL))
      }
      guest_write_struct(guest, tp_addr, @abi.TIMESPEC64_SIZE, fn(buf, off) {
        @abi.encode_timespec64(buf, off, ns)
      })
      Done(0)
    }
    @abi.SYS_GETRANDOM => {
      let buf_addr = a0
      let len = a1
      if len < 0 || !guest.in_bounds(buf_addr, len) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let _ = guest.with_write_page_slices(buf_addr, len, fn(
        page,
        off,
        slice_len,
      ) {
        let mut i = 0
        while i < slice_len {
          let mut r = self.next_rand64()
          let mut b = 0
          while b < 8 && i < slice_len {
            page[off + i] = (r.to_int() & 0xff).to_byte()
            r = r >> 8
            i = i + 1
            b = b + 1
          }
        }
        Ok(slice_len)
      })
      Done(len)
    }
    @abi.SYS_UNAME => {
      let buf_addr = a0
      if !guest.in_bounds(buf_addr, @abi.UTSNAME_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      guest_write_struct(guest, buf_addr, @abi.UTSNAME_SIZE, fn(buf, off) {
        @abi.encode_utsname(buf, off)
      })
      Done(0)
    }
    @abi.SYS_SOCKET => self.sys_socket(proc, a0, a1)
    @abi.SYS_SOCKETPAIR => self.sys_socketpair(proc, guest, a0, a1, a3)
    @abi.SYS_BIND => self.sys_bind(proc, guest, a0, a1, a2)
    @abi.SYS_LISTEN => self.sys_listen(proc, a0)
    @abi.SYS_ACCEPT => self.sys_accept(proc, guest, a0, a1, a2, 0)
    @abi.SYS_ACCEPT4 => self.sys_accept(proc, guest, a0, a1, a2, a3)
    @abi.SYS_CONNECT => self.sys_connect(proc, guest, a0, a1, a2)
    @abi.SYS_GETSOCKNAME => self.sys_getname(proc, guest, a0, a1, a2, false)
    @abi.SYS_GETPEERNAME => self.sys_getname(proc, guest, a0, a1, a2, true)
    @abi.SYS_SENDTO => self.sys_sendto(proc, guest, a0, a1, a2)
    @abi.SYS_RECVFROM => self.sys_recvfrom(proc, guest, a0, a1, a2)
    @abi.SYS_SETSOCKOPT => self.sys_setsockopt(proc, guest, a0, a1, a2, a3, a4)
    @abi.SYS_GETSOCKOPT => self.sys_getsockopt(proc, guest, a0, a1, a2, a3, a4)
    @abi.SYS_SHUTDOWN => self.sys_shutdown(proc, a0, a1)
    _ => Done(@abi.neg_errno(@abi.ENOSYS))
  }
}

///|
/// Execute a batch of syscalls sequentially until completion, block, or exit.
/// Returns the number of completed entries written to `results` and the final status.
pub fn Kernel::dispatch_batch(
  self : Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  reqs : Array[SyscallReq],
  results : Array[Int32],
) -> StepResult {
  results.clear()
  for req in reqs {
    match
      self.dispatch(
        pid,
        guest,
        req.nr,
        req.a0,
        req.a1,
        req.a2,
        req.a3,
        req.a4,
        req.a5,
      ) {
      Done(v) => results.push(v)
      Blocked(reason) => return Blocked(reason)
      Exited(code) => return Exited(code)
    }
  }
  Done(results.length())
}
