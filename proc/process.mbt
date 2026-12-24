///|
/// Lightweight Process, Thread, File Descriptor Table, Socket, Signal, and `posix_spawn`/`clone` Process Table.

///|
#derive(Debug, Eq)
pub(all) enum WaitReason {
  PipeRead(Int32)
  PipeWrite(Int32)
  WaitChild(Int32)
  Poll(Int32)
  EpollWait(Int32)
  Futex(Int32)
  SocketRead(Int32)
  SocketWrite(Int32)
  SocketAccept(Int32)
  PtyRead(Int32)
  PtyWrite(Int32)
}

///|
#derive(Debug, Eq)
pub(all) enum ProcState {
  Running
  Blocked(WaitReason)
  Zombie(Int32)
  Reaped
}

///|
#derive(Debug, Eq)
pub(all) enum FdKind {
  StdioIn
  StdioOut
  StdioErr
  RegularFile(Int32)
  Directory(Int32)
  PipeRead(Int32)
  PipeWrite(Int32)
  Epoll(Int32)
  Socket(Int32)
  PtyMaster(Int32)
  PtySlave(Int32)
}

///|
/// Shared Open File Description (`struct file` in Linux).
/// Duplicated descriptors (`dup`, `dup3`, `F_DUPFD`, fork-like `clone`) share
/// the exact same `OpenFileDescription` instance (`offset` and `flags`), while
/// `cloexec` remains per-descriptor on `FdEntry`.
pub(all) struct OpenFileDescription {
  id : Int32
  kind : FdKind
  mut offset : Int32
  mut flags : Int32
  mut refs : Int32
}

///|
pub fn OpenFileDescription::new(
  id : Int32,
  kind : FdKind,
  flags : Int32,
  offset~ : Int32 = 0,
) -> OpenFileDescription {
  { id, kind, offset, flags: flags & @abi.O_STATUS_MASK, refs: 1, }
}

///|
pub(all) struct FdEntry {
  desc : OpenFileDescription
  mut cloexec : Bool
}

///|
pub const MAX_FDS : Int32 = 1024

///|
pub(all) struct Process {
  pid : Int32
  tgid : Int32
  ppid : Int32
  mut cwd : String
  mut cwd_ino : Int32
  mut fds : Array[FdEntry?]
  mut brk_base : Int32
  mut brk_cur : Int32
  vma : @mem.VmaAllocator
  mut entry_pc : Int32
  mut stack_sp : Int32
  mut tls : Int32
  mut state : ProcState
  mut clear_child_tid : Int32
  mut robust_list_head : Int32
  signals : SignalState
  mut stdin_data : FixedArray[Byte]
  mut stdin_pos : Int32
  stdout_chunks : Array[Bytes]
  stderr_chunks : Array[Bytes]
  mut stdout_len : Int32
  mut stderr_len : Int32
}

///|
pub fn Process::new(
  pid : Int32,
  ppid : Int32,
  cwd : String,
  tgid~ : Int32 = -1,
  brk_base~ : Int32 = 0x10000,
  mmap_base~ : Int32 = 0x400000,
) -> Process {
  let fds : Array[FdEntry?] = [
    Some({
      desc: OpenFileDescription::new(-1, StdioIn, @abi.O_RDONLY),
      cloexec: false,
    }),
    Some({
      desc: OpenFileDescription::new(-2, StdioOut, @abi.O_WRONLY),
      cloexec: false,
    }),
    Some({
      desc: OpenFileDescription::new(-3, StdioErr, @abi.O_WRONLY),
      cloexec: false,
    }),
  ]
  {
    pid,
    tgid: if tgid < 0 {
      pid
    } else {
      tgid
    },
    ppid,
    cwd,
    cwd_ino: 0,
    fds,
    brk_base,
    brk_cur: brk_base,
    vma: @mem.VmaAllocator::new(mmap_base~),
    entry_pc: 0,
    stack_sp: 0,
    tls: 0,
    state: Running,
    clear_child_tid: 0,
    robust_list_head: 0,
    signals: SignalState::new(),
    stdin_data: FixedArray::make(0, b'\x00'),
    stdin_pos: 0,
    stdout_chunks: [],
    stderr_chunks: [],
    stdout_len: 0,
    stderr_len: 0,
  }
}

///|
pub fn Process::set_stdin(self : Process, data : Bytes) -> Unit {
  let n = data.length()
  let arr = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    arr[i] = data[i]
  }
  self.stdin_data = arr
  self.stdin_pos = 0
}

///|
pub fn Process::take_stdout(self : Process) -> Bytes {
  let out = FixedArray::make(self.stdout_len, b'\x00')
  let mut off = 0
  for chunk in self.stdout_chunks {
    for i = 0; i < chunk.length(); i = i + 1 {
      out[off + i] = chunk[i]
    }
    off = off + chunk.length()
  }
  self.stdout_chunks.clear()
  self.stdout_len = 0
  Bytes::from_array(out)
}

///|
pub fn Process::take_stderr(self : Process) -> Bytes {
  let out = FixedArray::make(self.stderr_len, b'\x00')
  let mut off = 0
  for chunk in self.stderr_chunks {
    for i = 0; i < chunk.length(); i = i + 1 {
      out[off + i] = chunk[i]
    }
    off = off + chunk.length()
  }
  self.stderr_chunks.clear()
  self.stderr_len = 0
  Bytes::from_array(out)
}

///|
pub fn Process::push_stdout(
  self : Process,
  src : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> Unit {
  if count <= 0 {
    return
  }
  let copy = FixedArray::make(count, b'\x00')
  @abi.blit_bytes(copy, 0, src, off, count)
  self.stdout_chunks.push(Bytes::from_array(copy))
  self.stdout_len = self.stdout_len + count
}

///|
pub fn Process::push_stderr(
  self : Process,
  src : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> Unit {
  if count <= 0 {
    return
  }
  let copy = FixedArray::make(count, b'\x00')
  @abi.blit_bytes(copy, 0, src, off, count)
  self.stderr_chunks.push(Bytes::from_array(copy))
  self.stderr_len = self.stderr_len + count
}

///|
pub fn Process::get_fd(self : Process, fd : Int32) -> FdEntry? {
  if fd < 0 || fd >= self.fds.length() {
    return None
  }
  self.fds[fd]
}

///|
/// Allocate the lowest available fd >= `min_fd`.
pub fn Process::alloc_fd(
  self : Process,
  entry : FdEntry,
  min_fd~ : Int32 = 0,
) -> Result[Int32, Int32] {
  let start = if min_fd < 0 { 0 } else { min_fd }
  if start >= MAX_FDS {
    return Err(@abi.EMFILE)
  }
  for i = start; i < self.fds.length(); i = i + 1 {
    if self.fds[i] is None {
      self.fds[i] = Some(entry)
      return Ok(i)
    }
  }
  while self.fds.length() < start {
    self.fds.push(None)
  }
  if self.fds.length() >= MAX_FDS {
    return Err(@abi.EMFILE)
  }
  let fd = self.fds.length()
  self.fds.push(Some(entry))
  Ok(fd)
}

///|
/// Place `entry` at exact descriptor `new_fd`, returning any previously displaced entry.
pub fn Process::set_fd(
  self : Process,
  new_fd : Int32,
  entry : FdEntry,
) -> Result[FdEntry?, Int32] {
  if new_fd < 0 || new_fd >= MAX_FDS {
    return Err(@abi.EBADF)
  }
  while self.fds.length() <= new_fd {
    self.fds.push(None)
  }
  let prev = self.fds[new_fd]
  self.fds[new_fd] = Some(entry)
  Ok(prev)
}

///|
/// Arena-based process, pipe, epoll, socket, and futex registry.
pub struct ProcTable {
  procs : Map[Int32, Process]
  pipes : Array[RingPipe?]
  free_pipes : Array[Int32]
  epolls : Array[EpollInstance?]
  free_epolls : Array[Int32]
  sockets : Array[Socket?]
  free_sockets : Array[Int32]
  unix_listeners : Map[String, Int32]
  inet_listeners : Map[Int32, Int32]
  mut next_ephemeral_port : Int32
  ptys : Array[Pty?]
  free_ptys : Array[Int32]
  futexes : FutexTable
  mut next_pid : Int32
  mut next_ofd_id : Int32
  closed_inodes : Array[Int32]
}

///|
pub fn ProcTable::new() -> ProcTable {
  {
    procs: Map([]),
    pipes: [],
    free_pipes: [],
    epolls: [],
    free_epolls: [],
    sockets: [],
    free_sockets: [],
    unix_listeners: Map([]),
    inet_listeners: Map([]),
    next_ephemeral_port: 49152,
    ptys: [],
    free_ptys: [],
    futexes: FutexTable::new(),
    next_pid: 1,
    next_ofd_id: 1,
    closed_inodes: [],
  }
}

///|
/// Spawn a lightweight `posix_spawn`-style process without memory cloning.
pub fn ProcTable::spawn(
  self : ProcTable,
  ppid~ : Int32 = 0,
  cwd~ : String = "/",
  brk_base~ : Int32 = 0x10000,
  mmap_base~ : Int32 = 0x400000,
) -> Int32 {
  let pid = self.next_pid
  self.next_pid = self.next_pid + 1
  let p = Process::new(pid, ppid, cwd, brk_base~, mmap_base~)
  self.procs[pid] = p
  pid
}

///|
/// Clone a thread or child process from `parent_pid` (`SYS_CLONE`).
pub fn ProcTable::clone_proc(
  self : ProcTable,
  parent_pid : Int32,
  flags : Int32,
  child_stack : Int32,
  tls : Int32,
) -> Result[Int32, Int32] {
  let parent = match self.procs.get(parent_pid) {
    Some(p) => p
    None => return Err(@abi.ESRCH)
  }
  let tid = self.next_pid
  self.next_pid = self.next_pid + 1
  let is_thread = (flags & @abi.CLONE_THREAD) != 0
  let child_tgid = if is_thread { parent.tgid } else { tid }
  let child_ppid = if is_thread { parent.ppid } else { parent.pid }
  let child = Process::new(
    tid,
    child_ppid,
    parent.cwd,
    tgid=child_tgid,
    brk_base=parent.brk_base,
  )
  child.brk_cur = parent.brk_cur
  child.entry_pc = parent.entry_pc
  child.stack_sp = if child_stack != 0 { child_stack } else { parent.stack_sp }
  if (flags & @abi.CLONE_SETTLS) != 0 {
    child.tls = tls
  }
  for i = 0; i < MAX_SIGNALS; i = i + 1 {
    child.signals.actions[i] = parent.signals.actions[i]
  }
  child.signals.blocked = parent.signals.blocked
  if (flags & @abi.CLONE_FILES) != 0 {
    // Share exact descriptor table reference across CLONE_FILES threads.
    // Retain every live entry so exiting one thread does not drop the other's FDs.
    child.fds = parent.fds
    for slot in parent.fds {
      match slot {
        Some(e) => self.retain_fd(e)
        None => ()
      }
    }
  } else {
    child.fds.clear()
    for slot in parent.fds {
      match slot {
        Some(e) => {
          let cloned : FdEntry = { desc: e.desc, cloexec: e.cloexec, }
          self.retain_fd(cloned)
          child.fds.push(Some(cloned))
        }
        None => child.fds.push(None)
      }
    }
  }
  self.procs[tid] = child
  Ok(tid)
}

///|
pub fn ProcTable::get(self : ProcTable, pid : Int32) -> Process? {
  self.procs.get(pid)
}

///|
pub fn ProcTable::create_pipe(self : ProcTable) -> Int32 {
  let pipe = RingPipe::new()
  match self.free_pipes.pop() {
    Some(id) => {
      self.pipes[id] = Some(pipe)
      id
    }
    None => {
      let id = self.pipes.length()
      self.pipes.push(Some(pipe))
      id
    }
  }
}

///|
pub fn ProcTable::get_pipe(self : ProcTable, pipe_id : Int32) -> RingPipe? {
  if pipe_id < 0 || pipe_id >= self.pipes.length() {
    return None
  }
  self.pipes[pipe_id]
}

///|
pub fn ProcTable::create_epoll(self : ProcTable) -> Int32 {
  let ep = EpollInstance::new()
  match self.free_epolls.pop() {
    Some(id) => {
      self.epolls[id] = Some(ep)
      id
    }
    None => {
      let id = self.epolls.length()
      self.epolls.push(Some(ep))
      id
    }
  }
}

///|
pub fn ProcTable::get_epoll(
  self : ProcTable,
  epoll_id : Int32,
) -> EpollInstance? {
  if epoll_id < 0 || epoll_id >= self.epolls.length() {
    return None
  }
  self.epolls[epoll_id]
}

///|
pub fn ProcTable::create_socket(
  self : ProcTable,
  domain : Int32,
  sock_type : Int32,
) -> Int32 {
  let sock = Socket::new(domain, sock_type)
  match self.free_sockets.pop() {
    Some(id) => {
      self.sockets[id] = Some(sock)
      id
    }
    None => {
      let id = self.sockets.length()
      self.sockets.push(Some(sock))
      id
    }
  }
}

///|
pub fn ProcTable::get_socket(self : ProcTable, sock_id : Int32) -> Socket? {
  if sock_id < 0 || sock_id >= self.sockets.length() {
    return None
  }
  self.sockets[sock_id]
}

///|
pub fn ProcTable::create_pty(
  self : ProcTable,
  rows~ : Int32 = 24,
  cols~ : Int32 = 80,
) -> Int32 {
  match self.free_ptys.pop() {
    Some(id) => {
      self.ptys[id] = Some(Pty::new(id, rows~, cols~))
      id
    }
    None => {
      let id = self.ptys.length()
      self.ptys.push(Some(Pty::new(id, rows~, cols~)))
      id
    }
  }
}

///|
pub fn ProcTable::get_pty(self : ProcTable, pty_id : Int32) -> Pty? {
  if pty_id < 0 || pty_id >= self.ptys.length() {
    return None
  }
  self.ptys[pty_id]
}

///|
pub fn ProcTable::alloc_ephemeral_port(self : ProcTable) -> Int32 {
  for _i = 0; _i < 16384; _i = _i + 1 {
    let port = self.next_ephemeral_port
    self.next_ephemeral_port = if port >= 65534 { 49152 } else { port + 1 }
    if !self.inet_listeners.contains(port) {
      return port
    }
  }
  49152
}

///|
/// Allocate a new `OpenFileDescription` with a unique positive ID.
pub fn ProcTable::new_ofd(
  self : ProcTable,
  kind : FdKind,
  flags : Int32,
  offset~ : Int32 = 0,
) -> OpenFileDescription {
  let id = self.next_ofd_id
  self.next_ofd_id = id + 1
  OpenFileDescription::new(id, kind, flags, offset~)
}

///|
/// Create a new `FdEntry` wrapping a fresh `OpenFileDescription`.
pub fn ProcTable::new_fd_entry(
  self : ProcTable,
  kind : FdKind,
  flags : Int32,
  cloexec~ : Bool = false,
  offset~ : Int32 = 0,
) -> FdEntry {
  { desc: self.new_ofd(kind, flags, offset~), cloexec, }
}

///|
/// Duplicate an existing `FdEntry`, sharing the same `OpenFileDescription`
/// while setting the descriptor-local `cloexec` flag.
pub fn ProcTable::dup_fd_entry(
  self : ProcTable,
  entry : FdEntry,
  cloexec~ : Bool = false,
) -> FdEntry {
  ignore(self)
  entry.desc.refs = entry.desc.refs + 1
  { desc: entry.desc, cloexec, }
}

///|
/// Increment underlying resource refcount once when a fresh OFD is created.
pub fn ProcTable::retain_resource(self : ProcTable, kind : FdKind) -> Unit {
  match kind {
    PipeRead(id) =>
      match self.get_pipe(id) {
        Some(p) => p.readers = p.readers + 1
        None => ()
      }
    PipeWrite(id) =>
      match self.get_pipe(id) {
        Some(p) => p.writers = p.writers + 1
        None => ()
      }
    Epoll(id) =>
      match self.get_epoll(id) {
        Some(ep) => ep.refs = ep.refs + 1
        None => ()
      }
    Socket(id) =>
      match self.get_socket(id) {
        Some(s) => s.refs = s.refs + 1
        None => ()
      }
    PtyMaster(id) =>
      match self.get_pty(id) {
        Some(pty) => pty.master_refs = pty.master_refs + 1
        None => ()
      }
    PtySlave(id) =>
      match self.get_pty(id) {
        Some(pty) => pty.slave_refs = pty.slave_refs + 1
        None => ()
      }
    _ => ()
  }
}

///|
pub fn ProcTable::retain_fd(self : ProcTable, entry : FdEntry) -> Unit {
  ignore(self)
  entry.desc.refs = entry.desc.refs + 1
}

///|
pub fn ProcTable::release_fd(self : ProcTable, entry : FdEntry) -> Unit {
  entry.desc.refs = entry.desc.refs - 1
  if entry.desc.refs > 0 {
    return
  }
  match entry.desc.kind {
    RegularFile(ino) | Directory(ino) => self.closed_inodes.push(ino)
    PipeRead(id) =>
      match self.get_pipe(id) {
        Some(p) => {
          p.readers = p.readers - 1
          if p.is_closed() {
            self.pipes[id] = None
            self.free_pipes.push(id)
          }
        }
        None => ()
      }
    PipeWrite(id) =>
      match self.get_pipe(id) {
        Some(p) => {
          p.writers = p.writers - 1
          if p.is_closed() {
            self.pipes[id] = None
            self.free_pipes.push(id)
          }
        }
        None => ()
      }
    Epoll(id) =>
      match self.get_epoll(id) {
        Some(ep) => {
          ep.refs = ep.refs - 1
          if ep.refs <= 0 {
            self.epolls[id] = None
            self.free_epolls.push(id)
          }
        }
        None => ()
      }
    Socket(id) =>
      match self.get_socket(id) {
        Some(s) => {
          s.refs = s.refs - 1
          if s.refs <= 0 {
            match s.state {
              Listening(Unix(path), _) | Bound(Unix(path)) =>
                if self.unix_listeners.get(path) == Some(id) {
                  self.unix_listeners.remove(path)
                }
              Listening(Inet(_, port), _) | Bound(Inet(_, port)) =>
                if self.inet_listeners.get(port) == Some(id) {
                  self.inet_listeners.remove(port)
                }
              Connected(peer_id) =>
                match self.get_socket(peer_id) {
                  Some(peer) => {
                    peer.rx.writers = 0
                    peer.shut_wr = true
                  }
                  None => ()
                }
              _ => ()
            }
            s.state = Closed
            self.sockets[id] = None
            self.free_sockets.push(id)
          }
        }
        None => ()
      }
    PtyMaster(id) =>
      match self.get_pty(id) {
        Some(pty) => {
          pty.master_refs = pty.master_refs - 1
          if pty.is_closed() {
            self.ptys[id] = None
            self.free_ptys.push(id)
          }
        }
        None => ()
      }
    PtySlave(id) =>
      match self.get_pty(id) {
        Some(pty) => {
          pty.slave_refs = pty.slave_refs - 1
          if pty.is_closed() {
            self.ptys[id] = None
            self.free_ptys.push(id)
          }
        }
        None => ()
      }
    _ => ()
  }
}

///|
/// Close a single FD on process `pid`.
pub fn ProcTable::close_fd(
  self : ProcTable,
  pid : Int32,
  fd : Int32,
) -> Result[Unit, Int32] {
  let p = match self.procs.get(pid) {
    Some(proc) => proc
    None => return Err(@abi.ESRCH)
  }
  if fd < 0 || fd >= p.fds.length() {
    return Err(@abi.EBADF)
  }
  match p.fds[fd] {
    Some(entry) => {
      p.fds[fd] = None
      self.release_fd(entry)
      Ok(())
    }
    None => Err(@abi.EBADF)
  }
}

///|
/// Close all `O_CLOEXEC` file descriptors on process `pid` (invoked by `execve`).
pub fn ProcTable::close_cloexec(self : ProcTable, pid : Int32) -> Unit {
  match self.procs.get(pid) {
    Some(p) =>
      for i = 0; i < p.fds.length(); i = i + 1 {
        match p.fds[i] {
          Some(entry) =>
            if entry.cloexec {
              p.fds[i] = None
              self.release_fd(entry)
            }
          None => ()
        }
      }
    None => ()
  }
}

///|
/// Terminate process `pid` with `code`, releasing all open descriptors and futex waiters.
pub fn ProcTable::exit_proc(
  self : ProcTable,
  pid : Int32,
  code : Int32,
) -> Unit {
  self.futexes.remove_pid(pid)
  match self.procs.get(pid) {
    Some(p) => {
      for i = 0; i < p.fds.length(); i = i + 1 {
        match p.fds[i] {
          Some(entry) => {
            p.fds[i] = None
            self.release_fd(entry)
          }
          None => ()
        }
      }
      p.state = Zombie(code & 0xff)
    }
    None => ()
  }
}

///|
/// Reap a zombie child of `ppid` matching `target_pid` (`-1` matches any child).
/// Returns `Ok(Some((child_pid, wstatus)))` if reaped, `Ok(None)` if still running,
/// or `Err(ECHILD)` if no matching children exist.
pub fn ProcTable::reap_child(
  self : ProcTable,
  ppid : Int32,
  target_pid : Int32,
) -> Result[(Int32, Int32)?, Int32] {
  let mut has_matching_child = false
  let mut found : (Int32, Int32)? = None
  self.procs.each(fn(pid, proc) {
    if found is Some(_) {
      return
    }
    if proc.ppid == ppid && proc.state != Reaped {
      if target_pid == -1 || target_pid == pid {
        has_matching_child = true
        match proc.state {
          Zombie(code) => found = Some((pid, (code & 0xff) << 8))
          _ => ()
        }
      }
    }
  })
  match found {
    Some((child_pid, wstatus)) => {
      match self.procs.get(child_pid) {
        Some(child) => child.state = Reaped
        None => ()
      }
      self.procs.remove(child_pid)
      Ok(Some((child_pid, wstatus)))
    }
    None => if has_matching_child { Ok(None) } else { Err(@abi.ECHILD) }
  }
}
