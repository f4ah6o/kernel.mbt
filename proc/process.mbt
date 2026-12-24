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
/// Shared descriptor table with logical owner counting (`CLONE_FILES`).
/// Single-owner tables mutate in place; `execve` unshares before `CLOEXEC`
/// when `owners > 1`; `exit_proc` releases remaining FDs only when `owners` hits 0.
pub struct FdTable {
  slots : Array[FdEntry?]
  mut owners : Int32
}

///|
pub fn FdTable::new(slots~ : Array[FdEntry?] = []) -> FdTable {
  { slots, owners: 1, }
}

///|
/// Deep-copy descriptor slots and `FdEntry` wrappers while sharing underlying
/// `OpenFileDescription` references (caller must retain each live OFD).
pub fn FdTable::clone_table(self : FdTable) -> FdTable {
  let slots : Array[FdEntry?] = []
  for slot in self.slots {
    match slot {
      Some(e) => slots.push(Some({ desc: e.desc, cloexec: e.cloexec, }))
      None => slots.push(None)
    }
  }
  { slots, owners: 1, }
}

///|
pub fn FdTable::get_fd(self : FdTable, fd : Int32) -> FdEntry? {
  if fd < 0 || fd >= self.slots.length() {
    return None
  }
  self.slots[fd]
}

///|
pub fn FdTable::alloc_fd(
  self : FdTable,
  entry : FdEntry,
  min_fd~ : Int32 = 0,
) -> Result[Int32, Int32] {
  let start = if min_fd < 0 { 0 } else { min_fd }
  if start >= MAX_FDS {
    return Err(@abi.EMFILE)
  }
  for i = start; i < self.slots.length(); i = i + 1 {
    if self.slots[i] is None {
      self.slots[i] = Some(entry)
      return Ok(i)
    }
  }
  while self.slots.length() < start {
    self.slots.push(None)
  }
  if self.slots.length() >= MAX_FDS {
    return Err(@abi.EMFILE)
  }
  let fd = self.slots.length()
  self.slots.push(Some(entry))
  Ok(fd)
}

///|
pub fn FdTable::set_fd(
  self : FdTable,
  new_fd : Int32,
  entry : FdEntry,
) -> Result[FdEntry?, Int32] {
  if new_fd < 0 || new_fd >= MAX_FDS {
    return Err(@abi.EBADF)
  }
  while self.slots.length() <= new_fd {
    self.slots.push(None)
  }
  let prev = self.slots[new_fd]
  self.slots[new_fd] = Some(entry)
  Ok(prev)
}

///|
pub fn FdTable::close_fd(self : FdTable, fd : Int32) -> Result[FdEntry, Int32] {
  if fd < 0 || fd >= self.slots.length() {
    return Err(@abi.EBADF)
  }
  match self.slots[fd] {
    Some(entry) => {
      self.slots[fd] = None
      Ok(entry)
    }
    None => Err(@abi.EBADF)
  }
}

///|
pub fn FdTable::close_cloexec(self : FdTable) -> Array[FdEntry] {
  let closed : Array[FdEntry] = []
  for i = 0; i < self.slots.length(); i = i + 1 {
    match self.slots[i] {
      Some(entry) =>
        if entry.cloexec {
          self.slots[i] = None
          closed.push(entry)
        }
      None => ()
    }
  }
  closed
}

///|
/// Filesystem context shared across processes created with `CLONE_FS`.
/// `owners` tracks the logical number of live processes sharing this context;
/// the context itself holds a single inode retention on `cwd_ino`.
pub(all) struct FsContext {
  mut cwd : String
  mut cwd_ino : Int32
  mut root_ino : Int32
  mut umask : Int32
  mut owners : Int32
}

///|
pub fn FsContext::new(
  cwd : String,
  cwd_ino~ : Int32 = 0,
  root_ino~ : Int32 = 0,
  umask~ : Int32 = 0o022,
) -> FsContext {
  { cwd, cwd_ino, root_ino, umask, owners: 1, }
}

///|
pub fn FsContext::clone_ctx(self : FsContext) -> FsContext {
  {
    cwd: self.cwd,
    cwd_ino: self.cwd_ino,
    root_ino: self.root_ino,
    umask: self.umask,
    owners: 1,
  }
}

///|
pub(all) struct Process {
  pid : Int32
  tgid : Int32
  ppid : Int32
  mut fs_ctx : FsContext
  mut fd_table : FdTable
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
    fs_ctx: FsContext::new(cwd),
    fd_table: FdTable::new(slots=fds),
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
  self.fd_table.get_fd(fd)
}

///|
/// Allocate the lowest available fd >= `min_fd`.
pub fn Process::alloc_fd(
  self : Process,
  entry : FdEntry,
  min_fd~ : Int32 = 0,
) -> Result[Int32, Int32] {
  self.fd_table.alloc_fd(entry, min_fd~)
}

///|
/// Place `entry` at exact descriptor `new_fd`, returning any previously displaced entry.
pub fn Process::set_fd(
  self : Process,
  new_fd : Int32,
  entry : FdEntry,
) -> Result[FdEntry?, Int32] {
  self.fd_table.set_fd(new_fd, entry)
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
    parent.fs_ctx.cwd,
    tgid=child_tgid,
    brk_base=parent.brk_base,
  )
  if (flags & @abi.CLONE_FS) != 0 {
    parent.fs_ctx.owners = parent.fs_ctx.owners + 1
    child.fs_ctx = parent.fs_ctx
  } else {
    child.fs_ctx = parent.fs_ctx.clone_ctx()
  }
  child.brk_cur = parent.brk_cur
  child.entry_pc = parent.entry_pc
  child.stack_sp = if child_stack != 0 { child_stack } else { parent.stack_sp }
  if (flags & @abi.CLONE_SETTLS) != 0 {
    child.tls = tls
  }
  child.signals.blocked = parent.signals.blocked
  child.signals.pending = 0L
  child.signals.actions = match parent.signals.actions {
    None => None
    Some(src) => Some(FixedArray::makei(src.length(), fn(i) { src[i] }))
  }
  if (flags & @abi.CLONE_FILES) != 0 {
    // Share FdTable itself; table ownership is tracked by `fd_table.owners`
    // rather than inflating individual OFD refcounts.
    parent.fd_table.owners = parent.fd_table.owners + 1
    child.fd_table = parent.fd_table
  } else {
    let cloned_table = parent.fd_table.clone_table()
    for slot in cloned_table.slots {
      match slot {
        Some(e) => self.retain_fd(e)
        None => ()
      }
    }
    child.fd_table = cloned_table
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
  match p.fd_table.close_fd(fd) {
    Ok(entry) => {
      self.release_fd(entry)
      Ok(())
    }
    Err(e) => Err(e)
  }
}

///|
/// Unshare a shared `FdTable` before mutating it exclusively (e.g., `execve`).
pub fn ProcTable::unshare_fd_table(self : ProcTable, pid : Int32) -> Unit {
  match self.procs.get(pid) {
    Some(p) =>
      if p.fd_table.owners > 1 {
        let old = p.fd_table
        old.owners = old.owners - 1
        let fresh = old.clone_table()
        for slot in fresh.slots {
          match slot {
            Some(e) => self.retain_fd(e)
            None => ()
          }
        }
        p.fd_table = fresh
      }
    None => ()
  }
}

///|
/// Close all `O_CLOEXEC` file descriptors on process `pid` (invoked by `execve`).
/// Automatically unshares a `CLONE_FILES`-shared `FdTable` so peer threads are unaffected.
pub fn ProcTable::close_cloexec(self : ProcTable, pid : Int32) -> Unit {
  self.unshare_fd_table(pid)
  match self.procs.get(pid) {
    Some(p) => {
      let closed = p.fd_table.close_cloexec()
      for entry in closed {
        self.release_fd(entry)
      }
    }
    None => ()
  }
}

///|
/// Terminate process `pid` with `code`, releasing futex waiters and decrementing
/// `FdTable` owner count; remaining FDs are released only when the final owner exits.
pub fn ProcTable::exit_proc(
  self : ProcTable,
  pid : Int32,
  code : Int32,
) -> Unit {
  self.futexes.remove_pid(pid)
  match self.procs.get(pid) {
    Some(p) => {
      p.fd_table.owners = p.fd_table.owners - 1
      if p.fd_table.owners <= 0 {
        for i = 0; i < p.fd_table.slots.length(); i = i + 1 {
          match p.fd_table.slots[i] {
            Some(entry) => {
              p.fd_table.slots[i] = None
              self.release_fd(entry)
            }
            None => ()
          }
        }
      }
      p.fs_ctx.owners = p.fs_ctx.owners - 1
      if p.fs_ctx.owners <= 0 && p.fs_ctx.cwd_ino >= 0 {
        self.closed_inodes.push(p.fs_ctx.cwd_ino)
        p.fs_ctx.cwd_ino = -1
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

///|
/// Explicit rejection reasons when a `ProcTable` contains runtime state that
/// cannot yet be faithfully snapshotted.
#derive(Debug, Eq)
pub(all) enum ProcSnapshotError {
  MultipleProcesses(Int32)
  OpenSockets(Int32)
  OpenEpoll(Int32)
  SharedFdTable(Int32)
  SharedFsContext(Int32)
  ActiveFutexWaiters(Int32)
  UnsupportedFdKind(String)
}

///|
pub(all) struct FsContextSnapshot {
  cwd : String
  cwd_ino : Int32
  root_ino : Int32
  umask : Int32
}

///|
pub(all) struct OpenFileSnapshot {
  ofd_id : Int32
  kind : FdKind
  offset : Int32
  flags : Int32
}

///|
pub(all) struct FdSlotSnapshot {
  fd : Int32
  ofd_id : Int32
  cloexec : Bool
}

///|
pub(all) struct FdTableSnapshot {
  ofds : Array[OpenFileSnapshot]
  slots : Array[FdSlotSnapshot]
}

///|
pub(all) struct PipeSnapshot {
  pipe_id : Int32
  ring : RingPipeSnapshot
}

///|
pub(all) struct ProcessSnapshot {
  pid : Int32
  tgid : Int32
  ppid : Int32
  fs_ctx : FsContextSnapshot
  fd_table : FdTableSnapshot
  brk_base : Int32
  brk_cur : Int32
  vma : @mem.VmaSnapshot
  entry_pc : Int32
  stack_sp : Int32
  tls : Int32
  state : ProcState
  clear_child_tid : Int32
  robust_list_head : Int32
  signals : SignalSnapshot
  stdin_remaining : Bytes
  stdout_pending : Bytes
  stderr_pending : Bytes
}

///|
pub(all) struct ProcTableSnapshot {
  proc : ProcessSnapshot?
  pipes : Array[PipeSnapshot]
  ptys : Array[PtySnapshot]
  next_pid : Int32
  next_ofd_id : Int32
}

///|
fn flatten_chunks_readonly(chunks : Array[Bytes], total_len : Int32) -> Bytes {
  if total_len <= 0 {
    return b""
  }
  let out = FixedArray::make(total_len, b'\x00')
  let mut off = 0
  for chunk in chunks {
    let n = chunk.length()
    for i = 0; i < n; i = i + 1 {
      out[off + i] = chunk[i]
    }
    off = off + n
  }
  Bytes::from_array(out)
}

///|
fn slice_fixed_readonly(src : FixedArray[Byte], start : Int32) -> Bytes {
  let total = src.length()
  if start >= total {
    return b""
  }
  let n = total - start
  let out = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    out[i] = src[start + i]
  }
  Bytes::from_array(out)
}

///|
/// Capture an owned, immutable snapshot of a single-process `ProcTable`.
/// Rejects unsupported states (multi-process, open sockets, open epoll,
/// shared FD/FsContext tables, active futex waiters) instead of silently dropping them.
pub fn ProcTable::try_snapshot(
  self : ProcTable,
) -> Result[ProcTableSnapshot, ProcSnapshotError] {
  if self.procs.length() > 1 {
    return Err(MultipleProcesses(self.procs.length()))
  }
  let mut live_sockets = 0
  for s in self.sockets {
    if s is Some(_) {
      live_sockets = live_sockets + 1
    }
  }
  if live_sockets > 0 ||
    !self.unix_listeners.is_empty() ||
    !self.inet_listeners.is_empty() {
    let n = live_sockets +
      self.unix_listeners.length() +
      self.inet_listeners.length()
    return Err(OpenSockets(n))
  }
  let mut live_epolls = 0
  for e in self.epolls {
    if e is Some(_) {
      live_epolls = live_epolls + 1
    }
  }
  if live_epolls > 0 {
    return Err(OpenEpoll(live_epolls))
  }
  let fw = self.futexes.total_waiters()
  if fw > 0 {
    return Err(ActiveFutexWaiters(fw))
  }

  let mut proc_snap : ProcessSnapshot? = None
  let mut err : ProcSnapshotError? = None
  self.procs.each(fn(_pid, p) {
    if err is Some(_) {
      return
    }
    if p.fd_table.owners > 1 {
      err = Some(SharedFdTable(p.fd_table.owners))
      return
    }
    if p.fs_ctx.owners > 1 {
      err = Some(SharedFsContext(p.fs_ctx.owners))
      return
    }
    let ofd_map : Map[Int32, Int32] = Map([])
    let ofds : Array[OpenFileSnapshot] = []
    let slots : Array[FdSlotSnapshot] = []
    for fd = 0; fd < p.fd_table.slots.length(); fd = fd + 1 {
      match p.fd_table.slots[fd] {
        Some(entry) => {
          match entry.desc.kind {
            Socket(_) => {
              err = Some(UnsupportedFdKind("Socket"))
              return
            }
            Epoll(_) => {
              err = Some(UnsupportedFdKind("Epoll"))
              return
            }
            _ => ()
          }
          let local_id = match ofd_map.get(entry.desc.id) {
            Some(existing) => existing
            None => {
              let id = ofds.length()
              ofd_map[entry.desc.id] = id
              ofds.push({
                ofd_id: id,
                kind: entry.desc.kind,
                offset: entry.desc.offset,
                flags: entry.desc.flags,
              })
              id
            }
          }
          slots.push({ fd, ofd_id: local_id, cloexec: entry.cloexec, })
        }
        None => ()
      }
    }
    proc_snap = Some({
      pid: p.pid,
      tgid: p.tgid,
      ppid: p.ppid,
      fs_ctx: {
        cwd: p.fs_ctx.cwd,
        cwd_ino: p.fs_ctx.cwd_ino,
        root_ino: p.fs_ctx.root_ino,
        umask: p.fs_ctx.umask,
      },
      fd_table: { ofds, slots, },
      brk_base: p.brk_base,
      brk_cur: p.brk_cur,
      vma: p.vma.to_snapshot(),
      entry_pc: p.entry_pc,
      stack_sp: p.stack_sp,
      tls: p.tls,
      state: p.state,
      clear_child_tid: p.clear_child_tid,
      robust_list_head: p.robust_list_head,
      signals: p.signals.to_snapshot(),
      stdin_remaining: slice_fixed_readonly(p.stdin_data, p.stdin_pos),
      stdout_pending: flatten_chunks_readonly(p.stdout_chunks, p.stdout_len),
      stderr_pending: flatten_chunks_readonly(p.stderr_chunks, p.stderr_len),
    })
  })
  match err {
    Some(e) => return Err(e)
    None => ()
  }

  let pipes : Array[PipeSnapshot] = []
  for i = 0; i < self.pipes.length(); i = i + 1 {
    match self.pipes[i] {
      Some(pipe) => pipes.push({ pipe_id: i, ring: pipe.to_snapshot(), })
      None => ()
    }
  }
  let ptys : Array[PtySnapshot] = []
  for i = 0; i < self.ptys.length(); i = i + 1 {
    match self.ptys[i] {
      Some(pty) => ptys.push(pty.to_snapshot())
      None => ()
    }
  }
  Ok({
    proc: proc_snap,
    pipes,
    ptys,
    next_pid: self.next_pid,
    next_ofd_id: self.next_ofd_id,
  })
}

///|
/// Reconstruct an independent `ProcTable` from a `ProcTableSnapshot`.
/// Preserves intra-machine OFD aliasing (`dup`/`dup2`), exact FD numbers/flags/cloexec,
/// exact pipe & PTY IDs/queues/refcounts, and zero eager allocation for idle resources.
pub fn ProcTable::from_snapshot(snap : ProcTableSnapshot) -> ProcTable {
  let table = ProcTable::new()
  table.next_pid = snap.next_pid
  table.next_ofd_id = snap.next_ofd_id

  // Restore pipes at exact pipe_id indices
  for ps in snap.pipes {
    while table.pipes.length() <= ps.pipe_id {
      table.pipes.push(None)
    }
    table.pipes[ps.pipe_id] = Some(RingPipe::from_snapshot(ps.ring))
  }
  for i = 0; i < table.pipes.length(); i = i + 1 {
    if table.pipes[i] is None {
      table.free_pipes.push(i)
    }
  }

  // Restore PTYs at exact pty_id indices
  for ptysnap in snap.ptys {
    while table.ptys.length() <= ptysnap.id {
      table.ptys.push(None)
    }
    table.ptys[ptysnap.id] = Some(Pty::from_snapshot(ptysnap))
  }
  for i = 0; i < table.ptys.length(); i = i + 1 {
    if table.ptys[i] is None {
      table.free_ptys.push(i)
    }
  }

  // Restore Process with fresh independent OFDs preserving intra-machine aliasing
  match snap.proc {
    Some(ps) => {
      let live_ofds : Array[OpenFileDescription] = Array(
        capacity=ps.fd_table.ofds.length(),
      )
      for os in ps.fd_table.ofds {
        let ofd = table.new_ofd(os.kind, os.flags, offset=os.offset)
        ofd.refs = 0
        live_ofds.push(ofd)
      }
      let mut max_fd = -1
      for slot in ps.fd_table.slots {
        if slot.fd > max_fd {
          max_fd = slot.fd
        }
      }
      let fd_slots : Array[FdEntry?] = Array(capacity=max_fd + 1)
      for _i = 0; _i <= max_fd; _i = _i + 1 {
        fd_slots.push(None)
      }
      for slot in ps.fd_table.slots {
        let ofd = live_ofds[slot.ofd_id]
        ofd.refs = ofd.refs + 1
        fd_slots[slot.fd] = Some({ desc: ofd, cloexec: slot.cloexec, })
      }
      let vma = @mem.VmaAllocator::new(mmap_base=ps.vma.mmap_base)
      vma.restore_snapshot(ps.vma)
      let stdin_data = if ps.stdin_remaining.length() == 0 {
        FixedArray::make(0, b'\x00')
      } else {
        let n = ps.stdin_remaining.length()
        let arr = FixedArray::make(n, b'\x00')
        for i = 0; i < n; i = i + 1 {
          arr[i] = ps.stdin_remaining[i]
        }
        arr
      }
      let stdout_chunks : Array[Bytes] = []
      let stdout_len = ps.stdout_pending.length()
      if stdout_len > 0 {
        stdout_chunks.push(ps.stdout_pending)
      }
      let stderr_chunks : Array[Bytes] = []
      let stderr_len = ps.stderr_pending.length()
      if stderr_len > 0 {
        stderr_chunks.push(ps.stderr_pending)
      }
      let proc : Process = {
        pid: ps.pid,
        tgid: ps.tgid,
        ppid: ps.ppid,
        fs_ctx: {
          cwd: ps.fs_ctx.cwd,
          cwd_ino: ps.fs_ctx.cwd_ino,
          root_ino: ps.fs_ctx.root_ino,
          umask: ps.fs_ctx.umask,
          owners: 1,
        },
        fd_table: { slots: fd_slots, owners: 1, },
        brk_base: ps.brk_base,
        brk_cur: ps.brk_cur,
        vma,
        entry_pc: ps.entry_pc,
        stack_sp: ps.stack_sp,
        tls: ps.tls,
        state: ps.state,
        clear_child_tid: ps.clear_child_tid,
        robust_list_head: ps.robust_list_head,
        signals: SignalState::from_snapshot(ps.signals),
        stdin_data,
        stdin_pos: 0,
        stdout_chunks,
        stderr_chunks,
        stdout_len,
        stderr_len,
      }
      table.procs[ps.pid] = proc
      if table.next_pid <= ps.pid {
        table.next_pid = ps.pid + 1
      }
    }
    None => ()
  }
  table
}
