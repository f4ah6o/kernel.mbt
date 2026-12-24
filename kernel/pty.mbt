///|
/// Kernel PTY / TTY device operations (`/dev/ptmx`, `/dev/pts/<id>`, `ioctl`, `read`/`write`, `epoll`).

///|
/// Allocate a new PTY pair inside the kernel and return its PTY id.
pub fn Kernel::create_pty(
  self : Kernel,
  rows~ : Int32 = 24,
  cols~ : Int32 = 80,
) -> Int32 {
  self.procs.create_pty(rows~, cols~)
}

///|
/// Attach a PTY slave to process `pid`'s stdin (0), stdout (1), and stderr (2),
/// and set the PTY's foreground process group (`pgid`) to `pid`.
pub fn Kernel::attach_pty_stdio(
  self : Kernel,
  pid : Int32,
  pty_id : Int32,
) -> Result[Unit, Int32] {
  let proc = match self.procs.get(pid) {
    Some(p) => p
    None => return Err(@abi.ESRCH)
  }
  let pty = match self.procs.get_pty(pty_id) {
    Some(t) => t
    None => return Err(@abi.ENOENT)
  }
  pty.pgid = pid
  let stdin_entry = self.procs.new_fd_entry(PtySlave(pty_id), @abi.O_RDONLY)
  let stdout_entry = self.procs.new_fd_entry(PtySlave(pty_id), @abi.O_WRONLY)
  let stderr_entry = self.procs.new_fd_entry(PtySlave(pty_id), @abi.O_WRONLY)
  self.procs.retain_resource(PtySlave(pty_id))
  self.procs.retain_resource(PtySlave(pty_id))
  self.procs.retain_resource(PtySlave(pty_id))
  for pair in [(0, stdin_entry), (1, stdout_entry), (2, stderr_entry)] {
    let (fd, entry) = pair
    match proc.set_fd(fd, entry) {
      Ok(prev) =>
        match prev {
          Some(old) => self.procs.release_fd(old)
          None => ()
        }
      Err(e) => return Err(e)
    }
  }
  Ok(())
}

///|
/// Write raw host/terminal-emulator input bytes into a PTY master (runs line discipline + echo).
/// If `ISIG` triggers `SIGINT` (Ctrl-C), queues `SIGINT` to the PTY's foreground `pgid`.
pub fn Kernel::pty_master_input(
  self : Kernel,
  pty_id : Int32,
  data : Bytes,
) -> Int32 {
  let pty = match self.procs.get_pty(pty_id) {
    Some(t) => t
    None => return @abi.neg_errno(@abi.ENOENT)
  }
  let n = data.length()
  let arr = FixedArray::make(n, b'\x00')
  @abi.blit_from_bytes(arr, 0, data, 0, n)
  let (written, sig) = pty.master_write(arr, 0, n)
  if sig != 0 {
    let _ = self.send_signal(pty.pgid, sig)
  }
  written
}

///|
/// Drain all currently buffered PTY slave -> master output bytes for host terminal rendering.
pub fn Kernel::pty_master_drain(self : Kernel, pty_id : Int32) -> Bytes {
  let pty = match self.procs.get_pty(pty_id) {
    Some(t) => t
    None => return b""
  }
  let avail = pty.s2m.readable_bytes()
  if avail <= 0 {
    return b""
  }
  let buf = FixedArray::make(avail, b'\x00')
  match pty.s2m.read_into(buf, 0, avail) {
    Ok(n) =>
      if n == avail {
        Bytes::from_array(buf)
      } else {
        let trimmed = FixedArray::make(n, b'\x00')
        @abi.blit_bytes(trimmed, 0, buf, 0, n)
        Bytes::from_array(trimmed)
      }
    Err(_) => b""
  }
}

///|
/// Resize a PTY window (host terminal resize -> `TIOCGWINSZ` sees updated rows/cols).
pub fn Kernel::pty_resize(
  self : Kernel,
  pty_id : Int32,
  rows : Int32,
  cols : Int32,
) -> Bool {
  match self.procs.get_pty(pty_id) {
    Some(pty) => {
      pty.rows = rows
      pty.cols = cols
      true
    }
    None => false
  }
}

///|
fn parse_pts_id(abs_path : String) -> Int32? {
  // Match "/dev/pts/<digits>"
  let prefix = "/dev/pts/"
  if abs_path.length() <= prefix.length() {
    return None
  }
  for i = 0; i < prefix.length(); i = i + 1 {
    if abs_path[i] != prefix[i] {
      return None
    }
  }
  let mut val : Int32 = 0
  for i = prefix.length(); i < abs_path.length(); i = i + 1 {
    let c = abs_path[i].to_int()
    if c < 48 || c > 57 {
      return None
    }
    val = val * 10 + (c - 48)
  }
  Some(val)
}

///|
fn Kernel::try_open_pty_device(
  self : Kernel,
  proc : @proc.Process,
  abs_path : String,
  flags : Int32,
) -> StepResult? {
  if abs_path == "/dev/ptmx" {
    let pty_id = self.procs.create_pty(rows=self.tty_rows, cols=self.tty_cols)
    let entry = self.procs.new_fd_entry(
      PtyMaster(pty_id),
      flags,
      cloexec=(flags & @abi.O_CLOEXEC) != 0,
    )
    return Some(
      match proc.alloc_fd(entry) {
        Ok(fd) => Done(fd)
        Err(e) => {
          self.procs.release_fd(entry)
          Done(@abi.neg_errno(e))
        }
      },
    )
  }
  match parse_pts_id(abs_path) {
    Some(pty_id) =>
      match self.procs.get_pty(pty_id) {
        Some(pty) =>
          if pty.locked {
            Some(Done(@abi.neg_errno(@abi.EIO)))
          } else {
            let entry = self.procs.new_fd_entry(
              PtySlave(pty_id),
              flags,
              cloexec=(flags & @abi.O_CLOEXEC) != 0,
            )
            self.procs.retain_resource(PtySlave(pty_id))
            Some(
              match proc.alloc_fd(entry) {
                Ok(fd) => Done(fd)
                Err(e) => {
                  self.procs.release_fd(entry)
                  Done(@abi.neg_errno(e))
                }
              },
            )
          }
        None => Some(Done(@abi.neg_errno(@abi.ENOENT)))
      }
    None => None
  }
}

///|
fn Kernel::pty_readiness(
  self : Kernel,
  is_master : Bool,
  pty_id : Int32,
  requested : Int32,
) -> Int32 {
  match self.procs.get_pty(pty_id) {
    None => @abi.POLLNVAL
    Some(pty) => {
      let mut rev = 0
      if is_master {
        if pty.s2m.readable_bytes() > 0 {
          rev = rev | (requested & @abi.POLLIN)
        }
        if pty.m2s.writable_bytes() > 0 {
          rev = rev | (requested & @abi.POLLOUT)
        }
        if pty.slave_refs <= 0 {
          rev = rev | @abi.POLLHUP
        }
      } else {
        if pty.m2s.readable_bytes() > 0 {
          rev = rev | (requested & @abi.POLLIN)
        }
        if pty.s2m.writable_bytes() > 0 {
          rev = rev | (requested & @abi.POLLOUT)
        }
        if pty.master_refs <= 0 {
          rev = rev | @abi.POLLHUP
        }
      }
      rev
    }
  }
}

///|
fn Kernel::pty_read(
  self : Kernel,
  is_master : Bool,
  pty_id : Int32,
  nonblock : Bool,
  guest : @mem.GuestMem,
  buf_addr : Int32,
  count : Int32,
) -> StepResult {
  let pty = match self.procs.get_pty(pty_id) {
    Some(t) => t
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let res = if is_master {
    guest_stream_read(guest, buf_addr, count, fn(buf, off, len) {
      pty.master_read(buf, off, len)
    })
  } else {
    guest_stream_read(guest, buf_addr, count, fn(buf, off, len) {
      pty.slave_read(buf, off, len)
    })
  }
  match res {
    Ok(n) => Done(n)
    Err(e) =>
      if e == @abi.EAGAIN && !nonblock {
        Blocked(PtyRead(pty_id))
      } else {
        Done(@abi.neg_errno(e))
      }
  }
}

///|
fn Kernel::pty_write(
  self : Kernel,
  is_master : Bool,
  pty_id : Int32,
  nonblock : Bool,
  guest : @mem.GuestMem,
  buf_addr : Int32,
  count : Int32,
) -> StepResult {
  let pty = match self.procs.get_pty(pty_id) {
    Some(t) => t
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  if is_master {
    let mut total = 0
    let mut last_sig : Int32 = 0
    let _ = guest.with_read_page_slices(buf_addr, count, fn(page, off, len) {
      let (w, sig) = pty.master_write(page, off, len)
      total = total + w
      if sig != 0 {
        last_sig = sig
      }
      Ok(len)
    })
    if last_sig != 0 {
      let _ = self.send_signal(pty.pgid, last_sig)
    }
    Done(total)
  } else {
    match
      guest_stream_write(guest, buf_addr, count, fn(buf, off, len) {
        pty.slave_write(buf, off, len)
      }) {
      Ok(n) => Done(n)
      Err(e) =>
        if e == @abi.EAGAIN && !nonblock {
          Blocked(PtyWrite(pty_id))
        } else {
          Done(@abi.neg_errno(e))
        }
    }
  }
}

///|
fn Kernel::pty_ioctl(
  self : Kernel,
  is_master : Bool,
  pty_id : Int32,
  req : Int32,
  argp : Int32,
  guest : @mem.GuestMem,
) -> StepResult {
  let pty = match self.procs.get_pty(pty_id) {
    Some(t) => t
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match req {
    @abi.TIOCGWINSZ => {
      if !guest.in_bounds(argp, @abi.WINSIZE_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      guest_write_struct(guest, argp, @abi.WINSIZE_SIZE, fn(buf, off) {
        @abi.encode_winsize(buf, off, pty.rows, pty.cols)
      })
      Done(0)
    }
    @abi.TIOCSWINSZ => {
      if !guest.in_bounds(argp, @abi.WINSIZE_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let (rows, cols) = guest_read_struct(guest, argp, @abi.WINSIZE_SIZE, fn(
        buf,
        off,
      ) {
        @abi.decode_winsize(buf, off)
      })
      pty.rows = rows
      pty.cols = cols
      Done(0)
    }
    @abi.TCGETS => {
      if !guest.in_bounds(argp, @abi.TERMIOS_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      guest_write_struct(guest, argp, @abi.TERMIOS_SIZE, fn(buf, off) {
        @abi.encode_termios(
          buf,
          off,
          pty.iflag,
          pty.oflag,
          pty.cflag,
          pty.lflag,
          pty.cc,
        )
      })
      Done(0)
    }
    @abi.TCSETS | @abi.TCSETSW | @abi.TCSETSF => {
      if !guest.in_bounds(argp, @abi.TERMIOS_SIZE) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let (iflag, oflag, cflag, lflag) = guest_read_struct(
        guest,
        argp,
        @abi.TERMIOS_SIZE,
        fn(buf, off) { @abi.decode_termios(buf, off, pty.cc) },
      )
      pty.iflag = iflag
      pty.oflag = oflag
      pty.cflag = cflag
      pty.lflag = lflag
      if req == @abi.TCSETSF {
        pty.canon_buf.clear()
      }
      Done(0)
    }
    @abi.TIOCGPGRP => {
      if !guest.in_bounds(argp, 4) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let _ = guest.write_u32(argp, pty.pgid)
      Done(0)
    }
    @abi.TIOCSPGRP => {
      if !guest.in_bounds(argp, 4) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      pty.pgid = guest.read_u32(argp).unwrap_or(pty.pgid)
      Done(0)
    }
    @abi.TIOCGPTN => {
      if !is_master {
        return Done(@abi.neg_errno(@abi.ENOTTY))
      }
      if !guest.in_bounds(argp, 4) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let _ = guest.write_u32(argp, pty.id)
      Done(0)
    }
    @abi.TIOCSPTLCK => {
      if !is_master {
        return Done(@abi.neg_errno(@abi.ENOTTY))
      }
      if !guest.in_bounds(argp, 4) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let lock_val = guest.read_u32(argp).unwrap_or(0)
      pty.locked = lock_val != 0
      Done(0)
    }
    @abi.FIONREAD => {
      if !guest.in_bounds(argp, 4) {
        return Done(@abi.neg_errno(@abi.EFAULT))
      }
      let avail = if is_master {
        pty.s2m.readable_bytes() + pty.pending_s2m_bytes()
      } else {
        pty.m2s.readable_bytes() + pty.pending_m2s_bytes()
      }
      let _ = guest.write_u32(argp, avail)
      Done(0)
    }
    _ => Done(@abi.neg_errno(@abi.ENOTTY))
  }
}
