///|
/// Loopback `AF_UNIX` and `AF_INET` socket syscall implementations.
/// Uses `RingPipe` buffers for zero-shift stream transport and integrates with
/// `read`/`write`/`readv`/`writev`/`ppoll`/`epoll_pwait`.

///|
fn parse_sockaddr(
  guest : @mem.GuestMem,
  addr : Int32,
  addrlen : Int32,
) -> Result[@proc.SocketAddr, Int32] {
  if addrlen < 2 || !guest.in_bounds(addr, addrlen) {
    return Err(@abi.EINVAL)
  }
  let family = guest.read_u16(addr).unwrap_or(0)
  if family == @abi.AF_UNIX {
    let mut end = 2
    while end < addrlen && guest.read_u8(addr + end).unwrap_or(0) != 0 {
      end = end + 1
    }
    if end == 2 {
      return Err(@abi.EINVAL)
    }
    let buf = StringBuilder()
    for i = 2; i < end; i = i + 1 {
      buf.write_char(guest.read_u8(addr + i).unwrap_or(0).unsafe_to_char())
    }
    Ok(@proc.SocketAddr::Unix(buf.to_string()))
  } else if family == @abi.AF_INET {
    if addrlen < 8 {
      return Err(@abi.EINVAL)
    }
    // sockaddr_in: [0..2) family LE, [2..4) port BE, [4..8) ipv4 BE
    let b2 = guest.read_u8(addr + 2).unwrap_or(0)
    let b3 = guest.read_u8(addr + 3).unwrap_or(0)
    let b4 = guest.read_u8(addr + 4).unwrap_or(0)
    let b5 = guest.read_u8(addr + 5).unwrap_or(0)
    let b6 = guest.read_u8(addr + 6).unwrap_or(0)
    let b7 = guest.read_u8(addr + 7).unwrap_or(0)
    let port = (b2 << 8) | b3
    let ip = (b4 << 24) | (b5 << 16) | (b6 << 8) | b7
    Ok(@proc.SocketAddr::Inet(ip, port))
  } else {
    Err(@abi.EAFNOSUPPORT)
  }
}

///|
fn write_sockaddr(
  guest : @mem.GuestMem,
  addr : Int32,
  addrlen_ptr : Int32,
  saddr : @proc.SocketAddr,
) -> Result[Unit, Int32] {
  if addr == 0 || addrlen_ptr == 0 {
    return Ok(())
  }
  let max_len = match guest.read_u32(addrlen_ptr) {
    Some(n) => n
    None => return Err(@abi.EFAULT)
  }
  if max_len < 0 || !guest.in_bounds(addr, max_len) {
    return Err(@abi.EFAULT)
  }
  match saddr {
    Unix(path) => {
      let full_len = 2 + path.length() + 1
      if max_len >= 2 {
        let _ = guest.write_u16(addr, @abi.AF_UNIX)
      }
      let copy_n = if max_len - 2 < path.length() {
        if max_len > 2 {
          max_len - 2
        } else {
          0
        }
      } else {
        path.length()
      }
      for i = 0; i < copy_n; i = i + 1 {
        let _ = guest.write_u8(addr + 2 + i, path[i].to_int() & 0xff)
      }
      if 2 + copy_n < max_len {
        let _ = guest.write_u8(addr + 2 + copy_n, 0)
      }
      let _ = guest.write_u32(addrlen_ptr, full_len)
      Ok(())
    }
    Inet(ip, port) => {
      let full_len = 16
      let zero_n = if max_len < full_len { max_len } else { full_len }
      let _ = guest.zero_range(addr, zero_n)
      if max_len >= 2 {
        let _ = guest.write_u16(addr, @abi.AF_INET)
      }
      if max_len >= 4 {
        let _ = guest.write_u8(addr + 2, (port >> 8) & 0xff)
        let _ = guest.write_u8(addr + 3, port & 0xff)
      }
      if max_len >= 8 {
        let _ = guest.write_u8(addr + 4, (ip >> 24) & 0xff)
        let _ = guest.write_u8(addr + 5, (ip >> 16) & 0xff)
        let _ = guest.write_u8(addr + 6, (ip >> 8) & 0xff)
        let _ = guest.write_u8(addr + 7, ip & 0xff)
      }
      let _ = guest.write_u32(addrlen_ptr, full_len)
      Ok(())
    }
  }
}

///|
fn Kernel::socket_readiness(
  self : Kernel,
  sock_id : Int32,
  requested : Int32,
) -> Int32 {
  let sock = match self.procs.get_socket(sock_id) {
    Some(s) => s
    None => return @abi.POLLNVAL
  }
  match sock.state {
    Listening(_, queue) =>
      if queue.length() > 0 {
        requested & @abi.POLLIN
      } else {
        0
      }
    Connected(peer_id) => {
      let mut rev = 0
      if sock.rx.readable_bytes() > 0 {
        rev = rev | (requested & @abi.POLLIN)
      }
      if sock.rx.writers <= 0 || sock.shut_rd {
        rev = rev | @abi.POLLHUP
      }
      match self.procs.get_socket(peer_id) {
        Some(peer) =>
          if !sock.shut_wr && !peer.shut_rd && peer.rx.writable_bytes() > 0 {
            rev = rev | (requested & @abi.POLLOUT)
          }
        None => rev = rev | @abi.POLLHUP
      }
      rev
    }
    Closed => @abi.POLLHUP
    _ => 0
  }
}

///|
fn Kernel::socket_read(
  self : Kernel,
  sock_id : Int32,
  nonblock : Bool,
  guest : @mem.GuestMem,
  buf_addr : Int32,
  count : Int32,
) -> StepResult {
  let sock = match self.procs.get_socket(sock_id) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match sock.state {
    Connected(_) => {
      if sock.shut_rd {
        return Done(0)
      }
      match
        guest_stream_read(guest, buf_addr, count, fn(buf, off, len) {
          sock.rx.read_into(buf, off, len)
        }) {
        Ok(n) => Done(n)
        Err(e) =>
          if e == @abi.EAGAIN && !nonblock {
            Blocked(SocketRead(sock_id))
          } else {
            Done(@abi.neg_errno(e))
          }
      }
    }
    _ => Done(@abi.neg_errno(@abi.ENOTCONN))
  }
}

///|
fn Kernel::socket_write(
  self : Kernel,
  sock_id : Int32,
  nonblock : Bool,
  guest : @mem.GuestMem,
  buf_addr : Int32,
  count : Int32,
) -> StepResult {
  let sock = match self.procs.get_socket(sock_id) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match sock.state {
    Connected(peer_id) => {
      if sock.shut_wr {
        return Done(@abi.neg_errno(@abi.EPIPE))
      }
      let peer = match self.procs.get_socket(peer_id) {
        Some(p) => p
        None => return Done(@abi.neg_errno(@abi.EPIPE))
      }
      if peer.shut_rd {
        return Done(@abi.neg_errno(@abi.EPIPE))
      }
      match
        guest_stream_write(guest, buf_addr, count, fn(buf, off, len) {
          peer.rx.write_from(buf, off, len)
        }) {
        Ok(n) => Done(n)
        Err(e) =>
          if e == @abi.EAGAIN && !nonblock {
            Blocked(SocketWrite(sock_id))
          } else {
            Done(@abi.neg_errno(e))
          }
      }
    }
    _ => Done(@abi.neg_errno(@abi.ENOTCONN))
  }
}

///|
fn Kernel::sys_socket(
  self : Kernel,
  proc : @proc.Process,
  domain : Int32,
  raw_type : Int32,
) -> StepResult {
  if domain != @abi.AF_UNIX && domain != @abi.AF_INET {
    return Done(@abi.neg_errno(@abi.EAFNOSUPPORT))
  }
  let sock_type = raw_type & @abi.SOCK_TYPE_MASK
  if sock_type != @abi.SOCK_STREAM && sock_type != @abi.SOCK_DGRAM {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  let nonblock = if (raw_type & @abi.SOCK_NONBLOCK) != 0 {
    @abi.O_NONBLOCK
  } else {
    0
  }
  let cloexec = (raw_type & @abi.SOCK_CLOEXEC) != 0
  let sid = self.procs.create_socket(domain, sock_type)
  let entry = self.procs.new_fd_entry(
    Socket(sid),
    @abi.O_RDWR | nonblock,
    cloexec~,
  )
  match proc.alloc_fd(entry) {
    Ok(fd) => Done(fd)
    Err(e) => {
      self.procs.release_fd(entry)
      Done(@abi.neg_errno(e))
    }
  }
}

///|
fn Kernel::sys_socketpair(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  domain : Int32,
  raw_type : Int32,
  sv_addr : Int32,
) -> StepResult {
  if domain != @abi.AF_UNIX {
    return Done(@abi.neg_errno(@abi.EAFNOSUPPORT))
  }
  if !guest.in_bounds(sv_addr, 8) {
    return Done(@abi.neg_errno(@abi.EFAULT))
  }
  let sock_type = raw_type & @abi.SOCK_TYPE_MASK
  let nonblock = if (raw_type & @abi.SOCK_NONBLOCK) != 0 {
    @abi.O_NONBLOCK
  } else {
    0
  }
  let cloexec = (raw_type & @abi.SOCK_CLOEXEC) != 0
  let s0 = self.procs.create_socket(domain, sock_type)
  let s1 = self.procs.create_socket(domain, sock_type)
  match (self.procs.get_socket(s0), self.procs.get_socket(s1)) {
    (Some(a), Some(b)) => {
      a.state = Connected(s1)
      b.state = Connected(s0)
    }
    _ => return Done(@abi.neg_errno(@abi.ENOMEM))
  }
  let e0 = self.procs.new_fd_entry(Socket(s0), @abi.O_RDWR | nonblock, cloexec~)
  let e1 = self.procs.new_fd_entry(Socket(s1), @abi.O_RDWR | nonblock, cloexec~)
  let fd0 = match proc.alloc_fd(e0) {
    Ok(fd) => fd
    Err(e) => {
      self.procs.release_fd(e0)
      self.procs.release_fd(e1)
      return Done(@abi.neg_errno(e))
    }
  }
  let fd1 = match proc.alloc_fd(e1) {
    Ok(fd) => fd
    Err(e) => {
      let _ = self.procs.close_fd(proc.pid, fd0)
      self.procs.release_fd(e1)
      return Done(@abi.neg_errno(e))
    }
  }
  let _ = guest.write_u32(sv_addr, fd0)
  let _ = guest.write_u32(sv_addr + 4, fd1)
  Done(0)
}

///|
fn Kernel::sys_bind(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  addr : Int32,
  addrlen : Int32,
) -> StepResult {
  let sid = match proc.get_fd(fd) {
    Some(e) =>
      match e.desc.kind {
        Socket(id) => id
        _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
      }
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let sock = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let parsed = match parse_sockaddr(guest, addr, addrlen) {
    Ok(a) => a
    Err(e) => return Done(@abi.neg_errno(e))
  }
  match parsed {
    Unix(path) => {
      if sock.domain != @abi.AF_UNIX {
        return Done(@abi.neg_errno(@abi.EAFNOSUPPORT))
      }
      let norm = @vfs.normalize_path(proc.fs_ctx.cwd, path)
      if self.procs.unix_listeners.contains(norm) {
        return Done(@abi.neg_errno(@abi.EADDRINUSE))
      }
      let saddr = @proc.SocketAddr::Unix(norm)
      sock.state = Bound(saddr)
      sock.local_addr = Some(saddr)
      self.procs.unix_listeners[norm] = sid
      Done(0)
    }
    Inet(ip, raw_port) => {
      if sock.domain != @abi.AF_INET {
        return Done(@abi.neg_errno(@abi.EAFNOSUPPORT))
      }
      let port = if raw_port == 0 {
        self.procs.alloc_ephemeral_port()
      } else {
        raw_port
      }
      if self.procs.inet_listeners.contains(port) && !sock.reuse_addr {
        return Done(@abi.neg_errno(@abi.EADDRINUSE))
      }
      let bound_ip = if ip == 0 { 0x7f000001 } else { ip }
      let saddr = @proc.SocketAddr::Inet(bound_ip, port)
      sock.state = Bound(saddr)
      sock.local_addr = Some(saddr)
      self.procs.inet_listeners[port] = sid
      Done(0)
    }
  }
}

///|
fn Kernel::sys_listen(
  self : Kernel,
  proc : @proc.Process,
  fd : Int32,
) -> StepResult {
  let sid = match proc.get_fd(fd) {
    Some(e) =>
      match e.desc.kind {
        Socket(id) => id
        _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
      }
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let sock = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match sock.state {
    Bound(saddr) => {
      sock.state = Listening(saddr, [])
      Done(0)
    }
    Listening(_, _) => Done(0)
    _ => Done(@abi.neg_errno(@abi.EINVAL))
  }
}

///|
fn Kernel::sys_connect(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  addr : Int32,
  addrlen : Int32,
) -> StepResult {
  let sid = match proc.get_fd(fd) {
    Some(e) =>
      match e.desc.kind {
        Socket(id) => id
        _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
      }
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let client = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match client.state {
    Connected(_) => return Done(@abi.neg_errno(@abi.EISCONN))
    _ => ()
  }
  let target = match parse_sockaddr(guest, addr, addrlen) {
    Ok(a) => a
    Err(e) => return Done(@abi.neg_errno(e))
  }
  let listener_id = match target {
    Unix(path) => {
      let norm = @vfs.normalize_path(proc.fs_ctx.cwd, path)
      match self.procs.unix_listeners.get(norm) {
        Some(id) => id
        None => return Done(@abi.neg_errno(@abi.ECONNREFUSED))
      }
    }
    Inet(_, port) =>
      match self.procs.inet_listeners.get(port) {
        Some(id) => id
        None => return Done(@abi.neg_errno(@abi.ECONNREFUSED))
      }
  }
  let listener = match self.procs.get_socket(listener_id) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.ECONNREFUSED))
  }
  match listener.state {
    Listening(listen_addr, queue) => {
      let server_peer_id = self.procs.create_socket(
        listener.domain,
        listener.sock_type,
      )
      match self.procs.get_socket(server_peer_id) {
        Some(srv) => {
          srv.state = Connected(sid)
          srv.local_addr = Some(listen_addr)
          if client.local_addr is None && client.domain == @abi.AF_INET {
            let cport = self.procs.alloc_ephemeral_port()
            client.local_addr = Some(@proc.SocketAddr::Inet(0x7f000001, cport))
          }
          srv.peer_addr = client.local_addr
          client.state = Connected(server_peer_id)
          client.peer_addr = Some(listen_addr)
          queue.push(server_peer_id)
          Done(0)
        }
        None => Done(@abi.neg_errno(@abi.ENOMEM))
      }
    }
    _ => Done(@abi.neg_errno(@abi.ECONNREFUSED))
  }
}

///|
fn Kernel::sys_accept(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  addr : Int32,
  addrlen_ptr : Int32,
  flags : Int32,
) -> StepResult {
  let entry = match proc.get_fd(fd) {
    Some(e) => e
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let sid = match entry.desc.kind {
    Socket(id) => id
    _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
  }
  let listener = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let accepted_id = match listener.state {
    Listening(_, queue) =>
      if queue.length() == 0 {
        if (entry.desc.flags & @abi.O_NONBLOCK) != 0 {
          return Done(@abi.neg_errno(@abi.EAGAIN))
        }
        return Blocked(SocketAccept(sid))
      } else {
        queue.remove(0)
      }
    _ => return Done(@abi.neg_errno(@abi.EINVAL))
  }
  let nonblock = if (flags & @abi.SOCK_NONBLOCK) != 0 {
    @abi.O_NONBLOCK
  } else {
    0
  }
  let cloexec = (flags & @abi.SOCK_CLOEXEC) != 0
  let new_entry = self.procs.new_fd_entry(
    Socket(accepted_id),
    @abi.O_RDWR | nonblock,
    cloexec~,
  )
  let new_fd = match proc.alloc_fd(new_entry) {
    Ok(nfd) => nfd
    Err(e) => {
      self.procs.release_fd(new_entry)
      return Done(@abi.neg_errno(e))
    }
  }
  if addr != 0 && addrlen_ptr != 0 {
    match self.procs.get_socket(accepted_id) {
      Some(s) =>
        match s.peer_addr {
          Some(paddr) =>
            match write_sockaddr(guest, addr, addrlen_ptr, paddr) {
              Ok(_) => ()
              Err(e) => return Done(@abi.neg_errno(e))
            }
          None => ()
        }
      None => ()
    }
  }
  Done(new_fd)
}

///|
fn Kernel::sys_sendto(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  buf_addr : Int32,
  len : Int32,
) -> StepResult {
  if len < 0 || !guest.in_bounds(buf_addr, len) {
    return Done(@abi.neg_errno(@abi.EFAULT))
  }
  let entry = match proc.get_fd(fd) {
    Some(e) => e
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match entry.desc.kind {
    Socket(sid) =>
      self.socket_write(
        sid,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        len,
      )
    _ => Done(@abi.neg_errno(@abi.ENOTSOCK))
  }
}

///|
fn Kernel::sys_recvfrom(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  buf_addr : Int32,
  len : Int32,
) -> StepResult {
  if len < 0 || !guest.in_bounds(buf_addr, len) {
    return Done(@abi.neg_errno(@abi.EFAULT))
  }
  let entry = match proc.get_fd(fd) {
    Some(e) => e
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  match entry.desc.kind {
    Socket(sid) =>
      self.socket_read(
        sid,
        (entry.desc.flags & @abi.O_NONBLOCK) != 0,
        guest,
        buf_addr,
        len,
      )
    _ => Done(@abi.neg_errno(@abi.ENOTSOCK))
  }
}

///|
fn Kernel::sys_shutdown(
  self : Kernel,
  proc : @proc.Process,
  fd : Int32,
  how : Int32,
) -> StepResult {
  let sid = match proc.get_fd(fd) {
    Some(e) =>
      match e.desc.kind {
        Socket(id) => id
        _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
      }
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let sock = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  if how != @abi.SHUT_RD && how != @abi.SHUT_WR && how != @abi.SHUT_RDWR {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if how == @abi.SHUT_RD || how == @abi.SHUT_RDWR {
    sock.shut_rd = true
  }
  if how == @abi.SHUT_WR || how == @abi.SHUT_RDWR {
    sock.shut_wr = true
    match sock.state {
      Connected(peer_id) =>
        match self.procs.get_socket(peer_id) {
          Some(peer) => peer.close_rx_writer()
          None => ()
        }
      _ => ()
    }
  }
  Done(0)
}

///|
fn Kernel::sys_getname(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  addr : Int32,
  addrlen_ptr : Int32,
  is_peer : Bool,
) -> StepResult {
  let sid = match proc.get_fd(fd) {
    Some(e) =>
      match e.desc.kind {
        Socket(id) => id
        _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
      }
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let sock = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let target = if is_peer { sock.peer_addr } else { sock.local_addr }
  match target {
    Some(saddr) =>
      match write_sockaddr(guest, addr, addrlen_ptr, saddr) {
        Ok(_) => Done(0)
        Err(e) => Done(@abi.neg_errno(e))
      }
    None => if is_peer { Done(@abi.neg_errno(@abi.ENOTCONN)) } else { Done(0) }
  }
}

///|
fn Kernel::sys_setsockopt(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  level : Int32,
  optname : Int32,
  optval : Int32,
  optlen : Int32,
) -> StepResult {
  let sid = match proc.get_fd(fd) {
    Some(e) =>
      match e.desc.kind {
        Socket(id) => id
        _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
      }
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let sock = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  if level == @abi.SOL_SOCKET && optname == @abi.SO_REUSEADDR {
    if optlen < 4 || !guest.in_bounds(optval, 4) {
      return Done(@abi.neg_errno(@abi.EINVAL))
    }
    sock.reuse_addr = guest.read_u32(optval).unwrap_or(0) != 0
  }
  Done(0)
}

///|
fn Kernel::sys_getsockopt(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  fd : Int32,
  level : Int32,
  optname : Int32,
  optval : Int32,
  optlen_ptr : Int32,
) -> StepResult {
  let sid = match proc.get_fd(fd) {
    Some(e) =>
      match e.desc.kind {
        Socket(id) => id
        _ => return Done(@abi.neg_errno(@abi.ENOTSOCK))
      }
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  let sock = match self.procs.get_socket(sid) {
    Some(s) => s
    None => return Done(@abi.neg_errno(@abi.EBADF))
  }
  if !guest.in_bounds(optval, 4) || !guest.in_bounds(optlen_ptr, 4) {
    return Done(@abi.neg_errno(@abi.EFAULT))
  }
  let val = if level == @abi.SOL_SOCKET && optname == @abi.SO_REUSEADDR {
    if sock.reuse_addr {
      1
    } else {
      0
    }
  } else {
    0
  }
  let _ = guest.write_u32(optval, val)
  let _ = guest.write_u32(optlen_ptr, 4)
  Done(0)
}
