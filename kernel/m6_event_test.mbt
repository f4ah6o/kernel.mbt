///|
/// M6.3 Regression tests: Epoll readiness generation counters (`EPOLLET`
/// transition tracking), `EPOLLONESHOT`, unconditional `EPOLLHUP`/`EPOLLERR`,
/// OFD-identity watch cleanup, and `pipe` zero-byte write semantics.

///|
test "m6.3: EPOLLET catches write-drain-write cycle and EPOLLONESHOT rearms" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // Create pipe
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0), Done(0))
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  // Create epoll
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  // Register rfd with EPOLLIN | EPOLLET
  @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN | @abi.EPOLLET, 42L)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_ADD,
      rfd,
      0x200,
      0,
      0,
    ),
    Done(0),
  )
  // Write 1 byte -> epoll_pwait fires once
  assert_true(mem.write_bytes(0x300, b"x"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x300, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
  let (ev1, data1) = @abi.decode_epoll_event(mem.raw(), 0x400)
  assert_eq(ev1, @abi.EPOLLIN)
  assert_eq(data1, 42L)
  // Without another write, EPOLLET must NOT re-fire while still readable
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(0),
  )
  // Drain then write again WITHOUT an intermediate epoll_wait
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x310, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x300, 1, 0, 0, 0),
    Done(1),
  )
  // Generation counter must catch the new edge!
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
  // maxevents <= 0 -> EINVAL
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 0, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  // Close wfd -> EPOLLHUP is always reported even if not requested
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, wfd, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
  let (ev2, _) = @abi.decode_epoll_event(mem.raw(), 0x400)
  assert_true((ev2 & @abi.EPOLLHUP) != 0)
  // EPOLLONESHOT disarms until EPOLL_CTL_MOD
  @abi.encode_epoll_event(
    mem.raw(),
    0x200,
    @abi.EPOLLIN | @abi.EPOLLONESHOT,
    99L,
  )
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_MOD,
      rfd,
      0x200,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(0),
  )
}

///|
test "m6.3: OFD watch cleanup on close/reuse and zero-byte pipe write with closed reader" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // Pipe zero-byte write with closed reader returns 0 (PIPE-07)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0), Done(0))
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, rfd, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x300, 0, 0, 0, 0),
    Done(0),
  )
  // Non-zero write still returns EPIPE
  assert_true(mem.write_bytes(0x300, b"z"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x300, 1, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EPIPE)),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, wfd, 0, 0, 0, 0, 0), Done(0))
  // Watch pipe, close rfd, open new regular file reusing same fd slot -> epoll must drop stale watch
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0), Done(0))
  let rfd2 = mem.read_u32(0x100).unwrap()
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN, 7L)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_ADD,
      rfd2,
      0x200,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, rfd2, 0, 0, 0, 0, 0), Done(0))
  assert_true(mem.write_cstr(0x120, "/reuse.txt"))
  let reused = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x120,
      @abi.O_CREAT | @abi.O_RDWR,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(reused, rfd2)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(0),
  )
}
