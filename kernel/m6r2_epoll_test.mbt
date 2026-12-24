///|
/// M6 Round 2 — P1 regression tests for epoll OFD weak-ref lifetime,
/// `(fd, ofd_id)` keying, `EPOLL_CTL_DEL(dup)` -> `ENOENT`, and round-robin fairness.

///|
test "m6r2-p1: epoll keeps watch alive after close(orig) when dup exists" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0), Done(0))
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  let dup_rfd = match k.dispatch(pid, mem, @abi.SYS_DUP3, rfd, 10, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("dup3 failed")
  }
  assert_eq(dup_rfd, 10)
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("epoll_create1 failed")
  }
  @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN, 0xCAFE_L)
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
  // Close original fd; dup_rfd still keeps the OFD alive
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, rfd, 0, 0, 0, 0, 0), Done(0))
  // EPOLL_CTL_DEL on dup_rfd must return ENOENT even though original was closed
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_DEL,
      dup_rfd,
      0,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.ENOENT)),
  )
  // Writing to wfd must still deliver event for the surviving OFD
  assert_true(mem.write_cstr(0x300, "hi"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x300, 2, 0, 0, 0),
    Done(2),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
  let (rev, rdata) = @abi.decode_epoll_event(mem.raw(), 0x400)
  assert_eq(rev, @abi.EPOLLIN)
  assert_eq(rdata, 0xCAFE_L)
  // Closing the last reference (dup_rfd) automatically removes the watch
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_CLOSE, dup_rfd, 0, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(0),
  )
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, wfd, 0, 0, 0, 0, 0)
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, epfd, 0, 0, 0, 0, 0)
}

///|
test "m6r2-p1: epoll allows EPOLL_CTL_ADD on reused fd with distinct OFD" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0), Done(0))
  let r1 = mem.read_u32(0x100).unwrap()
  let w1 = mem.read_u32(0x104).unwrap()
  let dup_r1 = match k.dispatch(pid, mem, @abi.SYS_DUP3, r1, 12, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("dup3 failed")
  }
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("epoll_create1 failed")
  }
  @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN, 101_L)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_ADD,
      r1,
      0x200,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, r1, 0, 0, 0, 0, 0), Done(0))
  // New pipe reuses numeric fd r1
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x108, 0, 0, 0, 0, 0), Done(0))
  let r2 = mem.read_u32(0x108).unwrap()
  let w2 = mem.read_u32(0x10c).unwrap()
  assert_eq(r2, r1)
  @abi.encode_epoll_event(mem.raw(), 0x220, @abi.EPOLLIN, 202_L)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_ADD,
      r2,
      0x220,
      0,
      0,
    ),
    Done(0),
  )
  // Both OFDs deliver independently
  assert_true(mem.write_cstr(0x300, "x"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, w1, 0x300, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, w2, 0x300, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(2),
  )
  let (_, d1) = @abi.decode_epoll_event(mem.raw(), 0x400)
  let (_, d2) = @abi.decode_epoll_event(
    mem.raw(),
    0x400 + @abi.EPOLL_EVENT_SIZE,
  )
  assert_true((d1 == 101_L && d2 == 202_L) || (d1 == 202_L && d2 == 101_L))
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, dup_r1, 0, 0, 0, 0, 0)
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, w1, 0, 0, 0, 0, 0)
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, r2, 0, 0, 0, 0, 0)
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, w2, 0, 0, 0, 0, 0)
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, epfd, 0, 0, 0, 0, 0)
}

///|
test "m6r2-p1: epoll round-robin fairness under maxevents truncation" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("epoll_create1 failed")
  }
  assert_true(mem.write_cstr(0x300, "z"))
  for i = 0; i < 4; i = i + 1 {
    let paddr = 0x100 + i * 8
    assert_eq(
      k.dispatch(pid, mem, @abi.SYS_PIPE2, paddr, 0, 0, 0, 0, 0),
      Done(0),
    )
    let r = mem.read_u32(paddr).unwrap()
    let w = mem.read_u32(paddr + 4).unwrap()
    @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN, i.to_int64())
    assert_eq(
      k.dispatch(
        pid,
        mem,
        @abi.SYS_EPOLL_CTL,
        epfd,
        @abi.EPOLL_CTL_ADD,
        r,
        0x200,
        0,
        0,
      ),
      Done(0),
    )
    assert_eq(
      k.dispatch(pid, mem, @abi.SYS_WRITE, w, 0x300, 1, 0, 0, 0),
      Done(1),
    )
  }
  // Poll with maxevents=2 three times: expects [0,1], [2,3], [0,1]
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 2, 0, 0, 0),
    Done(2),
  )
  let (_, a0) = @abi.decode_epoll_event(mem.raw(), 0x400)
  let (_, a1) = @abi.decode_epoll_event(
    mem.raw(),
    0x400 + @abi.EPOLL_EVENT_SIZE,
  )
  assert_eq(a0, 0_L)
  assert_eq(a1, 1_L)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 2, 0, 0, 0),
    Done(2),
  )
  let (_, b0) = @abi.decode_epoll_event(mem.raw(), 0x400)
  let (_, b1) = @abi.decode_epoll_event(
    mem.raw(),
    0x400 + @abi.EPOLL_EVENT_SIZE,
  )
  assert_eq(b0, 2_L)
  assert_eq(b1, 3_L)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 2, 0, 0, 0),
    Done(2),
  )
  let (_, c0) = @abi.decode_epoll_event(mem.raw(), 0x400)
  let (_, c1) = @abi.decode_epoll_event(
    mem.raw(),
    0x400 + @abi.EPOLL_EVENT_SIZE,
  )
  assert_eq(c0, 0_L)
  assert_eq(c1, 1_L)
}
