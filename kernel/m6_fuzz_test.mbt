///|
/// M6.5 Deterministic stateful fuzzing & invariant testing.
/// Fixed-seed xorshift64 generator exercises randomized sequences of
/// FD/OFD, VFS (`openat`/`mkdirat`/`unlinkat`/`renameat2`/`fchdir`/`getcwd`),
/// Pipe/Epoll, and PTY operations while asserting kernel invariants.

///|
fn fuzz_next(state : Ref[Int64]) -> Int32 {
  let mut x = state.val
  x = x ^ (x >> 12)
  x = x ^ (x << 25)
  x = x ^ (x >> 27)
  state.val = x
  let v = ((x * 0x2545_F491_4F6C_DD1DL) >> 32).to_int()
  if v < 0 {
    -v
  } else {
    v
  }
}

///|
test "m6.5: deterministic stateful fuzz - VFS and FD lifecycle invariants" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let rng = Ref(0xC0FFEE_1234_5678L)
  let paths = ["/a", "/b", "/c", "/d", "/d1", "/d2", "/d1/x", "/d2/y"]
  let open_fds : Array[Int32] = []
  for step = 0; step < 300; step = step + 1 {
    let op = fuzz_next(rng) % 7
    let p_idx = fuzz_next(rng) % paths.length()
    let p = paths[p_idx]
    assert_true(mem.write_cstr(0x100, p))
    match op {
      0 => {
        // openat O_CREAT | O_RDWR
        let flags = @abi.O_CREAT |
          (if (fuzz_next(rng) & 1) == 0 { @abi.O_RDWR } else { @abi.O_RDONLY })
        match
          k.dispatch(
            pid,
            mem,
            @abi.SYS_OPENAT,
            @abi.AT_FDCWD,
            0x100,
            flags,
            0o644,
            0,
            0,
          ) {
          Done(fd) => if fd >= 3 { open_fds.push(fd) }
          _ => fail("unexpected non-Done from openat")
        }
      }
      1 =>
        // mkdirat
        match
          k.dispatch(
            pid,
            mem,
            @abi.SYS_MKDIRAT,
            @abi.AT_FDCWD,
            0x100,
            0o755,
            0,
            0,
            0,
          ) {
          Done(_) => ()
          _ => fail("unexpected non-Done from mkdirat")
        }
      2 => {
        // unlinkat (file or dir)
        let uflags = if (fuzz_next(rng) & 1) == 0 {
          0
        } else {
          @abi.AT_REMOVEDIR
        }
        match
          k.dispatch(
            pid,
            mem,
            @abi.SYS_UNLINKAT,
            @abi.AT_FDCWD,
            0x100,
            uflags,
            0,
            0,
            0,
          ) {
          Done(_) => ()
          _ => fail("unexpected non-Done from unlinkat")
        }
      }
      3 => {
        // renameat2 with various flags
        let p2 = paths[fuzz_next(rng) % paths.length()]
        assert_true(mem.write_cstr(0x140, p2))
        let rflags = match fuzz_next(rng) % 4 {
          0 => 0
          1 => @abi.RENAME_NOREPLACE
          2 => @abi.RENAME_EXCHANGE
          _ => @abi.RENAME_WHITEOUT
        }
        match
          k.dispatch(
            pid,
            mem,
            @abi.SYS_RENAMEAT2,
            @abi.AT_FDCWD,
            0x100,
            @abi.AT_FDCWD,
            0x140,
            rflags,
            0,
          ) {
          Done(ret) =>
            if rflags == @abi.RENAME_WHITEOUT {
              assert_eq(ret, @abi.neg_errno(@abi.EPERM))
            }
          _ => fail("unexpected non-Done from renameat2")
        }
      }
      4 =>
        // dup / dup3 / fcntl F_SETFL / F_GETFL
        if open_fds.length() > 0 {
          let fd = open_fds[fuzz_next(rng) % open_fds.length()]
          match k.dispatch(pid, mem, @abi.SYS_DUP, fd, 0, 0, 0, 0, 0) {
            Done(nfd) => if nfd >= 3 { open_fds.push(nfd) }
            _ => ()
          }
          let _ = k.dispatch(
            pid,
            mem,
            @abi.SYS_FCNTL64,
            fd,
            @abi.F_SETFL,
            @abi.O_NONBLOCK | @abi.O_APPEND | @abi.O_WRONLY,
            0,
            0,
            0,
          )
        }
      5 =>
        // write/read on open fd
        if open_fds.length() > 0 {
          let fd = open_fds[fuzz_next(rng) % open_fds.length()]
          assert_true(mem.write_bytes(0x200, b"fuzz"))
          let _ = k.dispatch(pid, mem, @abi.SYS_WRITE, fd, 0x200, 4, 0, 0, 0)
          let _ = k.dispatch(pid, mem, @abi.SYS_READ, fd, 0x300, 4, 0, 0, 0)
        }
      _ =>
        // close random fd
        if open_fds.length() > 0 {
          let idx = fuzz_next(rng) % open_fds.length()
          let fd = open_fds.remove(idx)
          let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0)
        }
    }
    // Root "/" must always exist and remain a directory
    assert_true(k.fs.is_dir(@vfs.ROOT_INO))
  }
  // Cleanup remaining FDs cleanly
  for fd in open_fds {
    let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0)
  }
  // Root must still be resolvable
  assert_eq(k.fs.resolve("/"), Ok(@vfs.ROOT_INO))
}

///|
test "m6.5: deterministic stateful fuzz - Pipe, Epoll, and PTY invariants" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let rng = Ref(0xBEEF_CAFE_0001L)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, @abi.O_NONBLOCK, 0, 0, 0, 0),
    Done(0),
  )
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN | @abi.EPOLLET, 1L)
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
  let mut expected_in_pipe = 0
  for _i = 0; _i < 200; _i = _i + 1 {
    match fuzz_next(rng) % 3 {
      0 => {
        let len = fuzz_next(rng) % 32 + 1
        let _ = mem.write_bytes(0x300, b"0123456789abcdef0123456789abcdef")
        match k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x300, len, 0, 0, 0) {
          Done(n) => if n > 0 { expected_in_pipe = expected_in_pipe + n }
          _ => ()
        }
      }
      1 => {
        let len = fuzz_next(rng) % 32 + 1
        match k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x400, len, 0, 0, 0) {
          Done(n) => if n > 0 { expected_in_pipe = expected_in_pipe - n }
          _ => ()
        }
      }
      _ =>
        match
          k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x500, 4, 0, 0, 0) {
          Done(n) => assert_true(n >= 0 && n <= 4)
          _ => fail("unexpected non-Done from nonblocking epoll_pwait")
        }
    }
    assert_true(expected_in_pipe >= 0)
  }
  // PTY fuzz: canonical input, erase, VEOF, drain
  let pty = @proc.Pty::new(0)
  let dst = FixedArray::make(256, b'\x00')
  let one : FixedArray[Byte] = [b'a']
  for _i = 0; _i < 150; _i = _i + 1 {
    match fuzz_next(rng) % 5 {
      0 => {
        one[0] = (97 + fuzz_next(rng) % 26).to_byte()
        let _ = pty.master_write(one, 0, 1)
      }
      1 => {
        one[0] = b'\n'
        let _ = pty.master_write(one, 0, 1)
      }
      2 => {
        one[0] = b'\x7f'
        let _ = pty.master_write(one, 0, 1)
      }
      3 => {
        one[0] = b'\x04'
        let _ = pty.master_write(one, 0, 1)
      }
      _ => {
        let _ = pty.slave_read(dst, 0, 256)
      }
    }
    assert_true(pty.pending_m2s_bytes() >= 0)
    assert_true(pty.pending_s2m_bytes() >= 0)
  }
}
