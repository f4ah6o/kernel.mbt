///|
/// M6 Round 2 — P0 regression tests for `FdTable` shared ownership,
/// `CLONE_FILES`, copy-on-exec unsharing for `CLOEXEC`, and resource reclamation.

///|
test "m6r2-p0: CLONE_FILES child exit keeps parent FD open and usable" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/shared.txt"))
  let fd = match
    k.dispatch(
      parent,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_CREAT | @abi.O_RDWR | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => fail("openat failed")
  }
  assert_true(mem.write_bytes(0x200, b"HELLO"))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_WRITE, fd, 0x200, 5, 0, 0, 0),
    Done(5),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_LSEEK, fd, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  // Clone with CLONE_FILES
  let child = match
    k.dispatch(parent, mem, @abi.SYS_CLONE, @abi.CLONE_FILES, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("clone failed")
  }
  // Child exits — MUST NOT destroy parent's shared FdTable!
  match k.dispatch(child, mem, @abi.SYS_EXIT, 0, 0, 0, 0, 0, 0) {
    Exited(0) => ()
    _ => fail("child exit failed")
  }
  // Parent can still read from fd
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, fd, 0x300, 5, 0, 0, 0),
    Done(5),
  )
  assert_eq(mem.read_bytes(0x300, 5), Some(b"HELLO"))
}

///|
test "m6r2-p0: CLONE_FILES parent exit keeps child FD open and usable" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/p_exit.txt"))
  let fd = match
    k.dispatch(
      parent,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_CREAT | @abi.O_RDWR | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => fail("openat failed")
  }
  assert_true(mem.write_bytes(0x200, b"WORLD"))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_WRITE, fd, 0x200, 5, 0, 0, 0),
    Done(5),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_LSEEK, fd, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  let child = match
    k.dispatch(parent, mem, @abi.SYS_CLONE, @abi.CLONE_FILES, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("clone failed")
  }
  match k.dispatch(parent, mem, @abi.SYS_EXIT, 0, 0, 0, 0, 0, 0) {
    Exited(0) => ()
    _ => fail("parent exit failed")
  }
  assert_eq(
    k.dispatch(child, mem, @abi.SYS_READ, fd, 0x300, 5, 0, 0, 0),
    Done(5),
  )
  assert_eq(mem.read_bytes(0x300, 5), Some(b"WORLD"))
  // Exiting final owner releases the table and its FDs
  match k.dispatch(child, mem, @abi.SYS_EXIT, 0, 0, 0, 0, 0, 0) {
    Exited(0) => ()
    _ => fail("child exit failed")
  }
}

///|
test "m6r2-p0: CLONE_FILES child open/close/dup3 visible to parent and no OFD leak" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let child = match
    k.dispatch(parent, mem, @abi.SYS_CLONE, @abi.CLONE_FILES, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("clone failed")
  }
  // Child opens file -> parent sees it
  assert_true(mem.write_cstr(0x100, "/child_open.txt"))
  let fd = match
    k.dispatch(
      child,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_CREAT | @abi.O_RDWR | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => fail("child openat failed")
  }
  assert_true(mem.write_bytes(0x200, b"ABC"))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_WRITE, fd, 0x200, 3, 0, 0, 0),
    Done(3),
  )
  // Child dup3s fd to slot 7 -> parent sees slot 7
  assert_eq(k.dispatch(child, mem, @abi.SYS_DUP3, fd, 7, 0, 0, 0, 0), Done(7))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_LSEEK, 7, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, 7, 0x300, 3, 0, 0, 0),
    Done(3),
  )
  assert_eq(mem.read_bytes(0x300, 3), Some(b"ABC"))
  // Child closes fd -> parent gets EBADF on fd, slot 7 still alive
  assert_eq(k.dispatch(child, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, fd, 0x300, 1, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EBADF)),
  )
  assert_eq(k.dispatch(parent, mem, @abi.SYS_CLOSE, 7, 0, 0, 0, 0, 0), Done(0))
  // Pipe EOF after final writer close across CLONE_FILES
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0),
    Done(0),
  )
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  assert_eq(k.dispatch(child, mem, @abi.SYS_CLOSE, wfd, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, rfd, 0x300, 8, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_CLOSE, rfd, 0, 0, 0, 0, 0),
    Done(0),
  )
}

///|
test "m6r2-p0: clone without CLONE_FILES has independent tables and shared OFDs" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/fork.txt"))
  let fd = match
    k.dispatch(
      parent,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_CREAT | @abi.O_RDWR | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => fail("openat failed")
  }
  assert_true(mem.write_bytes(0x200, b"1234"))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_WRITE, fd, 0x200, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_LSEEK, fd, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  // Clone WITHOUT CLONE_FILES
  let child = match k.dispatch(parent, mem, @abi.SYS_CLONE, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("clone failed")
  }
  // Shared OFD offset: child reads 1 byte ('1'), parent reads next byte ('2')
  assert_eq(
    k.dispatch(child, mem, @abi.SYS_READ, fd, 0x300, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(mem.read_bytes(0x300, 1), Some(b"1"))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, fd, 0x301, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(mem.read_bytes(0x301, 1), Some(b"2"))
  // Independent FD tables: child closes fd, parent still reads '3'
  assert_eq(k.dispatch(child, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, fd, 0x302, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(mem.read_bytes(0x302, 1), Some(b"3"))
  // Repeated clone & exit stress
  for _i = 0; _i < 16; _i = _i + 1 {
    let c = match
      k.dispatch(parent, mem, @abi.SYS_CLONE, @abi.CLONE_FILES, 0, 0, 0, 0, 0) {
      Done(v) => v
      _ => fail("stress clone failed")
    }
    match k.dispatch(c, mem, @abi.SYS_EXIT, 0, 0, 0, 0, 0, 0) {
      Exited(0) => ()
      _ => fail("stress exit failed")
    }
  }
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, fd, 0x303, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(mem.read_bytes(0x303, 1), Some(b"4"))
}
