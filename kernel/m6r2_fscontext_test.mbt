///|
/// M6 Round 2 — P1 regression tests for `FsContext`, `CLONE_FS`,
/// `cwd_ino` inheritance on `clone`, and deleted-`cwd` inode lifetime.

///|
test "m6r2-p1: clone inherits parent cwd_ino" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/work"))
  assert_eq(
    k.dispatch(
      parent,
      mem,
      @abi.SYS_MKDIRAT,
      @abi.AT_FDCWD,
      0x100,
      0o755,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_CHDIR, 0x100, 0, 0, 0, 0, 0),
    Done(0),
  )
  let child = match k.dispatch(parent, mem, @abi.SYS_CLONE, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("clone failed")
  }
  assert_true(mem.write_cstr(0x120, "child.txt"))
  let fd = match
    k.dispatch(
      child,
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
    _ => fail("child openat failed")
  }
  assert_eq(k.dispatch(child, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0), Done(0))
  assert_true(k.fs.resolve("/work/child.txt") is Ok(_))
  assert_eq(k.fs.resolve("/child.txt"), Err(@abi.ENOENT))
}

///|
test "m6r2-p1: deleted cwd retains inode slot and rejects creation with ENOENT" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/a"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x100, 0o755, 0, 0, 0),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CHDIR, 0x100, 0, 0, 0, 0, 0), Done(0))
  let a_ino = match k.fs.resolve("/a") {
    Ok(i) => i
    Err(_) => fail("resolve /a failed")
  }
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_UNLINKAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.AT_REMOVEDIR,
      0,
      0,
      0,
    ),
    Done(0),
  )
  // Creating /b must NOT reuse /a's inode slot while pid still holds /a as cwd
  assert_true(mem.write_cstr(0x120, "/b"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x120, 0o755, 0, 0, 0),
    Done(0),
  )
  let b_ino = match k.fs.resolve("/b") {
    Ok(i) => i
    Err(_) => fail("resolve /b failed")
  }
  assert_true(a_ino != b_ino)
  // getcwd on deleted cwd returns ENOENT
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_GETCWD, 0x200, 128, 0, 0, 0, 0),
    Done(@abi.neg_errno(@abi.ENOENT)),
  )
  // openat(O_CREAT) inside deleted cwd returns ENOENT
  assert_true(mem.write_cstr(0x140, "ghost.txt"))
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x140,
      @abi.O_CREAT | @abi.O_RDWR,
      0o644,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.ENOENT)),
  )
}

///|
test "m6r2-p1: CLONE_FS shares cwd while non-CLONE_FS keeps independent cwd" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/d1"))
  assert_true(mem.write_cstr(0x120, "/d2"))
  assert_eq(
    k.dispatch(
      parent,
      mem,
      @abi.SYS_MKDIRAT,
      @abi.AT_FDCWD,
      0x100,
      0o755,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(
      parent,
      mem,
      @abi.SYS_MKDIRAT,
      @abi.AT_FDCWD,
      0x120,
      0o755,
      0,
      0,
      0,
    ),
    Done(0),
  )
  let shared_child = match
    k.dispatch(parent, mem, @abi.SYS_CLONE, @abi.CLONE_FS, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("CLONE_FS clone failed")
  }
  assert_eq(
    k.dispatch(shared_child, mem, @abi.SYS_CHDIR, 0x100, 0, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_GETCWD, 0x200, 64, 0, 0, 0, 0),
    Done(4),
  )
  assert_eq(mem.read_cstr(0x200), Some("/d1"))
  // Non-CLONE_FS child has independent cwd
  let indep_child = match
    k.dispatch(parent, mem, @abi.SYS_CLONE, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => fail("indep clone failed")
  }
  assert_eq(
    k.dispatch(indep_child, mem, @abi.SYS_CHDIR, 0x120, 0, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_GETCWD, 0x200, 64, 0, 0, 0, 0),
    Done(4),
  )
  assert_eq(mem.read_cstr(0x200), Some("/d1"))
  assert_eq(
    k.dispatch(indep_child, mem, @abi.SYS_GETCWD, 0x240, 64, 0, 0, 0, 0),
    Done(4),
  )
  assert_eq(mem.read_cstr(0x240), Some("/d2"))
}
