///|
/// M6.2 Regression tests: Inode lifetime (`open_refs` + `nlink`), `renameat2`
/// semantics (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`, cycles,
/// type mismatch, parent `nlink`, root protection), and inode-based `dirfd` / `cwd`.

///|
test "m6.2: P0-1 unlink and rename preserve open FD across slot reuse" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/a"))
  assert_true(mem.write_cstr(0x120, "/b"))
  let fda = match
    k.dispatch(
      pid,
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
    _ => -1
  }
  assert_true(mem.write_bytes(0x200, b"AAAA"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, fda, 0x200, 4, 0, 0, 0),
    Done(4),
  )
  // Unlink /a while fda is open
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_UNLINKAT, @abi.AT_FDCWD, 0x100, 0, 0, 0, 0),
    Done(0),
  )
  // Pathname /a must disappear
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FACCESSAT, @abi.AT_FDCWD, 0x100, 0, 0, 0, 0),
    Done(@abi.neg_errno(@abi.ENOENT)),
  )
  // Create /b (must NOT reuse /a's inode slot)
  let fdb = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x120,
      @abi.O_CREAT | @abi.O_RDWR | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(mem.write_bytes(0x210, b"BBBB"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, fdb, 0x210, 4, 0, 0, 0),
    Done(4),
  )
  // Write through old unlinked fda; /b must remain untouched
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, fda, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  assert_true(mem.write_bytes(0x220, b"XXXX"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, fda, 0x220, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PREAD64, fdb, 0x300, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(mem.read_bytes(0x300, 4), Some(b"BBBB"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PREAD64, fda, 0x310, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(mem.read_bytes(0x310, 4), Some(b"XXXX"))
  // Rename-replace /b over new /c while fdb is open
  assert_true(mem.write_cstr(0x140, "/c"))
  let fdc = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x140,
      @abi.O_CREAT | @abi.O_RDWR | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(mem.write_bytes(0x230, b"CCCC"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, fdc, 0x230, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x120,
      @abi.AT_FDCWD,
      0x140,
      0,
      0,
    ),
    Done(0),
  )
  // Old fdc still sees "CCCC"
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PREAD64, fdc, 0x320, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(mem.read_bytes(0x320, 4), Some(b"CCCC"))
  // Closing fda, fdb, fdc reclaims unlinked inodes cleanly
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, fda, 0, 0, 0, 0, 0), Done(0))
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, fdc, 0, 0, 0, 0, 0), Done(0))
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, fdb, 0, 0, 0, 0, 0), Done(0))
}

///|
test "m6.2: P1-3 renameat2 flags, cycle prevention, type mismatch, parent nlink, root" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/dir1"))
  assert_true(mem.write_cstr(0x110, "/dir1/sub"))
  assert_true(mem.write_cstr(0x120, "/dir2"))
  assert_true(mem.write_cstr(0x130, "/dir2/sub"))
  assert_true(mem.write_cstr(0x140, "/f1"))
  assert_true(mem.write_cstr(0x150, "/f2"))
  assert_true(mem.write_cstr(0x160, "/"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x100, 0o755, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x110, 0o755, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x120, 0o755, 0, 0, 0),
    Done(0),
  )
  // Root protection -> EBUSY
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x160,
      @abi.AT_FDCWD,
      0x150,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.EBUSY)),
  )
  // Cycle prevention: moving /dir1 into /dir1/sub -> EINVAL
  assert_true(mem.write_cstr(0x170, "/dir1/sub/self"))
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x100,
      @abi.AT_FDCWD,
      0x170,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  // Create /f1 and /f2
  let f1 = match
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
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(mem.write_bytes(0x200, b"ONE"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, f1, 0x200, 3, 0, 0, 0),
    Done(3),
  )
  let f2 = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x150,
      @abi.O_CREAT | @abi.O_RDWR,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(mem.write_bytes(0x210, b"TWO"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, f2, 0x210, 3, 0, 0, 0),
    Done(3),
  )
  // Type mismatch: file -> dir (EISDIR), dir -> file (ENOTDIR)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x140,
      @abi.AT_FDCWD,
      0x120,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.EISDIR)),
  )
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x120,
      @abi.AT_FDCWD,
      0x140,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.ENOTDIR)),
  )
  // Non-empty directory replacement -> ENOTEMPTY
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x120,
      @abi.AT_FDCWD,
      0x100,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.ENOTEMPTY)),
  )
  // RENAME_NOREPLACE -> EEXIST
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x140,
      @abi.AT_FDCWD,
      0x150,
      @abi.RENAME_NOREPLACE,
      0,
    ),
    Done(@abi.neg_errno(@abi.EEXIST)),
  )
  // Invalid flag combos & RENAME_WHITEOUT
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x140,
      @abi.AT_FDCWD,
      0x150,
      @abi.RENAME_NOREPLACE | @abi.RENAME_EXCHANGE,
      0,
    ),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x140,
      @abi.AT_FDCWD,
      0x150,
      @abi.RENAME_WHITEOUT,
      0,
    ),
    Done(@abi.neg_errno(@abi.EPERM)),
  )
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x140,
      @abi.AT_FDCWD,
      0x150,
      0x100,
      0,
    ),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  // RENAME_EXCHANGE swaps /f1 and /f2
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x140,
      @abi.AT_FDCWD,
      0x150,
      @abi.RENAME_EXCHANGE,
      0,
    ),
    Done(0),
  )
  let rf1 = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x140,
      @abi.O_RDONLY,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, rf1, 0x300, 3, 0, 0, 0),
    Done(3),
  )
  assert_eq(mem.read_bytes(0x300, 3), Some(b"TWO"))
  // Moving /dir1/sub -> /dir2/sub updates parent nlink counts
  let d1_before = k.fs.stat_inode(k.fs.resolve("/dir1").unwrap()).unwrap().nlink
  let d2_before = k.fs.stat_inode(k.fs.resolve("/dir2").unwrap()).unwrap().nlink
  assert_eq(d1_before, 3)
  assert_eq(d2_before, 2)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x110,
      @abi.AT_FDCWD,
      0x130,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.fs.stat_inode(k.fs.resolve("/dir1").unwrap()).unwrap().nlink,
    2,
  )
  assert_eq(
    k.fs.stat_inode(k.fs.resolve("/dir2").unwrap()).unwrap().nlink,
    3,
  )
}

///|
test "m6.2: P1-4 dirfd and cwd survive directory rename" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/olddir"))
  assert_true(mem.write_cstr(0x110, "/newdir"))
  assert_true(mem.write_cstr(0x120, "hello.txt"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x100, 0o755, 0, 0, 0),
    Done(0),
  )
  let dfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_RDONLY | @abi.O_DIRECTORY,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(k.dispatch(pid, mem, @abi.SYS_FCHDIR, dfd, 0, 0, 0, 0, 0), Done(0))
  // Rename /olddir -> /newdir while dfd and cwd point to it
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      @abi.AT_FDCWD,
      0x100,
      @abi.AT_FDCWD,
      0x110,
      0,
      0,
    ),
    Done(0),
  )
  // getcwd must reflect /newdir
  assert_eq(k.dispatch(pid, mem, @abi.SYS_GETCWD, 0x300, 64, 0, 0, 0, 0), Done(8))
  assert_eq(mem.read_cstr(0x300), Some("/newdir"))
  // openat(dfd, "hello.txt", O_CREAT) creates /newdir/hello.txt
  let hfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      dfd,
      0x120,
      @abi.O_CREAT | @abi.O_RDWR,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(hfd >= 3)
  assert_true(mem.write_cstr(0x130, "/newdir/hello.txt"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FACCESSAT, @abi.AT_FDCWD, 0x130, 0, 0, 0, 0),
    Done(0),
  )
}
