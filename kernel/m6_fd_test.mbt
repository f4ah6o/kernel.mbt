///|
/// M6.1 Regression tests: Open File Description (OFD) sharing, access mode
/// enforcement, `dup`/`dup3`/`fcntl` semantics, `O_APPEND`/`O_TRUNC`/`O_NONBLOCK`,
/// and `clone` / `CLONE_FILES` descriptor lifecycle.

///|
test "m6.1: OFD shared offset, flags, independent cloexec, and independent open" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/shared.txt"))
  let fd1 = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_CREAT | @abi.O_RDWR | @abi.O_TRUNC | @abi.O_CLOEXEC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(fd1, 3)
  // F_GETFL must strip O_CREAT, O_TRUNC, O_CLOEXEC
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, fd1, @abi.F_GETFL, 0, 0, 0, 0),
    Done(@abi.O_RDWR),
  )
  // F_GETFD has FD_CLOEXEC
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, fd1, @abi.F_GETFD, 0, 0, 0, 0),
    Done(@abi.FD_CLOEXEC),
  )
  // Write "abcdef"
  assert_true(mem.write_bytes(0x200, b"abcdef"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, fd1, 0x200, 6, 0, 0, 0),
    Done(6),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, fd1, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  // dup(fd1) shares OFD, clears FD_CLOEXEC
  let fd2 = match k.dispatch(pid, mem, @abi.SYS_DUP, fd1, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  assert_eq(fd2, 4)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, fd2, @abi.F_GETFD, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, fd1, @abi.F_GETFD, 0, 0, 0, 0),
    Done(@abi.FD_CLOEXEC),
  )
  // Reading 1 byte from fd1 advances fd2 offset
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, fd1, 0x300, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(mem.read_bytes(0x300, 1), Some(b"a"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, fd2, 0x300, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(mem.read_bytes(0x300, 1), Some(b"b"))
  // lseek on fd2 reflects on fd1
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, fd2, 4, @abi.SEEK_SET, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, fd1, 0, @abi.SEEK_CUR, 0, 0, 0),
    Done(4),
  )
  // F_SETFL shares status flags and preserves access mode
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_FCNTL64,
      fd1,
      @abi.F_SETFL,
      @abi.O_NONBLOCK | @abi.O_APPEND | @abi.O_RDONLY | @abi.O_CREAT,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, fd2, @abi.F_GETFL, 0, 0, 0, 0),
    Done(@abi.O_RDWR | @abi.O_NONBLOCK | @abi.O_APPEND),
  )
  // Closing fd1 leaves fd2 usable
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, fd1, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, fd2, 0x300, 2, 0, 0, 0),
    Done(2),
  )
  assert_eq(mem.read_bytes(0x300, 2), Some(b"ef"))
  // Independent open has separate offset
  let fd3 = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_RDONLY,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, fd3, 0, @abi.SEEK_CUR, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, fd3, 0x300, 2, 0, 0, 0),
    Done(2),
  )
  assert_eq(mem.read_bytes(0x300, 2), Some(b"ab"))
}

///|
test "m6.1: access mode EBADF, F_SETFL masking, dup3 and F_DUPFD validation" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/mode.txt"))
  assert_true(mem.write_bytes(0x200, b"12345"))
  // Create file O_WRONLY
  let wfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_CREAT | @abi.O_WRONLY | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x200, 5, 0, 0, 0),
    Done(5),
  )
  // read & pread on O_WRONLY -> EBADF
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, wfd, 0x300, 2, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EBADF)),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PREAD64, wfd, 0x300, 2, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EBADF)),
  )
  // Open O_RDONLY
  let rfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_RDONLY,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  // write, pwrite, ftruncate on O_RDONLY -> EBADF / EINVAL
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, rfd, 0x200, 1, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EBADF)),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PWRITE64, rfd, 0x200, 1, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EBADF)),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FTRUNCATE64, rfd, 0, 0, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  // F_SETFL trying to upgrade O_RDONLY to O_WRONLY is ignored
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_FCNTL64,
      rfd,
      @abi.F_SETFL,
      @abi.O_WRONLY | @abi.O_APPEND | @abi.O_TRUNC,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, rfd, @abi.F_GETFL, 0, 0, 0, 0),
    Done(@abi.O_RDONLY | @abi.O_APPEND),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, rfd, 0x200, 1, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EBADF)),
  )
  // dup3 rejects same fd and invalid flags
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_DUP3, rfd, rfd, 0, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_DUP3, rfd, 8, @abi.O_NONBLOCK, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_DUP3, rfd, 8, @abi.O_CLOEXEC, 0, 0, 0),
    Done(8),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, 8, @abi.F_GETFD, 0, 0, 0, 0),
    Done(@abi.FD_CLOEXEC),
  )
  // F_DUPFD rejects negative min_fd; F_DUPFD_CLOEXEC sets FD_CLOEXEC
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, rfd, @abi.F_DUPFD, -1, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  let dfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_FCNTL64,
      rfd,
      @abi.F_DUPFD_CLOEXEC,
      12,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(dfd >= 12)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCNTL64, dfd, @abi.F_GETFD, 0, 0, 0, 0),
    Done(@abi.FD_CLOEXEC),
  )
  // pipe2 rejects invalid flags
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x400, @abi.O_TRUNC, 0, 0, 0, 0),
    Done(@abi.neg_errno(@abi.EINVAL)),
  )
  // O_APPEND always writes at end even after lseek(0)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_FCNTL64,
      wfd,
      @abi.F_SETFL,
      @abi.O_APPEND,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, wfd, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  assert_true(mem.write_bytes(0x210, b"XY"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x210, 2, 0, 0, 0),
    Done(2),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, wfd, 0, @abi.SEEK_CUR, 0, 0, 0),
    Done(7),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x300, 7, 0, 0, 0),
    Done(7),
  )
  assert_eq(mem.read_bytes(0x300, 7), Some(b"12345XY"))
}

///|
test "m6.1: clone shares OFD without CLONE_FILES and shares FD table with CLONE_FILES" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_true(mem.write_cstr(0x100, "/clone.txt"))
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
    _ => -1
  }
  assert_true(mem.write_bytes(0x200, b"012345"))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_WRITE, fd, 0x200, 6, 0, 0, 0),
    Done(6),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_LSEEK, fd, 0, @abi.SEEK_SET, 0, 0, 0),
    Done(0),
  )
  // Fork-like clone (no CLONE_FILES): shares OFD offset, separate FD table
  let child1 = match k.dispatch(parent, mem, @abi.SYS_CLONE, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  assert_eq(
    k.dispatch(child1, mem, @abi.SYS_READ, fd, 0x300, 2, 0, 0, 0),
    Done(2),
  )
  assert_eq(mem.read_bytes(0x300, 2), Some(b"01"))
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_LSEEK, fd, 0, @abi.SEEK_CUR, 0, 0, 0),
    Done(2),
  )
  assert_eq(k.dispatch(child1, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0), Done(0))
  // Parent's FD is still open and valid
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, fd, 0x300, 2, 0, 0, 0),
    Done(2),
  )
  assert_eq(mem.read_bytes(0x300, 2), Some(b"23"))
  // Thread clone with CLONE_FILES shares FD table directly
  let child2 = match
    k.dispatch(
      parent,
      mem,
      @abi.SYS_CLONE,
      @abi.CLONE_THREAD | @abi.CLONE_FILES,
      0,
      0,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  let extra_fd = match
    k.dispatch(child2, mem, @abi.SYS_DUP, fd, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_READ, extra_fd, 0x300, 2, 0, 0, 0),
    Done(2),
  )
  assert_eq(mem.read_bytes(0x300, 2), Some(b"45"))
}
