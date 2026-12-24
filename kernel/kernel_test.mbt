///|
test "abi: statx, stat64, dirent64, timespec64, utsname encoding" {
  let buf = FixedArray::make(512, b'\x00')
  let st : @abi.FileStat = {
    ino: 42,
    mode: @abi.S_IFREG | 0o644,
    nlink: 1,
    size: 1234,
    blksize: 4096,
    blocks: 3,
    atime_sec: 1700000001L,
    mtime_sec: 1700000002L,
    ctime_sec: 1700000003L,
  }
  @abi.encode_statx(buf, 0, st)
  assert_eq(@abi.read_u32_le(buf, 0), @abi.STATX_BASIC_STATS)
  assert_eq(@abi.read_u16_le(buf, 28), @abi.S_IFREG | 0o644)
  assert_eq(@abi.read_u64_le(buf, 32), 42L)
  assert_eq(@abi.read_u64_le(buf, 40), 1234L)
  @abi.encode_stat64(buf, 0, st)
  assert_eq(@abi.read_u64_le(buf, 8), 42L)
  assert_eq(@abi.read_u64_le(buf, 48), 1234L)
  @abi.encode_timespec64(buf, 0, 1_700_000_000_123_456_789L)
  assert_eq(@abi.read_u64_le(buf, 0), 1_700_000_000L)
  assert_eq(@abi.read_u64_le(buf, 8), 123_456_789L)
  let rec = @abi.encode_dirent64(buf, 0, 64, 7, 1, @abi.DT_REG, b"hello.txt")
  assert_eq(rec, 32)
  assert_eq(@abi.read_u64_le(buf, 0), 7L)
  assert_eq(@abi.read_u16_le(buf, 16), 32)
  assert_eq(buf[18], @abi.DT_REG)
}

///|
test "vfs: path normalization and MemFS CRUD" {
  assert_eq(@vfs.normalize_path("/", "a/b/../c/./d"), "/a/c/d")
  assert_eq(@vfs.normalize_path("/work", "../etc//hosts"), "/etc/hosts")
  assert_eq(@vfs.normalize_path("/a/b", "../../.."), "/")
  let fs = @vfs.MemFs::new()
  assert_true(fs.mkdir("/tmp", 0o755) is Ok(_))
  assert_true(fs.mkdir("/tmp", 0o755) is Err(@abi.EEXIST))
  let _ = fs.write_file_bytes("/tmp/a.txt", b"hello world")
  assert_true(fs.rename("/tmp/a.txt", "/tmp/b.txt") is Ok(_))
  assert_true(fs.resolve("/tmp/a.txt") is Err(@abi.ENOENT))
  let ino = fs.resolve("/tmp/b.txt").unwrap()
  assert_eq(fs.file_size(ino), 11)
  assert_true(fs.unlink("/tmp", true) is Err(@abi.ENOTEMPTY))
  assert_true(fs.unlink("/tmp/b.txt", false) is Ok(_))
  assert_true(fs.unlink("/tmp", true) is Ok(_))
}

///|
test "kernel: file I/O, pread/pwrite, writev/readv, statx, getdents64" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // mkdir /work and chdir /work
  assert_true(mem.write_cstr(0x100, "/work"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x100, 0o755, 0, 0, 0),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CHDIR, 0x100, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_GETCWD, 0x200, 64, 0, 0, 0, 0),
    Done(6),
  )
  assert_eq(mem.read_cstr(0x200), Some("/work"))
  // openat("data.bin", O_RDWR|O_CREAT|O_TRUNC)
  assert_true(mem.write_cstr(0x100, "data.bin"))
  let fd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_RDWR | @abi.O_CREAT | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(fd, 3)
  // writev two chunks: "hello " + "kernel"
  assert_true(mem.write_bytes(0x300, b"hello "))
  assert_true(mem.write_bytes(0x310, b"kernel"))
  assert_true(mem.write_u32(0x400, 0x300))
  assert_true(mem.write_u32(0x404, 6))
  assert_true(mem.write_u32(0x408, 0x310))
  assert_true(mem.write_u32(0x40c, 6))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITEV, fd, 0x400, 2, 0, 0, 0),
    Done(12),
  )
  // pread64 at offset 6
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PREAD64, fd, 0x500, 6, 6, 0, 0),
    Done(6),
  )
  assert_eq(mem.read_bytes(0x500, 6), Some(b"kernel"))
  // statx
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_STATX,
      @abi.AT_FDCWD,
      0x100,
      0,
      @abi.STATX_BASIC_STATS,
      0x600,
      0,
    ),
    Done(0),
  )
  assert_eq(mem.read_u64(0x600 + 40), Some(12L))
  // ftruncate64 -> 5 bytes
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FTRUNCATE64, fd, 5, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_LSEEK, fd, 0, @abi.SEEK_END, 0, 0, 0),
    Done(5),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0), Done(0))
  // open directory and read getdents64
  assert_true(mem.write_cstr(0x100, "."))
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
  assert_true(dfd >= 3)
  let dent_bytes = match
    k.dispatch(pid, mem, @abi.SYS_GETDENTS64, dfd, 0x700, 512, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  assert_true(dent_bytes > 0)
  // Second getdents64 returns 0 (EOF)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_GETDENTS64, dfd, 0x700, 512, 0, 0, 0),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, dfd, 0, 0, 0, 0, 0), Done(0))
}

///|
test "kernel: RingPipe, dup3, ppoll, blocking vs EAGAIN, EOF and EPIPE" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0), Done(0))
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  // Empty blocking pipe returns Blocked(PipeRead)
  assert_true(
    k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x200, 16, 0, 0, 0) is Blocked(_),
  )
  // Write data then read back
  assert_true(mem.write_bytes(0x300, b"fast-pipe"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x300, 9, 0, 0, 0),
    Done(9),
  )
  // ppoll reports POLLIN ready on rfd
  assert_true(mem.write_u32(0x400, rfd))
  @abi.write_u16_le(mem.raw(), 0x404, @abi.POLLIN)
  @abi.write_u16_le(mem.raw(), 0x406, 0)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PPOLL, 0x400, 1, 0, 0, 0, 0), Done(1))
  assert_eq(@abi.read_u16_le(mem.raw(), 0x406), @abi.POLLIN)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x200, 9, 0, 0, 0),
    Done(9),
  )
  assert_eq(mem.read_bytes(0x200, 9), Some(b"fast-pipe"))
  // dup3 write end to fd 10, close original wfd -> still has writer
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_DUP3, wfd, 10, @abi.O_CLOEXEC, 0, 0, 0),
    Done(10),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, wfd, 0, 0, 0, 0, 0), Done(0))
  assert_true(
    k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x200, 4, 0, 0, 0) is Blocked(_),
  )
  // Close last writer -> EOF (0)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, 10, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x200, 4, 0, 0, 0),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, rfd, 0, 0, 0, 0, 0), Done(0))
}

///|
test "kernel: brk, mmap2, mremap, spawn, exit_group, wait4, vDSO, batch" {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let child = k.spawn(ppid=parent)
  let mem = @mem.GuestMem::new(65536)
  // brk query & grow
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_BRK, 0, 0, 0, 0, 0, 0),
    Done(0x10000),
  )
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_BRK, 0x20000, 0, 0, 0, 0, 0),
    Done(0x20000),
  )
  // mmap2
  let mapped = match
    k.dispatch(parent, mem, @abi.SYS_MMAP2, 0, 8192, 3, 0x22, -1, 0) {
    Done(addr) => addr
    _ => -1
  }
  assert_eq(mapped, 0x400000)
  // wait4 WNOHANG while child running -> 0; blocking wait4 -> Blocked
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_WAIT4, child, 0x100, @abi.WNOHANG, 0, 0, 0),
    Done(0),
  )
  assert_true(
    k.dispatch(parent, mem, @abi.SYS_WAIT4, child, 0x100, 0, 0, 0, 0)
    is Blocked(_),
  )
  // child exits with code 42
  assert_eq(
    k.dispatch(child, mem, @abi.SYS_EXIT_GROUP, 42, 0, 0, 0, 0, 0),
    Exited(42),
  )
  // parent reaps child
  assert_eq(
    k.dispatch(parent, mem, @abi.SYS_WAIT4, -1, 0x100, 0, 0, 0, 0),
    Done(child),
  )
  assert_eq(mem.read_u32(0x100), Some(42 << 8))
  // vDSO sync
  k.advance_clock(500_000L)
  assert_true(k.sync_vdso(parent, mem, 0x200))
  assert_eq(mem.read_u32(0x200), Some(parent))
  assert_eq(mem.read_u64(0x200 + 16), Some(500_000L))
  // dispatch_batch
  let reqs : Array[@kernel.SyscallReq] = [
    { nr: @abi.SYS_GETPID, a0: 0, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0, },
    { nr: @abi.SYS_GETPPID, a0: 0, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0, },
    { nr: @abi.SYS_GETRANDOM, a0: 0x300, a1: 16, a2: 0, a3: 0, a4: 0, a5: 0, },
  ]
  let out : Array[Int32] = []
  assert_eq(k.dispatch_batch(parent, mem, reqs, out), Done(3))
  assert_eq(out, [parent, 0, 16])
}
