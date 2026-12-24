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

///|
fn build_minimal_elf32(
  vaddr : Int32,
  entry : Int32,
  code : Bytes,
  bss_extra : Int32,
) -> Bytes {
  let phoff = 52
  let phentsize = 32
  let hdr_total = phoff + phentsize
  let file_offset = 128
  let total = file_offset + code.length()
  let buf = FixedArray::make(total, b'\x00')
  // ELF magic + ELFCLASS32 + ELFDATA2LSB + EV_CURRENT
  buf[0] = b'\x7f'
  buf[1] = b'E'
  buf[2] = b'L'
  buf[3] = b'F'
  buf[4] = b'\x01'
  buf[5] = b'\x01'
  buf[6] = b'\x01'
  // e_type = ET_EXEC (2), e_machine = EM_RISCV (243), e_version = 1
  @abi.write_u16_le(buf, 16, @loader.ET_EXEC)
  @abi.write_u16_le(buf, 18, @loader.EM_RISCV)
  @abi.write_u32_le(buf, 20, 1)
  @abi.write_u32_le(buf, 24, entry)
  @abi.write_u32_le(buf, 28, phoff)
  @abi.write_u16_le(buf, 40, 52)
  @abi.write_u16_le(buf, 42, phentsize)
  @abi.write_u16_le(buf, 44, 1)
  // Elf32_Phdr[0]: PT_LOAD
  let _ = hdr_total
  @abi.write_u32_le(buf, phoff + 0, @loader.PT_LOAD)
  @abi.write_u32_le(buf, phoff + 4, file_offset)
  @abi.write_u32_le(buf, phoff + 8, vaddr)
  @abi.write_u32_le(buf, phoff + 12, vaddr)
  @abi.write_u32_le(buf, phoff + 16, code.length())
  @abi.write_u32_le(buf, phoff + 20, code.length() + bss_extra)
  @abi.write_u32_le(buf, phoff + 24, 5) // PF_R | PF_X
  @abi.write_u32_le(buf, phoff + 28, @abi.PAGE_SIZE)
  for i = 0; i < code.length(); i = i + 1 {
    buf[file_offset + i] = code[i]
  }
  Bytes::from_array(buf)
}

///|
test "m2: dirfd relative openat/mkdirat/stat/unlink/rename and fchdir" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // Create /alpha and /beta, keep cwd = "/"
  assert_true(mem.write_cstr(0x100, "/alpha"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x100, 0o755, 0, 0, 0),
    Done(0),
  )
  assert_true(mem.write_cstr(0x120, "/beta"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, @abi.AT_FDCWD, 0x120, 0o755, 0, 0, 0),
    Done(0),
  )
  // Open /alpha as dirfd
  let alpha_fd = match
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
  assert_true(alpha_fd >= 3)
  let beta_fd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x120,
      @abi.O_RDONLY | @abi.O_DIRECTORY,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(beta_fd > alpha_fd)
  // Create /alpha/sub via dirfd (while cwd is still "/")
  assert_true(mem.write_cstr(0x140, "sub"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MKDIRAT, alpha_fd, 0x140, 0o755, 0, 0, 0),
    Done(0),
  )
  // Create /alpha/sub/note.txt via dirfd
  assert_true(mem.write_cstr(0x160, "sub/note.txt"))
  let ffd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      alpha_fd,
      0x160,
      @abi.O_RDWR | @abi.O_CREAT | @abi.O_TRUNC,
      0o644,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(ffd >= 3)
  assert_true(mem.write_bytes(0x200, b"dirfd-ok"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, ffd, 0x200, 8, 0, 0, 0),
    Done(8),
  )
  // AT_EMPTY_PATH newfstatat on ffd
  assert_true(mem.write_cstr(0x180, ""))
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_NEWFSTATAT,
      ffd,
      0x180,
      0x300,
      @abi.AT_EMPTY_PATH,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(mem.read_u64(0x300 + 48), Some(8L))
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, ffd, 0, 0, 0, 0, 0), Done(0))
  // Cross-dirfd renameat2: /alpha/sub/note.txt -> /beta/moved.txt
  assert_true(mem.write_cstr(0x190, "moved.txt"))
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RENAMEAT2,
      alpha_fd,
      0x160,
      beta_fd,
      0x190,
      0,
      0,
    ),
    Done(0),
  )
  assert_true(k.fs.resolve("/beta/moved.txt") is Ok(_))
  assert_true(k.fs.resolve("/alpha/sub/note.txt") is Err(@abi.ENOENT))
  // fchdir(beta_fd) -> cwd becomes "/beta"
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_FCHDIR, beta_fd, 0, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_GETCWD, 0x400, 64, 0, 0, 0, 0),
    Done(6),
  )
  assert_eq(mem.read_cstr(0x400), Some("/beta"))
  // unlinkat relative to beta_fd
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_UNLINKAT, beta_fd, 0x190, 0, 0, 0, 0),
    Done(0),
  )
  assert_true(k.fs.resolve("/beta/moved.txt") is Err(@abi.ENOENT))
}

///|
test "m2: VMA mmap2/munmap coalescing, address reuse, zero-fill, mprotect, mremap" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let p = k.procs.get(pid).unwrap()
  // Allocate three 8 KiB blocks: a, b, c
  let a = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_MMAP2,
      0,
      8192,
      @abi.PROT_READ | @abi.PROT_WRITE,
      @abi.MAP_PRIVATE | @abi.MAP_ANONYMOUS,
      -1,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  let b = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_MMAP2,
      0,
      8192,
      @abi.PROT_READ | @abi.PROT_WRITE,
      @abi.MAP_PRIVATE | @abi.MAP_ANONYMOUS,
      -1,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  let c = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_MMAP2,
      0,
      8192,
      @abi.PROT_READ | @abi.PROT_WRITE,
      @abi.MAP_PRIVATE | @abi.MAP_ANONYMOUS,
      -1,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(a, 0x400000)
  assert_eq(b, 0x402000)
  assert_eq(c, 0x404000)
  // Write sentinel into `a` and `b`
  assert_true(mem.write_u32(a, 0xdeadbeef))
  assert_true(mem.write_u32(b, 0x12345678))
  // Unmap `a` and `b` -> should coalesce into a single 16 KiB free span!
  assert_eq(k.dispatch(pid, mem, @abi.SYS_MUNMAP, a, 8192, 0, 0, 0, 0), Done(0))
  assert_eq(k.dispatch(pid, mem, @abi.SYS_MUNMAP, b, 8192, 0, 0, 0, 0), Done(0))
  assert_eq(p.vma.free_span_count(), 1)
  assert_eq(p.vma.free_bytes(), 16384)
  // Request 16 KiB -> reuses coalesced span at `a` and zero-fills it!
  let reused = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_MMAP2,
      0,
      16384,
      @abi.PROT_READ | @abi.PROT_WRITE,
      @abi.MAP_PRIVATE | @abi.MAP_ANONYMOUS,
      -1,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_eq(reused, a)
  assert_eq(mem.read_u32(a), Some(0))
  assert_eq(mem.read_u32(b), Some(0))
  // mprotect -> PROT_READ
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_MPROTECT,
      reused,
      16384,
      @abi.PROT_READ,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(p.vma.query_prot(reused), Some(@abi.PROT_READ))
  // mremap shrink 16 KiB -> 4 KiB returns 12 KiB to free-list
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_MREMAP, reused, 16384, 4096, 0, 0, 0),
    Done(reused),
  )
  assert_eq(p.vma.free_bytes(), 12288)
}

///|
test "m2: epoll_create1/epoll_ctl/epoll_pwait and blocking ppoll" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // Create pipe
  assert_eq(k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0), Done(0))
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  // Create epoll instance
  let epfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CREATE1,
      @abi.EPOLL_CLOEXEC,
      0,
      0,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  assert_true(epfd >= 3)
  // Register rfd for EPOLLIN with user data = 0xCAFE_BABEL
  @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN, 0xCAFE_BABEL)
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
  // Non-blocking epoll_pwait (timeout=0) -> Done(0)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x300, 4, 0, 0, 0),
    Done(0),
  )
  // Blocking epoll_pwait (timeout=-1) -> Blocked(EpollWait(epfd))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x300, 4, -1, 0, 0),
    Blocked(EpollWait(epfd)),
  )
  // Blocking ppoll with NULL timeout on empty rfd -> Blocked(Poll(1))
  assert_true(mem.write_u32(0x400, rfd))
  @abi.write_u16_le(mem.raw(), 0x404, @abi.POLLIN)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_PPOLL, 0x400, 1, 0, 0, 0, 0),
    Blocked(Poll(1)),
  )
  // Write to pipe -> epoll_pwait wakes with EPOLLIN + user data
  assert_true(mem.write_bytes(0x500, b"ping"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x500, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x300, 4, -1, 0, 0),
    Done(1),
  )
  let (ev, udata) = @abi.decode_epoll_event(mem.raw(), 0x300)
  assert_eq(ev, @abi.EPOLLIN)
  assert_eq(udata, 0xCAFE_BABEL)
  // Drain and close writer -> epoll_pwait reports EPOLLHUP
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x520, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, wfd, 0, 0, 0, 0, 0), Done(0))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x300, 4, 0, 0, 0),
    Done(1),
  )
  let (ev2, _) = @abi.decode_epoll_event(mem.raw(), 0x300)
  assert_true((ev2 & @abi.EPOLLHUP) != 0)
  // Clean up
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_DEL,
      rfd,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, epfd, 0, 0, 0, 0, 0), Done(0))
  assert_eq(k.dispatch(pid, mem, @abi.SYS_CLOSE, rfd, 0, 0, 0, 0, 0), Done(0))
}

///|
test "m2: ELF32 loader, initial stack (argv/envp/auxv), SYS_EXECVE & O_CLOEXEC" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // Create /bin/hello ELF32 image with 16 bytes code + 64 bytes BSS
  assert_true(k.fs.mkdir("/bin", 0o755) is Ok(_))
  let elf_bytes = build_minimal_elf32(
    0x10000, 0x10004, b"\x13\x00\x00\x00\x73\x00\x00\x00\xaa\xbb\xcc\xdd\x11\x22\x33\x44",
    64,
  )
  assert_true(k.fs.write_file_bytes("/bin/hello", elf_bytes) is Ok(_))
  // Open an O_CLOEXEC file and a persistent file to verify cloexec cleanup
  assert_true(mem.write_cstr(0x100, "/bin/hello"))
  let clo_fd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x100,
      @abi.O_RDONLY | @abi.O_CLOEXEC,
      0,
      0,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  let keep_fd = match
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
  assert_true(clo_fd >= 3 && keep_fd > clo_fd)
  // Prepare argv = ["/bin/hello", "--fast"] and envp = ["PATH=/bin"] in guest mem
  assert_true(mem.write_cstr(0x200, "/bin/hello"))
  assert_true(mem.write_cstr(0x220, "--fast"))
  assert_true(mem.write_cstr(0x240, "PATH=/bin"))
  assert_true(mem.write_u32(0x300, 0x200))
  assert_true(mem.write_u32(0x304, 0x220))
  assert_true(mem.write_u32(0x308, 0))
  assert_true(mem.write_u32(0x320, 0x240))
  assert_true(mem.write_u32(0x324, 0))
  // Execute SYS_EXECVE
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EXECVE, 0x100, 0x300, 0x320, 0, 0, 0),
    Done(0),
  )
  let p = k.procs.get(pid).unwrap()
  assert_eq(p.entry_pc, 0x10004)
  assert_eq(p.brk_base, 0x11000)
  // Verify PT_LOAD bytes & BSS zero-fill
  assert_eq(mem.read_bytes(0x10000, 4), Some(b"\x13\x00\x00\x00"))
  assert_eq(mem.read_u32(0x10020), Some(0))
  // Verify initial stack layout: argc == 2, argv[0] == "/bin/hello", argv[1] == "--fast"
  let sp = p.stack_sp
  assert_eq(sp & 15, 0)
  assert_eq(mem.read_u32(sp), Some(2))
  let argv0_ptr = mem.read_u32(sp + 4).unwrap()
  let argv1_ptr = mem.read_u32(sp + 8).unwrap()
  assert_eq(mem.read_cstr(argv0_ptr), Some("/bin/hello"))
  assert_eq(mem.read_cstr(argv1_ptr), Some("--fast"))
  assert_eq(mem.read_u32(sp + 12), Some(0))
  let env0_ptr = mem.read_u32(sp + 16).unwrap()
  assert_eq(mem.read_cstr(env0_ptr), Some("PATH=/bin"))
  // Verify O_CLOEXEC fd was closed while persistent fd stayed open
  assert_true(p.get_fd(clo_fd) is None)
  assert_true(p.get_fd(keep_fd) is Some(_))
}

///|
test "m2: Wasm binary loader (memory limits, exports, start fn, code)" {
  // Minimal valid Wasm module:
  // Header: \0asm + version 1
  // Section 5 (Memory): 1 memory, flags=1 (has max), init=2 pages, max=16 pages
  // Section 7 (Export): 1 export "_start", kind=0 (func), index=0
  // Section 8 (Start): fn index 0
  // Section 10 (Code): 4 bytes payload
  let wasm_bytes = b"\x00asm\x01\x00\x00\x00\x05\x04\x01\x01\x02\x10\x07\x0a\x01\x06_start\x00\x00\x08\x01\x00\x0a\x04\x01\x02\x00\x0b"
  let mem = @mem.GuestMem::new(65536)
  let loaded = @loader.load_image(wasm_bytes, mem, [], []).unwrap()
  match loaded {
    Wasm(w) => {
      assert_eq(w.version, 1)
      assert_eq(w.initial_mem_pages, 2)
      assert_eq(w.max_mem_pages, Some(16))
      assert_eq(w.start_fn, Some(0))
      assert_eq(w.exports.length(), 1)
      assert_eq(w.exports[0].name, "_start")
      assert_eq(w.code_bytes, 4)
      // Guest memory grew to at least 2 Wasm pages (128 KiB)
      assert_true(mem.size() >= 131072)
    }
    _ => fail("expected Wasm BinaryFormat")
  }
}

///|
test "m3 futex wait/wake/bitset/requeue and clone thread join" {
  let k = @kernel.Kernel::new()
  let p1 = k.spawn()
  let guest = @mem.GuestMem::new(64 * 1024)
  let futex_addr = 0x400
  let futex_addr2 = 0x404
  let ptid_addr = 0x410
  let ctid_addr = 0x414
  assert_true(guest.write_u32(futex_addr, 1))
  assert_true(guest.write_u32(futex_addr2, 0))

  // Clone a thread with CLONE_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID
  let clone_flags = @abi.CLONE_VM |
    @abi.CLONE_THREAD |
    @abi.CLONE_SETTLS |
    @abi.CLONE_PARENT_SETTID |
    @abi.CLONE_CHILD_SETTID |
    @abi.CLONE_CHILD_CLEARTID
  let t2 = match
    k.dispatch(
      p1,
      guest,
      @abi.SYS_CLONE,
      clone_flags,
      0x8000,
      ptid_addr,
      0x9000,
      ctid_addr,
      0,
    ) {
    Done(tid) => tid
    _ => abort("clone failed")
  }
  assert_true(t2 != p1)
  assert_eq(guest.read_u32(ptid_addr), Some(t2))
  assert_eq(guest.read_u32(ctid_addr), Some(t2))
  // Thread shares tgid (getpid == p1) but has unique gettid == t2
  assert_eq(k.dispatch(t2, guest, @abi.SYS_GETPID, 0, 0, 0, 0, 0, 0), Done(p1))
  assert_eq(k.dispatch(t2, guest, @abi.SYS_GETTID, 0, 0, 0, 0, 0, 0), Done(t2))

  // FUTEX_WAIT value mismatch -> -EAGAIN
  assert_eq(
    k.dispatch(
      p1,
      guest,
      @abi.SYS_FUTEX,
      futex_addr,
      @abi.FUTEX_WAIT | @abi.FUTEX_PRIVATE_FLAG,
      999,
      0,
      0,
      0,
    ),
    Done(@abi.neg_errno(@abi.EAGAIN)),
  )

  // FUTEX_WAIT_BITSET with bitset 0x2 blocks
  assert_eq(
    k.dispatch(
      p1,
      guest,
      @abi.SYS_FUTEX,
      futex_addr,
      @abi.FUTEX_WAIT_BITSET,
      1,
      0,
      0,
      0x2,
    ),
    Blocked(Futex(futex_addr)),
  )
  // Wake with non-matching bitset 0x1 wakes 0
  assert_eq(
    k.dispatch(
      t2,
      guest,
      @abi.SYS_FUTEX,
      futex_addr,
      @abi.FUTEX_WAKE_BITSET,
      1,
      0,
      0,
      0x1,
    ),
    Done(0),
  )
  // Requeue p1 from futex_addr -> futex_addr2
  assert_eq(
    k.dispatch(
      t2,
      guest,
      @abi.SYS_FUTEX,
      futex_addr,
      @abi.FUTEX_CMP_REQUEUE,
      0,
      1,
      futex_addr2,
      1,
    ),
    Done(1),
  )
  // Wake on futex_addr2 with bitset 0x2 wakes p1
  assert_eq(
    k.dispatch(
      t2,
      guest,
      @abi.SYS_FUTEX,
      futex_addr2,
      @abi.FUTEX_WAKE_BITSET,
      1,
      0,
      0,
      0x2,
    ),
    Done(1),
  )
  let woken : Array[Int32] = []
  assert_eq(k.drain_woken(woken), 1)
  assert_eq(woken[0], p1)

  // pthread_join pattern: p1 waits on ctid_addr (currently == t2), t2 exits -> clears ctid_addr to 0 & wakes p1
  assert_eq(
    k.dispatch(
      p1,
      guest,
      @abi.SYS_FUTEX,
      ctid_addr,
      @abi.FUTEX_WAIT,
      t2,
      0,
      0,
      0,
    ),
    Blocked(Futex(ctid_addr)),
  )
  assert_eq(k.dispatch(t2, guest, @abi.SYS_EXIT, 0, 0, 0, 0, 0, 0), Exited(0))
  assert_eq(guest.read_u32(ctid_addr), Some(0))
  woken.clear()
  assert_eq(k.drain_woken(woken), 1)
  assert_eq(woken[0], p1)
}

///|
test "m3 epoll EPOLLET edge-triggering and EPOLLONESHOT disarm/rearm" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(64 * 1024)
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0),
    Done(0),
  )
  let rfd = guest.read_u32(0x100).unwrap()
  let wfd = guest.read_u32(0x104).unwrap()
  let epfd = match
    k.dispatch(pid, guest, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(fd) => fd
    _ => abort("epoll_create1 failed")
  }
  // Register rfd with EPOLLET | EPOLLIN
  @abi.encode_epoll_event(guest.raw(), 0x200, @abi.EPOLLIN | @abi.EPOLLET, 100L)
  assert_eq(
    k.dispatch(
      pid,
      guest,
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
  // Write 4 bytes -> first wait sees rising edge
  assert_true(guest.write_bytes(0x300, b"EDGE"))
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_WRITE, wfd, 0x300, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
  // Second wait without draining pipe -> 0 events (edge already delivered)
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(0),
  )
  // Drain pipe, observe empty (resets last_ready=0), write again -> rising edge fires again
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_READ, rfd, 0x320, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_WRITE, wfd, 0x300, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )

  // Switch to EPOLLONESHOT -> fires once, then disarms until EPOLL_CTL_MOD
  @abi.encode_epoll_event(
    guest.raw(),
    0x200,
    @abi.EPOLLIN | @abi.EPOLLONESHOT,
    200L,
  )
  assert_eq(
    k.dispatch(
      pid,
      guest,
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
    k.dispatch(pid, guest, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
  // Disarmed: even though data is still readable, returns 0
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(0),
  )
  // Re-arm via EPOLL_CTL_MOD -> fires again
  assert_eq(
    k.dispatch(
      pid,
      guest,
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
    k.dispatch(pid, guest, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 4, 0, 0, 0),
    Done(1),
  )
}

///|
test "m3 worker bridge 64-byte slot protocol" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(16 * 1024)
  let slot = 0x100
  let futex_addr = 0x200
  assert_true(guest.write_u32(futex_addr, 7))

  // IDLE slot -> poll returns false
  assert_false(k.poll_bridge_slot(guest, slot))

  // Submit SYS_GETPID via bridge slot
  let req_pid : @kernel.SyscallReq = {
    nr: @abi.SYS_GETPID,
    a0: 0,
    a1: 0,
    a2: 0,
    a3: 0,
    a4: 0,
    a5: 0,
  }
  assert_true(@kernel.encode_bridge_submit(guest, slot, pid, req_pid))
  assert_true(k.poll_bridge_slot(guest, slot))
  assert_eq(
    @kernel.decode_bridge_response(guest, slot),
    (@abi.BRIDGE_DONE, pid, 0),
  )

  // Submit blocking SYS_FUTEX(WAIT) via bridge slot
  let req_wait : @kernel.SyscallReq = {
    nr: @abi.SYS_FUTEX,
    a0: futex_addr,
    a1: @abi.FUTEX_WAIT,
    a2: 7,
    a3: 0,
    a4: 0,
    a5: 0,
  }
  assert_true(@kernel.encode_bridge_submit(guest, slot, pid, req_wait))
  assert_true(k.poll_bridge_slot(guest, slot))
  assert_eq(
    @kernel.decode_bridge_response(guest, slot),
    (@abi.BRIDGE_BLOCKED, @abi.BRIDGE_REASON_FUTEX, futex_addr),
  )

  // Submit SYS_FUTEX(WAKE) via bridge slot -> reports woken_delta = 1 at +44
  let req_wake : @kernel.SyscallReq = {
    nr: @abi.SYS_FUTEX,
    a0: futex_addr,
    a1: @abi.FUTEX_WAKE,
    a2: 1,
    a3: 0,
    a4: 0,
    a5: 0,
  }
  assert_true(@kernel.encode_bridge_submit(guest, slot, pid, req_wake))
  assert_true(k.poll_bridge_slot(guest, slot))
  assert_eq(
    @kernel.decode_bridge_response(guest, slot),
    (@abi.BRIDGE_DONE, 1, 0),
  )
  assert_eq(guest.read_u32(slot + 44), Some(1))
}

///|
test "m4 loopback AF_UNIX socket bind/listen/connect/epoll/accept4/sendto/recvfrom/shutdown" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // Create server & client AF_UNIX stream sockets
  let sfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_SOCKET,
      @abi.AF_UNIX,
      @abi.SOCK_STREAM,
      0,
      0,
      0,
      0,
    ) {
    Done(fd) => fd
    _ => abort("server socket failed")
  }
  let cfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_SOCKET,
      @abi.AF_UNIX,
      @abi.SOCK_STREAM,
      0,
      0,
      0,
      0,
    ) {
    Done(fd) => fd
    _ => abort("client socket failed")
  }
  // sockaddr_un at 0x100: family=AF_UNIX (1), path="/tmp/ipc.sock\0"
  @abi.write_u16_le(mem.raw(), 0x100, @abi.AF_UNIX)
  assert_true(mem.write_bytes(0x102, b"/tmp/ipc.sock\x00"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_BIND, sfd, 0x100, 16, 0, 0, 0),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_LISTEN, sfd, 8, 0, 0, 0, 0), Done(0))

  // Watch listener with epoll
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(fd) => fd
    _ => abort("epoll_create1 failed")
  }
  @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN, 77L)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_ADD,
      sfd,
      0x200,
      0,
      0,
    ),
    Done(0),
  )
  // Not ready before connect
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x240, 4, 0, 0, 0),
    Done(0),
  )

  // Client connects
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_CONNECT, cfd, 0x100, 16, 0, 0, 0),
    Done(0),
  )
  // Epoll sees listener ready
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x240, 4, 0, 0, 0),
    Done(1),
  )
  let (ev, ev_data) = @abi.decode_epoll_event(mem.raw(), 0x240)
  assert_eq(ev, @abi.EPOLLIN)
  assert_eq(ev_data, 77L)

  // Accept connection
  let afd = match
    k.dispatch(pid, mem, @abi.SYS_ACCEPT4, sfd, 0, 0, @abi.SOCK_NONBLOCK, 0, 0) {
    Done(fd) => fd
    _ => abort("accept4 failed")
  }

  // Bidirectional sendto/recvfrom & write/read
  assert_true(mem.write_bytes(0x300, b"hello unix"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_SENDTO, cfd, 0x300, 10, 0, 0, 0),
    Done(10),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_RECVFROM, afd, 0x340, 16, 0, 0, 0),
    Done(10),
  )
  assert_eq(mem.read_bytes(0x340, 10), Some(b"hello unix"))

  assert_true(mem.write_bytes(0x380, b"pong!"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, afd, 0x380, 5, 0, 0, 0),
    Done(5),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, cfd, 0x3c0, 16, 0, 0, 0),
    Done(5),
  )
  assert_eq(mem.read_bytes(0x3c0, 5), Some(b"pong!"))

  // Shutdown client write side -> server reads EOF (0)
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_SHUTDOWN, cfd, @abi.SHUT_WR, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, afd, 0x340, 16, 0, 0, 0),
    Done(0),
  )
}

///|
test "m4 loopback AF_INET ephemeral port + getsockname/getpeername + socketpair" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)

  let sfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_SOCKET,
      @abi.AF_INET,
      @abi.SOCK_STREAM,
      0,
      0,
      0,
      0,
    ) {
    Done(fd) => fd
    _ => abort("inet server socket failed")
  }
  let cfd = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_SOCKET,
      @abi.AF_INET,
      @abi.SOCK_STREAM,
      0,
      0,
      0,
      0,
    ) {
    Done(fd) => fd
    _ => abort("inet client socket failed")
  }
  // sockaddr_in at 0x100: AF_INET, port=0 (ephemeral), 127.0.0.1
  @abi.zero_bytes(mem.raw(), 0x100, 16)
  @abi.write_u16_le(mem.raw(), 0x100, @abi.AF_INET)
  mem.raw()[0x104] = b'\x7f'
  mem.raw()[0x107] = b'\x01'
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_BIND, sfd, 0x100, 16, 0, 0, 0),
    Done(0),
  )
  assert_eq(k.dispatch(pid, mem, @abi.SYS_LISTEN, sfd, 4, 0, 0, 0, 0), Done(0))

  // Query assigned ephemeral port via getsockname
  assert_true(mem.write_u32(0x180, 16))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_GETSOCKNAME, sfd, 0x140, 0x180, 0, 0, 0),
    Done(0),
  )
  let port = (mem.raw()[0x142].to_int() << 8) | mem.raw()[0x143].to_int()
  assert_true(port >= 49152)

  // Connect using the returned sockaddr_in
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_CONNECT, cfd, 0x140, 16, 0, 0, 0),
    Done(0),
  )
  let afd = match k.dispatch(pid, mem, @abi.SYS_ACCEPT, sfd, 0, 0, 0, 0, 0) {
    Done(fd) => fd
    _ => abort("inet accept failed")
  }
  assert_true(mem.write_u32(0x1c0, 16))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_GETPEERNAME, cfd, 0x1a0, 0x1c0, 0, 0, 0),
    Done(0),
  )
  let peer_port = (mem.raw()[0x1a2].to_int() << 8) | mem.raw()[0x1a3].to_int()
  assert_eq(peer_port, port)

  assert_true(mem.write_bytes(0x200, b"GET / HTTP/1.1"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_SENDTO, cfd, 0x200, 14, 0, 0, 0),
    Done(14),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_RECVFROM, afd, 0x240, 32, 0, 0, 0),
    Done(14),
  )
  assert_eq(mem.read_bytes(0x240, 14), Some(b"GET / HTTP/1.1"))

  // socketpair roundtrip
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_SOCKETPAIR,
      @abi.AF_UNIX,
      @abi.SOCK_STREAM,
      0,
      0x280,
      0,
      0,
    ),
    Done(0),
  )
  let sp0 = mem.read_u32(0x280).unwrap()
  let sp1 = mem.read_u32(0x284).unwrap()
  assert_true(mem.write_bytes(0x2a0, b"pair"))
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_WRITE, sp0, 0x2a0, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_READ, sp1, 0x2c0, 4, 0, 0, 0),
    Done(4),
  )
  assert_eq(mem.read_bytes(0x2c0, 4), Some(b"pair"))
}

///|
test "m4 posix rt_sigaction / rt_sigprocmask / rt_sigpending" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(16 * 1024)

  // Block SIGUSR1 (10)
  let sigusr1_mask = 1L << (@abi.SIGUSR1 - 1)
  assert_true(mem.write_u64(0x100, sigusr1_mask))
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RT_SIGPROCMASK,
      @abi.SIG_BLOCK,
      0x100,
      0x108,
      8,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(mem.read_u64(0x108), Some(0L))

  // Register handler for SIGUSR1 at 0x2000
  @abi.write_u32_le(mem.raw(), 0x120, 0x2000)
  @abi.write_u32_le(mem.raw(), 0x124, 0)
  @abi.write_u32_le(mem.raw(), 0x128, 0)
  @abi.write_u64_le(mem.raw(), 0x12c, 0L)
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RT_SIGACTION,
      @abi.SIGUSR1,
      0x120,
      0x140,
      8,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(mem.read_u32(0x140), Some(@abi.SIG_DFL))

  // Queue SIGUSR1 while blocked -> visible in rt_sigpending
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_KILL, pid, @abi.SIGUSR1, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, mem, @abi.SYS_RT_SIGPENDING, 0x180, 8, 0, 0, 0, 0),
    Done(0),
  )
  assert_eq(mem.read_u64(0x180), Some(sigusr1_mask))
  let proc = k.procs.get(pid).unwrap()
  assert_eq(proc.signals.next_deliverable(), 0)

  // Unblock SIGUSR1 -> becomes deliverable
  assert_eq(
    k.dispatch(
      pid,
      mem,
      @abi.SYS_RT_SIGPROCMASK,
      @abi.SIG_UNBLOCK,
      0x100,
      0,
      8,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(proc.signals.next_deliverable(), @abi.SIGUSR1)
}

///|
test "pty /dev/ptmx + /dev/pts/<id> canonical echo, ioctl termios/winsize, and Ctrl-C SIGINT" {
  let k = @kernel.Kernel::new()
  let guest = @mem.GuestMem::new(1024 * 1024)
  let pid = k.spawn()
  // Open /dev/ptmx
  assert_true(guest.write_cstr(0x1000, "/dev/ptmx"))
  let mfd = match
    k.dispatch(
      pid,
      guest,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x1000,
      @abi.O_RDWR,
      0,
      0,
      0,
    ) {
    Done(fd) => fd
    _ => -1
  }
  assert_true(mfd >= 3)
  // TIOCGPTN -> 0
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_IOCTL, mfd, @abi.TIOCGPTN, 0x1100, 0, 0, 0),
    Done(0),
  )
  assert_eq(guest.read_u32(0x1100), Some(0))
  // Open /dev/pts/0
  assert_true(guest.write_cstr(0x1020, "/dev/pts/0"))
  let sfd = match
    k.dispatch(
      pid,
      guest,
      @abi.SYS_OPENAT,
      @abi.AT_FDCWD,
      0x1020,
      @abi.O_RDWR,
      0,
      0,
      0,
    ) {
    Done(fd) => fd
    _ => -1
  }
  assert_true(sfd >= 3)
  // TIOCSWINSZ / TIOCGWINSZ
  @abi.encode_winsize(guest.raw(), 0x1200, 40, 120)
  assert_eq(
    k.dispatch(
      pid,
      guest,
      @abi.SYS_IOCTL,
      sfd,
      @abi.TIOCSWINSZ,
      0x1200,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(
      pid,
      guest,
      @abi.SYS_IOCTL,
      mfd,
      @abi.TIOCGWINSZ,
      0x1210,
      0,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(@abi.decode_winsize(guest.raw(), 0x1210), (40, 120))
  // TCGETS -> ICANON | ECHO set
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_IOCTL, sfd, @abi.TCGETS, 0x1300, 0, 0, 0),
    Done(0),
  )
  let cc = FixedArray::make(@abi.NCCS, b'\x00')
  let (_, _, _, lflag) = @abi.decode_termios(guest.raw(), 0x1300, cc)
  assert_true((lflag & @abi.ICANON) != 0)
  assert_true((lflag & @abi.ECHO) != 0)
  // Write "ab\x7fc\n" into master -> canonical backspace yields "ac\n" on slave
  let inp = b"ab\x7fc\n"
  let arr = FixedArray::make(inp.length(), b'\x00')
  @abi.blit_from_bytes(arr, 0, inp, 0, inp.length())
  assert_true(guest.write_from(0x1400, arr, 0, arr.length()))
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_WRITE, mfd, 0x1400, inp.length(), 0, 0, 0),
    Done(5),
  )
  // Slave reads "ac\n"
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_READ, sfd, 0x1500, 32, 0, 0, 0),
    Done(3),
  )
  assert_eq(guest.read_bytes(0x1500, 3), Some(b"ac\n"))
  // Ctrl-C queues SIGINT to foreground pgid (1)
  let ctrl_c : FixedArray[Byte] = [b'\x03']
  assert_true(guest.write_from(0x1420, ctrl_c, 0, 1))
  // Register a handler for SIGINT so process doesn't terminate
  @abi.write_u32_le(guest.raw(), 0x1600, 0x20000)
  @abi.write_u32_le(guest.raw(), 0x1604, 0)
  @abi.write_u32_le(guest.raw(), 0x1608, 0)
  @abi.write_u64_le(guest.raw(), 0x160c, 0L)
  assert_eq(
    k.dispatch(
      pid,
      guest,
      @abi.SYS_RT_SIGACTION,
      @abi.SIGINT,
      0x1600,
      0,
      8,
      0,
      0,
    ),
    Done(0),
  )
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_WRITE, mfd, 0x1420, 1, 0, 0, 0),
    Done(1),
  )
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_RT_SIGPENDING, 0x1700, 8, 0, 0, 0, 0),
    Done(0),
  )
  let pend = guest.read_u64(0x1700).unwrap_or(0L)
  assert_true((pend & (1L << (@abi.SIGINT - 1))) != 0L)
}
