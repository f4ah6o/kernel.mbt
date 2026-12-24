///|
/// Milestone 1 Microbenchmarks for `f4ah6o/kernel.mbt`.
/// Run with: `moon bench --release --target native` or `--target js`.

///|
test "bench: getpid single syscall dispatch" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(16384)
  b.bench(fn() {
    b.keep(k.dispatch(pid, mem, @abi.SYS_GETPID, 0, 0, 0, 0, 0, 0))
  })
}

///|
test "bench: dispatch_batch 64x getpid" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(16384)
  let reqs : Array[@kernel.SyscallReq] = []
  for i = 0; i < 64; i = i + 1 {
    reqs.push({ nr: @abi.SYS_GETPID, a0: 0, a1: 0, a2: 0, a3: 0, a4: 0, a5: 0, })
  }
  let out : Array[Int32] = []
  b.bench(fn() { b.keep(k.dispatch_batch(pid, mem, reqs, out)) })
}

///|
test "bench: MemFS openat + pwrite64(4KiB) + pread64(4KiB) + close" (
  b : @bench.T,
) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let _ = mem.write_cstr(0x100, "/bench.dat")
  let _ = k.dispatch(
    pid,
    mem,
    @abi.SYS_OPENAT,
    @abi.AT_FDCWD,
    0x100,
    @abi.O_RDWR | @abi.O_CREAT | @abi.O_TRUNC,
    0o644,
    0,
    0,
  )
  let _ = k.dispatch(pid, mem, @abi.SYS_CLOSE, 3, 0, 0, 0, 0, 0)
  b.bench(fn() {
    let fd = match
      k.dispatch(
        pid,
        mem,
        @abi.SYS_OPENAT,
        @abi.AT_FDCWD,
        0x100,
        @abi.O_RDWR,
        0,
        0,
        0,
      ) {
      Done(v) => v
      _ => -1
    }
    let _ = k.dispatch(pid, mem, @abi.SYS_PWRITE64, fd, 0x1000, 4096, 0, 0, 0)
    let _ = k.dispatch(pid, mem, @abi.SYS_PREAD64, fd, 0x2000, 4096, 0, 0, 0)
    b.keep(k.dispatch(pid, mem, @abi.SYS_CLOSE, fd, 0, 0, 0, 0, 0))
  })
}

///|
test "bench: RingPipe 64KiB write + read throughput" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(262144)
  let _ = k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0)
  let rfd = mem.read_u32(0x100).unwrap()
  let wfd = mem.read_u32(0x104).unwrap()
  b.bench(fn() {
    let _ = k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x1000, 65536, 0, 0, 0)
    b.keep(k.dispatch(pid, mem, @abi.SYS_READ, rfd, 0x20000, 65536, 0, 0, 0))
  })
}

///|
test "bench: posix_spawn + exit_group + wait4 lifecycle" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let parent = k.spawn()
  let mem = @mem.GuestMem::new(16384)
  b.bench(fn() {
    let child = k.spawn(ppid=parent)
    let _ = k.dispatch(child, mem, @abi.SYS_EXIT_GROUP, 0, 0, 0, 0, 0, 0)
    b.keep(k.dispatch(parent, mem, @abi.SYS_WAIT4, child, 0x100, 0, 0, 0, 0))
  })
}

///|
test "bench: mmap2 + munmap 64KiB free-list cycle" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  // Warm initial page allocation once
  let first = match
    k.dispatch(
      pid,
      mem,
      @abi.SYS_MMAP2,
      0,
      65536,
      @abi.PROT_READ | @abi.PROT_WRITE,
      @abi.MAP_PRIVATE | @abi.MAP_ANONYMOUS,
      -1,
      0,
    ) {
    Done(v) => v
    _ => -1
  }
  let _ = k.dispatch(pid, mem, @abi.SYS_MUNMAP, first, 65536, 0, 0, 0, 0)
  b.bench(fn() {
    let addr = match
      k.dispatch(
        pid,
        mem,
        @abi.SYS_MMAP2,
        0,
        65536,
        @abi.PROT_READ | @abi.PROT_WRITE,
        @abi.MAP_PRIVATE | @abi.MAP_ANONYMOUS,
        -1,
        0,
      ) {
      Done(v) => v
      _ => -1
    }
    b.keep(k.dispatch(pid, mem, @abi.SYS_MUNMAP, addr, 65536, 0, 0, 0, 0))
  })
}

///|
test "bench: epoll_pwait (8 watched pipe FDs)" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let epfd = match
    k.dispatch(pid, mem, @abi.SYS_EPOLL_CREATE1, 0, 0, 0, 0, 0, 0) {
    Done(v) => v
    _ => -1
  }
  for i = 0; i < 8; i = i + 1 {
    let _ = k.dispatch(pid, mem, @abi.SYS_PIPE2, 0x100, 0, 0, 0, 0, 0)
    let rfd = mem.read_u32(0x100).unwrap()
    let wfd = mem.read_u32(0x104).unwrap()
    @abi.encode_epoll_event(mem.raw(), 0x200, @abi.EPOLLIN, i.to_int64())
    let _ = k.dispatch(
      pid,
      mem,
      @abi.SYS_EPOLL_CTL,
      epfd,
      @abi.EPOLL_CTL_ADD,
      rfd,
      0x200,
      0,
      0,
    )
    if i == 3 || i == 7 {
      let _ = mem.write_bytes(0x280, b"x")
      let _ = k.dispatch(pid, mem, @abi.SYS_WRITE, wfd, 0x280, 1, 0, 0, 0)
    }
  }
  b.bench(fn() {
    b.keep(k.dispatch(pid, mem, @abi.SYS_EPOLL_PWAIT, epfd, 0x400, 8, 0, 0, 0))
  })
}

///|
test "bench: ELF32 load_elf32 + initial stack (4KiB PT_LOAD)" (b : @bench.T) {
  let code = FixedArray::make(4096, b'\x13')
  let elf = build_minimal_elf32(0x10000, 0x10000, Bytes::from_array(code), 4096)
  let mem = @mem.GuestMem::new(0x400000)
  let argv = ["/bin/app", "--release"]
  let envp = ["PATH=/bin", "TERM=xterm-256color"]
  b.bench(fn() { b.keep(@loader.load_elf32(elf, mem, argv, envp)) })
}

///|
test "bench futex wait + wake roundtrip" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(16 * 1024)
  let uaddr = 0x400
  let _ = guest.write_u32(uaddr, 1)
  let woken : Array[Int32] = []
  b.bench(fn() {
    let r1 = k.dispatch(
      pid,
      guest,
      @abi.SYS_FUTEX,
      uaddr,
      @abi.FUTEX_WAIT,
      1,
      0,
      0,
      0,
    )
    let r2 = k.dispatch(
      pid,
      guest,
      @abi.SYS_FUTEX,
      uaddr,
      @abi.FUTEX_WAKE,
      1,
      0,
      0,
      0,
    )
    woken.clear()
    let n = k.drain_woken(woken)
    b.keep((r1, r2, n))
  })
}

///|
test "bench worker bridge 64B slot getpid roundtrip" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(16 * 1024)
  let slot = 0x100
  let req : @kernel.SyscallReq = {
    nr: @abi.SYS_GETPID,
    a0: 0,
    a1: 0,
    a2: 0,
    a3: 0,
    a4: 0,
    a5: 0,
  }
  b.bench(fn() {
    let _ = @kernel.encode_bridge_submit(guest, slot, pid, req)
    let ok = k.poll_bridge_slot(guest, slot)
    let resp = @kernel.decode_bridge_response(guest, slot)
    b.keep((ok, resp))
  })
}

///|
test "bench loopback AF_UNIX socketpair 64KiB sendto + recvfrom" (b : @bench.T) {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(256 * 1024)
  let _ = k.dispatch(
    pid,
    guest,
    @abi.SYS_SOCKETPAIR,
    @abi.AF_UNIX,
    @abi.SOCK_STREAM,
    0,
    0x100,
    0,
    0,
  )
  let s0 = guest.read_u32(0x100).unwrap()
  let s1 = guest.read_u32(0x104).unwrap()
  b.bench(fn() {
    let w = k.dispatch(pid, guest, @abi.SYS_SENDTO, s0, 0x1000, 65536, 0, 0, 0)
    let r = k.dispatch(
      pid,
      guest,
      @abi.SYS_RECVFROM,
      s1,
      0x12000,
      65536,
      0,
      0,
      0,
    )
    b.keep((w, r))
  })
}
