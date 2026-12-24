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
