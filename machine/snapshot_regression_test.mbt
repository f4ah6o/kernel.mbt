///|
fn make_msh_machine_for_snap() -> @machine.Machine {
  let rb = @vfs.RootFsBuilder::new()
  rb.mkdir_p("/bin", mode=0o755)
  rb.mkdir_p("/tmp", mode=0o777)
  rb.mkdir_p("/etc", mode=0o755)
  let _ = rb.add_file("/bin/msh", @browser.msh_elf_bytes(), mode=0o755)
  let _ = rb.add_file("/tmp/data.txt", b"0123456789abcdef", mode=0o644)
  let rootfs = rb.build()
  let m = @machine.Machine::from_rootfs(rootfs, rng_seed=0x12345678L)
  match
    m.boot_elf("/bin/msh", ["/bin/msh"], ["PATH=/bin"], boot_budget=200000) {
    Ok(_) => ()
    Err(e) => abort("boot_elf failed: \{e}")
  }
  let _ = m.drain_output()
  m
}

///|
fn bytes_to_fixed(b : Bytes) -> FixedArray[Byte] {
  let n = b.length()
  let arr = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    arr[i] = b[i]
  }
  arr
}

///|
test "phase8a_template_freeze_immutable_under_source_mutation" {
  let m = make_msh_machine_for_snap()
  let pid = m.init_pid()
  let pty_id = m.pty_id()
  let p = m.kernel().procs.get(pid).unwrap()
  let pty = m.kernel().procs.get_pty(pty_id).unwrap()
  p.fs_ctx.cwd = "/tmp"
  p.fs_ctx.umask = 0o027
  let orig_brk = p.brk_base + 4096
  p.brk_cur = orig_brk
  p.tls = 0x12340
  p.clear_child_tid = 0x20000
  p.robust_list_head = 0x21000
  p.signals.blocked = 0x10L
  p.signals.pending = 0x04L
  let _ = p.signals.set_action(15, {
    handler: 0x11000,
    flags: 1,
    restorer: 0x11004,
    mask: 0x2L,
  })
  pty.pgid = 42
  pty.rows = 30
  pty.cols = 100
  let orig_lflag = pty.lflag ^ 0x08
  pty.lflag = orig_lflag

  // Freeze template
  let tmpl = @machine.MachineTemplate::freeze(m)

  // Mutate source machine AFTER freeze
  p.fs_ctx.cwd = "/etc"
  p.fs_ctx.umask = 0o077
  p.brk_cur = p.brk_base + 16384
  p.tls = 0x99990
  p.clear_child_tid = 0x88880
  p.robust_list_head = 0x77770
  p.signals.blocked = 0xFFL
  p.signals.pending = 0xAAL
  let _ = p.signals.set_action(15, {
    handler: 0x55555,
    flags: 9,
    restorer: 0,
    mask: 0L,
  })
  pty.pgid = 99
  pty.rows = 12
  pty.cols = 40
  pty.lflag = 0

  // Fork from template: MUST see pre-mutation values
  let c = tmpl.fork()
  let cp = c.kernel().procs.get(c.init_pid()).unwrap()
  let cpty = c.kernel().procs.get_pty(c.pty_id()).unwrap()
  assert_eq(cp.fs_ctx.cwd, "/tmp")
  assert_eq(cp.fs_ctx.umask, 0o027)
  assert_eq(cp.brk_cur, orig_brk)
  assert_eq(cp.tls, 0x12340)
  assert_eq(cp.clear_child_tid, 0x20000)
  assert_eq(cp.robust_list_head, 0x21000)
  assert_eq(cp.signals.blocked, 0x10L)
  assert_eq(cp.signals.pending, 0x04L)
  assert_eq(cp.signals.get_action(15).handler, 0x11000)
  assert_eq(cpty.pgid, 42)
  assert_eq(cpty.rows, 30)
  assert_eq(cpty.cols, 100)
  assert_eq(cpty.lflag, orig_lflag)
}

///|
test "phase8b_fd_offset_flags_cloexec_and_dup_aliasing_preserved" {
  let m = make_msh_machine_for_snap()
  let pid = m.init_pid()
  let ino = m.kernel().fs.resolve("/tmp/data.txt").unwrap()
  let dir_ino = m.kernel().fs.resolve("/tmp").unwrap()
  let p = m.kernel().procs.get(pid).unwrap()
  let e3 = m.kernel().procs.new_fd_entry(
    @proc.FdKind::RegularFile(ino),
    @abi.O_RDWR | @abi.O_APPEND | @abi.O_NONBLOCK,
    cloexec=false,
    offset=5,
  )
  let fd3 = p.alloc_fd(e3).unwrap()
  let e4 = m.kernel().procs.dup_fd_entry(e3, cloexec=true)
  let _ = p.set_fd(4, e4)
  let e5 = m.kernel().procs.new_fd_entry(
    @proc.FdKind::Directory(dir_ino),
    @abi.O_RDONLY | @abi.O_DIRECTORY,
    cloexec=true,
    offset=2,
  )
  let _ = p.set_fd(5, e5)

  let snap = m.snapshot()

  // Mutate original machine FD offsets & close fd4
  e3.desc.offset = 12
  e5.desc.offset = 99
  let _ = m.kernel().procs.close_fd(pid, 4)

  // Restore into two children A and B from snapshot
  let a = @machine.Machine::from_snapshot(snap)
  let b = @machine.Machine::from_snapshot(snap)
  let pa = a.kernel().procs.get(a.init_pid()).unwrap()
  let pb = b.kernel().procs.get(b.init_pid()).unwrap()

  let ea3 = pa.get_fd(fd3).unwrap()
  let ea4 = pa.get_fd(4).unwrap()
  let ea5 = pa.get_fd(5).unwrap()
  let eb3 = pb.get_fd(fd3).unwrap()

  // Preserved offset, flags, cloexec, dir offset
  assert_eq(ea3.desc.offset, 5)
  assert_eq(ea3.cloexec, false)
  assert_eq(ea4.cloexec, true)
  assert_eq((ea3.desc.flags & @abi.O_APPEND) != 0, true)
  assert_eq((ea3.desc.flags & @abi.O_NONBLOCK) != 0, true)
  assert_eq(ea5.desc.offset, 2)
  assert_eq(ea5.cloexec, true)

  // Intra-machine aliasing: mutating A's fd3 advances A's fd4, NOT B's fd3
  ea3.desc.offset = 9
  assert_eq(ea4.desc.offset, 9)
  assert_eq(eb3.desc.offset, 5)
}

///|
test "phase8b_pty_unread_canon_eof_and_pipe_unread_preserved" {
  let m = make_msh_machine_for_snap()
  let pid = m.init_pid()
  let pty_id = m.pty_id()
  let p = m.kernel().procs.get(pid).unwrap()
  let pty = m.kernel().procs.get_pty(pty_id).unwrap()

  // Put unread data into PTY m2s, s2m, canon_buf, pending_eof
  let in_arr = bytes_to_fixed(b"hi\npart")
  let out_arr = bytes_to_fixed(b"out1")
  let _ = pty.master_write(in_arr, 0, 7)
  let _ = pty.slave_write(out_arr, 0, 4)
  pty.pending_eof = true

  // Create a pipe with unread bytes
  let pipe_id = m.kernel().procs.create_pipe()
  let pipe = m.kernel().procs.get_pipe(pipe_id).unwrap()
  let pmsg = bytes_to_fixed(b"pipe-msg")
  let _ = pipe.write_from(pmsg, 0, 8)
  let re = m.kernel().procs.new_fd_entry(
    @proc.FdKind::PipeRead(pipe_id),
    @abi.O_RDONLY,
  )
  let we = m.kernel().procs.new_fd_entry(
    @proc.FdKind::PipeWrite(pipe_id),
    @abi.O_WRONLY,
  )
  let rfd = p.alloc_fd(re).unwrap()
  let _wfd = p.alloc_fd(we).unwrap()

  let snap = m.snapshot()

  // Drain original
  let _ = m.drain_output()
  let tmp_buf = FixedArray::make(16, b'\x00')
  let _ = pipe.read_into(tmp_buf, 0, 16)
  pty.pending_eof = false

  // Restore into A & B
  let a = @machine.Machine::from_snapshot(snap)
  let b = @machine.Machine::from_snapshot(snap)

  assert_eq(@machine.bytes_to_str(a.drain_output()).contains("out1"), true)
  assert_eq(@machine.bytes_to_str(b.drain_output()).contains("out1"), true)

  let a_pty = a.kernel().procs.get_pty(a.pty_id()).unwrap()
  let b_pty = b.kernel().procs.get_pty(b.pty_id()).unwrap()
  assert_eq(a_pty.pending_eof, true)
  assert_eq(b_pty.pending_eof, true)
  assert_eq(a_pty.canon_buf.length(), 4) // "part"
  assert_eq(b_pty.canon_buf.length(), 4)
  assert_eq(a_pty.m2s.len, 3) // "hi\n"
  assert_eq(b_pty.m2s.len, 3)

  let pa = a.kernel().procs.get(a.init_pid()).unwrap()
  let pb = b.kernel().procs.get(b.init_pid()).unwrap()
  let a_rfd = pa.get_fd(rfd).unwrap()
  let b_rfd = pb.get_fd(rfd).unwrap()
  match (a_rfd.desc.kind, b_rfd.desc.kind) {
    (@proc.FdKind::PipeRead(apid), @proc.FdKind::PipeRead(bpid)) => {
      let ap = a.kernel().procs.get_pipe(apid).unwrap()
      let bp = b.kernel().procs.get_pipe(bpid).unwrap()
      let ba = FixedArray::make(16, b'\x00')
      let bb = FixedArray::make(16, b'\x00')
      assert_eq(ap.read_into(ba, 0, 16), Ok(8))
      assert_eq(bp.read_into(bb, 0, 16), Ok(8))
    }
    _ => abort("expected PipeRead FD after restore")
  }
}

///|
test "phase8b_non_pty_stdio_preserved" {
  let rb = @vfs.RootFsBuilder::new()
  rb.mkdir_p("/bin", mode=0o755)
  let _ = rb.add_file("/bin/msh", @browser.msh_elf_bytes(), mode=0o755)
  let m = @machine.Machine::from_rootfs(rb.build())
  match
    m.boot_elf(
      "/bin/msh",
      ["/bin/msh"],
      ["PATH=/bin"],
      attach_pty=false,
      boot_budget=10,
    ) {
    Ok(_) => ()
    Err(e) => abort("boot_elf failed: \{e}")
  }
  assert_eq(m.pty_id(), -1)
  let snap = match m.try_snapshot() {
    Ok(s) => s
    Err(_) => abort("try_snapshot failed for non-pty stdio")
  }
  let c = @machine.Machine::from_snapshot(snap)
  let cp = c.kernel().procs.get(c.init_pid()).unwrap()
  assert_eq(cp.get_fd(0).unwrap().desc.kind, @proc.FdKind::StdioIn)
  assert_eq(cp.get_fd(1).unwrap().desc.kind, @proc.FdKind::StdioOut)
  assert_eq(cp.get_fd(2).unwrap().desc.kind, @proc.FdKind::StdioErr)
}

///|
test "phase8b_unsupported_states_explicitly_rejected" {
  let caps = @machine.Machine::snapshot_capabilities()
  assert_eq(caps.single_process, true)
  assert_eq(caps.multi_process, false)
  assert_eq(caps.sockets, false)
  assert_eq(caps.epoll, false)

  // 1. Multi-process rejected
  let m1 = make_msh_machine_for_snap()
  let _child = m1.kernel().procs.spawn(ppid=m1.init_pid())
  match m1.try_snapshot() {
    Err(@machine.SnapshotError::MultipleProcesses(n)) => assert_eq(n, 2)
    _ => abort("expected MultipleProcesses(2)")
  }
  match @machine.MachineTemplate::try_freeze(m1) {
    Err(@machine.SnapshotError::MultipleProcesses(n)) => assert_eq(n, 2)
    _ => abort("expected MultipleProcesses(2) on try_freeze")
  }

  // 2. Open socket rejected
  let m2 = make_msh_machine_for_snap()
  let _sock = m2.kernel().procs.create_socket(2, 1)
  match m2.try_snapshot() {
    Err(@machine.SnapshotError::OpenSockets(n)) => assert_eq(n, 1)
    _ => abort("expected OpenSockets(1)")
  }

  // 3. Open epoll rejected
  let m3 = make_msh_machine_for_snap()
  let _ep = m3.kernel().procs.create_epoll()
  match m3.try_snapshot() {
    Err(@machine.SnapshotError::OpenEpoll(n)) => assert_eq(n, 1)
    _ => abort("expected OpenEpoll(1)")
  }
}

///|
test "phase8a_s0_s1_interleaved_and_100x_repeated_restore" {
  let m = make_msh_machine_for_snap()
  let s0 = m.snapshot()
  let d0 = m.state_digest()

  let _ = m.write_file("/tmp/stage.txt", b"stage-1")
  let _ = m.interact("echo stage1\n", budget=100000)
  let s1 = m.snapshot()
  let d1 = m.state_digest()
  assert_true(d0 != d1)

  let _ = m.write_file("/tmp/stage.txt", b"stage-2")
  let _ = m.interact("echo stage2\n", budget=100000)

  // Restore S0
  m.restore(s0)
  assert_eq(m.state_digest(), d0)
  assert_eq(m.read_file("/tmp/stage.txt"), Err(@abi.ENOENT))

  // Restore S1
  m.restore(s1)
  assert_eq(m.state_digest(), d1)
  assert_eq(m.read_file("/tmp/stage.txt"), Ok(b"stage-1"))

  // 100x repeated restore to S0
  for i = 0; i < 100; i = i + 1 {
    let _ = m.write_file("/tmp/iter.txt", @machine.str_to_bytes("i=\{i}"))
    m.restore(s0)
    assert_eq(m.state_digest(), d0)
    assert_eq(m.read_file("/tmp/iter.txt"), Err(@abi.ENOENT))
  }
  let out = m.interact("echo alive-after-100\n", budget=100000)
  assert_eq(out.contains("alive-after-100"), true)
}

///|
test "phase8a_state_digest_sensitivity" {
  let m = make_msh_machine_for_snap()
  let s0 = m.snapshot()
  let base = m.state_digest()

  // cwd change
  m.kernel().procs.get(m.init_pid()).unwrap().fs_ctx.cwd = "/etc"
  assert_true(m.state_digest() != base)
  m.restore(s0)
  assert_eq(m.state_digest(), base)

  // brk change
  let p = m.kernel().procs.get(m.init_pid()).unwrap()
  p.brk_cur = p.brk_cur + 4096
  assert_true(m.state_digest() != base)
  m.restore(s0)
  assert_eq(m.state_digest(), base)

  // signal blocked change
  m.kernel().procs.get(m.init_pid()).unwrap().signals.blocked = 0x20L
  assert_true(m.state_digest() != base)
  m.restore(s0)
  assert_eq(m.state_digest(), base)

  // VFS file change
  let _ = m.write_file("/tmp/x.txt", b"abc")
  assert_true(m.state_digest() != base)
  m.restore(s0)
  assert_eq(m.state_digest(), base)
}

///|
test "phase8a_idle_fork_zero_eager_allocation" {
  let m = make_msh_machine_for_snap()
  let tmpl = @machine.MachineTemplate::freeze(m)
  let c = tmpl.fork()
  let cp = c.kernel().procs.get(c.init_pid()).unwrap()
  // Signal action table remains unallocated (None) when no handlers set
  assert_eq(cp.signals.actions is None, true)
  // Guest memory has 0 private dirty pages on idle fork
  assert_eq(c.stats().private_pages, 0)
}

///|
test "phase11_deterministic_replay_from_snapshot" {
  let m = make_msh_machine_for_snap()
  let s0 = m.snapshot()

  // Run 1: fixed input sequence + file write + read
  let out1_a = m.interact("echo det-alpha\n", budget=150000)
  let _ = m.write_file("/tmp/det.txt", b"payload-42")
  let out1_b = m.interact("cat /tmp/det.txt\n", budget=150000)
  let d1 = m.state_digest()
  let pc1 = m.engine().pc()
  let instret1 = m.engine().instret()
  let file1 = m.read_file("/tmp/det.txt")

  // Restore S0 and run 2: exact same sequence
  m.restore(s0)
  let out2_a = m.interact("echo det-alpha\n", budget=150000)
  let _ = m.write_file("/tmp/det.txt", b"payload-42")
  let out2_b = m.interact("cat /tmp/det.txt\n", budget=150000)
  let d2 = m.state_digest()
  let pc2 = m.engine().pc()
  let instret2 = m.engine().instret()
  let file2 = m.read_file("/tmp/det.txt")

  assert_eq(out1_a, out2_a)
  assert_eq(out1_b, out2_b)
  assert_eq(d1, d2)
  assert_eq(pc1, pc2)
  assert_eq(instret1, instret2)
  assert_eq(file1, file2)
  assert_eq(out1_b.contains("payload-42"), true)
}
