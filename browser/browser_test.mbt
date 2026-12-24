///|
/// End-to-end tests for the Browser ES Module + SharedArrayBuffer Runtime Facade.

///|
fn build_hello_elf32() -> Bytes {
  let entry = 0x2000
  let ehdr_sz = 52
  let phdr_sz = 32
  let code_off = ehdr_sz + phdr_sz
  let msg : Bytes = b"browser-os\n"
  // 9 x 4 = 36 bytes of code
  let total_filesz = 36 + msg.length()
  let buf = FixedArray::make(code_off + total_filesz, b'\x00')
  buf[0] = b'\x7f'
  buf[1] = b'E'
  buf[2] = b'L'
  buf[3] = b'F'
  buf[4] = b'\x01'
  buf[5] = b'\x01'
  buf[6] = b'\x01'
  @abi.write_u16_le(buf, 16, 2)
  @abi.write_u16_le(buf, 18, 243)
  @abi.write_u32_le(buf, 20, 1)
  @abi.write_u32_le(buf, 24, entry)
  @abi.write_u32_le(buf, 28, ehdr_sz)
  @abi.write_u16_le(buf, 40, ehdr_sz)
  @abi.write_u16_le(buf, 42, phdr_sz)
  @abi.write_u16_le(buf, 44, 1)
  @abi.write_u32_le(buf, ehdr_sz + 0, 1)
  @abi.write_u32_le(buf, ehdr_sz + 4, code_off)
  @abi.write_u32_le(buf, ehdr_sz + 8, entry)
  @abi.write_u32_le(buf, ehdr_sz + 12, entry)
  @abi.write_u32_le(buf, ehdr_sz + 16, total_filesz)
  @abi.write_u32_le(buf, ehdr_sz + 20, total_filesz + 4096)
  @abi.write_u32_le(buf, ehdr_sz + 24, 7)
  @abi.write_u32_le(buf, ehdr_sz + 28, 4096)
  let enc_i = fn(imm : Int32, rs1 : Int32, rd : Int32) -> Int32 {
    ((imm & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x13
  }
  let code : Array[Int32] = [
    enc_i(1, 0, 10),
    (entry & -4096) | (11 << 7) | 0x37, // LUI a1, 0x2000
    enc_i(36, 11, 11),
    enc_i(msg.length(), 0, 12),
    enc_i(@abi.SYS_WRITE, 0, 17),
    0x00000073,
    enc_i(0, 0, 10),
    enc_i(@abi.SYS_EXIT_GROUP, 0, 17),
    0x00000073,
  ]
  for i = 0; i < code.length(); i = i + 1 {
    @abi.write_u32_le(buf, code_off + i * 4, code[i])
  }
  for i = 0; i < msg.length(); i = i + 1 {
    buf[code_off + 36 + i] = msg[i]
  }
  Bytes::from_array(buf)
}

///|
test "m4 browser runtime spawn_elf and 64B SAB bridge syscall roundtrip" {
  let rt = @browser.BrowserRuntime::new(mem_size=256 * 1024, slot_addr=0x400)
  assert_true(rt.write_file("/app", build_hello_elf32()) is Ok(_))
  let pid = match rt.spawn_elf("/app", ["/app"], ["TERM=xterm"]) {
    Ok(p) => p
    Err(_) => abort("spawn_elf failed")
  }
  // Bridge syscall roundtrip via 64-byte slot before stepping CPU
  let req : @core.SyscallReq = {
    nr: @abi.SYS_GETPID,
    a0: 0,
    a1: 0,
    a2: 0,
    a3: 0,
    a4: 0,
    a5: 0,
  }
  let (state, ret, _detail) = rt.submit_bridge_syscall(pid, req)
  assert_eq(state, @abi.BRIDGE_DONE)
  assert_eq(ret, pid)

  // Step RV32IMAC binary to completion and read stdout
  assert_eq(rt.step_process(pid, budget=1000), Exited(0))
  assert_eq(rt.take_stdout(pid), b"browser-os\n")
}

///|
test "real clang-compiled rv32imac ELF32 mini-shell over PTY" {
  let out0 = @browser.demo_boot(30, 100)
  assert_true(out0.contains("kernel.mbt rv32imac msh"))
  assert_true(out0.contains("msh$ "))

  let u = @browser.demo_pty_send("uname\n")
  assert_true(u.contains("Linux kernel-mbt 6.12.0-kernel.mbt riscv32"))

  let t1 = @browser.demo_pty_send("tty\n")
  assert_true(t1.contains("100x30"))

  assert_true(@browser.demo_pty_resize(42, 132))
  let t2 = @browser.demo_pty_send("tty\n")
  assert_true(t2.contains("132x42"))

  let a1 = @browser.demo_pty_send("atomic\n")
  assert_true(a1.contains("amoadd.w prev=0 cur=7"))
  let a2 = @browser.demo_pty_send("atomic\n")
  assert_true(a2.contains("amoadd.w prev=7 cur=14"))

  assert_eq(@browser.demo_mount_file("/tmp/hello.txt", "from-host-memfs\n"), 0)
  let cat_out = @browser.demo_pty_send("cat /tmp/hello.txt\n")
  assert_true(cat_out.contains("from-host-memfs"))

  let wr_out = @browser.demo_pty_send("write /tmp/guest.txt from-rv32-guest\n")
  assert_true(wr_out.contains("ok"))
  assert_eq(@browser.demo_read_file("/tmp/guest.txt"), "from-rv32-guest\n")
  assert_true(@browser.demo_list_dir("/tmp").contains("guest.txt"))

  let bench_out = @browser.demo_pty_send("bench\n")
  assert_true(bench_out.contains("200x getpid ok sum=200"))

  let ping = @browser.demo_bridge_ping()
  assert_true(ping.contains("state=2"))
  assert_true(@browser.demo_bench_op(0, 10) > 0)
}
