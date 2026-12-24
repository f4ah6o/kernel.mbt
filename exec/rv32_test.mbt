///|
/// End-to-end tests for the Pure MoonBit RV32IM execution engine (`exec/`).

///|
fn enc_r(
  funct7 : Int32,
  rs2 : Int32,
  rs1 : Int32,
  funct3 : Int32,
  rd : Int32,
  opcode : Int32,
) -> Int32 {
  (funct7 << 25) |
  (rs2 << 20) |
  (rs1 << 15) |
  (funct3 << 12) |
  (rd << 7) |
  opcode
}

///|
fn enc_i(
  imm : Int32,
  rs1 : Int32,
  funct3 : Int32,
  rd : Int32,
  opcode : Int32,
) -> Int32 {
  ((imm & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

///|
fn enc_b(imm : Int32, rs2 : Int32, rs1 : Int32, funct3 : Int32) -> Int32 {
  let b12 = (imm >> 12) & 1
  let b11 = (imm >> 11) & 1
  let b10_5 = (imm >> 5) & 0x3f
  let b4_1 = (imm >> 1) & 0xf
  (b12 << 31) |
  (b10_5 << 25) |
  (rs2 << 20) |
  (rs1 << 15) |
  (funct3 << 12) |
  (b4_1 << 8) |
  (b11 << 7) |
  0x63
}

///|
fn enc_u(imm : Int32, rd : Int32, opcode : Int32) -> Int32 {
  (imm & -4096) | (rd << 7) | opcode
}

///|
fn build_rv32_elf(entry : Int32, code : Array[Int32], rodata : Bytes) -> Bytes {
  let ehdr_sz = 52
  let phdr_sz = 32
  let code_off = ehdr_sz + phdr_sz
  let code_bytes = code.length() * 4
  let total_filesz = code_bytes + rodata.length()
  let buf = FixedArray::make(code_off + total_filesz, b'\x00')
  // ELF32 magic + riscv32 header
  buf[0] = b'\x7f'
  buf[1] = b'E'
  buf[2] = b'L'
  buf[3] = b'F'
  buf[4] = b'\x01' // ELFCLASS32
  buf[5] = b'\x01' // ELFDATA2LSB
  buf[6] = b'\x01' // EV_CURRENT
  @abi.write_u16_le(buf, 16, 2) // ET_EXEC
  @abi.write_u16_le(buf, 18, 243) // EM_RISCV
  @abi.write_u32_le(buf, 20, 1) // EV_CURRENT
  @abi.write_u32_le(buf, 24, entry) // e_entry
  @abi.write_u32_le(buf, 28, ehdr_sz) // e_phoff
  @abi.write_u16_le(buf, 40, ehdr_sz) // e_ehsize
  @abi.write_u16_le(buf, 42, phdr_sz) // e_phentsize
  @abi.write_u16_le(buf, 44, 1) // e_phnum
  // PT_LOAD program header
  @abi.write_u32_le(buf, ehdr_sz + 0, 1) // PT_LOAD
  @abi.write_u32_le(buf, ehdr_sz + 4, code_off) // p_offset
  @abi.write_u32_le(buf, ehdr_sz + 8, entry) // p_vaddr
  @abi.write_u32_le(buf, ehdr_sz + 12, entry) // p_paddr
  @abi.write_u32_le(buf, ehdr_sz + 16, total_filesz) // p_filesz
  @abi.write_u32_le(buf, ehdr_sz + 20, total_filesz + 4096) // p_memsz (+ .bss)
  @abi.write_u32_le(buf, ehdr_sz + 24, 7) // PF_R | PF_W | PF_X
  @abi.write_u32_le(buf, ehdr_sz + 28, 4096) // p_align
  for i = 0; i < code.length(); i = i + 1 {
    @abi.write_u32_le(buf, code_off + i * 4, code[i])
  }
  for i = 0; i < rodata.length(); i = i + 1 {
    buf[code_off + code_bytes + i] = rodata[i]
  }
  Bytes::from_array(buf)
}

///|
test "m3 rv32 elf32 end-to-end exec_image -> write stdout -> exit_group" {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(128 * 1024)
  let entry = 0x1000
  let msg : Bytes = b"hello rv32!\n"
  // Code: 9 instructions = 36 bytes -> msg sits at entry + 36
  let msg_addr = entry + 36
  let code : Array[Int32] = [
    // a0 (x10) = 1 (stdout)
    enc_i(1, 0, 0, 10, 0x13),
    // a1 (x11) = entry + 36 via LUI 0x1000 + ADDI 36
    enc_u(entry, 11, 0x37),
    enc_i(36, 11, 0, 11, 0x13),
    // a2 (x12) = 12 (msg.length)
    enc_i(msg.length(), 0, 0, 12, 0x13),
    // a7 (x17) = SYS_WRITE (64)
    enc_i(@abi.SYS_WRITE, 0, 0, 17, 0x13),
    // ECALL
    0x00000073,
    // a0 (x10) = 42
    enc_i(42, 0, 0, 10, 0x13),
    // a7 (x17) = SYS_EXIT_GROUP (94)
    enc_i(@abi.SYS_EXIT_GROUP, 0, 0, 17, 0x13),
    // ECALL
    0x00000073,
  ]
  assert_eq(msg_addr, 0x1024)
  let elf = build_rv32_elf(entry, code, msg)
  // Write ELF to /bin/hello in MemFs
  assert_true(k.fs.mkdir("/bin", 0o755) is Ok(_))
  let ino = match k.fs.open("/bin/hello", @abi.O_CREAT | @abi.O_RDWR, 0o755) {
    Ok((i, _)) => i
    Err(_) => abort("open /bin/hello failed")
  }
  let raw_elf = FixedArray::make(elf.length(), b'\x00')
  @abi.blit_from_bytes(raw_elf, 0, elf, 0, elf.length())
  assert_true(k.fs.write_at(ino, 0, raw_elf, 0, elf.length()) is Ok(_))

  // Load via Kernel::exec_image
  match k.exec_image(pid, guest, "/bin/hello", ["/bin/hello"], ["PATH=/bin"]) {
    Ok(Elf32(loaded)) => {
      assert_eq(loaded.entry, entry)
      assert_eq(loaded.stack_sp & 15, 0)
    }
    _ => abort("exec_image failed")
  }
  let proc = k.procs.get(pid).unwrap()
  let cpu = @exec.Rv32Cpu::from_process(proc)
  let outcome = cpu.step_budget(k, pid, guest, 1000)
  assert_eq(outcome, Exited(42))
  assert_eq(cpu.instret, 9L)
  assert_eq(proc.take_stdout(), b"hello rv32!\n")
}

///|
test "m3 rv32im arithmetic and blocking pipe ecall resume" {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(64 * 1024)
  // Create a blocking pipe via SYS_PIPE2
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_PIPE2, 0x200, 0, 0, 0, 0, 0),
    Done(0),
  )
  let rfd = guest.read_u32(0x200).unwrap()
  let wfd = guest.read_u32(0x204).unwrap()

  // Program at 0x1000:
  // 1) Compute (7 * 6) / 2 + (17 % 5) = 21 + 2 = 23 in s0 (x8)
  // 2) Call SYS_READ(rfd, 0x300, 4) -> blocks until data arrives
  // 3) Add read byte count (a0 = 4) to s0 -> 27, exit_group(27)
  let entry = 0x1000
  let code : Array[Int32] = [
    enc_i(7, 0, 0, 5, 0x13), // t0 = 7
    enc_i(6, 0, 0, 6, 0x13), // t1 = 6
    enc_r(0x01, 6, 5, 0, 7, 0x33), // t2 = MUL(7, 6) = 42
    enc_i(2, 0, 0, 5, 0x13), // t0 = 2
    enc_r(0x01, 5, 7, 4, 8, 0x33), // s0 = DIV(42, 2) = 21
    enc_i(17, 0, 0, 5, 0x13), // t0 = 17
    enc_i(5, 0, 0, 6, 0x13), // t1 = 5
    enc_r(0x01, 6, 5, 6, 7, 0x33), // t2 = REM(17, 5) = 2
    enc_r(0x00, 7, 8, 0, 8, 0x33), // s0 = 21 + 2 = 23
    // SYS_READ(rfd, 0x300, 4)
    enc_i(rfd, 0, 0, 10, 0x13),
    enc_i(0x300, 0, 0, 11, 0x13),
    enc_i(4, 0, 0, 12, 0x13),
    enc_i(@abi.SYS_READ, 0, 0, 17, 0x13),
    0x00000073, // ECALL (blocks on first run)
    // a0 = s0 + a0 (23 + 4 = 27)
    enc_r(0x00, 10, 8, 0, 10, 0x33),
    enc_i(@abi.SYS_EXIT_GROUP, 0, 0, 17, 0x13),
    0x00000073, // ECALL
  ]
  for i = 0; i < code.length(); i = i + 1 {
    assert_true(guest.write_u32(entry + i * 4, code[i]))
  }
  let cpu = @exec.Rv32Cpu::new(entry_pc=entry, stack_sp=0xf000)
  // First run: should block on PipeRead
  let out1 = cpu.step_budget(k, pid, guest, 100)
  assert_true(out1 is Blocked(PipeRead(_)))
  // Host writes 4 bytes to pipe
  assert_true(guest.write_bytes(0x400, b"PING"))
  assert_eq(
    k.dispatch(pid, guest, @abi.SYS_WRITE, wfd, 0x400, 4, 0, 0, 0),
    Done(4),
  )
  // Resume CPU: retries ECALL, reads 4 bytes, exits with 27
  let out2 = cpu.step_budget(k, pid, guest, 100)
  assert_eq(out2, Exited(27))
  assert_eq(guest.read_bytes(0x300, 4), Some(b"PING"))
}

///|
test "m3 rv32im branch loop summation" {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(16 * 1024)
  // Sum 1..=10 = 55 in a0
  let entry = 0x1000
  let code : Array[Int32] = [
    enc_i(0, 0, 0, 10, 0x13), // a0 = 0 (sum)
    enc_i(1, 0, 0, 5, 0x13), // t0 = 1 (i)
    enc_i(11, 0, 0, 6, 0x13), // t1 = 11 (limit)
    // loop (pc = entry + 12):
    enc_r(0x00, 5, 10, 0, 10, 0x33), // a0 += t0
    enc_i(1, 5, 0, 5, 0x13), // t0 += 1
    enc_b(-8, 6, 5, 1), // BNE t0, t1, -8
    enc_i(@abi.SYS_EXIT_GROUP, 0, 0, 17, 0x13),
    0x00000073,
  ]
  for i = 0; i < code.length(); i = i + 1 {
    assert_true(guest.write_u32(entry + i * 4, code[i]))
  }
  let cpu = @exec.Rv32Cpu::new(entry_pc=entry, stack_sp=0x3000)
  assert_eq(cpu.step_budget(k, pid, guest, 1000), Exited(55))
}

///|
fn enc_amo(funct5 : Int32, rs2 : Int32, rs1 : Int32, rd : Int32) -> Int32 {
  (funct5 << 27) | (rs2 << 20) | (rs1 << 15) | (2 << 12) | (rd << 7) | 0x2f
}

///|
test "m4 rv32a atomics lr.w/sc.w spinlock and amoadd/amoswap/amomax" {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(32 * 1024)
  let cell = 0x2000
  assert_true(guest.write_u32(cell, 10))
  let entry = 0x1000
  let code : Array[Int32] = [
    // s0 (x8) = 0x2000
    enc_u(cell, 8, 0x37),
    // LR.W t0 (x5), (s0) -> t0 = 10, reserves 0x2000
    enc_amo(0x02, 0, 8, 5),
    // t1 (x6) = 25
    enc_i(25, 0, 0, 6, 0x13),
    // SC.W t2 (x7), t1, (s0) -> succeeds (t2 = 0), mem[0x2000] = 25
    enc_amo(0x03, 6, 8, 7),
    // SC.W t3 (x28), t1, (s0) -> fails because reservation cleared (t3 = 1)
    enc_amo(0x03, 6, 8, 28),
    // AMOADD.W t4 (x29), t0 (10), (s0) -> t4 = 25, mem[0x2000] = 35
    enc_amo(0x00, 5, 8, 29),
    // t1 = 50; AMOMAX.W t5 (x30), t1, (s0) -> t5 = 35, mem[0x2000] = 50
    enc_i(50, 0, 0, 6, 0x13),
    enc_amo(0x14, 6, 8, 30),
    // a0 = mem[0x2000] + t2 + t3 = 50 + 0 + 1 = 51
    enc_i(0, 8, 2, 10, 0x03), // LW a0, 0(s0)
    enc_r(0, 7, 10, 0, 10, 0x33),
    enc_r(0, 28, 10, 0, 10, 0x33),
    enc_i(@abi.SYS_EXIT_GROUP, 0, 0, 17, 0x13),
    0x00000073,
  ]
  for i = 0; i < code.length(); i = i + 1 {
    assert_true(guest.write_u32(entry + i * 4, code[i]))
  }
  let cpu = @exec.Rv32Cpu::new(entry_pc=entry, stack_sp=0x7000)
  assert_eq(cpu.step_budget(k, pid, guest, 1000), Exited(51))
  assert_eq(guest.read_u32(cell), Some(50))
  assert_eq(cpu.regs[7], 0)
  assert_eq(cpu.regs[28], 1)
  assert_eq(cpu.regs[29], 25)
  assert_eq(cpu.regs[30], 35)
}

///|
test "m4 rv32c 16-bit compressed instructions + musl-style CRT sequence" {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(32 * 1024)
  let entry = 0x1000
  let raw = guest.raw()
  // Hand-assembled 16-bit RV32C + 32-bit ECALL stream:
  //   0x1000: c.li a0, 10       (0x4529)
  //   0x1002: c.addi a0, 5      (0x0515) -> a0 = 15
  //   0x1004: c.mv a1, a0       (0x85aa) -> a1 = 15
  //   0x1006: c.add a0, a1      (0x952e) -> a0 = 30
  //   0x1008: c.addi16sp -16    (0x717d) -> sp -= 16
  //   0x100a: c.swsp a0, 0(sp)  (0xc02a) -> mem[sp] = 30
  //   0x100c: c.li a0, 0        (0x4501) -> a0 = 0
  //   0x100e: c.lwsp a0, 0(sp)  (0x4502) -> a0 = 30
  //   0x1010: c.addi16sp +16    (0x0141) -> sp += 16
  //   0x1012: addi a7, x0, 94   (32-bit at 2-byte aligned address!)
  //   0x1016: ecall             (32-bit at 2-byte aligned address!)
  let halfwords : Array[Int32] = [
    0x4529, // c.li x10, 10
     0x0515, // c.addi x10, 5
     0x85aa, // c.mv x11, x10
     0x952e, // c.add x10, x11
     0x717d, // c.addi16sp -16
     0xc02a, // c.swsp x10, 0(sp)
     0x4501, // c.li x10, 0
     0x4502, // c.lwsp x10, 0(sp)
     0x0141, // c.addi16sp +16
  ]
  let mut pc = entry
  for hw in halfwords {
    @abi.write_u16_le(raw, pc, hw)
    pc = pc + 2
  }
  @abi.write_u32_le(raw, pc, enc_i(@abi.SYS_EXIT_GROUP, 0, 0, 17, 0x13))
  pc = pc + 4
  @abi.write_u32_le(raw, pc, 0x00000073)
  let cpu = @exec.Rv32Cpu::new(entry_pc=entry, stack_sp=0x7000)
  assert_eq(cpu.step_budget(k, pid, guest, 1000), Exited(30))
  assert_eq(cpu.regs[2], 0x7000)
  assert_eq(cpu.instret, 11L)
}

///|
test "m4 rv32 posix signal handler delivery and rt_sigreturn frame restoration" {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(64 * 1024)
  let main_pc = 0x1000
  let handler_pc = 0x1200
  let msg_sig = 0x1400
  let msg_ok = 0x1410
  let sigact_addr = 0x1500
  assert_true(guest.write_bytes(msg_sig, b"SIG!"))
  assert_true(guest.write_bytes(msg_ok, b"OK"))
  // sigaction struct at 0x1500: sa_handler = handler_pc (0x1200)
  @abi.write_u32_le(guest.raw(), sigact_addr, handler_pc)
  @abi.write_u32_le(guest.raw(), sigact_addr + 4, 0)
  @abi.write_u32_le(guest.raw(), sigact_addr + 8, 0)
  @abi.write_u64_le(guest.raw(), sigact_addr + 12, 0L)

  // Handler at 0x1200: write(1, "SIG!", 4); ret (jalr x0, 0(ra)) -> runs embedded rt_sigreturn trampoline!
  let handler_code : Array[Int32] = [
    enc_i(1, 0, 0, 10, 0x13),
    enc_u(0x1000, 11, 0x37),
    enc_i(0x400, 11, 0, 11, 0x13),
    enc_i(4, 0, 0, 12, 0x13),
    enc_i(@abi.SYS_WRITE, 0, 0, 17, 0x13),
    0x00000073,
    enc_i(0, 1, 0, 0, 0x67), // JALR x0, 0(x1) -> embedded rt_sigreturn
  ]
  for i = 0; i < handler_code.length(); i = i + 1 {
    assert_true(guest.write_u32(handler_pc + i * 4, handler_code[i]))
  }

  // Main at 0x1000:
  // 1) s0 = 77 (verify callee-saved register survives signal handler)
  // 2) rt_sigaction(SIGUSR1, 0x1500, 0, 8)
  // 3) kill(pid, SIGUSR1) -> triggers immediate signal delivery into handler_pc
  // 4) write(1, "OK", 2)
  // 5) exit_group(s0) -> exits with 77
  let main_code : Array[Int32] = [
    enc_i(77, 0, 0, 8, 0x13), // s0 = 77
    enc_i(@abi.SIGUSR1, 0, 0, 10, 0x13),
    enc_u(0x1000, 11, 0x37),
    enc_i(0x500, 11, 0, 11, 0x13),
    enc_i(0, 0, 0, 12, 0x13),
    enc_i(8, 0, 0, 13, 0x13),
    enc_i(@abi.SYS_RT_SIGACTION, 0, 0, 17, 0x13),
    0x00000073,
    // kill(pid, SIGUSR1)
    enc_i(pid, 0, 0, 10, 0x13),
    enc_i(@abi.SIGUSR1, 0, 0, 11, 0x13),
    enc_i(@abi.SYS_KILL, 0, 0, 17, 0x13),
    0x00000073,
    // After rt_sigreturn resumes here: write(1, "OK", 2)
    enc_i(1, 0, 0, 10, 0x13),
    enc_u(0x1000, 11, 0x37),
    enc_i(0x410, 11, 0, 11, 0x13),
    enc_i(2, 0, 0, 12, 0x13),
    enc_i(@abi.SYS_WRITE, 0, 0, 17, 0x13),
    0x00000073,
    // exit_group(s0)
    enc_r(0, 8, 0, 0, 10, 0x33),
    enc_i(@abi.SYS_EXIT_GROUP, 0, 0, 17, 0x13),
    0x00000073,
  ]
  for i = 0; i < main_code.length(); i = i + 1 {
    assert_true(guest.write_u32(main_pc + i * 4, main_code[i]))
  }
  let cpu = @exec.Rv32Cpu::new(entry_pc=main_pc, stack_sp=0xe000)
  assert_eq(cpu.step_budget(k, pid, guest, 1000), Exited(77))
  let proc = k.procs.get(pid).unwrap()
  assert_eq(proc.take_stdout(), b"SIG!OK")
  assert_eq(cpu.regs[2], 0xe000)
}
