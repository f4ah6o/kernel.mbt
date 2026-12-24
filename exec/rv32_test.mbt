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
