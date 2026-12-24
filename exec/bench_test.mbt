///|
/// Throughput benchmark for the Pure MoonBit RV32IM execution engine.

///|
test "bench rv32im tight loop 1000 iters (3000 insns)" (b : @bench.T) {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(16 * 1024)
  let entry = 0x1000
  // Loop 1000 iterations: sum += i; i++; bne i, limit, -8; ebreak
  let code : Array[Int32] = [
    enc_i(0, 0, 0, 10, 0x13), // a0 = 0
    enc_i(0, 0, 0, 5, 0x13), // t0 = 0
    enc_i(1000, 0, 0, 6, 0x13), // t1 = 1000
    enc_r(0x00, 5, 10, 0, 10, 0x33), // a0 += t0
    enc_i(1, 5, 0, 5, 0x13), // t0 += 1
    enc_b(-8, 6, 5, 1), // bne t0, t1, -8
    0x00100073, // EBREAK (yield)
  ]
  for i = 0; i < code.length(); i = i + 1 {
    let _ = guest.write_u32(entry + i * 4, code[i])
  }
  let cpu = @exec.Rv32Cpu::new(entry_pc=entry, stack_sp=0x3000)
  b.bench(fn() {
    cpu.pc = entry
    let out = cpu.step_budget(k, pid, guest, 10000)
    b.keep(out)
  })
}

///|
test "bench rv32c compressed tight loop (3000 instructions)" (b : @bench.T) {
  let k = @core.Kernel::new()
  let pid = k.spawn()
  let guest = @mem.GuestMem::new(16 * 1024)
  let entry = 0x1000
  let raw = guest.raw()
  // Compressed 16-bit loop:
  //   0x1000: c.li s0 (x8), 0       -> 0x4401
  //   0x1002: addi s1 (x9), x0, 1000 (32-bit at 0x1002)
  //   loop (0x1006):
  //   0x1006: c.add s0, s1          -> 0x9426 (actually just c.addi s0, 1 = 0x0405)
  //   0x1008: c.addi s1, -1         -> 0x14fd
  //   0x100a: c.bnez s1, -4         -> 0xfce5 (offset = -4 -> 0x1006)
  //   0x100c: c.ebreak              -> 0x9002
  @abi.write_u16_le(raw, entry + 0, 0x4401) // c.li x8, 0
  @abi.write_u32_le(raw, entry + 2, (1000 << 20) | (9 << 7) | 0x13) // addi x9, x0, 1000
  @abi.write_u16_le(raw, entry + 6, 0x0405) // c.addi x8, 1
  @abi.write_u16_le(raw, entry + 8, 0x14fd) // c.addi x9, -1
  @abi.write_u16_le(raw, entry + 10, 0xfce5) // c.bnez x9, -4
  @abi.write_u16_le(raw, entry + 12, 0x9002) // c.ebreak
  let cpu = @exec.Rv32Cpu::new(entry_pc=entry, stack_sp=0x3000)
  b.bench(fn() {
    cpu.pc = entry
    let out = cpu.step_budget(k, pid, guest, 10000)
    b.keep((out, cpu.regs[8]))
  })
}
