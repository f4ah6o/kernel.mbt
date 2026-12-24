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
