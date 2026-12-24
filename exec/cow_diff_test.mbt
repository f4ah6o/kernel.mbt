///|
/// Differential tests verifying RV32IMAC execution on Flat vs Sparse/CoW
/// `GuestMem`, including cross-page loads/stores, atomics, syscalls, and
/// fork_cow isolation.

///|
fn write_insns(
  guest : @mem.GuestMem,
  base : Int32,
  insns : Array[Int32],
) -> Unit {
  for i = 0; i < insns.length(); i = i + 1 {
    let _ = guest.write_u32(base + i * 4, insns[i])
  }
}

///|
fn run_rv32_program(sparse : Bool) -> (@exec.RunOutcome, Int32, Int64, Bytes) {
  let guest = if sparse {
    @mem.GuestMem::new_sparse(65536, max_size=65536)
  } else {
    @mem.GuestMem::new(65536, max_size=65536)
  }
  let kernel = @core.Kernel::new()
  let pid = kernel.spawn()
  // Program at 0x1000:
  //   1. Store/load across page boundary 0x2ffe ("OK\n" + atomic increment)
  //   2. Write 3 bytes to stdout (fd=1, SYS_WRITE=64)
  //   3. Exit with atomic result (SYS_EXIT_GROUP=94)
  let _ = guest.write_from_bytes(0x2ffe, b"OK\n", 0, 3)
  let _ = guest.write_u32(0x4000, 40)
  // RV32IMAC instructions:
  //   0: lui   x5, 4          (x5 = 0x4000)
  //   1: addi  x6, x0, 2      (x6 = 2)
  //   2: amoadd.w x7, x6, (x5) -> 0x0062a3af  (x7 = 40, [0x4000] = 42)
  //   3: lw    x8, 0(x5)      (x8 = 42)
  //   4: addi  x10, x0, 1     (a0 = fd 1)
  //   5: lui   x11, 3         (x11 = 0x3000)
  //   6: addi  x11, x11, -2   (a1 = 0x2ffe, crosses page boundary!)
  //   7: addi  x12, x0, 3     (a2 = 3)
  //   8: addi  x17, x0, 64    (a7 = SYS_WRITE)
  //   9: ecall
  //  10: addi  x10, x8, 0     (a0 = 42)
  //  11: addi  x17, x0, 94    (a7 = SYS_EXIT_GROUP)
  //  12: ecall
  let prog : Array[Int32] = [
    0x000042b7, // lui x5, 4
     0x00200313, // addi x6, x0, 2
     0x0062a3af, // amoadd.w x7, x6, (x5)
     0x0002a403, // lw x8, 0(x5)
     0x00100513, // addi x10, x0, 1
     0x000035b7, // lui x11, 3
     0xffe58593, // addi x11, x11, -2
     0x00300613, // addi x12, x0, 3
     0x04000893, // addi x17, x0, 64
     0x00000073, // ecall
     0x00040513, // addi x10, x8, 0
     0x05e00893, // addi x17, x0, 94
     0x00000073, // ecall
  ]
  write_insns(guest, 0x1000, prog)
  let cpu = @exec.Rv32Cpu::new()
  cpu.pc = 0x1000
  cpu.regs[2] = 0xf000
  let outcome = cpu.step_budget(kernel, pid, guest, 1000)
  let out = kernel.procs.get(pid).unwrap().take_stdout()
  (outcome, cpu.regs[8], cpu.instret, out)
}

///|
test "differential: rv32 execution on flat vs sparse guest_mem" {
  let (out_flat, r8_flat, inst_flat, stdout_flat) = run_rv32_program(false)
  let (out_sparse, r8_sparse, inst_sparse, stdout_sparse) = run_rv32_program(
    true,
  )
  assert_eq(out_flat, Exited(42))
  assert_eq(out_sparse, Exited(42))
  assert_eq(r8_flat, 42)
  assert_eq(r8_sparse, 42)
  assert_eq(inst_flat, inst_sparse)
  assert_eq(stdout_flat, b"OK\n")
  assert_eq(stdout_sparse, b"OK\n")
}

///|
test "cow rv32 execution: forked guests execute independently" {
  let tpl = @mem.GuestMem::new_sparse(65536, max_size=65536)
  // Program increments [0x4000] by a0 and exits with new value:
  //   lui x5, 4
  //   lw  x6, 0(x5)
  //   add x6, x6, x10
  //   sw  x6, 0(x5)
  //   addi x10, x6, 0
  //   addi x17, x0, 94
  //   ecall
  let prog : Array[Int32] = [
    0x000042b7, // lui x5, 4
     0x0002a303, // lw x6, 0(x5)
     0x00a30333, // add x6, x6, x10
     0x0062a023, // sw x6, 0(x5)
     0x00030513, // addi x10, x6, 0
     0x05e00893, // addi x17, x0, 94
     0x00000073, // ecall
  ]
  write_insns(tpl, 0x1000, prog)
  let _ = tpl.write_u32(0x4000, 100)
  // Fork two guests from template
  let g1 = tpl.fork_cow()
  let g2 = tpl.fork_cow()
  let k1 = @core.Kernel::new()
  let p1 = k1.spawn()
  let cpu1 = @exec.Rv32Cpu::new()
  cpu1.pc = 0x1000
  cpu1.regs[2] = 0xf000
  cpu1.regs[10] = 7
  let r1 = cpu1.step_budget(k1, p1, g1, 100)
  assert_eq(r1, Exited(107))
  assert_eq(g1.read_u32(0x4000), Some(107))
  // Template and sibling g2 still hold 100
  assert_eq(tpl.read_u32(0x4000), Some(100))
  assert_eq(g2.read_u32(0x4000), Some(100))
  let k2 = @core.Kernel::new()
  let p2 = k2.spawn()
  let cpu2 = @exec.Rv32Cpu::new()
  cpu2.pc = 0x1000
  cpu2.regs[2] = 0xf000
  cpu2.regs[10] = 23
  let r2 = cpu2.step_budget(k2, p2, g2, 100)
  assert_eq(r2, Exited(123))
  assert_eq(g2.read_u32(0x4000), Some(123))
  assert_eq(g1.read_u32(0x4000), Some(107))
  assert_eq(tpl.read_u32(0x4000), Some(100))
  // Only the data page (0x4000) was copied on write; code page (0x1000) stays shared
  assert_eq(g1.stats().cow_faults, 1L)
  assert_eq(g1.stats().shared_pages, 1)
  assert_eq(g1.stats().private_pages, 1)
}
