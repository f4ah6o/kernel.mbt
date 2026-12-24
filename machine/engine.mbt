///|
/// Execution engine abstraction decoupled from `Rv32Cpu` so future AOT /
/// Wasm-translated backends (e.g. `unwasm`) can run on the same `Machine`
/// runtime without changing `Machine`, `MachinePool`, or `MachineSnapshot`.

///|
pub(open) trait ExecEngine {
  fn step_budget(Self, @kernel.Kernel, Int32, @mem.GuestMem, Int32) -> @exec.RunOutcome
  fn pc(Self) -> Int32
  fn instret(Self) -> Int64
  fn snapshot_regs(Self) -> FixedArray[Int32]
  fn restore_regs(Self, FixedArray[Int32], Int32, Int32, Int64) -> Unit
}

///|
/// Default RV32IMAC execution engine backed by `@exec.Rv32Cpu`.
pub struct Rv32Engine {
  cpu : @exec.Rv32Cpu
}

///|
pub fn Rv32Engine::new(
  entry_pc~ : Int32 = 0,
  stack_sp~ : Int32 = 0,
  tls~ : Int32 = 0,
) -> Rv32Engine {
  { cpu: @exec.Rv32Cpu::new(entry_pc~, stack_sp~, tls~), }
}

///|
pub fn Rv32Engine::from_process(proc : @proc.Process) -> Rv32Engine {
  { cpu: @exec.Rv32Cpu::from_process(proc), }
}

///|
pub fn Rv32Engine::clone_engine(self : Rv32Engine) -> Rv32Engine {
  let regs = FixedArray::makei(32, fn(i) { self.cpu.regs[i] })
  {
    cpu: {
      regs,
      pc: self.cpu.pc,
      lr_addr: self.cpu.lr_addr,
      instret: self.cpu.instret,
    },
  }
}

///|
pub fn Rv32Engine::step_budget(
  self : Rv32Engine,
  kernel : @kernel.Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  budget : Int32,
) -> @exec.RunOutcome {
  self.cpu.step_budget(kernel, pid, guest, budget)
}

///|
pub fn Rv32Engine::pc(self : Rv32Engine) -> Int32 {
  self.cpu.pc
}

///|
pub fn Rv32Engine::instret(self : Rv32Engine) -> Int64 {
  self.cpu.instret
}

///|
pub fn Rv32Engine::snapshot_regs(self : Rv32Engine) -> FixedArray[Int32] {
  FixedArray::makei(32, fn(i) { self.cpu.regs[i] })
}

///|
pub fn Rv32Engine::restore_regs(
  self : Rv32Engine,
  regs : FixedArray[Int32],
  pc : Int32,
  lr_addr : Int32,
  instret : Int64,
) -> Unit {
  for i = 0; i < 32; i = i + 1 {
    self.cpu.regs[i] = regs[i]
  }
  self.cpu.pc = pc
  self.cpu.lr_addr = lr_addr
  self.cpu.instret = instret
}

///|
pub impl ExecEngine for Rv32Engine with fn step_budget(
  self,
  kernel,
  pid,
  guest,
  budget,
) {
  self.step_budget(kernel, pid, guest, budget)
}

///|
pub impl ExecEngine for Rv32Engine with fn pc(self) {
  self.pc()
}

///|
pub impl ExecEngine for Rv32Engine with fn instret(self) {
  self.instret()
}

///|
pub impl ExecEngine for Rv32Engine with fn snapshot_regs(self) {
  self.snapshot_regs()
}

///|
pub impl ExecEngine for Rv32Engine with fn restore_regs(
  self,
  regs,
  pc,
  lr_addr,
  instret,
) {
  self.restore_regs(regs, pc, lr_addr, instret)
}
