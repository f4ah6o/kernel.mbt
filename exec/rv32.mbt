///|
/// Pure MoonBit RV32IM User-Space Execution Engine.
/// Executes ELF32 RISC-V binaries loaded into `GuestMem` and traps Linux
/// `ECALL` syscalls directly into `Kernel::dispatch` with zero heap allocation.

///|
pub const FAULT_FETCH : Int32 = 1

///|
pub const FAULT_LOAD : Int32 = 2

///|
pub const FAULT_STORE : Int32 = 3

///|
pub const FAULT_ILLEGAL : Int32 = 4

///|
#derive(Debug, Eq)
pub(all) enum RunOutcome {
  Yielded
  Blocked(@proc.WaitReason)
  Exited(Int32)
  Fault(Int32, Int32)
}

///|
pub(all) struct Rv32Cpu {
  regs : FixedArray[Int32]
  mut pc : Int32
  mut instret : Int64
}

///|
pub fn Rv32Cpu::new(entry_pc~ : Int32 = 0, stack_sp~ : Int32 = 0) -> Rv32Cpu {
  let regs = FixedArray::make(32, 0)
  regs[2] = stack_sp
  { regs, pc: entry_pc, instret: 0L, }
}

///|
/// Construct a CPU state initialized from a loaded `Process` (`entry_pc` & `stack_sp`).
pub fn Rv32Cpu::from_process(proc : @proc.Process) -> Rv32Cpu {
  Rv32Cpu::new(entry_pc=proc.entry_pc, stack_sp=proc.stack_sp)
}

///|
/// Execute up to `budget` RV32IM instructions against `guest` and `kernel`.
/// On `Blocked(reason)`, `pc` remains at the `ECALL` instruction so resuming
/// after wakeup seamlessly retries the syscall.
pub fn Rv32Cpu::step_budget(
  self : Rv32Cpu,
  kernel : @core.Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  budget : Int32,
) -> RunOutcome {
  let regs = self.regs
  let mut pc = self.pc
  let mut executed = 0
  let mut raw = guest.raw()
  let mut mem_len = guest.size()
  while executed < budget {
    if pc < 0 || (pc & 3) != 0 || pc + 4 > mem_len {
      self.pc = pc
      self.instret = self.instret + executed.to_int64()
      return Fault(FAULT_FETCH, pc)
    }
    let insn = @abi.read_u32_le(raw, pc)
    let opcode = insn & 0x7f
    let rd = (insn >> 7) & 0x1f
    let funct3 = (insn >> 12) & 0x7
    let rs1 = (insn >> 15) & 0x1f
    let rs2 = (insn >> 20) & 0x1f
    let funct7 = (insn >> 25) & 0x7f
    let mut next_pc = pc + 4
    match opcode {
      0x37 =>
        // LUI
        if rd != 0 {
          regs[rd] = insn & -4096
        }
      0x17 =>
        // AUIPC
        if rd != 0 {
          regs[rd] = pc + (insn & -4096)
        }
      0x6f => {
        // JAL
        let imm_j = (insn >> 31 << 20) |
          (insn & 0xff000) |
          (((insn >> 20) & 1) << 11) |
          (((insn >> 21) & 0x3ff) << 1)
        if rd != 0 {
          regs[rd] = next_pc
        }
        next_pc = pc + imm_j
      }
      0x67 => {
        // JALR
        let imm_i = insn >> 20
        let target = (regs[rs1] + imm_i) & -2
        if rd != 0 {
          regs[rd] = next_pc
        }
        next_pc = target
      }
      0x63 => {
        // BRANCH
        let a = regs[rs1]
        let b = regs[rs2]
        let taken = match funct3 {
          0 => a == b
          1 => a != b
          4 => a < b
          5 => a >= b
          6 => a.reinterpret_as_uint() < b.reinterpret_as_uint()
          7 => a.reinterpret_as_uint() >= b.reinterpret_as_uint()
          _ => {
            self.pc = pc
            self.instret = self.instret + executed.to_int64()
            return Fault(FAULT_ILLEGAL, pc)
          }
        }
        if taken {
          let imm_b = (insn >> 31 << 12) |
            (((insn >> 7) & 1) << 11) |
            (((insn >> 25) & 0x3f) << 5) |
            (((insn >> 8) & 0xf) << 1)
          next_pc = pc + imm_b
        }
      }
      0x03 => {
        // LOAD
        let addr = regs[rs1] + (insn >> 20)
        let val = match funct3 {
          0 => {
            if addr < 0 || addr + 1 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            raw[addr].to_int() << 24 >> 24
          }
          1 => {
            if addr < 0 || addr + 2 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            @abi.read_u16_le(raw, addr) << 16 >> 16
          }
          2 => {
            if addr < 0 || addr + 4 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            @abi.read_u32_le(raw, addr)
          }
          4 => {
            if addr < 0 || addr + 1 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            raw[addr].to_int()
          }
          5 => {
            if addr < 0 || addr + 2 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            @abi.read_u16_le(raw, addr)
          }
          _ => {
            self.pc = pc
            self.instret = self.instret + executed.to_int64()
            return Fault(FAULT_ILLEGAL, pc)
          }
        }
        if rd != 0 {
          regs[rd] = val
        }
      }
      0x23 => {
        // STORE
        let imm_s = (insn >> 25 << 5) | ((insn >> 7) & 0x1f)
        let addr = regs[rs1] + imm_s
        let v = regs[rs2]
        match funct3 {
          0 => {
            if addr < 0 || addr + 1 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_STORE, pc)
            }
            raw[addr] = (v & 0xff).to_byte()
          }
          1 => {
            if addr < 0 || addr + 2 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_STORE, pc)
            }
            @abi.write_u16_le(raw, addr, v)
          }
          2 => {
            if addr < 0 || addr + 4 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_STORE, pc)
            }
            @abi.write_u32_le(raw, addr, v)
          }
          _ => {
            self.pc = pc
            self.instret = self.instret + executed.to_int64()
            return Fault(FAULT_ILLEGAL, pc)
          }
        }
      }
      0x13 => {
        // OP-IMM
        let a = regs[rs1]
        let imm_i = insn >> 20
        let shamt = rs2
        let res = match funct3 {
          0 => a + imm_i
          1 => a << shamt
          2 => if a < imm_i { 1 } else { 0 }
          3 =>
            if a.reinterpret_as_uint() < imm_i.reinterpret_as_uint() {
              1
            } else {
              0
            }
          4 => a ^ imm_i
          5 =>
            if (funct7 & 0x20) != 0 {
              a >> shamt
            } else {
              (a.reinterpret_as_uint() >> shamt).reinterpret_as_int()
            }
          6 => a | imm_i
          7 => a & imm_i
          _ => 0
        }
        if rd != 0 {
          regs[rd] = res
        }
      }
      0x33 => {
        // OP & M-extension
        let a = regs[rs1]
        let b = regs[rs2]
        let res = if funct7 == 0x01 {
          match funct3 {
            0 => a * b
            1 => ((a.to_int64() * b.to_int64()) >> 32).to_int()
            2 => {
              let bu = b
                .reinterpret_as_uint()
                .to_uint64()
                .reinterpret_as_int64()
              ((a.to_int64() * bu) >> 32).to_int()
            }
            3 => {
              let prod = a.reinterpret_as_uint().to_uint64() *
                b.reinterpret_as_uint().to_uint64()
              (prod >> 32).to_uint().reinterpret_as_int()
            }
            4 =>
              if b == 0 {
                -1
              } else if a == -2147483648 && b == -1 {
                a
              } else {
                a / b
              }
            5 =>
              if b == 0 {
                -1
              } else {
                (a.reinterpret_as_uint() / b.reinterpret_as_uint()).reinterpret_as_int()
              }
            6 =>
              if b == 0 {
                a
              } else if a == -2147483648 && b == -1 {
                0
              } else {
                a % b
              }
            7 =>
              if b == 0 {
                a
              } else {
                (a.reinterpret_as_uint() % b.reinterpret_as_uint()).reinterpret_as_int()
              }
            _ => 0
          }
        } else {
          let shamt = b & 0x1f
          match funct3 {
            0 => if (funct7 & 0x20) != 0 { a - b } else { a + b }
            1 => a << shamt
            2 => if a < b { 1 } else { 0 }
            3 =>
              if a.reinterpret_as_uint() < b.reinterpret_as_uint() {
                1
              } else {
                0
              }
            4 => a ^ b
            5 =>
              if (funct7 & 0x20) != 0 {
                a >> shamt
              } else {
                (a.reinterpret_as_uint() >> shamt).reinterpret_as_int()
              }
            6 => a | b
            7 => a & b
            _ => 0
          }
        }
        if rd != 0 {
          regs[rd] = res
        }
      }
      0x0f => () // FENCE
      0x73 =>
        if insn == 0x00000073 {
          // ECALL -> Linux riscv32 syscall ABI (nr=a7=x17, args=a0..a5=x10..x15)
          match
            kernel.dispatch(
              pid,
              guest,
              regs[17],
              regs[10],
              regs[11],
              regs[12],
              regs[13],
              regs[14],
              regs[15],
            ) {
            Done(ret) => {
              regs[10] = ret
              // Refresh guest backing array in case `brk`/`mmap2` grew memory.
              raw = guest.raw()
              mem_len = guest.size()
            }
            Blocked(reason) => {
              self.pc = pc
              self.instret = self.instret + (executed + 1).to_int64()
              return Blocked(reason)
            }
            Exited(code) => {
              self.pc = next_pc
              self.instret = self.instret + (executed + 1).to_int64()
              return Exited(code)
            }
          }
        } else if insn == 0x00100073 {
          // EBREAK -> cooperative yield
          self.pc = next_pc
          self.instret = self.instret + (executed + 1).to_int64()
          return Yielded
        } else {
          self.pc = pc
          self.instret = self.instret + executed.to_int64()
          return Fault(FAULT_ILLEGAL, pc)
        }
      _ => {
        self.pc = pc
        self.instret = self.instret + executed.to_int64()
        return Fault(FAULT_ILLEGAL, pc)
      }
    }
    pc = next_pc
    executed = executed + 1
  }
  self.pc = pc
  self.instret = self.instret + executed.to_int64()
  Yielded
}
