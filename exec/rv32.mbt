///|
/// Pure MoonBit RV32IMAC User-Space Execution Engine.
/// Executes ELF32 RISC-V binaries (RV32I + M + A Atomics + C 16-bit Compressed)
/// loaded into `GuestMem`, traps Linux `ECALL` syscalls directly into `Kernel::dispatch`
/// with zero heap allocation, and delivers POSIX signals with `rt_sigreturn` frames.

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
  mut lr_addr : Int32
  mut instret : Int64
}

///|
pub fn Rv32Cpu::new(
  entry_pc~ : Int32 = 0,
  stack_sp~ : Int32 = 0,
  tls~ : Int32 = 0,
) -> Rv32Cpu {
  let regs = FixedArray::make(32, 0)
  regs[2] = stack_sp
  regs[4] = tls
  { regs, pc: entry_pc, lr_addr: -1, instret: 0L, }
}

///|
/// Construct a CPU state initialized from a loaded `Process` (`entry_pc`, `stack_sp`, `tls`).
pub fn Rv32Cpu::from_process(proc : @proc.Process) -> Rv32Cpu {
  Rv32Cpu::new(entry_pc=proc.entry_pc, stack_sp=proc.stack_sp, tls=proc.tls)
}

///|
fn enc_i(
  imm : Int32,
  rs1 : Int32,
  funct3 : Int32,
  rd : Int32,
  op : Int32,
) -> Int32 {
  ((imm & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | op
}

///|
fn enc_s(
  imm : Int32,
  rs2 : Int32,
  rs1 : Int32,
  funct3 : Int32,
  op : Int32,
) -> Int32 {
  (((imm >> 5) & 0x7f) << 25) |
  (rs2 << 20) |
  (rs1 << 15) |
  (funct3 << 12) |
  ((imm & 0x1f) << 7) |
  op
}

///|
fn enc_r(
  funct7 : Int32,
  rs2 : Int32,
  rs1 : Int32,
  funct3 : Int32,
  rd : Int32,
  op : Int32,
) -> Int32 {
  (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | op
}

///|
fn enc_j(imm : Int32, rd : Int32) -> Int32 {
  (((imm >> 20) & 1) << 31) |
  (((imm >> 1) & 0x3ff) << 21) |
  (((imm >> 11) & 1) << 20) |
  (((imm >> 12) & 0xff) << 12) |
  (rd << 7) |
  0x6f
}

///|
fn enc_b(imm : Int32, rs2 : Int32, rs1 : Int32, funct3 : Int32) -> Int32 {
  (((imm >> 12) & 1) << 31) |
  (((imm >> 5) & 0x3f) << 25) |
  (rs2 << 20) |
  (rs1 << 15) |
  (funct3 << 12) |
  (((imm >> 1) & 0xf) << 8) |
  (((imm >> 11) & 1) << 7) |
  0x63
}

///|
fn sign_ext(val : Int32, bits : Int32) -> Int32 {
  let shift = 32 - bits
  val << shift >> shift
}

///|
fn c_j_imm(h : Int32) -> Int32 {
  let raw = (((h >> 3) & 7) << 1) |
    (((h >> 11) & 1) << 4) |
    (((h >> 2) & 1) << 5) |
    (((h >> 7) & 1) << 6) |
    (((h >> 6) & 1) << 7) |
    (((h >> 9) & 3) << 8) |
    (((h >> 8) & 1) << 10) |
    (((h >> 12) & 1) << 11)
  sign_ext(raw, 12)
}

///|
fn c_b_imm(h : Int32) -> Int32 {
  let raw = (((h >> 3) & 3) << 1) |
    (((h >> 10) & 3) << 3) |
    (((h >> 2) & 1) << 5) |
    (((h >> 5) & 3) << 6) |
    (((h >> 12) & 1) << 8)
  sign_ext(raw, 9)
}

///|
/// Expand a 16-bit RV32C compressed instruction into its equivalent 32-bit RV32I encoding.
/// Returns `0` for illegal/unsupported compressed encodings.
pub fn expand_compressed(h : Int32) -> Int32 {
  let op = h & 3
  let funct3 = (h >> 13) & 7
  match op {
    0 =>
      match funct3 {
        0 => {
          // C.ADDI4SPN
          let nzuimm = (((h >> 6) & 1) << 2) |
            (((h >> 5) & 1) << 3) |
            (((h >> 11) & 3) << 4) |
            (((h >> 7) & 0xf) << 6)
          if nzuimm == 0 {
            0
          } else {
            let rd = 8 + ((h >> 2) & 7)
            enc_i(nzuimm, 2, 0, rd, 0x13)
          }
        }
        2 => {
          // C.LW
          let uimm = (((h >> 6) & 1) << 2) |
            (((h >> 10) & 7) << 3) |
            (((h >> 5) & 1) << 6)
          let rd = 8 + ((h >> 2) & 7)
          let rs1 = 8 + ((h >> 7) & 7)
          enc_i(uimm, rs1, 2, rd, 0x03)
        }
        6 => {
          // C.SW
          let uimm = (((h >> 6) & 1) << 2) |
            (((h >> 10) & 7) << 3) |
            (((h >> 5) & 1) << 6)
          let rs2 = 8 + ((h >> 2) & 7)
          let rs1 = 8 + ((h >> 7) & 7)
          enc_s(uimm, rs2, rs1, 2, 0x23)
        }
        _ => 0
      }
    1 =>
      match funct3 {
        0 => {
          // C.NOP / C.ADDI
          let rd = (h >> 7) & 0x1f
          let imm = sign_ext((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f), 6)
          enc_i(imm, rd, 0, rd, 0x13)
        }
        1 =>
          // C.JAL -> JAL x1, offset
          enc_j(c_j_imm(h), 1)
        2 => {
          // C.LI
          let rd = (h >> 7) & 0x1f
          let imm = sign_ext((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f), 6)
          enc_i(imm, 0, 0, rd, 0x13)
        }
        3 => {
          let rd = (h >> 7) & 0x1f
          if rd == 2 {
            // C.ADDI16SP
            let nzimm = sign_ext(
              (((h >> 6) & 1) << 4) |
              (((h >> 2) & 1) << 5) |
              (((h >> 5) & 1) << 6) |
              (((h >> 3) & 3) << 7) |
              (((h >> 12) & 1) << 9),
              10,
            )
            if nzimm == 0 {
              0
            } else {
              enc_i(nzimm, 2, 0, 2, 0x13)
            }
          } else {
            // C.LUI
            let nzimm = sign_ext((((h >> 12) & 1) << 5) | ((h >> 2) & 0x1f), 6)
            if nzimm == 0 {
              0
            } else {
              ((nzimm & 0xfffff) << 12) | (rd << 7) | 0x37
            }
          }
        }
        4 => {
          let sub = (h >> 10) & 3
          let rd = 8 + ((h >> 7) & 7)
          let bit12 = (h >> 12) & 1
          match sub {
            0 =>
              // C.SRLI
              if bit12 != 0 {
                0
              } else {
                enc_i((h >> 2) & 0x1f, rd, 5, rd, 0x13)
              }
            1 =>
              // C.SRAI
              if bit12 != 0 {
                0
              } else {
                enc_i(0x400 | ((h >> 2) & 0x1f), rd, 5, rd, 0x13)
              }
            2 => {
              // C.ANDI
              let imm = sign_ext((bit12 << 5) | ((h >> 2) & 0x1f), 6)
              enc_i(imm, rd, 7, rd, 0x13)
            }
            3 =>
              if bit12 != 0 {
                0
              } else {
                let rs2 = 8 + ((h >> 2) & 7)
                match (h >> 5) & 3 {
                  0 => enc_r(0x20, rs2, rd, 0, rd, 0x33) // C.SUB
                  1 => enc_r(0x00, rs2, rd, 4, rd, 0x33) // C.XOR
                  2 => enc_r(0x00, rs2, rd, 6, rd, 0x33) // C.OR
                  3 => enc_r(0x00, rs2, rd, 7, rd, 0x33) // C.AND
                  _ => 0
                }
              }
            _ => 0
          }
        }
        5 =>
          // C.J -> JAL x0, offset
          enc_j(c_j_imm(h), 0)
        6 =>
          // C.BEQZ
          enc_b(c_b_imm(h), 0, 8 + ((h >> 7) & 7), 0)
        7 =>
          // C.BNEZ
          enc_b(c_b_imm(h), 0, 8 + ((h >> 7) & 7), 1)
        _ => 0
      }
    2 =>
      match funct3 {
        0 =>
          // C.SLLI
          if ((h >> 12) & 1) != 0 {
            0
          } else {
            let rd = (h >> 7) & 0x1f
            enc_i((h >> 2) & 0x1f, rd, 1, rd, 0x13)
          }
        2 => {
          // C.LWSP
          let rd = (h >> 7) & 0x1f
          if rd == 0 {
            0
          } else {
            let uimm = (((h >> 4) & 7) << 2) |
              (((h >> 12) & 1) << 5) |
              (((h >> 2) & 3) << 6)
            enc_i(uimm, 2, 2, rd, 0x03)
          }
        }
        4 => {
          let bit12 = (h >> 12) & 1
          let rs1 = (h >> 7) & 0x1f
          let rs2 = (h >> 2) & 0x1f
          if bit12 == 0 {
            if rs2 == 0 {
              if rs1 == 0 {
                0
              } else {
                // C.JR
                enc_i(0, rs1, 0, 0, 0x67)
              }
            } else {
              // C.MV
              enc_r(0, rs2, 0, 0, rs1, 0x33)
            }
          } else if rs1 == 0 && rs2 == 0 {
            // C.EBREAK
            0x00100073
          } else if rs2 == 0 {
            // C.JALR
            enc_i(0, rs1, 0, 1, 0x67)
          } else {
            // C.ADD
            enc_r(0, rs2, rs1, 0, rs1, 0x33)
          }
        }
        6 => {
          // C.SWSP
          let rs2 = (h >> 2) & 0x1f
          let uimm = (((h >> 9) & 0xf) << 2) | (((h >> 7) & 3) << 6)
          enc_s(uimm, rs2, 2, 2, 0x23)
        }
        _ => 0
      }
    _ => 0
  }
}

///|
/// Deliver one unblocked pending POSIX signal to `self` if present.
/// Pushes a 160-byte signal frame (with an embedded `rt_sigreturn` trampoline) onto
/// the user stack and redirects `pc` to the registered handler.
fn Rv32Cpu::deliver_pending_signal(
  self : Rv32Cpu,
  kernel : @core.Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
) -> RunOutcome? {
  let proc = match kernel.procs.get(pid) {
    Some(p) => p
    None => return None
  }
  let signo = proc.signals.next_deliverable()
  if signo == 0 {
    return None
  }
  proc.signals.clear_pending(signo)
  let action = proc.signals.get_action(signo)
  if action.handler == @abi.SIG_IGN {
    return None
  }
  if action.handler == @abi.SIG_DFL {
    if @proc.is_default_ignore(signo) {
      return None
    }
    let exit_code = 128 + signo
    kernel.procs.exit_proc(pid, exit_code)
    return Some(Exited(exit_code))
  }
  let frame_sp = (self.regs[2] - 160) & -16
  if !guest.in_bounds(frame_sp, 160) {
    let exit_code = 128 + @abi.SIGSEGV
    kernel.procs.exit_proc(pid, exit_code)
    return Some(Exited(exit_code))
  }
  let _ = guest.write_u32(frame_sp, self.pc)
  for r = 1; r < 32; r = r + 1 {
    let _ = guest.write_u32(frame_sp + r * 4, self.regs[r])
  }
  let _ = guest.write_u64(frame_sp + 128, proc.signals.blocked)
  let _ = guest.write_u32(frame_sp + 136, signo)
  // Embedded `rt_sigreturn` trampoline at frame_sp + 144:
  //   addi a7, x0, 139 (SYS_RT_SIGRETURN) -> 0x08b00893
  //   ecall                               -> 0x00000073
  let _ = guest.write_u32(frame_sp + 144, 0x08b00893)
  let _ = guest.write_u32(frame_sp + 148, 0x00000073)
  let new_mask = proc.signals.blocked | action.mask | (1L << (signo - 1))
  let _ = proc.signals.update_mask(@abi.SIG_SETMASK, new_mask)
  self.regs[2] = frame_sp
  self.regs[1] = if action.restorer != 0 {
    action.restorer
  } else {
    frame_sp + 144
  }
  self.regs[10] = signo
  self.pc = action.handler
  self.lr_addr = -1
  None
}

///|
/// Execute up to `budget` RV32IMAC instructions against `guest` and `kernel`.
/// On `Blocked(reason)`, `pc` remains at the `ECALL` instruction so resuming
/// after wakeup seamlessly retries the syscall.
pub fn Rv32Cpu::step_budget(
  self : Rv32Cpu,
  kernel : @core.Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  budget : Int32,
) -> RunOutcome {
  if !guest.is_flat() {
    return self.step_budget_paged(kernel, pid, guest, budget)
  }
  match self.deliver_pending_signal(kernel, pid, guest) {
    Some(outcome) => return outcome
    None => ()
  }
  let regs = self.regs
  let mut pc = self.pc
  let mut executed = 0
  let mut raw = guest.raw()
  let mut mem_len = guest.size()
  while executed < budget {
    if pc < 0 || (pc & 1) != 0 || pc + 2 > mem_len {
      self.pc = pc
      self.instret = self.instret + executed.to_int64()
      return Fault(FAULT_FETCH, pc)
    }
    let half = @abi.read_u16_le(raw, pc)
    let (insn, insn_len) = if (half & 3) != 3 {
      let expanded = expand_compressed(half)
      if expanded == 0 {
        self.pc = pc
        self.instret = self.instret + executed.to_int64()
        return Fault(FAULT_ILLEGAL, pc)
      }
      (expanded, 2)
    } else {
      if pc + 4 > mem_len {
        self.pc = pc
        self.instret = self.instret + executed.to_int64()
        return Fault(FAULT_FETCH, pc)
      }
      (@abi.read_u32_le(raw, pc), 4)
    }
    let opcode = insn & 0x7f
    let rd = (insn >> 7) & 0x1f
    let funct3 = (insn >> 12) & 0x7
    let rs1 = (insn >> 15) & 0x1f
    let rs2 = (insn >> 20) & 0x1f
    let funct7 = (insn >> 25) & 0x7f
    let mut next_pc = pc + insn_len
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
      0x2f => {
        // RV32A Atomic extension (funct3 == 2: word)
        if funct3 != 2 {
          self.pc = pc
          self.instret = self.instret + executed.to_int64()
          return Fault(FAULT_ILLEGAL, pc)
        }
        let addr = regs[rs1]
        if addr < 0 || (addr & 3) != 0 || addr + 4 > mem_len {
          self.pc = pc
          self.instret = self.instret + executed.to_int64()
          return Fault(FAULT_STORE, pc)
        }
        let funct5 = (insn >> 27) & 0x1f
        match funct5 {
          0x02 => {
            // LR.W
            self.lr_addr = addr
            let old = @abi.read_u32_le(raw, addr)
            if rd != 0 {
              regs[rd] = old
            }
          }
          0x03 => {
            // SC.W
            let ok = self.lr_addr == addr
            self.lr_addr = -1
            if ok {
              @abi.write_u32_le(raw, addr, regs[rs2])
              if rd != 0 {
                regs[rd] = 0
              }
            } else if rd != 0 {
              regs[rd] = 1
            }
          }
          _ => {
            let old = @abi.read_u32_le(raw, addr)
            let src = regs[rs2]
            let next_val = match funct5 {
              0x01 => src // AMOSWAP.W
              0x00 => old + src // AMOADD.W
              0x04 => old ^ src // AMOXOR.W
              0x0c => old & src // AMOAND.W
              0x08 => old | src // AMOOR.W
              0x10 => if old < src { old } else { src } // AMOMIN.W
              0x14 => if old > src { old } else { src } // AMOMAX.W
              0x18 =>
                if old.reinterpret_as_uint() < src.reinterpret_as_uint() {
                  old
                } else {
                  src
                } // AMOMINU.W
              0x1c =>
                if old.reinterpret_as_uint() > src.reinterpret_as_uint() {
                  old
                } else {
                  src
                } // AMOMAXU.W
              _ => {
                self.pc = pc
                self.instret = self.instret + executed.to_int64()
                return Fault(FAULT_ILLEGAL, pc)
              }
            }
            @abi.write_u32_le(raw, addr, next_val)
            if rd != 0 {
              regs[rd] = old
            }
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
          self.lr_addr = -1
          if regs[17] == @abi.SYS_RT_SIGRETURN {
            let frame_sp = regs[2]
            if !guest.in_bounds(frame_sp, 160) {
              self.pc = pc
              self.instret = self.instret + (executed + 1).to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            let saved_pc = @abi.read_u32_le(raw, frame_sp)
            let saved_mask = @abi.read_u64_le(raw, frame_sp + 128)
            for r = 1; r < 32; r = r + 1 {
              regs[r] = @abi.read_u32_le(raw, frame_sp + r * 4)
            }
            match kernel.procs.get(pid) {
              Some(p) => {
                let _ = p.signals.update_mask(@abi.SIG_SETMASK, saved_mask)
              }
              None => ()
            }
            next_pc = saved_pc
          } else {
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
                self.pc = next_pc
                match self.deliver_pending_signal(kernel, pid, guest) {
                  Some(outcome) => {
                    self.instret = self.instret + (executed + 1).to_int64()
                    return outcome
                  }
                  None => next_pc = self.pc
                }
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
