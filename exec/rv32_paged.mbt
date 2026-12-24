///|
/// Sparse/Copy-on-Write (`Paged`) RV32IMAC execution loop with a zero-allocation
/// register-resident Software TLB (1 instruction page + 1 data-read page +
/// 1 data-write page). Adds 0 bytes to `Rv32Cpu` so idle machines stay minimal.

///|
let empty_tlb_page : FixedArray[Byte] = FixedArray::make(0, b'\x00')

///|
fn Rv32Cpu::step_budget_paged(
  self : Rv32Cpu,
  kernel : @core.Kernel,
  pid : Int32,
  guest : @mem.GuestMem,
  budget : Int32,
) -> RunOutcome {
  match self.deliver_pending_signal(kernel, pid, guest) {
    Some(outcome) => return outcome
    None => ()
  }
  let regs = self.regs
  let mut pc = self.pc
  let mut executed = 0
  let mut mem_len = guest.size()
  let mut tlb_gen = guest.tlb_gen()
  let mut i_vpn : Int32 = -1
  let mut i_page : FixedArray[Byte] = empty_tlb_page
  let mut r_vpn : Int32 = -1
  let mut r_page : FixedArray[Byte] = empty_tlb_page
  let mut w_vpn : Int32 = -1
  let mut w_page : FixedArray[Byte] = empty_tlb_page

  fn fetch_u16(addr : Int32) -> Int32 {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if off <= 4094 {
      if vpn != i_vpn {
        i_page = guest.page_for_read(vpn)
        i_vpn = vpn
      }
      @abi.read_u16_le(i_page, off)
    } else {
      guest.read_u16(addr).unwrap_or(0)
    }
  }

  fn fetch_u32(addr : Int32) -> Int32 {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if off <= 4092 {
      if vpn != i_vpn {
        i_page = guest.page_for_read(vpn)
        i_vpn = vpn
      }
      @abi.read_u32_le(i_page, off)
    } else {
      guest.read_u32(addr).unwrap_or(0)
    }
  }

  fn load_u8(addr : Int32) -> Int32 {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if vpn != r_vpn {
      r_page = guest.page_for_read(vpn)
      r_vpn = vpn
    }
    r_page[off].to_int()
  }

  fn load_u16(addr : Int32) -> Int32 {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if off <= 4094 {
      if vpn != r_vpn {
        r_page = guest.page_for_read(vpn)
        r_vpn = vpn
      }
      @abi.read_u16_le(r_page, off)
    } else {
      guest.read_u16(addr).unwrap_or(0)
    }
  }

  fn load_u32(addr : Int32) -> Int32 {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if off <= 4092 {
      if vpn != r_vpn {
        r_page = guest.page_for_read(vpn)
        r_vpn = vpn
      }
      @abi.read_u32_le(r_page, off)
    } else {
      guest.read_u32(addr).unwrap_or(0)
    }
  }

  fn store_u8(addr : Int32, v : Int32) -> Unit {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if vpn != w_vpn {
      w_page = guest.page_for_write(vpn)
      w_vpn = vpn
      if r_vpn == vpn {
        r_page = w_page
      }
      if i_vpn == vpn {
        i_page = w_page
      }
    }
    w_page[off] = (v & 0xff).to_byte()
  }

  fn store_u16(addr : Int32, v : Int32) -> Unit {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if off <= 4094 {
      if vpn != w_vpn {
        w_page = guest.page_for_write(vpn)
        w_vpn = vpn
        if r_vpn == vpn {
          r_page = w_page
        }
        if i_vpn == vpn {
          i_page = w_page
        }
      }
      @abi.write_u16_le(w_page, off, v)
    } else {
      let _ = guest.write_u16(addr, v)
      i_vpn = -1
      r_vpn = -1
      w_vpn = -1
    }
  }

  fn store_u32(addr : Int32, v : Int32) -> Unit {
    let vpn = addr >> 12
    let off = addr & 0xfff
    if off <= 4092 {
      if vpn != w_vpn {
        w_page = guest.page_for_write(vpn)
        w_vpn = vpn
        if r_vpn == vpn {
          r_page = w_page
        }
        if i_vpn == vpn {
          i_page = w_page
        }
      }
      @abi.write_u32_le(w_page, off, v)
    } else {
      let _ = guest.write_u32(addr, v)
      i_vpn = -1
      r_vpn = -1
      w_vpn = -1
    }
  }

  while executed < budget {
    if pc < 0 || (pc & 1) != 0 || pc + 2 > mem_len {
      self.pc = pc
      self.instret = self.instret + executed.to_int64()
      return Fault(FAULT_FETCH, pc)
    }
    let half = fetch_u16(pc)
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
      (fetch_u32(pc), 4)
    }
    let opcode = insn & 0x7f
    let rd = (insn >> 7) & 0x1f
    let funct3 = (insn >> 12) & 0x7
    let rs1 = (insn >> 15) & 0x1f
    let rs2 = (insn >> 20) & 0x1f
    let funct7 = (insn >> 25) & 0x7f
    let mut next_pc = pc + insn_len
    match opcode {
      0x37 => if rd != 0 { regs[rd] = insn & -4096 }
      0x17 => if rd != 0 { regs[rd] = pc + (insn & -4096) }
      0x6f => {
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
        let imm_i = insn >> 20
        let target = (regs[rs1] + imm_i) & -2
        if rd != 0 {
          regs[rd] = next_pc
        }
        next_pc = target
      }
      0x63 => {
        let imm_b = (insn >> 31 << 12) |
          (((insn >> 7) & 1) << 11) |
          (((insn >> 25) & 0x3f) << 5) |
          (((insn >> 8) & 0xf) << 1)
        let a = regs[rs1]
        let b = regs[rs2]
        let take = match funct3 {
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
        if take {
          next_pc = pc + imm_b
        }
      }
      0x03 => {
        let addr = regs[rs1] + (insn >> 20)
        let val = match funct3 {
          0 => {
            if addr < 0 || addr + 1 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            load_u8(addr) << 24 >> 24
          }
          1 => {
            if addr < 0 || addr + 2 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            load_u16(addr) << 16 >> 16
          }
          2 => {
            if addr < 0 || addr + 4 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            load_u32(addr)
          }
          4 => {
            if addr < 0 || addr + 1 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            load_u8(addr)
          }
          5 => {
            if addr < 0 || addr + 2 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            load_u16(addr)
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
            store_u8(addr, v)
          }
          1 => {
            if addr < 0 || addr + 2 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_STORE, pc)
            }
            store_u16(addr, v)
          }
          2 => {
            if addr < 0 || addr + 4 > mem_len {
              self.pc = pc
              self.instret = self.instret + executed.to_int64()
              return Fault(FAULT_STORE, pc)
            }
            store_u32(addr, v)
          }
          _ => {
            self.pc = pc
            self.instret = self.instret + executed.to_int64()
            return Fault(FAULT_ILLEGAL, pc)
          }
        }
      }
      0x2f => {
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
            self.lr_addr = addr
            let old = load_u32(addr)
            if rd != 0 {
              regs[rd] = old
            }
          }
          0x03 => {
            let ok = self.lr_addr == addr
            self.lr_addr = -1
            if ok {
              store_u32(addr, regs[rs2])
              if rd != 0 {
                regs[rd] = 0
              }
            } else if rd != 0 {
              regs[rd] = 1
            }
          }
          _ => {
            let old = load_u32(addr)
            let src = regs[rs2]
            let next_val = match funct5 {
              0x01 => src
              0x00 => old + src
              0x04 => old ^ src
              0x0c => old & src
              0x08 => old | src
              0x10 => if old < src { old } else { src }
              0x14 => if old > src { old } else { src }
              0x18 =>
                if old.reinterpret_as_uint() < src.reinterpret_as_uint() {
                  old
                } else {
                  src
                }
              0x1c =>
                if old.reinterpret_as_uint() > src.reinterpret_as_uint() {
                  old
                } else {
                  src
                }
              _ => {
                self.pc = pc
                self.instret = self.instret + executed.to_int64()
                return Fault(FAULT_ILLEGAL, pc)
              }
            }
            store_u32(addr, next_val)
            if rd != 0 {
              regs[rd] = old
            }
          }
        }
      }
      0x13 => {
        let imm_i = insn >> 20
        let a = regs[rs1]
        let shamt = imm_i & 0x1f
        let res = match funct3 {
          0 => a + imm_i
          2 => if a < imm_i { 1 } else { 0 }
          3 =>
            if a.reinterpret_as_uint() < imm_i.reinterpret_as_uint() {
              1
            } else {
              0
            }
          4 => a ^ imm_i
          6 => a | imm_i
          7 => a & imm_i
          1 => a << shamt
          5 =>
            if (funct7 & 0x20) != 0 {
              a >> shamt
            } else {
              (a.reinterpret_as_uint() >> shamt).reinterpret_as_int()
            }
          _ => 0
        }
        if rd != 0 {
          regs[rd] = res
        }
      }
      0x33 => {
        let a = regs[rs1]
        let b = regs[rs2]
        let res = if funct7 == 1 {
          match funct3 {
            0 => a * b
            1 => ((a.to_int64() * b.to_int64()) >> 32).to_int()
            2 => {
              let au = a.to_int64()
              let bu = b
                .reinterpret_as_uint()
                .to_uint64()
                .reinterpret_as_int64()
              ((au * bu) >> 32).to_int()
            }
            3 => {
              let au = a.reinterpret_as_uint().to_uint64()
              let bu = b.reinterpret_as_uint().to_uint64()
              ((au * bu) >> 32).to_uint().reinterpret_as_int()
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
      0x0f => ()
      0x73 =>
        if insn == 0x00000073 {
          self.lr_addr = -1
          if regs[17] == @abi.SYS_RT_SIGRETURN {
            let frame_sp = regs[2]
            if !guest.in_bounds(frame_sp, 160) {
              self.pc = pc
              self.instret = self.instret + (executed + 1).to_int64()
              return Fault(FAULT_LOAD, pc)
            }
            let saved_pc = guest.read_u32(frame_sp).unwrap_or(0)
            let saved_mask = guest.read_u64(frame_sp + 128).unwrap_or(0L)
            for r = 1; r < 32; r = r + 1 {
              regs[r] = guest.read_u32(frame_sp + r * 4).unwrap_or(0)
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
                mem_len = guest.size()
                let cur_gen = guest.tlb_gen()
                if cur_gen != tlb_gen {
                  tlb_gen = cur_gen
                  i_vpn = -1
                  r_vpn = -1
                  w_vpn = -1
                }
                self.pc = next_pc
                match self.deliver_pending_signal(kernel, pid, guest) {
                  Some(outcome) => {
                    self.instret = self.instret + (executed + 1).to_int64()
                    return outcome
                  }
                  None => {
                    next_pc = self.pc
                    let post_gen = guest.tlb_gen()
                    if post_gen != tlb_gen {
                      tlb_gen = post_gen
                      i_vpn = -1
                      r_vpn = -1
                      w_vpn = -1
                    }
                  }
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
