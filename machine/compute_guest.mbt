///|
/// Minimal Linux-ABI RV32I compute guest (`/bin/fool_guest`) and binary pipe
/// framing for batched pure-function offload.
///
/// The guest communicates strictly via standard Linux syscalls:
///   - `SYS_READ(0, buf, len)` on FD 0 (`PipeRead(0)`)
///   - `SYS_WRITE(1, buf, len)` on FD 1 (`PipeWrite(1)`)
///   - `SYS_EXIT_GROUP(code)` on EOF or protocol error
///
/// Protocol frames (little-endian u32 words):
///   - INIT (24 B, host -> guest):
///     [0]=0x00010001, [1]=fn_id, [2]=rounds, [3]=iters, [4]=init_state, [5]=init_input
///   - REQ  (28 B, guest -> host):
///     [0]=0x00010002, [1]=fn_id, [2]=round, [3]=seq, [4]=iters, [5]=cur_state, [6]=cur_input
///   - RESP (20 B, host -> guest):
///     [0]=0x00010003, [1]=fn_id, [2]=round, [3]=seq, [4]=result_u32
///   - DONE (24 B, guest -> host):
///     [0]=0x00010004, [1]=fn_id, [2]=rounds, [3]=final_state, [4]=final_input,
///     [5]=final_state ^ final_input ^ fn_id ^ rounds

///|
pub const FOOL_TAG_INIT : Int32 = 0x0001_0001

///|
pub const FOOL_TAG_REQ : Int32 = 0x0001_0002

///|
pub const FOOL_TAG_RESP : Int32 = 0x0001_0003

///|
pub const FOOL_TAG_DONE : Int32 = 0x0001_0004

///|
pub const FOOL_INIT_BYTES : Int32 = 24

///|
pub const FOOL_REQ_BYTES : Int32 = 28

///|
pub const FOOL_RESP_BYTES : Int32 = 20

///|
pub const FOOL_DONE_BYTES : Int32 = 24

///|
pub const FN_XORSHIFT32_STEP : Int32 = 1

///|
pub const FN_XORSHIFT32_CHAIN : Int32 = 2

///|
pub const FN_ALT_MIX32_STEP : Int32 = 3

///|
pub const FOOL_IN_PIPE_ID : Int32 = 0

///|
pub const FOOL_OUT_PIPE_ID : Int32 = 1

///|
#derive(Debug, Eq)
pub(all) struct FoolReqFrame {
  fn_id : Int32
  round : Int32
  seq : Int32
  iters : Int32
  state : UInt32
  input : UInt32
}

///|
#derive(Debug, Eq)
pub(all) struct FoolDoneFrame {
  fn_id : Int32
  rounds : Int32
  final_state : UInt32
  final_input : UInt32
  checksum : UInt32
}

///|
fn cg_enc_r(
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
fn cg_enc_i(
  imm : Int32,
  rs1 : Int32,
  funct3 : Int32,
  rd : Int32,
  opcode : Int32,
) -> Int32 {
  ((imm & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

///|
fn cg_enc_s(imm : Int32, rs2 : Int32, rs1 : Int32, funct3 : Int32) -> Int32 {
  let imm11_5 = (imm >> 5) & 0x7f
  let imm4_0 = imm & 0x1f
  (imm11_5 << 25) |
  (rs2 << 20) |
  (rs1 << 15) |
  (funct3 << 12) |
  (imm4_0 << 7) |
  0x23
}

///|
fn cg_enc_b(imm : Int32, rs2 : Int32, rs1 : Int32, funct3 : Int32) -> Int32 {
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
fn cg_enc_u(imm : Int32, rd : Int32, opcode : Int32) -> Int32 {
  (imm & -4096) | (rd << 7) | opcode
}

///|
fn cg_enc_j(imm : Int32, rd : Int32) -> Int32 {
  let b20 = (imm >> 20) & 1
  let b10_1 = (imm >> 1) & 0x3ff
  let b11 = (imm >> 11) & 1
  let b19_12 = (imm >> 12) & 0xff
  (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | (rd << 7) | 0x6f
}

///|
fn cg_build_rv32_elf(entry : Int32, code : Array[Int32]) -> Bytes {
  let ehdr_sz = 52
  let phdr_sz = 32
  let code_off = ehdr_sz + phdr_sz
  let code_bytes = code.length() * 4
  let buf = FixedArray::make(code_off + code_bytes, b'\x00')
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
  @abi.write_u32_le(buf, ehdr_sz + 16, code_bytes)
  @abi.write_u32_le(buf, ehdr_sz + 20, code_bytes)
  @abi.write_u32_le(buf, ehdr_sz + 24, 5)
  @abi.write_u32_le(buf, ehdr_sz + 28, 4096)
  for i = 0; i < code.length(); i = i + 1 {
    @abi.write_u32_le(buf, code_off + i * 4, code[i])
  }
  Bytes::from_array(buf)
}

///|
/// Assemble the static RV32I ELF32 compute guest binary (`/bin/fool_guest`).
/// Guest stack layout (64 bytes):
///   sp+0..27  I/O frame buffer
///   sp+32     fn_id
///   sp+36     total_rounds
///   sp+40     iters
///   sp+44     cur_state (persisted in guest memory across rounds)
///   sp+48     cur_input (derived inside guest from result_u32 + cur_input + round)
///   sp+52     round
///   sp+56     seq
pub fn fool_guest_elf_bytes() -> Bytes {
  let code : Array[Int32] = []
  let sp = 2
  let t0 = 5
  let t1 = 6
  let t2 = 7
  let a0 = 10
  let a1 = 11
  let a2 = 12
  let a7 = 17
  let t3 = 28
  let t4 = 29
  let t5 = 30
  let ecall = 0x0000_0073

  let patch_exit_clean : Array[Int32] = []
  let patch_exit_bad : Array[Int32] = []
  let patch_emit_done : Array[Int32] = []

  // addi sp, sp, -64
  code.push(cg_enc_i(-64, sp, 0, sp, 0x13))

  let lbl_outer = code.length()
  // SYS_READ(0, sp, 24)
  code.push(cg_enc_i(0, 0, 0, a0, 0x13))
  code.push(cg_enc_i(0, sp, 0, a1, 0x13))
  code.push(cg_enc_i(24, 0, 0, a2, 0x13))
  code.push(cg_enc_i(@abi.SYS_READ, 0, 0, a7, 0x13))
  code.push(ecall)

  // if a0 != 24 -> exit_clean
  code.push(cg_enc_i(24, 0, 0, t0, 0x13))
  patch_exit_clean.push(code.length())
  code.push(0) // BNE a0, t0, exit_clean

  // Verify INIT tag == 0x00010001
  code.push(cg_enc_i(0, sp, 2, t0, 0x03)) // lw t0, 0(sp)
  code.push(cg_enc_u(0x0001_0000, t1, 0x37)) // lui t1, 0x10000
  code.push(cg_enc_i(1, t1, 0, t1, 0x13)) // addi t1, t1, 1
  patch_exit_bad.push(code.length())
  code.push(0) // BNE t0, t1, exit_bad

  // Persist INIT fields into guest memory on stack
  code.push(cg_enc_i(4, sp, 2, t0, 0x03))
  code.push(cg_enc_s(32, t0, sp, 2)) // fn_id
  code.push(cg_enc_i(8, sp, 2, t0, 0x03))
  code.push(cg_enc_s(36, t0, sp, 2)) // total_rounds
  code.push(cg_enc_i(12, sp, 2, t0, 0x03))
  code.push(cg_enc_s(40, t0, sp, 2)) // iters
  code.push(cg_enc_i(16, sp, 2, t0, 0x03))
  code.push(cg_enc_s(44, t0, sp, 2)) // cur_state
  code.push(cg_enc_i(20, sp, 2, t0, 0x03))
  code.push(cg_enc_s(48, t0, sp, 2)) // cur_input
  code.push(cg_enc_s(52, 0, sp, 2)) // round = 0
  code.push(cg_enc_s(56, 0, sp, 2)) // seq = 0

  let lbl_round = code.length()
  // if round >= total_rounds -> emit_done
  code.push(cg_enc_i(52, sp, 2, t0, 0x03)) // lw t0, 52(sp)
  code.push(cg_enc_i(36, sp, 2, t1, 0x03)) // lw t1, 36(sp)
  patch_emit_done.push(code.length())
  code.push(0) // BGE t0, t1, emit_done

  // Build 28-byte REQ frame at sp+0..27
  code.push(cg_enc_u(0x0001_0000, t0, 0x37))
  code.push(cg_enc_i(2, t0, 0, t0, 0x13))
  code.push(cg_enc_s(0, t0, sp, 2))
  code.push(cg_enc_i(32, sp, 2, t0, 0x03))
  code.push(cg_enc_s(4, t0, sp, 2))
  code.push(cg_enc_i(52, sp, 2, t0, 0x03))
  code.push(cg_enc_s(8, t0, sp, 2))
  code.push(cg_enc_i(56, sp, 2, t0, 0x03))
  code.push(cg_enc_s(12, t0, sp, 2))
  code.push(cg_enc_i(40, sp, 2, t0, 0x03))
  code.push(cg_enc_s(16, t0, sp, 2))
  code.push(cg_enc_i(44, sp, 2, t0, 0x03))
  code.push(cg_enc_s(20, t0, sp, 2))
  code.push(cg_enc_i(48, sp, 2, t0, 0x03))
  code.push(cg_enc_s(24, t0, sp, 2))

  // SYS_WRITE(1, sp, 28)
  code.push(cg_enc_i(1, 0, 0, a0, 0x13))
  code.push(cg_enc_i(0, sp, 0, a1, 0x13))
  code.push(cg_enc_i(28, 0, 0, a2, 0x13))
  code.push(cg_enc_i(@abi.SYS_WRITE, 0, 0, a7, 0x13))
  code.push(ecall)

  // SYS_READ(0, sp, 20) -- blocks until host delivers RESP
  code.push(cg_enc_i(0, 0, 0, a0, 0x13))
  code.push(cg_enc_i(0, sp, 0, a1, 0x13))
  code.push(cg_enc_i(20, 0, 0, a2, 0x13))
  code.push(cg_enc_i(@abi.SYS_READ, 0, 0, a7, 0x13))
  code.push(ecall)

  // if a0 != 20 -> exit_bad
  code.push(cg_enc_i(20, 0, 0, t0, 0x13))
  let idx_bad_resp_len = code.length()
  code.push(0) // BNE a0, t0, exit_bad

  // Validate RESP header: tag==0x00010003, fn_id, round, seq
  code.push(cg_enc_i(0, sp, 2, t0, 0x03))
  code.push(cg_enc_u(0x0001_0000, t1, 0x37))
  code.push(cg_enc_i(3, t1, 0, t1, 0x13))
  patch_exit_bad.push(code.length())
  code.push(0) // BNE t0, t1, exit_bad

  code.push(cg_enc_i(4, sp, 2, t0, 0x03))
  code.push(cg_enc_i(32, sp, 2, t1, 0x03))
  patch_exit_bad.push(code.length())
  code.push(0) // BNE t0, t1, exit_bad

  code.push(cg_enc_i(8, sp, 2, t0, 0x03))
  code.push(cg_enc_i(52, sp, 2, t1, 0x03))
  patch_exit_bad.push(code.length())
  code.push(0) // BNE t0, t1, exit_bad

  code.push(cg_enc_i(12, sp, 2, t0, 0x03))
  code.push(cg_enc_i(56, sp, 2, t1, 0x03))
  patch_exit_bad.push(code.length())
  code.push(0) // BNE t0, t1, exit_bad

  // Persist result_u32 into guest memory: cur_state = result_u32
  code.push(cg_enc_i(16, sp, 2, t0, 0x03))
  code.push(cg_enc_s(44, t0, sp, 2))

  // Derive next_input inside RV32 guest:
  //   next_input = (result_u32 ^ cur_input) + 0x9E3779B9 + round
  code.push(cg_enc_i(48, sp, 2, t1, 0x03)) // old cur_input
  code.push(cg_enc_r(0x00, t1, t0, 4, t2, 0x33)) // xor t2, t0, t1
  code.push(cg_enc_u(0x9E37_8000U.reinterpret_as_int(), t3, 0x37))
  code.push(cg_enc_i(-1607, t3, 0, t3, 0x13)) // t3 = 0x9E3779B9
  code.push(cg_enc_r(0x00, t3, t2, 0, t2, 0x33)) // add t2, t2, t3
  code.push(cg_enc_i(52, sp, 2, t4, 0x03)) // t4 = round
  code.push(cg_enc_r(0x00, t4, t2, 0, t2, 0x33)) // add t2, t2, t4
  code.push(cg_enc_s(48, t2, sp, 2)) // cur_input = next_input

  // round += 1, seq += 1
  code.push(cg_enc_i(1, t4, 0, t4, 0x13))
  code.push(cg_enc_s(52, t4, sp, 2))
  code.push(cg_enc_i(56, sp, 2, t5, 0x03))
  code.push(cg_enc_i(1, t5, 0, t5, 0x13))
  code.push(cg_enc_s(56, t5, sp, 2))

  // jal x0, lbl_round
  let jmp_round_idx = code.length()
  code.push(cg_enc_j((lbl_round - jmp_round_idx) * 4, 0))

  let lbl_emit_done = code.length()
  // Build 24-byte DONE frame at sp+0..23
  code.push(cg_enc_u(0x0001_0000, t0, 0x37))
  code.push(cg_enc_i(4, t0, 0, t0, 0x13))
  code.push(cg_enc_s(0, t0, sp, 2))
  code.push(cg_enc_i(32, sp, 2, t1, 0x03))
  code.push(cg_enc_s(4, t1, sp, 2))
  code.push(cg_enc_i(36, sp, 2, t2, 0x03))
  code.push(cg_enc_s(8, t2, sp, 2))
  code.push(cg_enc_i(44, sp, 2, t3, 0x03))
  code.push(cg_enc_s(12, t3, sp, 2))
  code.push(cg_enc_i(48, sp, 2, t4, 0x03))
  code.push(cg_enc_s(16, t4, sp, 2))
  code.push(cg_enc_r(0x00, t4, t3, 4, t5, 0x33)) // t5 = final_state ^ final_input
  code.push(cg_enc_r(0x00, t1, t5, 4, t5, 0x33)) // t5 ^= fn_id
  code.push(cg_enc_r(0x00, t2, t5, 4, t5, 0x33)) // t5 ^= total_rounds
  code.push(cg_enc_s(20, t5, sp, 2))

  // SYS_WRITE(1, sp, 24)
  code.push(cg_enc_i(1, 0, 0, a0, 0x13))
  code.push(cg_enc_i(0, sp, 0, a1, 0x13))
  code.push(cg_enc_i(24, 0, 0, a2, 0x13))
  code.push(cg_enc_i(@abi.SYS_WRITE, 0, 0, a7, 0x13))
  code.push(ecall)

  // Return to outer_loop and block cleanly on SYS_READ(0)
  let jmp_outer_idx = code.length()
  code.push(cg_enc_j((lbl_outer - jmp_outer_idx) * 4, 0))

  let lbl_exit_clean = code.length()
  code.push(cg_enc_i(0, 0, 0, a0, 0x13))
  code.push(cg_enc_i(@abi.SYS_EXIT_GROUP, 0, 0, a7, 0x13))
  code.push(ecall)

  let lbl_exit_bad = code.length()
  code.push(cg_enc_i(99, 0, 0, a0, 0x13))
  code.push(cg_enc_i(@abi.SYS_EXIT_GROUP, 0, 0, a7, 0x13))
  code.push(ecall)

  // Patch forward branches
  for idx in patch_exit_clean {
    code[idx] = cg_enc_b((lbl_exit_clean - idx) * 4, t0, a0, 1)
  }
  code[idx_bad_resp_len] = cg_enc_b(
    (lbl_exit_bad - idx_bad_resp_len) * 4,
    t0,
    a0,
    1,
  )
  for idx in patch_exit_bad {
    code[idx] = cg_enc_b((lbl_exit_bad - idx) * 4, t1, t0, 1)
  }
  for idx in patch_emit_done {
    code[idx] = cg_enc_b((lbl_emit_done - idx) * 4, t1, t0, 5)
  }

  cg_build_rv32_elf(0x1000, code)
}

///|
/// Boot `/bin/fool_guest` with `RingPipe` FDs (0=in, 1=out, no PTY) until it
/// blocks cleanly on `PipeRead(0)`, then freeze into a CoW `MachineTemplate`.
pub fn build_fool_guest_template() -> Result[MachineTemplate, Int32] {
  let rb = @vfs.RootFsBuilder::new()
  rb.mkdir_p("/bin", mode=0o755)
  let _ = rb.add_file("/bin/fool_guest", fool_guest_elf_bytes(), mode=0o755)
  let rootfs = rb.build()
  let proto = Machine::from_rootfs(rootfs)
  let pid = match
    proto.boot_elf(
      "/bin/fool_guest",
      ["/bin/fool_guest"],
      ["PATH=/bin"],
      attach_pty=false,
      boot_budget=0,
    ) {
    Ok(p) => p
    Err(e) => return Err(e)
  }
  let in_pipe = proto.kernel.procs.create_pipe()
  let out_pipe = proto.kernel.procs.create_pipe()
  if in_pipe != FOOL_IN_PIPE_ID || out_pipe != FOOL_OUT_PIPE_ID {
    return Err(@abi.EINVAL)
  }
  match proto.kernel.procs.get(pid) {
    Some(p) => {
      let in_entry = proto.kernel.procs.new_fd_entry(
        @proc.FdKind::PipeRead(in_pipe),
        @abi.O_RDONLY,
      )
      let out_entry = proto.kernel.procs.new_fd_entry(
        @proc.FdKind::PipeWrite(out_pipe),
        @abi.O_WRONLY,
      )
      let _ = p.set_fd(0, in_entry)
      let _ = p.set_fd(1, out_entry)
    }
    None => return Err(@abi.ESRCH)
  }
  let outcome = proto.step_budget(1000)
  match outcome {
    Blocked(PipeRead(id)) => if id != FOOL_IN_PIPE_ID { return Err(@abi.EIO) }
    _ => return Err(@abi.EIO)
  }
  match MachineTemplate::try_freeze(proto) {
    Ok(tmpl) => Ok(tmpl)
    Err(_) => Err(@abi.EINVAL)
  }
}

///|
pub fn fool_pipe_write(m : Machine, pipe_id : Int32, data : Bytes) -> Int32 {
  if data.length() == 0 {
    return 0
  }
  match m.kernel.procs.get_pipe(pipe_id) {
    Some(pipe) => {
      let tmp = FixedArray::make(data.length(), b'\x00')
      for i = 0; i < data.length(); i = i + 1 {
        tmp[i] = data[i]
      }
      match pipe.write_from(tmp, 0, data.length()) {
        Ok(n) => {
          if n > 0 {
            match m.state {
              Blocked(_) | Sleeping(_) => m.state = Running
              _ => ()
            }
          }
          n
        }
        Err(_) => 0
      }
    }
    None => 0
  }
}

///|
pub fn fool_pipe_read(m : Machine, pipe_id : Int32, max_bytes : Int32) -> Bytes {
  if max_bytes <= 0 {
    return b""
  }
  match m.kernel.procs.get_pipe(pipe_id) {
    Some(pipe) => {
      let avail = pipe.readable_bytes()
      if avail <= 0 {
        return b""
      }
      let n = if avail < max_bytes { avail } else { max_bytes }
      let tmp = FixedArray::make(n, b'\x00')
      match pipe.read_into(tmp, 0, n) {
        Ok(got) =>
          if got == n {
            Bytes::from_array(tmp)
          } else {
            let trimmed = FixedArray::make(got, b'\x00')
            for i = 0; i < got; i = i + 1 {
              trimmed[i] = tmp[i]
            }
            Bytes::from_array(trimmed)
          }
        Err(_) => b""
      }
    }
    None => b""
  }
}

///|
pub fn fool_pipe_writable(m : Machine, pipe_id : Int32) -> Int32 {
  match m.kernel.procs.get_pipe(pipe_id) {
    Some(pipe) => pipe.writable_bytes()
    None => 0
  }
}

///|
pub fn fool_pipe_write_slice(
  m : Machine,
  pipe_id : Int32,
  data : Bytes,
  offset : Int32,
  len : Int32,
) -> Int32 {
  if len <= 0 || offset < 0 || offset + len > data.length() {
    return 0
  }
  match m.kernel.procs.get_pipe(pipe_id) {
    Some(pipe) => {
      let tmp = FixedArray::make(len, b'\x00')
      for i = 0; i < len; i = i + 1 {
        tmp[i] = data[offset + i]
      }
      match pipe.write_from(tmp, 0, len) {
        Ok(n) => {
          if n > 0 {
            match m.state {
              Blocked(_) | Sleeping(_) => m.state = Running
              _ => ()
            }
          }
          n
        }
        Err(_) => 0
      }
    }
    None => 0
  }
}

///|
pub fn fool_pipe_readable(m : Machine, pipe_id : Int32) -> Int32 {
  match m.kernel.procs.get_pipe(pipe_id) {
    Some(pipe) => pipe.readable_bytes()
    None => 0
  }
}

///|
fn read_u32_le_bytes(b : Bytes, off : Int32) -> Int32 {
  let b0 = b[off].to_int()
  let b1 = b[off + 1].to_int()
  let b2 = b[off + 2].to_int()
  let b3 = b[off + 3].to_int()
  b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

///|
pub fn fool_encode_init(
  fn_id : Int32,
  rounds : Int32,
  iters : Int32,
  init_state : UInt32,
  init_input : UInt32,
) -> Bytes {
  let buf = FixedArray::make(FOOL_INIT_BYTES, b'\x00')
  @abi.write_u32_le(buf, 0, FOOL_TAG_INIT)
  @abi.write_u32_le(buf, 4, fn_id)
  @abi.write_u32_le(buf, 8, rounds)
  @abi.write_u32_le(buf, 12, iters)
  @abi.write_u32_le(buf, 16, init_state.reinterpret_as_int())
  @abi.write_u32_le(buf, 20, init_input.reinterpret_as_int())
  Bytes::from_array(buf)
}

///|
pub fn fool_encode_resp(
  fn_id : Int32,
  round : Int32,
  seq : Int32,
  result : UInt32,
) -> Bytes {
  let buf = FixedArray::make(FOOL_RESP_BYTES, b'\x00')
  @abi.write_u32_le(buf, 0, FOOL_TAG_RESP)
  @abi.write_u32_le(buf, 4, fn_id)
  @abi.write_u32_le(buf, 8, round)
  @abi.write_u32_le(buf, 12, seq)
  @abi.write_u32_le(buf, 16, result.reinterpret_as_int())
  Bytes::from_array(buf)
}

///|
pub fn fool_decode_req(data : Bytes) -> Result[FoolReqFrame, String] {
  if data.length() != FOOL_REQ_BYTES {
    return Err("truncated REQ frame")
  }
  let tag = read_u32_le_bytes(data, 0)
  if tag != FOOL_TAG_REQ {
    return Err("invalid REQ tag")
  }
  Ok({
    fn_id: read_u32_le_bytes(data, 4),
    round: read_u32_le_bytes(data, 8),
    seq: read_u32_le_bytes(data, 12),
    iters: read_u32_le_bytes(data, 16),
    state: read_u32_le_bytes(data, 20).reinterpret_as_uint(),
    input: read_u32_le_bytes(data, 24).reinterpret_as_uint(),
  })
}

///|
pub fn fool_decode_done(data : Bytes) -> Result[FoolDoneFrame, String] {
  if data.length() != FOOL_DONE_BYTES {
    return Err("truncated DONE frame")
  }
  let tag = read_u32_le_bytes(data, 0)
  if tag != FOOL_TAG_DONE {
    return Err("invalid DONE tag")
  }
  let fn_id = read_u32_le_bytes(data, 4)
  let rounds = read_u32_le_bytes(data, 8)
  let final_state = read_u32_le_bytes(data, 12).reinterpret_as_uint()
  let final_input = read_u32_le_bytes(data, 16).reinterpret_as_uint()
  let checksum = read_u32_le_bytes(data, 20).reinterpret_as_uint()
  let expected = final_state ^
    final_input ^
    fn_id.reinterpret_as_uint() ^
    rounds.reinterpret_as_uint()
  if checksum != expected {
    return Err("DONE checksum mismatch")
  }
  Ok({ fn_id, rounds, final_state, final_input, checksum, })
}
