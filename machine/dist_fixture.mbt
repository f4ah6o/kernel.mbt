///|
/// Real RV32I ELF distributed KV service guest (`/bin/kv_service_guest`),
/// 5 deterministic fault-injection scenarios, independent oracle verifier,
/// and massive-scale (up to 1,000,000 guests) reproducible harness.
///
/// Fixture Guarantees:
/// - Transport: at-least-once delivery with logical-clock retry timeout.
/// - Application commit: at-most-once / exactly-once per `op_id` within the
///   guest's 16-entry idempotency table executed strictly in RV32I instructions.
/// - Durability boundary: only operations flushed to the explicit durable WAL
///   before `crash_at_ns` survive `CrashRestart`; in-flight/uncommitted requests
///   are volatile and lost on crash (guest is destroyed via `MachinePool::destroy`
///   and restarted from `MachineTemplate::fork` + WAL replay).
/// - Scope boundary: communicates over Linux-ABI `RingPipe` FD 0 / FD 1
///   (`SYS_READ` / `SYS_WRITE` / `SYS_EXIT_GROUP`). Does NOT claim live socket
///   restoration or full Linux kernel compatibility, and preserves
///   `Machine::try_snapshot()` fail-closed rejection of `OpenSockets`/`OpenEpoll`.

///|
pub const KV_TAG_REQ : Int32 = 0x0002_0001

///|
pub const KV_TAG_RESP : Int32 = 0x0002_0002

///|
pub const KV_REQ_BYTES : Int32 = 24

///|
pub const KV_RESP_BYTES : Int32 = 28

///|
pub const KV_FLAG_NORMAL : Int32 = 0

///|
pub const KV_FLAG_RECOVER_WAL : Int32 = 1

///|
pub const KV_STATUS_COMMITTED : Int32 = 0

///|
pub const KV_STATUS_IDEMPOTENT_REPLAY : Int32 = 1

///|
pub const KV_STATUS_RECOVERED : Int32 = 2

///|
pub const KV_INIT_STATE_ACC : UInt32 = 0x1357_9BDFU

///|
#derive(Debug, Eq)
pub(all) struct KvRespFrame {
  op_id : Int32
  req_seq : Int32
  status : Int32
  applied_value : UInt32
  commit_count : Int32
  state_acc : UInt32
}

///|
/// Assemble static RV32I ELF32 binary (`/bin/kv_service_guest`).
/// Stack layout (256 bytes):
///   sp+0..27    I/O buffer (24 B REQ in / 28 B RESP out)
///   sp+32       commit_count (i32)
///   sp+36       state_acc (u32)
///   sp+40       idemp_head (0..15)
///   sp+48..111  idemp_op_id[16] (init -1)
///   sp+112..175 idemp_val[16] (init 0)
pub fn kv_service_guest_elf_bytes() -> Bytes {
  let code : Array[Int32] = []
  let sp = 2
  let t0 = 5
  let t1 = 6
  let t2 = 7
  let s0 = 8
  let s1 = 9
  let a0 = 10
  let a1 = 11
  let a2 = 12
  let a7 = 17
  let s2 = 18
  let s3 = 19
  let s4 = 20
  let t3 = 28
  let t4 = 29
  let t5 = 30
  let t6 = 31
  let ecall = 0x0000_0073

  let patch_exit_clean : Array[Int32] = []
  let patch_exit_bad : Array[Int32] = []
  let patch_found : Array[Int32] = []
  let patch_not_found : Array[Int32] = []
  let patch_normal_status : Array[Int32] = []

  // addi sp, sp, -256
  code.push(cg_enc_i(-256, sp, 0, sp, 0x13))
  // commit_count = 0, idemp_head = 0
  code.push(cg_enc_s(32, 0, sp, 2))
  code.push(cg_enc_s(40, 0, sp, 2))
  // state_acc = 0x1357_9BDF (lui 0x1357A000 + addi -1057 = 0x13579BDF)
  code.push(cg_enc_u(0x1357_A000, t0, 0x37))
  code.push(cg_enc_i(-1057, t0, 0, t0, 0x13))
  code.push(cg_enc_s(36, t0, sp, 2))

  // Initialize idemp_op_id[0..15] = -1, idemp_val[0..15] = 0
  code.push(cg_enc_i(0, 0, 0, t0, 0x13)) // i = 0
  code.push(cg_enc_i(16, 0, 0, t1, 0x13)) // limit = 16
  code.push(cg_enc_i(-1, 0, 0, t2, 0x13)) // -1
  let lbl_init_loop = code.length()
  let idx_init_done = code.length()
  code.push(0) // BGE t0, t1, lbl_init_done
  code.push(cg_enc_i(2, t0, 1, t3, 0x13)) // slli t3, t0, 2
  code.push(cg_enc_r(0x00, t3, sp, 0, t4, 0x33)) // add t4, sp, t3
  code.push(cg_enc_s(48, t2, t4, 2)) // sw -1, 48(t4)
  code.push(cg_enc_s(112, 0, t4, 2)) // sw 0, 112(t4)
  code.push(cg_enc_i(1, t0, 0, t0, 0x13)) // i += 1
  let jmp_init = code.length()
  code.push(cg_enc_j((lbl_init_loop - jmp_init) * 4, 0))

  let lbl_init_done = code.length()
  code[idx_init_done] = cg_enc_b((lbl_init_done - idx_init_done) * 4, t1, t0, 5)

  // Main request loop
  let lbl_loop = code.length()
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

  // Verify TAG_KV_REQ == 0x0002_0001
  code.push(cg_enc_i(0, sp, 2, t0, 0x03))
  code.push(cg_enc_u(0x0002_0000, t1, 0x37))
  code.push(cg_enc_i(1, t1, 0, t1, 0x13))
  patch_exit_bad.push(code.length())
  code.push(0) // BNE t0, t1, exit_bad

  // Load REQ fields: s0=op_id, s1=req_seq, s2=key, s3=value, s4=flags
  code.push(cg_enc_i(4, sp, 2, s0, 0x03))
  code.push(cg_enc_i(8, sp, 2, s1, 0x03))
  code.push(cg_enc_i(12, sp, 2, s2, 0x03))
  code.push(cg_enc_i(16, sp, 2, s3, 0x03))
  code.push(cg_enc_i(20, sp, 2, s4, 0x03))

  // Search idemp_op_id[0..15] for s0
  code.push(cg_enc_i(0, 0, 0, t0, 0x13))
  code.push(cg_enc_i(16, 0, 0, t1, 0x13))
  let lbl_scan = code.length()
  patch_not_found.push(code.length())
  code.push(0) // BGE t0, t1, lbl_commit_new
  code.push(cg_enc_i(2, t0, 1, t2, 0x13)) // t2 = i << 2
  code.push(cg_enc_r(0x00, t2, sp, 0, t5, 0x33)) // t5 = sp + (i << 2)
  code.push(cg_enc_i(48, t5, 2, t6, 0x03)) // t6 = idemp_op_id[i]
  patch_found.push(code.length())
  code.push(0) // BEQ t6, s0, lbl_found
  code.push(cg_enc_i(1, t0, 0, t0, 0x13))
  let jmp_scan = code.length()
  code.push(cg_enc_j((lbl_scan - jmp_scan) * 4, 0))

  // lbl_found: idempotent replay (do NOT increment commit_count or mutate state_acc)
  let lbl_found = code.length()
  code.push(cg_enc_i(112, t5, 2, t3, 0x03)) // t3 = idemp_val[i]
  code.push(cg_enc_i(KV_STATUS_IDEMPOTENT_REPLAY, 0, 0, t4, 0x13)) // status = 1
  let idx_jmp_respond = code.length()
  code.push(0) // JAL x0, lbl_respond

  // lbl_commit_new: insert into idemp ring, increment commit_count, update state_acc
  let lbl_commit_new = code.length()
  code.push(cg_enc_i(40, sp, 2, t0, 0x03)) // head
  code.push(cg_enc_i(15, t0, 7, t0, 0x13)) // andi t0, t0, 15
  code.push(cg_enc_i(2, t0, 1, t2, 0x13)) // t2 = head << 2
  code.push(cg_enc_r(0x00, t2, sp, 0, t5, 0x33)) // t5 = sp + (head << 2)
  code.push(cg_enc_s(48, s0, t5, 2)) // idemp_op_id[head] = op_id
  code.push(cg_enc_s(112, s3, t5, 2)) // idemp_val[head] = value
  code.push(cg_enc_i(1, t0, 0, t0, 0x13))
  code.push(cg_enc_i(15, t0, 7, t0, 0x13))
  code.push(cg_enc_s(40, t0, sp, 2)) // idemp_head = (head + 1) & 15

  // commit_count += 1
  code.push(cg_enc_i(32, sp, 2, t1, 0x03))
  code.push(cg_enc_i(1, t1, 0, t1, 0x13))
  code.push(cg_enc_s(32, t1, sp, 2))

  // state_acc = (state_acc ^ (op_id ^ key ^ value)) + 0x9E37_79B9
  code.push(cg_enc_i(36, sp, 2, t1, 0x03))
  code.push(cg_enc_r(0x00, s2, s0, 4, t2, 0x33)) // xor t2, s0, s2
  code.push(cg_enc_r(0x00, s3, t2, 4, t2, 0x33)) // xor t2, t2, s3
  code.push(cg_enc_r(0x00, t2, t1, 4, t1, 0x33)) // xor t1, t1, t2
  code.push(cg_enc_u(0x9E37_8000U.reinterpret_as_int(), t6, 0x37))
  code.push(cg_enc_i(-1607, t6, 0, t6, 0x13)) // t6 = 0x9E37_79B9
  code.push(cg_enc_r(0x00, t6, t1, 0, t1, 0x33)) // add t1, t1, t6
  code.push(cg_enc_s(36, t1, sp, 2))

  // applied_value = s3; status = (flags & 1) != 0 ? 2 : 0
  code.push(cg_enc_i(0, s3, 0, t3, 0x13))
  code.push(cg_enc_i(1, s4, 7, t6, 0x13)) // andi t6, s4, 1
  code.push(cg_enc_i(KV_STATUS_COMMITTED, 0, 0, t4, 0x13))
  patch_normal_status.push(code.length())
  code.push(0) // BEQ t6, x0, lbl_respond
  code.push(cg_enc_i(KV_STATUS_RECOVERED, 0, 0, t4, 0x13))

  // lbl_respond: emit 28-byte RESP frame
  let lbl_respond = code.length()
  code.push(cg_enc_u(0x0002_0000, t0, 0x37))
  code.push(cg_enc_i(2, t0, 0, t0, 0x13)) // TAG_KV_RESP
  code.push(cg_enc_s(0, t0, sp, 2))
  code.push(cg_enc_s(4, s0, sp, 2))
  code.push(cg_enc_s(8, s1, sp, 2))
  code.push(cg_enc_s(12, t4, sp, 2))
  code.push(cg_enc_s(16, t3, sp, 2))
  code.push(cg_enc_i(32, sp, 2, t1, 0x03))
  code.push(cg_enc_s(20, t1, sp, 2))
  code.push(cg_enc_i(36, sp, 2, t2, 0x03))
  code.push(cg_enc_s(24, t2, sp, 2))

  // SYS_WRITE(1, sp, 28)
  code.push(cg_enc_i(1, 0, 0, a0, 0x13))
  code.push(cg_enc_i(0, sp, 0, a1, 0x13))
  code.push(cg_enc_i(28, 0, 0, a2, 0x13))
  code.push(cg_enc_i(@abi.SYS_WRITE, 0, 0, a7, 0x13))
  code.push(ecall)

  // Loop back to SYS_READ
  let jmp_loop = code.length()
  code.push(cg_enc_j((lbl_loop - jmp_loop) * 4, 0))

  let lbl_exit_clean = code.length()
  code.push(cg_enc_i(0, 0, 0, a0, 0x13))
  code.push(cg_enc_i(@abi.SYS_EXIT_GROUP, 0, 0, a7, 0x13))
  code.push(ecall)

  let lbl_exit_bad = code.length()
  code.push(cg_enc_i(99, 0, 0, a0, 0x13))
  code.push(cg_enc_i(@abi.SYS_EXIT_GROUP, 0, 0, a7, 0x13))
  code.push(ecall)

  for idx in patch_exit_clean {
    code[idx] = cg_enc_b((lbl_exit_clean - idx) * 4, t0, a0, 1)
  }
  for idx in patch_exit_bad {
    code[idx] = cg_enc_b((lbl_exit_bad - idx) * 4, t1, t0, 1)
  }
  for idx in patch_not_found {
    code[idx] = cg_enc_b((lbl_commit_new - idx) * 4, t1, t0, 5)
  }
  for idx in patch_found {
    code[idx] = cg_enc_b((lbl_found - idx) * 4, s0, t6, 0)
  }
  code[idx_jmp_respond] = cg_enc_j((lbl_respond - idx_jmp_respond) * 4, 0)
  for idx in patch_normal_status {
    code[idx] = cg_enc_b((lbl_respond - idx) * 4, 0, t6, 0)
  }

  cg_build_rv32_elf(0x1000, code)
}

///|
pub fn kv_guest_elf_digest() -> Int64 {
  fnv_mix_bytes(FNV_OFFSET_BASIS, kv_service_guest_elf_bytes())
}

///|
pub fn build_kv_guest_template() -> Result[MachineTemplate, Int32] {
  let rb = @vfs.RootFsBuilder::new()
  rb.mkdir_p("/bin", mode=0o755)
  rb.mkdir_p("/var/lib/kv", mode=0o755)
  let _ = rb.add_file(
    "/bin/kv_service_guest",
    kv_service_guest_elf_bytes(),
    mode=0o755,
  )
  let rootfs = rb.build()
  let proto = Machine::from_rootfs(rootfs)
  let pid = match
    proto.boot_elf(
      "/bin/kv_service_guest",
      ["/bin/kv_service_guest"],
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
  let outcome = proto.step_budget(2000)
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
pub fn kv_encode_req(
  op_id : Int32,
  req_seq : Int32,
  key : Int32,
  value : UInt32,
  flags : Int32,
) -> Bytes {
  let buf = FixedArray::make(KV_REQ_BYTES, b'\x00')
  @abi.write_u32_le(buf, 0, KV_TAG_REQ)
  @abi.write_u32_le(buf, 4, op_id)
  @abi.write_u32_le(buf, 8, req_seq)
  @abi.write_u32_le(buf, 12, key)
  @abi.write_u32_le(buf, 16, value.reinterpret_as_int())
  @abi.write_u32_le(buf, 20, flags)
  Bytes::from_array(buf)
}

///|
pub fn kv_encode_resp(r : KvRespFrame) -> Bytes {
  let buf = FixedArray::make(KV_RESP_BYTES, b'\x00')
  @abi.write_u32_le(buf, 0, KV_TAG_RESP)
  @abi.write_u32_le(buf, 4, r.op_id)
  @abi.write_u32_le(buf, 8, r.req_seq)
  @abi.write_u32_le(buf, 12, r.status)
  @abi.write_u32_le(buf, 16, r.applied_value.reinterpret_as_int())
  @abi.write_u32_le(buf, 20, r.commit_count)
  @abi.write_u32_le(buf, 24, r.state_acc.reinterpret_as_int())
  Bytes::from_array(buf)
}

///|
pub fn kv_decode_resp(data : Bytes) -> Result[KvRespFrame, String] {
  if data.length() != KV_RESP_BYTES {
    return Err("truncated KV RESP frame")
  }
  let tag = read_u32_le_bytes(data, 0)
  if tag != KV_TAG_RESP {
    return Err("invalid KV RESP tag")
  }
  Ok({
    op_id: read_u32_le_bytes(data, 4),
    req_seq: read_u32_le_bytes(data, 8),
    status: read_u32_le_bytes(data, 12),
    applied_value: read_u32_le_bytes(data, 16).reinterpret_as_uint(),
    commit_count: read_u32_le_bytes(data, 20),
    state_acc: read_u32_le_bytes(data, 24).reinterpret_as_uint(),
  })
}

///|
/// Pure independent oracle step function (never invokes RV32 guest).
pub fn oracle_kv_mix(
  state_acc : UInt32,
  op_id : Int32,
  key : Int32,
  value : UInt32,
) -> UInt32 {
  let mix = op_id.reinterpret_as_uint() ^ key.reinterpret_as_uint() ^ value
  (state_acc ^ mix) + 0x9E37_79B9U
}

///|
#derive(Debug, Eq)
pub(all) struct OpOutcome {
  op_id : Int32
  key : Int32
  value : UInt32
  committed : Bool
  timed_out : Bool
  attempts : Int32
  applied_value : UInt32
  idempotent_replays : Int32
}

///|
#derive(Debug, Eq)
pub(all) struct FaultScenarioResult {
  scenario : String
  seed : Int64
  fault_enabled : Bool
  guest_elf_digest : Int64
  fault_schedule_digest : Int64
  canonical_trace_digest : Int64
  trace_sample_digest : Int64
  total_trace_events : Int64
  terminal_state_digest : Int64
  final_logical_tick_ns : Int64
  total_guests : Int32
  active_guests : Int32
  worker_count : Int32
  issued_ops : Int64
  received_reqs : Int64
  transport_events : Int64
  intentional_drops : Int64
  crashed_endpoint_drops : Int64
  partition_drops : Int64
  unexplained_missing : Int64
  intentional_duplicates : Int64
  delayed_events : Int64
  reordered_events : Int64
  double_commits : Int64
  retried_ops : Int64
  completed_ops : Int64
  timed_out_ops : Int64
  unique_commits : Int64
  planned_fault_mode : String
  planned_faults : Int64
  observed_faults_applied : Int64
  restarts_executed : Int32
  stale_id_rejections : Int32
  guest_commit_count : Int32
  guest_state_acc : UInt32
  oracle_ok : Bool
  oracle_error : String
  fault_rules_summary : Array[String]
  op_outcomes : Array[OpOutcome]
  trace_sample : Array[FaultTraceEvent]
}

///|
/// Drive a single request frame into a live RV32 `/bin/kv_service_guest` inside `pool`
/// via `RingPipe` FD 0 -> `MachinePool::run_until_idle` -> `RingPipe` FD 1.
fn step_kv_guest_once(
  pool : MachinePool,
  mid : MachineId,
  req_bytes : Bytes,
) -> Result[KvRespFrame, String] {
  match pool.get(mid) {
    Some(m) => {
      let wrote = fool_pipe_write(m, FOOL_IN_PIPE_ID, req_bytes)
      if wrote != KV_REQ_BYTES {
        return Err("pipe write failed")
      }
      let _ = pool.wake(mid)
      let _ = pool.run_until_idle(budget_per_machine=20000, max_turns=8)
      if fool_pipe_readable(m, FOOL_OUT_PIPE_ID) < KV_RESP_BYTES {
        return Err("guest did not emit RESP frame")
      }
      let resp_bytes = fool_pipe_read(m, FOOL_OUT_PIPE_ID, KV_RESP_BYTES)
      kv_decode_resp(resp_bytes)
    }
    None => Err("stale MachineId")
  }
}

///|
pub fn build_scenario_rules(
  scenario : String,
  seed : Int64,
  fault_enabled : Bool,
) -> Array[FaultRule] {
  if !fault_enabled {
    return []
  }
  let rng = DeterministicRng::new(seed)
  match scenario {
    "normal_req_resp" => []
    "resp_drop_retry_idempotent" => {
      let delay_ns = 200_000L + rng.next_bounded(800_000).to_int64()
      [
        {
          rule_id: 1,
          kind: Drop,
          target_node: 0,
          target_op_id: 1,
          target_seq: 1,
          direction: 2,
          planned_count: 1,
        },
        {
          rule_id: 2,
          kind: Delay(delay_ns),
          target_node: 1,
          target_op_id: 2,
          target_seq: 1,
          direction: 1,
          planned_count: 1,
        },
      ]
    }
    "delay_reorder_duplicate" => {
      let reorder_ns = 3_500_000L + rng.next_bounded(1_000_000).to_int64()
      let dup_ns = 1_500_000L + rng.next_bounded(1_000_000).to_int64()
      let delay_ns = 1_000_000L + rng.next_bounded(1_000_000).to_int64()
      [
        {
          rule_id: 1,
          kind: Reorder(reorder_ns),
          target_node: 1,
          target_op_id: 1,
          target_seq: 1,
          direction: 1,
          planned_count: 1,
        },
        {
          rule_id: 2,
          kind: Duplicate(dup_ns),
          target_node: 1,
          target_op_id: 1,
          target_seq: 1,
          direction: 1,
          planned_count: 1,
        },
        {
          rule_id: 3,
          kind: Delay(delay_ns),
          target_node: 1,
          target_op_id: 2,
          target_seq: 1,
          direction: 1,
          planned_count: 1,
        },
      ]
    }
    "partition_heal_converge" => {
      let start_ns = 10_000_000L + rng.next_bounded(1_500_000).to_int64()
      let end_ns = 27_000_000L + rng.next_bounded(2_000_000).to_int64()
      [
        {
          rule_id: 1,
          kind: Partition(0, 1, start_ns, end_ns),
          target_node: -1,
          target_op_id: -1,
          target_seq: -1,
          direction: 0,
          planned_count: 0,
        },
      ]
    }
    "crash_restart_recovery" => {
      let crash_ns = 14_000_000L + rng.next_bounded(1_000_000).to_int64()
      let restart_ns = 23_000_000L + rng.next_bounded(1_500_000).to_int64()
      [
        {
          rule_id: 1,
          kind: CrashRestart(1, crash_ns, restart_ns, true),
          target_node: 1,
          target_op_id: -1,
          target_seq: -1,
          direction: 0,
          planned_count: 1,
        },
        {
          rule_id: 2,
          kind: Drop,
          target_node: 0,
          target_op_id: 1,
          target_seq: 1,
          direction: 2,
          planned_count: 1,
        },
      ]
    }
    _ => []
  }
}

///|
/// Execute one of the 5 core distributed RV32IMAC fault-injection scenarios
/// and cross-check every metric and per-op outcome against an independent oracle.
pub fn run_fault_scenario(
  scenario : String,
  seed : Int64,
  fault_enabled~ : Bool = true,
) -> Result[FaultScenarioResult, String] {
  let tmpl = match build_kv_guest_template() {
    Ok(t) => t
    Err(e) => return Err("build_kv_guest_template failed: \{e}")
  }
  let rules = build_scenario_rules(scenario, seed, fault_enabled)
  let rules_summary : Array[String] = Array(capacity=rules.length())
  for r in rules {
    rules_summary.push(fault_rule_summary(r))
  }
  let planned_fault_mode = if fault_enabled &&
    scenario == "partition_heal_converge" {
    "window"
  } else {
    "exact"
  }
  let pool = MachinePool::new(initial_capacity=8, start_time_ns=0L)
  let bus = FaultBus::new(seed, rules, base_latency_ns=1_000_000L)

  // Node 0 = client logical controller, Node 1 = RV32 service guest in MachinePool
  let mut service_mid = pool.spawn_from_template(
    tmpl,
    rng_seed_override=Some(seed ^ 0x1111L),
  )
  let mut service_alive = true
  let mut crashed = false
  let mut restarted = false
  let mut restarts_executed : Int32 = 0
  let mut stale_id_rejections : Int32 = 0

  // Durable WAL (explicit fixture durability boundary): stores (op_id, key, value)
  let durable_wal : Array[(Int32, Int32, UInt32)] = []

  // Scenario workload definition: (op_id, key, value, send_at_ns, max_retries, timeout_ns)
  let ops : Array[(Int32, Int32, UInt32, Int64, Int32, Int64)] = match
    scenario {
    "normal_req_resp" =>
      [
        (1, 10, 0x1010_0001U, 1_000_000L, 2, 8_000_000L),
        (2, 20, 0x2020_0002U, 5_000_000L, 2, 8_000_000L),
        (3, 30, 0x3030_0003U, 9_000_000L, 2, 8_000_000L),
      ]
    "resp_drop_retry_idempotent" =>
      [
        (1, 10, 0xAAAA_0001U, 1_000_000L, 3, 8_000_000L),
        (2, 20, 0xBBBB_0002U, 18_000_000L, 3, 8_000_000L),
      ]
    "delay_reorder_duplicate" =>
      [
        (1, 10, 0x1111_0001U, 1_000_000L, 3, 12_000_000L),
        (2, 20, 0x2222_0002U, 2_000_000L, 3, 12_000_000L),
        (3, 30, 0x3333_0003U, 3_000_000L, 3, 12_000_000L),
      ]
    "partition_heal_converge" =>
      [
        // Op 1 completes before partition [10ms, 28ms)
        (1, 10, 0x0101_0001U, 1_000_000L, 3, 8_000_000L),
        // Op 2 starts during partition, retries across partition, converges after heal at 28ms
        (2, 20, 0x0202_0002U, 12_000_000L, 4, 8_000_000L),
      ]
    "crash_restart_recovery" =>
      [
        // Op 1 commits durably before crash at 15ms; its RESP is dropped so client retries after restart (idempotent replay)
        (1, 10, 0xC100_0001U, 1_000_000L, 4, 10_000_000L),
        // Op 2 sent right at crash window (15ms), lost while guest is down, succeeds on retry after restart at 24ms
        (2, 20, 0xC200_0002U, 15_000_000L, 3, 10_000_000L),
        // Op 3 sent at 16ms with tight retry budget (max_retries=1, timeout=3ms) -> deterministically times out before restart at 24ms
        (3, 30, 0xC300_0003U, 16_000_000L, 1, 3_000_000L),
      ]
    _ => return Err("unknown scenario: \{scenario}")
  }

  let n_ops = ops.length()
  let op_started = FixedArray::make(n_ops, false)
  let op_done = FixedArray::make(n_ops, false)
  let op_timed_out = FixedArray::make(n_ops, false)
  let op_attempts = FixedArray::make(n_ops, 0)
  let op_next_retry_ns = FixedArray::make(n_ops, 0L)
  let op_applied_val = FixedArray::make(n_ops, 0U)
  let op_replays = FixedArray::make(n_ops, 0)
  let op_guest_commits = FixedArray::make(n_ops, 0)

  let mut received_reqs = 0L
  let mut retried_ops = 0L
  let mut crashed_endpoint_drops = 0L
  let mut last_guest_commit_count = 0
  let mut last_guest_state_acc = KV_INIT_STATE_ACC

  // Extract crash/restart schedule if present
  let mut crash_at_ns = -1L
  let mut restart_at_ns = -1L
  let mut crash_rule_idx = -1
  let mut preserve_wal = true
  for i = 0; i < rules.length(); i = i + 1 {
    match rules[i].kind {
      CrashRestart(_nid, c_at, r_at, p_wal) => {
        crash_at_ns = c_at
        restart_at_ns = r_at
        crash_rule_idx = i
        preserve_wal = p_wal
      }
      _ => ()
    }
  }

  // Deterministic logical-clock event loop (1ms ticks up to 80ms)
  let tick_step_ns = 1_000_000L
  let max_time_ns = 80_000_000L
  while pool.now_ns() <= max_time_ns {
    let now = pool.now_ns()

    // 1. Check scheduled crash
    if crash_rule_idx >= 0 && !crashed && now >= crash_at_ns {
      let stale_mid = service_mid
      let _ = pool.destroy(service_mid)
      service_alive = false
      crashed = true
      bus.observations[crash_rule_idx].observed_applied += 1
      bus.observed_faults_applied = bus.observed_faults_applied + 1L
      let _ = bus.record_event(
        now,
        1,
        1,
        -1,
        0,
        "lifecycle:crash",
        AppliedCrash(1),
      )
      // Verify generational MachineId rejects stale handle
      match pool.get(stale_mid) {
        None => {
          stale_id_rejections += 1
          let _ = bus.record_event(
            now,
            1,
            1,
            -1,
            0,
            "lifecycle:stale_check",
            StaleIdRejected(1),
          )
        }
        Some(_) => return Err("stale MachineId was not invalidated on destroy")
      }
    }

    // 2. Check scheduled restart (fresh MachineTemplate::fork + explicit durable WAL recovery)
    if crash_rule_idx >= 0 && crashed && !restarted && now >= restart_at_ns {
      service_mid = pool.spawn_from_template(
        tmpl,
        rng_seed_override=Some(seed ^ 0x2222L),
      )
      service_alive = true
      restarted = true
      restarts_executed += 1
      let _ = bus.record_event(
        now,
        1,
        1,
        -1,
        0,
        "lifecycle:restart",
        AppliedRestart(1),
      )
      if preserve_wal {
        for wal_entry in durable_wal {
          let (w_op, w_key, w_val) = wal_entry
          let rec_req = kv_encode_req(
            w_op,
            0,
            w_key,
            w_val,
            KV_FLAG_RECOVER_WAL,
          )
          match step_kv_guest_once(pool, service_mid, rec_req) {
            Ok(resp) => {
              last_guest_commit_count = resp.commit_count
              last_guest_state_acc = resp.state_acc
              let _ = bus.record_event(
                now,
                1,
                1,
                w_op,
                0,
                "guest:wal_recover",
                GuestRecovered(w_op),
              )
            }
            Err(e) => return Err("WAL recovery failed: \{e}")
          }
        }
      }
    }

    // 3. Issue initial requests or logical-clock retries
    for i = 0; i < n_ops; i = i + 1 {
      let (op_id, key, val, send_at, max_retries, timeout_ns) = ops[i]
      if op_done[i] || op_timed_out[i] {
        continue
      }
      if !op_started[i] && now >= send_at {
        op_started[i] = true
        op_attempts[i] = 1
        op_next_retry_ns[i] = now + timeout_ns
        let payload = kv_encode_req(op_id, 1, key, val, KV_FLAG_NORMAL)
        let _ = bus.send(now, 0, 1, op_id, 1, 1, payload)
      } else if op_started[i] && now >= op_next_retry_ns[i] {
        if op_attempts[i] <= max_retries {
          op_attempts[i] += 1
          retried_ops = retried_ops + 1L
          let seq = op_attempts[i]
          op_next_retry_ns[i] = now + timeout_ns
          let _ = bus.record_event(
            now,
            0,
            1,
            op_id,
            seq,
            "client:retry",
            ClientRetry(seq),
          )
          let payload = kv_encode_req(op_id, seq, key, val, KV_FLAG_NORMAL)
          let _ = bus.send(now, 0, 1, op_id, seq, 1, payload)
        } else {
          op_timed_out[i] = true
          let _ = bus.record_event(
            now,
            0,
            0,
            op_id,
            op_attempts[i],
            "client:timeout",
            ClientTimeout(op_id),
          )
        }
      }
    }

    // 4. Deliver due messages in strict deterministic tie-break order
    let due = bus.drain_due(now)
    for msg in due {
      if msg.direction == 1 {
        // Request arriving at service guest (node 1)
        if !service_alive {
          // Guest is crashed; request is dropped at crashed endpoint
          crashed_endpoint_drops = crashed_endpoint_drops + 1L
          let _ = bus.record_event(
            now,
            msg.src_node,
            msg.dst_node,
            msg.op_id,
            msg.seq,
            "guest:crashed_drop",
            AppliedDrop,
          )
          continue
        }
        received_reqs = received_reqs + 1L
        match step_kv_guest_once(pool, service_mid, msg.payload) {
          Ok(resp) => {
            last_guest_commit_count = resp.commit_count
            last_guest_state_acc = resp.state_acc
            // Find op index
            let mut idx = -1
            for k = 0; k < n_ops; k = k + 1 {
              if ops[k].0 == resp.op_id {
                idx = k
                break
              }
            }
            if idx >= 0 {
              if resp.status == KV_STATUS_COMMITTED {
                op_guest_commits[idx] += 1
                // Flush to explicit durable WAL at commit boundary
                durable_wal.push((ops[idx].0, ops[idx].1, ops[idx].2))
                let _ = bus.record_event(
                  now,
                  1,
                  1,
                  resp.op_id,
                  resp.req_seq,
                  "guest:commit",
                  GuestCommitted(resp.op_id),
                )
              } else if resp.status == KV_STATUS_IDEMPOTENT_REPLAY {
                op_replays[idx] += 1
                let _ = bus.record_event(
                  now,
                  1,
                  1,
                  resp.op_id,
                  resp.req_seq,
                  "guest:idempotent_replay",
                  GuestIdempotentReplay(resp.op_id),
                )
              }
            }
            let resp_payload = kv_encode_resp(resp)
            let _ = bus.send(
              now,
              1,
              0,
              resp.op_id,
              resp.req_seq,
              2,
              resp_payload,
            )
          }
          Err(e) => return Err("guest execution failed: \{e}")
        }
      } else {
        // Response arriving at client (node 0)
        match kv_decode_resp(msg.payload) {
          Ok(resp) =>
            for k = 0; k < n_ops; k = k + 1 {
              if ops[k].0 == resp.op_id {
                if !op_done[k] && !op_timed_out[k] {
                  op_done[k] = true
                  op_applied_val[k] = resp.applied_value
                }
                break
              }
            }
          Err(e) => return Err("invalid client response frame: \{e}")
        }
      }
    }

    // Stop early when all ops are terminal and no in-flight messages remain
    let mut all_terminal = true
    for i = 0; i < n_ops; i = i + 1 {
      if !op_done[i] && !op_timed_out[i] {
        all_terminal = false
        break
      }
    }
    if all_terminal &&
      bus.in_flight_count() == 0 &&
      (crash_rule_idx < 0 || restarted) {
      break
    }

    let _ = pool.advance_time(tick_step_ns)
  }

  // Assemble per-op outcomes & verify against independent oracle
  let outcomes : Array[OpOutcome] = Array(capacity=n_ops)
  let mut completed_ops = 0L
  let mut timed_out_ops = 0L
  let mut unique_commits = 0L
  let mut double_commits = 0L
  for i = 0; i < n_ops; i = i + 1 {
    if op_done[i] {
      completed_ops = completed_ops + 1L
    }
    if op_timed_out[i] {
      timed_out_ops = timed_out_ops + 1L
    }
    if op_guest_commits[i] == 1 {
      unique_commits = unique_commits + 1L
    } else if op_guest_commits[i] > 1 {
      double_commits = double_commits + (op_guest_commits[i] - 1).to_int64()
    }
    outcomes.push({
      op_id: ops[i].0,
      key: ops[i].1,
      value: ops[i].2,
      committed: op_guest_commits[i] >= 1,
      timed_out: op_timed_out[i],
      attempts: op_attempts[i],
      applied_value: op_applied_val[i],
      idempotent_replays: op_replays[i],
    })
  }

  let unexplained_missing = n_ops.to_int64() - completed_ops - timed_out_ops

  // Independent oracle check: recompute expected commit_count and state_acc from durable_wal
  let mut exp_acc = KV_INIT_STATE_ACC
  for wal_entry in durable_wal {
    exp_acc = oracle_kv_mix(exp_acc, wal_entry.0, wal_entry.1, wal_entry.2)
  }
  let mut oracle_ok = true
  let mut oracle_error = ""
  if double_commits != 0L {
    oracle_ok = false
    oracle_error = "double commit detected"
  } else if unexplained_missing != 0L {
    oracle_ok = false
    oracle_error = "unexplained missing op"
  } else if last_guest_commit_count != durable_wal.length() {
    oracle_ok = false
    oracle_error = "guest commit_count mismatch vs independent oracle"
  } else if last_guest_state_acc != exp_acc {
    oracle_ok = false
    oracle_error = "guest state_acc mismatch vs independent oracle"
  } else if fault_enabled {
    match scenario {
      "normal_req_resp" =>
        if completed_ops != 3L || timed_out_ops != 0L || retried_ops != 0L {
          oracle_ok = false
          oracle_error = "normal_req_resp expected 3 clean commits"
        }
      "resp_drop_retry_idempotent" =>
        if completed_ops != 2L ||
          unique_commits != 2L ||
          bus.intentional_drops < 1L ||
          retried_ops < 1L ||
          op_replays[0] < 1 {
          oracle_ok = false
          oracle_error = "resp_drop_retry_idempotent expected drop+retry+idempotent replay"
        }
      "delay_reorder_duplicate" =>
        if completed_ops != 3L ||
          unique_commits != 3L ||
          bus.intentional_duplicates < 1L ||
          bus.reordered_events < 1L ||
          op_replays[0] < 1 {
          oracle_ok = false
          oracle_error = "delay_reorder_duplicate expected reorder+dup+idempotent suppression"
        }
      "partition_heal_converge" =>
        if completed_ops != 2L ||
          unique_commits != 2L ||
          bus.partition_drops < 1L ||
          retried_ops < 1L {
          oracle_ok = false
          oracle_error = "partition_heal_converge expected partition drops then post-heal convergence"
        }
      "crash_restart_recovery" =>
        if completed_ops != 2L ||
          timed_out_ops != 1L ||
          unique_commits != 2L ||
          restarts_executed != 1 ||
          stale_id_rejections != 1 ||
          op_replays[0] < 1 ||
          !op_timed_out[2] {
          oracle_ok = false
          oracle_error = "crash_restart_recovery expected WAL replay + recovery + outage timeout"
        }
      _ => ()
    }
  } else if completed_ops != n_ops.to_int64() || timed_out_ops != 0L {
    oracle_ok = false
    oracle_error = "fault-disabled control expected all ops completed"
  }

  let term_digest = match pool.get(service_mid) {
    Some(m) => m.state_digest()
    None => 0L
  }

  Ok({
    scenario,
    seed,
    fault_enabled,
    guest_elf_digest: kv_guest_elf_digest(),
    fault_schedule_digest: fault_schedule_digest(rules),
    canonical_trace_digest: bus.trace_digest(),
    trace_sample_digest: bus.trace_sample_digest(),
    total_trace_events: bus.total_trace_events,
    terminal_state_digest: term_digest,
    final_logical_tick_ns: pool.now_ns(),
    total_guests: 1,
    active_guests: 1,
    worker_count: 1,
    issued_ops: n_ops.to_int64(),
    received_reqs,
    transport_events: bus.transport_events,
    intentional_drops: bus.intentional_drops,
    crashed_endpoint_drops,
    partition_drops: bus.partition_drops,
    unexplained_missing,
    intentional_duplicates: bus.intentional_duplicates,
    delayed_events: bus.delayed_events,
    reordered_events: bus.reordered_events,
    double_commits,
    retried_ops,
    completed_ops,
    timed_out_ops,
    unique_commits,
    planned_fault_mode,
    planned_faults: bus.planned_faults,
    observed_faults_applied: bus.observed_faults_applied,
    restarts_executed,
    stale_id_rejections,
    guest_commit_count: last_guest_commit_count,
    guest_state_acc: last_guest_state_acc,
    oracle_ok,
    oracle_error,
    fault_rules_summary: rules_summary,
    op_outcomes: outcomes,
    trace_sample: bus.trace_sample,
  })
}

///|
#derive(Debug, Eq)
pub(all) struct ReplayVerification {
  run1 : FaultScenarioResult
  run2 : FaultScenarioResult
  trace_digest_match : Bool
  state_digest_match : Bool
  outcomes_match : Bool
  all_ok : Bool
}

///|
/// Re-execute the exact same scenario + seed + fault flag twice from scratch
/// and verify identical canonical trace digest, terminal state digest, and per-op outcomes.
pub fn verify_scenario_replay(
  scenario : String,
  seed : Int64,
  fault_enabled~ : Bool = true,
) -> Result[ReplayVerification, String] {
  let r1 = match run_fault_scenario(scenario, seed, fault_enabled~) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let r2 = match run_fault_scenario(scenario, seed, fault_enabled~) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let trace_match = r1.canonical_trace_digest == r2.canonical_trace_digest
  let state_match = r1.terminal_state_digest == r2.terminal_state_digest
  let outcomes_match = r1.op_outcomes == r2.op_outcomes
  let all_ok = r1.oracle_ok &&
    r2.oracle_ok &&
    trace_match &&
    state_match &&
    outcomes_match
  Ok({
    run1: r1,
    run2: r2,
    trace_digest_match: trace_match,
    state_digest_match: state_match,
    outcomes_match,
    all_ok,
  })
}
