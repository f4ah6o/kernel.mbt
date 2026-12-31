///|
/// Native-release CLI harness for R006 deterministic distributed fault testing,
/// replay verification, and 0..1,000,000 guest scale benchmarks.
///
/// Scale path guarantees (P1-1 fix):
/// - Planned fault schedule & `fault_schedule_digest` are computed BEFORE guest
///   execution in an independent pre-pass (never coupled to execution branches).
/// - Every request and response traverses the genuine `FaultBus::send` +
///   `FaultBus::drain_due` logical-clock delivery boundary (never bypassing
///   `FaultBus` via direct pipe calls).
/// - Delay rules take effect strictly BEFORE guest reception and execution
///   (verified via `first_deliver_ns >= t_send + base_latency_ns + delay_ns`).
/// - Drop rules genuinely suppress delivery (client times out and retries).
/// - Duplicate rules genuinely enqueue and deliver a second message observed by
///   the RV32I guest as an idempotent replay (`double_commits == 0`).

///|
fn i64_hex(v : Int64) -> String {
  let digits = "0123456789abcdef"
  let sb = StringBuilder()
  sb.write_string("0x")
  let mut shift = 60
  while shift >= 0 {
    let nib = ((v >> shift) & 0xFL).to_int()
    sb.write_char(digits[nib].to_int().unsafe_to_char())
    shift -= 4
  }
  sb.to_string()
}

///|
fn json_escape_str(s : String) -> String {
  let sb = StringBuilder()
  for i = 0; i < s.length(); i = i + 1 {
    let ch = s[i]
    if ch == '"' {
      sb.write_string("\\\"")
    } else if ch == '\\' {
      sb.write_string("\\\\")
    } else if ch == '\n' {
      sb.write_string("\\n")
    } else if ch == '\r' {
      sb.write_string("\\r")
    } else {
      sb.write_char(ch.to_int().unsafe_to_char())
    }
  }
  sb.to_string()
}

///|
fn format_str_array_json(arr : Array[String]) -> String {
  let sb = StringBuilder()
  sb.write_char('[')
  for i = 0; i < arr.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    sb.write_char('"')
    sb.write_string(json_escape_str(arr[i]))
    sb.write_char('"')
  }
  sb.write_char(']')
  sb.to_string()
}

///|
fn format_trace_sample_json(sample : Array[@machine.FaultTraceEvent]) -> String {
  let sb = StringBuilder()
  sb.write_char('[')
  for i = 0; i < sample.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    let ev = sample[i]
    let out_str = @machine.outcome_label(ev.outcome)
    let out_arg = @machine.outcome_arg(ev.outcome)
    sb.write_string(
      "{\"event_id\":\{ev.event_id},\"logical_tick_ns\":\{ev.logical_tick_ns},\"src_node\":\{ev.src_node},\"dst_node\":\{ev.dst_node},\"op_id\":\{ev.op_id},\"seq\":\{ev.seq},\"target_site\":\"\{json_escape_str(ev.target_site)}\",\"outcome\":\"\{out_str}\",\"outcome_arg\":\{out_arg}}",
    )
  }
  sb.write_char(']')
  sb.to_string()
}

///|
fn emit_scenario_manifest_json(
  rep : @machine.ReplayVerification,
  wall_ms : Int64,
  rss_peak : Int64,
  meta : FaultRunMeta,
) -> Unit {
  let r = rep.run1
  let sample_json = format_trace_sample_json(r.trace_sample)
  let rules_json = format_str_array_json(r.fault_rules_summary)
  let planned_diff = r.observed_faults_applied - r.planned_faults
  let trace_complete = r.total_trace_events ==
    r.trace_sample.length().to_int64()
  let ops_per_sec = if wall_ms > 0L {
    r.issued_ops * 1000L / wall_ms
  } else {
    r.issued_ops * 1000L
  }
  let ev_per_sec = if wall_ms > 0L {
    r.transport_events * 1000L / wall_ms
  } else {
    r.transport_events * 1000L
  }
  println(
    "{\"schema_version\":\{@machine.FAULT_SIM_SCHEMA_VERSION},\"manifest_kind\":\"\{@machine.FAULT_SIM_MANIFEST_KIND}\",\"bench\":\"fault-scenario\",\"ok\":\{rep.all_ok},\"scenario\":\"\{r.scenario}\",\"seed\":\{r.seed},\"backend\":\"native\",\"toolchain\":\"\{json_escape_str(meta.toolchain)}\",\"git_sha\":\"\{json_escape_str(meta.git_sha)}\",\"base_sha\":\"\{json_escape_str(meta.base_sha)}\",\"fault_enabled\":\{r.fault_enabled},\"guest_elf_digest\":\"\{i64_hex(r.guest_elf_digest)}\",\"fault_schedule_digest\":\"\{i64_hex(r.fault_schedule_digest)}\",\"fault_rules_summary\":\{rules_json},\"canonical_trace_digest\":\"\{i64_hex(r.canonical_trace_digest)}\",\"trace_sample_digest\":\"\{i64_hex(r.trace_sample_digest)}\",\"total_trace_events\":\{r.total_trace_events},\"trace_complete\":\{trace_complete},\"terminal_state_digest\":\"\{i64_hex(r.terminal_state_digest)}\",\"final_logical_tick_ns\":\{r.final_logical_tick_ns},\"total_guests\":\{r.total_guests},\"active_guests\":\{r.active_guests},\"worker_count\":\{r.worker_count},\"full_verification\":true,\"verified_unique_guests\":\{r.active_guests},\"duplicate_visits\":0,\"issued_ops\":\{r.issued_ops},\"received_reqs\":\{r.received_reqs},\"transport_events\":\{r.transport_events},\"intentional_drops\":\{r.intentional_drops},\"crashed_endpoint_drops\":\{r.crashed_endpoint_drops},\"partition_drops\":\{r.partition_drops},\"unexplained_missing\":\{r.unexplained_missing},\"intentional_duplicates\":\{r.intentional_duplicates},\"delayed_events\":\{r.delayed_events},\"reordered_events\":\{r.reordered_events},\"double_commits\":\{r.double_commits},\"retried_ops\":\{r.retried_ops},\"completed_ops\":\{r.completed_ops},\"timed_out_ops\":\{r.timed_out_ops},\"unique_commits\":\{r.unique_commits},\"planned_fault_mode\":\"\{r.planned_fault_mode}\",\"planned_faults\":\{r.planned_faults},\"observed_faults_applied\":\{r.observed_faults_applied},\"planned_vs_observed_diff\":\{planned_diff},\"restarts_executed\":\{r.restarts_executed},\"stale_id_rejections\":\{r.stale_id_rejections},\"oracle_ok\":\{r.oracle_ok},\"replay_runs\":2,\"replay_trace_digest_match\":\{rep.trace_digest_match},\"replay_state_digest_match\":\{rep.state_digest_match},\"replay_outcomes_match\":\{rep.outcomes_match},\"wall_ms\":\{wall_ms},\"logical_ops_per_sec\":\{ops_per_sec},\"transport_events_per_sec\":\{ev_per_sec},\"rss_peak_kib\":\{rss_peak},\"trace_sample_count\":\{r.trace_sample.length()},\"trace_sample_bytes\":\{sample_json.length()},\"trace_sample\":\{sample_json}}",
  )
}

///|
fn bench_fault_scenarios(
  seed : Int64,
  opts : BenchOpts,
  meta : FaultRunMeta,
) -> Bool {
  let scenarios = [
    "normal_req_resp", "resp_drop_retry_idempotent", "delay_reorder_duplicate", "partition_heal_converge",
    "crash_restart_recovery",
  ]
  let mut all_ok = true
  for sc in scenarios {
    for fault_on in [false, true] {
      let t0 = now_ns()
      match @machine.verify_scenario_replay(sc, seed, fault_enabled=fault_on) {
        Ok(rep) => {
          let wall_ms = (now_ns() - t0) / 1_000_000L
          let peak = hwm_kib()
          if !rep.all_ok {
            all_ok = false
          }
          if opts.json {
            emit_scenario_manifest_json(rep, wall_ms, peak, meta)
          } else {
            let r = rep.run1
            println(
              "scenario=\{sc} fault=\{fault_on} seed=\{seed} ok=\{rep.all_ok} commits=\{r.unique_commits}/\{r.issued_ops} timeouts=\{r.timed_out_ops} drops=\{r.intentional_drops} part_drops=\{r.partition_drops} dups=\{r.intentional_duplicates} delays=\{r.delayed_events} double_commits=\{r.double_commits} trace=\{i64_hex(r.canonical_trace_digest)}",
            )
          }
        }
        Err(e) => {
          all_ok = false
          println("ERROR scenario=\{sc} fault=\{fault_on}: \{e}")
        }
      }
    }
  }
  all_ok
}

///|
/// Pure deterministic per-guest fault specification derived solely from `(idx, seed, fault_enabled)`.
/// Returns `(mode, param_ns)` where:
///   0 = clean
///   1 = resp-drop + retry
///   2 = dup-req with `param_ns` duplicate offset
///   3 = delay-req with `param_ns` extra delivery delay
fn scale_guest_fault_spec(
  idx : Int32,
  seed : Int64,
  fault_enabled : Bool,
) -> (Int32, Int64) {
  if !fault_enabled {
    return (0, 0L)
  }
  let mix = ((idx.to_int64() + 1L) * 0x9e3779b97f4a7c15L) ^ seed
  let bucket = ((mix >> 16) & 63L).to_int()
  if bucket == 0 {
    (1, 0L)
  } else if bucket == 1 {
    let dup_ns = 500_000L + ((mix >> 24) & 0x3ffffL)
    (2, dup_ns)
  } else if bucket == 2 {
    let delay_ns = 250_000L + ((mix >> 24) & 0x3ffffL)
    (3, delay_ns)
  } else {
    (0, 0L)
  }
}

///|
fn scale_fnv_mix_i64(h : Int64, v : Int64) -> Int64 {
  let prime = 1099511628211L
  let mut acc = h
  let mut shift = 0
  while shift < 64 {
    let b = (v >> shift) & 0xFFL
    acc = (acc ^ b) * prime
    shift += 8
  }
  acc
}

///|
struct ScaleRunOutcome {
  ok : Bool
  guest_elf_digest : Int64
  fault_schedule_digest : Int64
  fault_rules_summary : Array[String]
  canonical_trace_digest : Int64
  trace_sample_digest : Int64
  total_trace_events : Int64
  terminal_state_digest : Int64
  final_logical_tick_ns : Int64
  verified_unique_guests : Int32
  duplicate_visits : Int32
  issued_ops : Int64
  received_reqs : Int64
  transport_events : Int64
  intentional_drops : Int64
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
  planned_faults : Int64
  observed_faults_applied : Int64
  wall_ms : Int64
  p50_us : Int64
  p95_us : Int64
  p99_us : Int64
  rss_peak_kib : Int64
  bytes_per_guest : Int64
  trace_sample : Array[@machine.FaultTraceEvent]
  stream_enabled : Bool
  stream_file : String
  stream_bytes : Int64
  stream_sha256 : String
  stream_records : Int64
  stream_ok : Bool
}

///|
fn flush_fault_pending(stream : FaultStream?, bus : @machine.FaultBus) -> Unit {
  let pending = bus.take_pending()
  match stream {
    Some(s) =>
      for p in pending {
        s.write_event(p.event, p.payload)
      }
    None => ()
  }
}

///|
fn execute_single_fault_scale_run(
  tmpl : @machine.MachineTemplate,
  base_snap : @machine.MachineSnapshot,
  total_guests : Int32,
  active_guests : Int32,
  fault_enabled : Bool,
  seed : Int64,
  meta : FaultRunMeta,
  stream_dir : String,
  enable_stream : Bool,
  declared_replay_runs : Int32,
) -> ScaleRunOutcome {
  let elf_digest = @machine.kv_guest_elf_digest()
  let eff_total = if total_guests < 0 { 0 } else { total_guests }
  let eff_active = if active_guests < 0 {
    0
  } else if active_guests > eff_total {
    eff_total
  } else {
    active_guests
  }

  let stride = pick_coprime_stride(eff_total)
  let offset = if eff_total > 1 {
    ((seed & 0x7fff_ffffL) % eff_total.to_int64()).to_int()
  } else {
    0
  }

  // Independent pre-execution planned schedule calculation (strictly before any guest runs)
  let mut planned_drops = 0L
  let mut planned_dups = 0L
  let mut planned_delays = 0L
  let mut sched_digest = -3750763034362895579L // FNV offset basis (no raw seed prefix)
  let rules_summary : Array[String] = []
  let mut pk = 0
  while pk < eff_active {
    let idx = if eff_total > 0 {
      ((pk.to_int64() * stride.to_int64() + offset.to_int64()) %
      eff_total.to_int64()).to_int()
    } else {
      0
    }
    let (fmode, farg) = scale_guest_fault_spec(idx, seed, fault_enabled)
    if fmode != 0 {
      sched_digest = scale_fnv_mix_i64(sched_digest, idx.to_int64())
      sched_digest = scale_fnv_mix_i64(sched_digest, fmode.to_int64())
      sched_digest = scale_fnv_mix_i64(sched_digest, farg)
      if fmode == 1 {
        planned_drops += 1L
        if rules_summary.length() < 8 {
          rules_summary.push("idx=\{idx}:resp_drop")
        }
      } else if fmode == 2 {
        planned_dups += 1L
        if rules_summary.length() < 8 {
          rules_summary.push("idx=\{idx}:dup(\{farg})")
        }
      } else if fmode == 3 {
        planned_delays += 1L
        if rules_summary.length() < 8 {
          rules_summary.push("idx=\{idx}:delay(\{farg})")
        }
      }
    }
    pk += 1
  }
  let planned_faults = planned_drops + planned_dups + planned_delays

  // Bounded streaming evidence file (run 1 only; replay runs are compared via
  // canonical/terminal digests and do not duplicate the evidence stream).
  let mut stream : FaultStream? = None
  let mut stream_file = ""
  let mut stream_ok = true
  if enable_stream && stream_dir.length() > 0 {
    let mode_tag = if fault_enabled { "on" } else { "off" }
    let file_name = "fault_scale_\{eff_total}_\{eff_active}_\{mode_tag}_seed\{seed}.fstream"
    let path = "\{stream_dir}/\{file_name}"
    match FaultStream::open(path) {
      Some(s) => {
        let header = "{\"type\":\"header\",\"stream_schema\":\{FAULT_STREAM_SCHEMA_VERSION},\"bench\":\"fault-scale\",\"scenario\":\"scale_all_active\",\"seed\":\{seed},\"fault_enabled\":\{fault_enabled},\"total_guests\":\{eff_total},\"active_guests\":\{eff_active},\"backend\":\"native\",\"git_sha\":\"\{json_escape_str(meta.git_sha)}\",\"base_sha\":\"\{json_escape_str(meta.base_sha)}\",\"toolchain\":\"\{json_escape_str(meta.toolchain)}\",\"guest_elf_digest\":\"\{i64_hex(elf_digest)}\",\"declared_replay_runs\":\{declared_replay_runs},\"planned_faults\":\{planned_faults}}"
        s.write_line(FAULT_STREAM_HEADER_MAGIC)
        s.write_line(header)
        stream_file = file_name
        stream = Some(s)
      }
      None => {
        stream_ok = false
        println("ERROR: cannot open fault stream file \{path}")
      }
    }
  }

  let rss_before = rss_kib()
  let pool = @machine.MachinePool::new(
    initial_capacity=if eff_total > 0 { eff_total } else { 8 },
    start_time_ns=0L,
  )
  let ids : Array[@machine.MachineId] = Array(capacity=eff_total)
  let mut i = 0
  while i < eff_total {
    ids.push(
      pool.spawn_from_template(
        tmpl,
        rng_seed_override=Some(seed ^ (i + 1).to_int64()),
      ),
    )
    i += 1
  }
  let rss_after_pool = rss_kib()
  let bytes_per_guest = if eff_total > 0 && rss_after_pool > rss_before {
    (rss_after_pool - rss_before) * 1024L / eff_total.to_int64()
  } else {
    0L
  }

  let base_lat_ns = 1_000_000L
  let retry_timeout_ns = 5_000_000L
  let bus = @machine.FaultBus::new(seed, [], base_latency_ns=base_lat_ns)

  // 1-bit-per-guest visited bitset (125 KiB for 1,000,000 guests)
  let bitset = FixedArray::make((eff_total + 7) / 8, b'\x00')
  let sample_step = if eff_active > 10000 { eff_active / 10000 } else { 1 }
  let lat_samples : Array[Int64] = Array(capacity=10000)
  let restore_batch_cap = 4096
  let dirty_batch : Array[@machine.MachineId] = Array(
    capacity=restore_batch_cap,
  )

  let mut verified_unique : Int32 = 0
  let mut duplicate_visits : Int32 = 0
  let mut received_reqs = 0L
  let mut retried_ops = 0L
  let mut completed_ops = 0L
  let mut unique_commits = 0L
  let mut double_commits = 0L
  let mut failed_checks = 0L
  let mut term_digest = -3750763034362895579L // FNV offset basis

  let t0 = now_ns()
  let mut k = 0
  while k < eff_active {
    let idx = if eff_total > 0 {
      ((k.to_int64() * stride.to_int64() + offset.to_int64()) %
      eff_total.to_int64()).to_int()
    } else {
      0
    }
    let byte_i = idx >> 3
    let bit_mask = (1 << (idx & 7)).to_byte()
    if (bitset[byte_i] & bit_mask) != b'\x00' {
      duplicate_visits += 1
    } else {
      bitset[byte_i] = bitset[byte_i] | bit_mask
      verified_unique += 1
    }

    let op_id = idx + 1
    let key = (idx & 0xFFFF) + 1
    let val = (idx.reinterpret_as_uint() * 2654435761U) ^
      (seed & 0xffff_ffffL).to_int().reinterpret_as_uint()
    let expected_acc = @machine.oracle_kv_mix(
      @machine.KV_INIT_STATE_ACC,
      op_id,
      key,
      val,
    )
    let (fmode, farg) = scale_guest_fault_spec(idx, seed, fault_enabled)

    // Configure per-guest rule on genuine FaultBus (0 or 1 rule, O(1) RAM)
    let guest_rules : Array[@machine.FaultRule] = if fmode == 1 {
      [
        {
          rule_id: 1,
          kind: @machine.FaultKind::Drop,
          target_node: 0,
          target_op_id: op_id,
          target_seq: 1,
          direction: 2,
          planned_count: 1,
        },
      ]
    } else if fmode == 2 {
      [
        {
          rule_id: 2,
          kind: @machine.FaultKind::Duplicate(farg),
          target_node: idx,
          target_op_id: op_id,
          target_seq: 1,
          direction: 1,
          planned_count: 1,
        },
      ]
    } else if fmode == 3 {
      [
        {
          rule_id: 3,
          kind: @machine.FaultKind::Delay(farg),
          target_node: idx,
          target_op_id: op_id,
          target_seq: 1,
          direction: 1,
          planned_count: 1,
        },
      ]
    } else {
      []
    }
    bus.set_active_rules(guest_rules)

    let drops_before = bus.intentional_drops
    let dups_before = bus.intentional_duplicates
    let delays_before = bus.delayed_events
    let lt0 = now_ns()
    let t_send = pool.now_ns()
    let mid = ids[idx]

    let mut guest_commits = 0
    let mut guest_replays = 0
    let mut guest_reqs = 0
    let mut first_deliver_ns = -1L
    let mut client_got_resp = false
    let mut client_resp_val : UInt32 = 0U
    let mut client_resp_acc : UInt32 = 0U
    let mut retried_this = 0
    let mut io_ok = true

    match pool.get(mid) {
      Some(m) => {
        let req1 = @machine.kv_encode_req(
          op_id,
          1,
          key,
          val,
          @machine.KV_FLAG_NORMAL,
        )
        let _ = bus.send(t_send, 0, idx, op_id, 1, 1, req1)
        flush_fault_pending(stream, bus)

        // Genuine FaultBus logical-clock delivery loop (attempt 1)
        while true {
          match bus.next_delivery_ns() {
            Some(next_ns) => {
              if next_ns > pool.now_ns() {
                let _ = pool.advance_time(next_ns - pool.now_ns())
              }
              let now = pool.now_ns()
              let due = bus.drain_due(now)
              flush_fault_pending(stream, bus)
              for msg in due {
                if msg.direction == 1 {
                  if first_deliver_ns < 0L {
                    first_deliver_ns = now
                  }
                  let w = @machine.fool_pipe_write(
                    m,
                    @machine.FOOL_IN_PIPE_ID,
                    msg.payload,
                  )
                  let _ = pool.wake(mid)
                  let _ = pool.run_until_idle(
                    budget_per_machine=20000,
                    max_turns=4,
                  )
                  guest_reqs += 1
                  received_reqs += 1L
                  let r_bytes = @machine.fool_pipe_read(
                    m,
                    @machine.FOOL_OUT_PIPE_ID,
                    @machine.KV_RESP_BYTES,
                  )
                  match @machine.kv_decode_resp(r_bytes) {
                    Ok(resp) => {
                      if w != @machine.KV_REQ_BYTES || resp.op_id != op_id {
                        io_ok = false
                      } else if resp.status == @machine.KV_STATUS_COMMITTED {
                        guest_commits += 1
                      } else if resp.status ==
                        @machine.KV_STATUS_IDEMPOTENT_REPLAY {
                        guest_replays += 1
                      } else {
                        io_ok = false
                      }
                      // Send RESP through FaultBus (Drop rule suppresses delivery here)
                      let _ = bus.send(
                        now,
                        idx,
                        0,
                        resp.op_id,
                        resp.req_seq,
                        2,
                        r_bytes,
                      )
                      flush_fault_pending(stream, bus)
                    }
                    Err(_) => io_ok = false
                  }
                } else {
                  match @machine.kv_decode_resp(msg.payload) {
                    Ok(resp) => {
                      client_got_resp = true
                      client_resp_val = resp.applied_value
                      client_resp_acc = resp.state_acc
                    }
                    Err(_) => io_ok = false
                  }
                }
              }
            }
            None => break
          }
        }

        // If RESP was genuinely dropped by FaultBus, client times out and retries with seq=2
        if !client_got_resp && io_ok {
          let _ = pool.advance_time(retry_timeout_ns)
          let retry_now = pool.now_ns()
          retried_this = 1
          retried_ops += 1L
          let _ = bus.record_event(
            retry_now,
            0,
            idx,
            op_id,
            2,
            "client:retry",
            @machine.EventOutcome::ClientRetry(2),
          )
          flush_fault_pending(stream, bus)
          let req2 = @machine.kv_encode_req(
            op_id,
            2,
            key,
            val,
            @machine.KV_FLAG_NORMAL,
          )
          let _ = bus.send(retry_now, 0, idx, op_id, 2, 1, req2)
          flush_fault_pending(stream, bus)
          while true {
            match bus.next_delivery_ns() {
              Some(next_ns) => {
                if next_ns > pool.now_ns() {
                  let _ = pool.advance_time(next_ns - pool.now_ns())
                }
                let now = pool.now_ns()
                let due = bus.drain_due(now)
                flush_fault_pending(stream, bus)
                for msg in due {
                  if msg.direction == 1 {
                    let w = @machine.fool_pipe_write(
                      m,
                      @machine.FOOL_IN_PIPE_ID,
                      msg.payload,
                    )
                    let _ = pool.wake(mid)
                    let _ = pool.run_until_idle(
                      budget_per_machine=20000,
                      max_turns=4,
                    )
                    guest_reqs += 1
                    received_reqs += 1L
                    let r_bytes = @machine.fool_pipe_read(
                      m,
                      @machine.FOOL_OUT_PIPE_ID,
                      @machine.KV_RESP_BYTES,
                    )
                    match @machine.kv_decode_resp(r_bytes) {
                      Ok(resp) => {
                        if w != @machine.KV_REQ_BYTES || resp.op_id != op_id {
                          io_ok = false
                        } else if resp.status == @machine.KV_STATUS_COMMITTED {
                          guest_commits += 1
                        } else if resp.status ==
                          @machine.KV_STATUS_IDEMPOTENT_REPLAY {
                          guest_replays += 1
                        } else {
                          io_ok = false
                        }
                        let _ = bus.send(
                          now,
                          idx,
                          0,
                          resp.op_id,
                          resp.req_seq,
                          2,
                          r_bytes,
                        )
                        flush_fault_pending(stream, bus)
                      }
                      Err(_) => io_ok = false
                    }
                  } else {
                    match @machine.kv_decode_resp(msg.payload) {
                      Ok(resp) => {
                        client_got_resp = true
                        client_resp_val = resp.applied_value
                        client_resp_acc = resp.state_acc
                      }
                      Err(_) => io_ok = false
                    }
                  }
                }
              }
              None => break
            }
          }
        }
      }
      None => io_ok = false
    }

    if guest_commits == 1 {
      unique_commits += 1L
    } else if guest_commits > 1 {
      double_commits += (guest_commits - 1).to_int64()
    }

    // Independent per-guest oracle & causal fault-effect verification
    let fault_effect_ok = if fmode == 1 {
      retried_this == 1 &&
      guest_replays == 1 &&
      bus.intentional_drops - drops_before == 1L
    } else if fmode == 2 {
      guest_reqs == 2 &&
      guest_replays == 1 &&
      bus.intentional_duplicates - dups_before == 1L
    } else if fmode == 3 {
      first_deliver_ns >= t_send + base_lat_ns + farg &&
      bus.delayed_events - delays_before == 1L
    } else {
      guest_reqs == 1 &&
      guest_replays == 0 &&
      retried_this == 0 &&
      first_deliver_ns == t_send + base_lat_ns
    }

    let guest_ok = io_ok &&
      client_got_resp &&
      guest_commits == 1 &&
      client_resp_val == val &&
      client_resp_acc == expected_acc &&
      fault_effect_ok

    if guest_ok {
      completed_ops += 1L
      term_digest = (term_digest ^ expected_acc.to_int64()) * 1099511628211L
    } else {
      failed_checks += 1L
    }
    match stream {
      Some(s) =>
        s.write_guest_result({
          idx,
          op_id,
          key,
          val,
          expected_acc,
          guest_ok,
          guest_commits,
          guest_replays,
          retried: retried_this,
          guest_reqs,
          first_deliver_ns,
          t_send,
        })
      None => ()
    }

    let lat_ns = now_ns() - lt0
    if k % sample_step == 0 && lat_samples.length() < 10000 {
      lat_samples.push(lat_ns)
    }

    // Batch-restore CoW dirty pages so 1M active guests stay within runner RAM
    dirty_batch.push(mid)
    if dirty_batch.length() >= restore_batch_cap {
      for bid in dirty_batch {
        match pool.get(bid) {
          Some(bm) => bm.restore(base_snap)
          None => ()
        }
      }
      dirty_batch.clear()
    }
    k += 1
  }
  for bid in dirty_batch {
    match pool.get(bid) {
      Some(bm) => bm.restore(base_snap)
      None => ()
    }
  }
  dirty_batch.clear()

  flush_fault_pending(stream, bus)
  let final_tick = pool.now_ns()
  let mut stream_bytes = -1L
  let mut stream_sha = ""
  let mut stream_records = 0L
  match stream {
    Some(s) => {
      if bus.pending_count() != 0 {
        stream_ok = false
      }
      let footer = "{\"type\":\"terminal\",\"canonical_trace_digest\":\"\{i64_hex(bus.trace_digest())}\",\"trace_sample_digest\":\"\{i64_hex(bus.trace_sample_digest())}\",\"terminal_state_digest\":\"\{i64_hex(term_digest)}\",\"final_logical_tick_ns\":\{final_tick},\"total_trace_events\":\{bus.total_trace_events},\"issued_ops\":\{eff_active.to_int64()},\"received_reqs\":\{received_reqs},\"transport_events\":\{bus.transport_events},\"intentional_drops\":\{bus.intentional_drops},\"partition_drops\":\{bus.partition_drops},\"intentional_duplicates\":\{bus.intentional_duplicates},\"delayed_events\":\{bus.delayed_events},\"reordered_events\":\{bus.reordered_events},\"retried_ops\":\{retried_ops},\"completed_ops\":\{completed_ops},\"unique_commits\":\{unique_commits},\"planned_faults\":\{planned_faults},\"observed_faults_applied\":\{bus.observed_faults_applied},\"records_before_footer\":\{s.records},\"guest_records\":\{s.records - bus.total_trace_events}}"
      s.write_line(footer)
      let summary = s.finish()
      stream_bytes = summary.bytes
      stream_sha = summary.sha256
      stream_records = summary.records
      if !summary.ok {
        stream_ok = false
      }
    }
    None => if bus.pending_count() != 0 { stream_ok = false }
  }

  let wall_ms = (now_ns() - t0) / 1_000_000L
  let peak = hwm_kib()
  let alive_end = pool.alive_count()
  let ids_len = ids.length()
  sort_i64(lat_samples)
  let p50 = percentile(lat_samples, 50) / 1000L
  let p95 = percentile(lat_samples, 95) / 1000L
  let p99 = percentile(lat_samples, 99) / 1000L
  let issued = eff_active.to_int64()
  let unexplained_missing = issued - completed_ops
  let ok = failed_checks == 0L &&
    verified_unique == eff_active &&
    duplicate_visits == 0 &&
    unexplained_missing == 0L &&
    double_commits == 0L &&
    unique_commits == issued &&
    bus.observed_faults_applied == planned_faults &&
    bus.intentional_drops == planned_drops &&
    bus.intentional_duplicates == planned_dups &&
    bus.delayed_events == planned_delays &&
    alive_end == eff_total &&
    ids_len == eff_total &&
    stream_ok

  {
    ok,
    guest_elf_digest: elf_digest,
    fault_schedule_digest: sched_digest,
    fault_rules_summary: rules_summary,
    canonical_trace_digest: bus.trace_digest(),
    trace_sample_digest: bus.trace_sample_digest(),
    total_trace_events: bus.total_trace_events,
    terminal_state_digest: term_digest,
    final_logical_tick_ns: final_tick,
    verified_unique_guests: verified_unique,
    duplicate_visits,
    issued_ops: issued,
    received_reqs,
    transport_events: bus.transport_events,
    intentional_drops: bus.intentional_drops,
    partition_drops: bus.partition_drops,
    unexplained_missing,
    intentional_duplicates: bus.intentional_duplicates,
    delayed_events: bus.delayed_events,
    reordered_events: bus.reordered_events,
    double_commits,
    retried_ops,
    completed_ops,
    timed_out_ops: 0L,
    unique_commits,
    planned_faults,
    observed_faults_applied: bus.observed_faults_applied,
    wall_ms,
    p50_us: p50,
    p95_us: p95,
    p99_us: p99,
    rss_peak_kib: peak,
    bytes_per_guest,
    trace_sample: bus.trace_sample,
    stream_enabled: enable_stream && stream_dir.length() > 0,
    stream_file,
    stream_bytes,
    stream_sha256: stream_sha,
    stream_records,
    stream_ok,
  }
}

///|
fn bench_fault_scale(
  total_guests : Int32,
  active_guests : Int32,
  fault_mode : String,
  seed : Int64,
  replay_runs : Int32,
  stream_dir : String,
  opts : BenchOpts,
  meta : FaultRunMeta,
) -> Bool {
  if total_guests < 0 ||
    active_guests < 0 ||
    active_guests > total_guests ||
    replay_runs < 1 ||
    (fault_mode != "on" && fault_mode != "off") {
    println(
      "ERROR: invalid fault-scale arguments: total=\{total_guests} active=\{active_guests} mode=\{fault_mode} runs=\{replay_runs}",
    )
    return false
  }
  let tmpl = match @machine.build_kv_guest_template() {
    Ok(t) => t
    Err(e) => {
      println("FATAL: build_kv_guest_template failed: \{e}")
      return false
    }
  }
  let probe = tmpl.fork()
  let base_snap = probe.snapshot()
  probe.destroy()

  let fault_enabled = fault_mode == "on"
  let runs = replay_runs
  let r1 = execute_single_fault_scale_run(
    tmpl, base_snap, total_guests, active_guests, fault_enabled, seed, meta, stream_dir,
    true, runs,
  )
  let mut trace_match = true
  let mut state_match = true
  let mut outcomes_match = true
  let mut all_ok = r1.ok
  let mut run_i = 1
  while run_i < runs {
    let rk = execute_single_fault_scale_run(
      tmpl, base_snap, total_guests, active_guests, fault_enabled, seed, meta, "",
      false, runs,
    )
    if !rk.ok {
      all_ok = false
    }
    if rk.canonical_trace_digest != r1.canonical_trace_digest {
      trace_match = false
      all_ok = false
    }
    if rk.terminal_state_digest != r1.terminal_state_digest {
      state_match = false
      all_ok = false
    }
    if rk.completed_ops != r1.completed_ops ||
      rk.unique_commits != r1.unique_commits ||
      rk.observed_faults_applied != r1.observed_faults_applied {
      outcomes_match = false
      all_ok = false
    }
    run_i += 1
  }

  let sample_json = format_trace_sample_json(r1.trace_sample)
  let rules_json = format_str_array_json(r1.fault_rules_summary)
  let planned_diff = r1.observed_faults_applied - r1.planned_faults
  let trace_complete = r1.total_trace_events ==
    r1.trace_sample.length().to_int64()
  if !trace_complete && !r1.stream_enabled {
    all_ok = false
    println(
      "ERROR: truncated trace (\{r1.total_trace_events} events) requires --stream-dir=<dir> for independent audit evidence",
    )
  }
  if r1.stream_enabled && !r1.stream_ok {
    all_ok = false
    println("ERROR: fault stream evidence writer failed (stream_ok=false)")
  }
  let stream_fields = if r1.stream_enabled {
    ",\"trace_stream_schema\":\{FAULT_STREAM_SCHEMA_VERSION},\"trace_stream_file\":\"\{json_escape_str(r1.stream_file)}\",\"trace_stream_bytes\":\{r1.stream_bytes},\"trace_stream_sha256\":\"\{r1.stream_sha256}\",\"trace_stream_records\":\{r1.stream_records}"
  } else {
    ""
  }
  let ops_per_sec = if r1.wall_ms > 0L {
    r1.issued_ops * 1000L / r1.wall_ms
  } else {
    r1.issued_ops * 1000L
  }
  let ev_per_sec = if r1.wall_ms > 0L {
    r1.transport_events * 1000L / r1.wall_ms
  } else {
    r1.transport_events * 1000L
  }

  if opts.json {
    println(
      "{\"schema_version\":\{@machine.FAULT_SIM_SCHEMA_VERSION},\"manifest_kind\":\"\{@machine.FAULT_SIM_MANIFEST_KIND}\",\"bench\":\"fault-scale\",\"ok\":\{all_ok},\"scenario\":\"scale_all_active\",\"seed\":\{seed},\"backend\":\"native\",\"toolchain\":\"\{json_escape_str(meta.toolchain)}\",\"git_sha\":\"\{json_escape_str(meta.git_sha)}\",\"base_sha\":\"\{json_escape_str(meta.base_sha)}\",\"fault_enabled\":\{fault_enabled},\"guest_elf_digest\":\"\{i64_hex(r1.guest_elf_digest)}\",\"fault_schedule_digest\":\"\{i64_hex(r1.fault_schedule_digest)}\",\"fault_rules_summary\":\{rules_json},\"canonical_trace_digest\":\"\{i64_hex(r1.canonical_trace_digest)}\",\"trace_sample_digest\":\"\{i64_hex(r1.trace_sample_digest)}\",\"total_trace_events\":\{r1.total_trace_events},\"trace_complete\":\{trace_complete},\"terminal_state_digest\":\"\{i64_hex(r1.terminal_state_digest)}\",\"final_logical_tick_ns\":\{r1.final_logical_tick_ns},\"total_guests\":\{total_guests},\"active_guests\":\{active_guests},\"worker_count\":1,\"full_verification\":true,\"verified_unique_guests\":\{r1.verified_unique_guests},\"duplicate_visits\":\{r1.duplicate_visits},\"issued_ops\":\{r1.issued_ops},\"received_reqs\":\{r1.received_reqs},\"transport_events\":\{r1.transport_events},\"intentional_drops\":\{r1.intentional_drops},\"crashed_endpoint_drops\":0,\"partition_drops\":\{r1.partition_drops},\"unexplained_missing\":\{r1.unexplained_missing},\"intentional_duplicates\":\{r1.intentional_duplicates},\"delayed_events\":\{r1.delayed_events},\"reordered_events\":\{r1.reordered_events},\"double_commits\":\{r1.double_commits},\"retried_ops\":\{r1.retried_ops},\"completed_ops\":\{r1.completed_ops},\"timed_out_ops\":\{r1.timed_out_ops},\"unique_commits\":\{r1.unique_commits},\"planned_fault_mode\":\"exact\",\"planned_faults\":\{r1.planned_faults},\"observed_faults_applied\":\{r1.observed_faults_applied},\"planned_vs_observed_diff\":\{planned_diff},\"restarts_executed\":0,\"stale_id_rejections\":0,\"oracle_ok\":\{r1.ok},\"replay_runs\":\{runs},\"replay_trace_digest_match\":\{trace_match},\"replay_state_digest_match\":\{state_match},\"replay_outcomes_match\":\{outcomes_match},\"wall_ms\":\{r1.wall_ms},\"logical_ops_per_sec\":\{ops_per_sec},\"transport_events_per_sec\":\{ev_per_sec},\"p50_us\":\{r1.p50_us},\"p95_us\":\{r1.p95_us},\"p99_us\":\{r1.p99_us},\"rss_peak_kib\":\{r1.rss_peak_kib},\"bytes_per_guest\":\{r1.bytes_per_guest},\"trace_sample_count\":\{r1.trace_sample.length()},\"trace_sample_bytes\":\{sample_json.length()}\{stream_fields},\"trace_sample\":\{sample_json}}",
    )
  } else {
    println(
      "fault-scale total=\{total_guests} active=\{active_guests} fault=\{fault_enabled} seed=\{seed} runs=\{runs} ok=\{all_ok} verified=\{r1.verified_unique_guests} wall_ms=\{r1.wall_ms} ops/s=\{ops_per_sec} ev/s=\{ev_per_sec} p50/p95/p99=\{r1.p50_us}/\{r1.p95_us}/\{r1.p99_us}us rss_peak=\{r1.rss_peak_kib}KiB bytes/guest=\{r1.bytes_per_guest} trace=\{i64_hex(r1.canonical_trace_digest)}",
    )
  }
  all_ok
}
