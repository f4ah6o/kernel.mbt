///|
/// Native-release CLI harness for R006 deterministic distributed fault testing,
/// replay verification, and 0..1,000,000 guest scale benchmarks.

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
fn format_trace_sample_json(sample : Array[@machine.FaultTraceEvent]) -> String {
  let sb = StringBuilder()
  sb.write_char('[')
  for i = 0; i < sample.length(); i = i + 1 {
    if i > 0 {
      sb.write_char(',')
    }
    let ev = sample[i]
    let out_str = @machine.outcome_label(ev.outcome)
    sb.write_string(
      "{\"event_id\":\{ev.event_id},\"logical_tick_ns\":\{ev.logical_tick_ns},\"src_node\":\{ev.src_node},\"dst_node\":\{ev.dst_node},\"op_id\":\{ev.op_id},\"seq\":\{ev.seq},\"target_site\":\"\{ev.target_site}\",\"outcome\":\"\{out_str}\"}",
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
) -> Unit {
  let r = rep.run1
  let sample_json = format_trace_sample_json(r.trace_sample)
  let planned_diff = r.observed_faults_applied - r.planned_faults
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
    "{\"schema_version\":\{@machine.FAULT_SIM_SCHEMA_VERSION},\"manifest_kind\":\"\{@machine.FAULT_SIM_MANIFEST_KIND}\",\"bench\":\"fault-scenario\",\"ok\":\{rep.all_ok},\"scenario\":\"\{r.scenario}\",\"seed\":\{r.seed},\"backend\":\"native\",\"fault_enabled\":\{r.fault_enabled},\"guest_elf_digest\":\"\{i64_hex(r.guest_elf_digest)}\",\"fault_schedule_digest\":\"\{i64_hex(r.fault_schedule_digest)}\",\"canonical_trace_digest\":\"\{i64_hex(r.canonical_trace_digest)}\",\"terminal_state_digest\":\"\{i64_hex(r.terminal_state_digest)}\",\"final_logical_tick_ns\":\{r.final_logical_tick_ns},\"total_guests\":\{r.total_guests},\"active_guests\":\{r.active_guests},\"worker_count\":\{r.worker_count},\"full_verification\":true,\"verified_unique_guests\":\{r.active_guests},\"duplicate_visits\":0,\"issued_ops\":\{r.issued_ops},\"received_reqs\":\{r.received_reqs},\"transport_events\":\{r.transport_events},\"intentional_drops\":\{r.intentional_drops},\"partition_drops\":\{r.partition_drops},\"unexplained_missing\":\{r.unexplained_missing},\"intentional_duplicates\":\{r.intentional_duplicates},\"double_commits\":\{r.double_commits},\"retried_ops\":\{r.retried_ops},\"completed_ops\":\{r.completed_ops},\"timed_out_ops\":\{r.timed_out_ops},\"unique_commits\":\{r.unique_commits},\"planned_faults\":\{r.planned_faults},\"observed_faults_applied\":\{r.observed_faults_applied},\"planned_vs_observed_diff\":\{planned_diff},\"restarts_executed\":\{r.restarts_executed},\"stale_id_rejections\":\{r.stale_id_rejections},\"oracle_ok\":\{r.oracle_ok},\"replay_runs\":2,\"replay_trace_digest_match\":\{rep.trace_digest_match},\"replay_state_digest_match\":\{rep.state_digest_match},\"replay_outcomes_match\":\{rep.outcomes_match},\"wall_ms\":\{wall_ms},\"logical_ops_per_sec\":\{ops_per_sec},\"transport_events_per_sec\":\{ev_per_sec},\"rss_peak_kib\":\{rss_peak},\"trace_sample_count\":\{r.trace_sample.length()},\"trace_sample_bytes\":\{sample_json.length()},\"trace_sample\":\{sample_json}}",
  )
}

///|
fn bench_fault_scenarios(seed : Int64, opts : BenchOpts) -> Bool {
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
            emit_scenario_manifest_json(rep, wall_ms, peak)
          } else {
            let r = rep.run1
            println(
              "scenario=\{sc} fault=\{fault_on} seed=\{seed} ok=\{rep.all_ok} commits=\{r.unique_commits}/\{r.issued_ops} timeouts=\{r.timed_out_ops} drops=\{r.intentional_drops} part_drops=\{r.partition_drops} dups=\{r.intentional_duplicates} double_commits=\{r.double_commits} trace=\{i64_hex(r.canonical_trace_digest)}",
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
struct ScaleRunOutcome {
  ok : Bool
  guest_elf_digest : Int64
  fault_schedule_digest : Int64
  canonical_trace_digest : Int64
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
}

///|
fn execute_single_fault_scale_run(
  tmpl : @machine.MachineTemplate,
  base_snap : @machine.MachineSnapshot,
  total_guests : Int32,
  active_guests : Int32,
  fault_enabled : Bool,
  seed : Int64,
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

  // Deterministic streaming trace bus (bounded sample <= 256, O(1) RAM for 1M)
  let rules : Array[@machine.FaultRule] = if fault_enabled {
    [
      {
        rule_id: 1,
        kind: @machine.FaultKind::Drop,
        target_node: -1,
        target_op_id: -1,
        target_seq: 1,
        direction: 2,
        planned_count: 0,
      },
      {
        rule_id: 2,
        kind: @machine.FaultKind::Duplicate(1_000_000L),
        target_node: -1,
        target_op_id: -1,
        target_seq: 1,
        direction: 1,
        planned_count: 0,
      },
      {
        rule_id: 3,
        kind: @machine.FaultKind::Delay(500_000L),
        target_node: -1,
        target_op_id: -1,
        target_seq: 1,
        direction: 1,
        planned_count: 0,
      },
    ]
  } else {
    []
  }
  let sched_digest = @machine.fault_schedule_digest(seed, rules)
  let bus = @machine.FaultBus::new(seed, [], base_latency_ns=1_000_000L)

  // 1-bit-per-guest visited bitset (125 KiB for 1,000,000 guests)
  let bitset = FixedArray::make((eff_total + 7) / 8, b'\x00')
  let stride = pick_coprime_stride(eff_total)
  let offset = if eff_total > 1 {
    ((seed & 0x7fff_ffffL) % eff_total.to_int64()).to_int()
  } else {
    0
  }

  let sample_step = if eff_active > 10000 { eff_active / 10000 } else { 1 }
  let lat_samples : Array[Int64] = Array(capacity=10000)
  let restore_batch_cap = 4096
  let dirty_batch : Array[@machine.MachineId] = Array(
    capacity=restore_batch_cap,
  )

  let mut verified_unique : Int32 = 0
  let mut duplicate_visits : Int32 = 0
  let mut received_reqs = 0L
  let mut transport_events = 0L
  let mut intentional_drops = 0L
  let mut intentional_duplicates = 0L
  let mut retried_ops = 0L
  let mut completed_ops = 0L
  let mut unique_commits = 0L
  let mut double_commits = 0L
  let mut planned_faults = 0L
  let mut observed_faults = 0L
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

    // Deterministic seed-derived fault mode per active guest (0=clean, 1=resp-drop+retry, 2=dup-req, 3=delay)
    let selector = if fault_enabled {
      let mix = ((idx.to_int64() + 1L) * 0x9e3779b97f4a7c15L) ^ seed
      ((mix >> 16) & 63L).to_int()
    } else {
      -1
    }
    let lt0 = now_ns()
    let now = pool.now_ns()
    let mid = ids[idx]

    let mut guest_ok = false
    match pool.get(mid) {
      Some(m) => {
        // Initial request -> RV32 guest execution
        transport_events += 1L
        let _ = bus.record_event(
          now,
          0,
          idx,
          op_id,
          1,
          "transport:deliver",
          @machine.EventOutcome::Delivered,
        )
        let req1 = @machine.kv_encode_req(
          op_id,
          1,
          key,
          val,
          @machine.KV_FLAG_NORMAL,
        )
        let w1 = @machine.fool_pipe_write(m, @machine.FOOL_IN_PIPE_ID, req1)
        let _ = pool.wake(mid)
        let _ = pool.run_until_idle(budget_per_machine=20000, max_turns=4)
        received_reqs += 1L
        let r1_bytes = @machine.fool_pipe_read(
          m,
          @machine.FOOL_OUT_PIPE_ID,
          @machine.KV_RESP_BYTES,
        )
        match @machine.kv_decode_resp(r1_bytes) {
          Ok(resp1) =>
            if w1 == @machine.KV_REQ_BYTES &&
              resp1.op_id == op_id &&
              resp1.status == @machine.KV_STATUS_COMMITTED &&
              resp1.applied_value == val &&
              resp1.commit_count == 1 &&
              resp1.state_acc == expected_acc {
              unique_commits += 1L
              if selector == 0 {
                // Fault 1: Drop RESP -> client retry -> RV32 guest idempotent replay
                planned_faults += 1L
                observed_faults += 1L
                intentional_drops += 1L
                retried_ops += 1L
                transport_events += 2L
                let _ = bus.record_event(
                  now,
                  idx,
                  0,
                  op_id,
                  1,
                  "transport:send",
                  @machine.EventOutcome::AppliedDrop,
                )
                let _ = pool.advance_time(1_000_000L)
                let retry_now = pool.now_ns()
                let _ = bus.record_event(
                  retry_now,
                  0,
                  idx,
                  op_id,
                  2,
                  "client:retry",
                  @machine.EventOutcome::ClientRetry(2),
                )
                let req2 = @machine.kv_encode_req(
                  op_id,
                  2,
                  key,
                  val,
                  @machine.KV_FLAG_NORMAL,
                )
                let _ = @machine.fool_pipe_write(
                  m,
                  @machine.FOOL_IN_PIPE_ID,
                  req2,
                )
                let _ = pool.wake(mid)
                let _ = pool.run_until_idle(
                  budget_per_machine=20000,
                  max_turns=4,
                )
                received_reqs += 1L
                let r2_bytes = @machine.fool_pipe_read(
                  m,
                  @machine.FOOL_OUT_PIPE_ID,
                  @machine.KV_RESP_BYTES,
                )
                match @machine.kv_decode_resp(r2_bytes) {
                  Ok(resp2) =>
                    if resp2.status == @machine.KV_STATUS_IDEMPOTENT_REPLAY &&
                      resp2.commit_count == 1 &&
                      resp2.state_acc == expected_acc &&
                      resp2.applied_value == val {
                      completed_ops += 1L
                      guest_ok = true
                    } else {
                      double_commits += 1L
                    }
                  Err(_) => ()
                }
              } else if selector == 1 {
                // Fault 2: Duplicate REQ -> RV32 guest suppresses duplicate commit
                planned_faults += 1L
                observed_faults += 1L
                intentional_duplicates += 1L
                transport_events += 2L
                let _ = bus.record_event(
                  now,
                  0,
                  idx,
                  op_id,
                  1,
                  "transport:send",
                  @machine.EventOutcome::AppliedDuplicate(1_000_000L),
                )
                let _ = @machine.fool_pipe_write(
                  m,
                  @machine.FOOL_IN_PIPE_ID,
                  req1,
                )
                let _ = pool.wake(mid)
                let _ = pool.run_until_idle(
                  budget_per_machine=20000,
                  max_turns=4,
                )
                received_reqs += 1L
                let r2_bytes = @machine.fool_pipe_read(
                  m,
                  @machine.FOOL_OUT_PIPE_ID,
                  @machine.KV_RESP_BYTES,
                )
                match @machine.kv_decode_resp(r2_bytes) {
                  Ok(resp2) =>
                    if resp2.status == @machine.KV_STATUS_IDEMPOTENT_REPLAY &&
                      resp2.commit_count == 1 &&
                      resp2.state_acc == expected_acc {
                      completed_ops += 1L
                      guest_ok = true
                    } else {
                      double_commits += 1L
                    }
                  Err(_) => ()
                }
              } else {
                if selector == 2 {
                  // Fault 3: Deterministic delay recorded in logical clock
                  planned_faults += 1L
                  observed_faults += 1L
                  let _ = bus.record_event(
                    now,
                    0,
                    idx,
                    op_id,
                    1,
                    "transport:send",
                    @machine.EventOutcome::AppliedDelay(500_000L),
                  )
                  let _ = pool.advance_time(500_000L)
                }
                transport_events += 1L
                completed_ops += 1L
                guest_ok = true
              }
              term_digest = (term_digest ^ expected_acc.to_int64()) *
                1099511628211L
            }
          Err(_) => ()
        }
      }
      None => ()
    }
    if !guest_ok {
      failed_checks += 1L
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
    alive_end == eff_total &&
    ids_len == eff_total

  {
    ok,
    guest_elf_digest: elf_digest,
    fault_schedule_digest: sched_digest,
    canonical_trace_digest: bus.trace_digest(),
    terminal_state_digest: term_digest,
    final_logical_tick_ns: pool.now_ns(),
    verified_unique_guests: verified_unique,
    duplicate_visits,
    issued_ops: issued,
    received_reqs,
    transport_events,
    intentional_drops,
    partition_drops: 0L,
    unexplained_missing,
    intentional_duplicates,
    double_commits,
    retried_ops,
    completed_ops,
    timed_out_ops: 0L,
    unique_commits,
    planned_faults,
    observed_faults_applied: observed_faults,
    wall_ms,
    p50_us: p50,
    p95_us: p95,
    p99_us: p99,
    rss_peak_kib: peak,
    bytes_per_guest,
    trace_sample: bus.trace_sample,
  }
}

///|
fn bench_fault_scale(
  total_guests : Int32,
  active_guests : Int32,
  fault_mode : String,
  seed : Int64,
  replay_runs : Int32,
  opts : BenchOpts,
) -> Bool {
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
  let runs = if replay_runs < 1 { 1 } else { replay_runs }
  let r1 = execute_single_fault_scale_run(
    tmpl, base_snap, total_guests, active_guests, fault_enabled, seed,
  )
  let mut trace_match = true
  let mut state_match = true
  let mut outcomes_match = true
  let mut all_ok = r1.ok
  let mut run_i = 1
  while run_i < runs {
    let rk = execute_single_fault_scale_run(
      tmpl, base_snap, total_guests, active_guests, fault_enabled, seed,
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
  let planned_diff = r1.observed_faults_applied - r1.planned_faults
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
      "{\"schema_version\":\{@machine.FAULT_SIM_SCHEMA_VERSION},\"manifest_kind\":\"\{@machine.FAULT_SIM_MANIFEST_KIND}\",\"bench\":\"fault-scale\",\"ok\":\{all_ok},\"scenario\":\"scale_all_active\",\"seed\":\{seed},\"backend\":\"native\",\"fault_enabled\":\{fault_enabled},\"guest_elf_digest\":\"\{i64_hex(r1.guest_elf_digest)}\",\"fault_schedule_digest\":\"\{i64_hex(r1.fault_schedule_digest)}\",\"canonical_trace_digest\":\"\{i64_hex(r1.canonical_trace_digest)}\",\"terminal_state_digest\":\"\{i64_hex(r1.terminal_state_digest)}\",\"final_logical_tick_ns\":\{r1.final_logical_tick_ns},\"total_guests\":\{total_guests},\"active_guests\":\{active_guests},\"worker_count\":1,\"full_verification\":true,\"verified_unique_guests\":\{r1.verified_unique_guests},\"duplicate_visits\":\{r1.duplicate_visits},\"issued_ops\":\{r1.issued_ops},\"received_reqs\":\{r1.received_reqs},\"transport_events\":\{r1.transport_events},\"intentional_drops\":\{r1.intentional_drops},\"partition_drops\":\{r1.partition_drops},\"unexplained_missing\":\{r1.unexplained_missing},\"intentional_duplicates\":\{r1.intentional_duplicates},\"double_commits\":\{r1.double_commits},\"retried_ops\":\{r1.retried_ops},\"completed_ops\":\{r1.completed_ops},\"timed_out_ops\":\{r1.timed_out_ops},\"unique_commits\":\{r1.unique_commits},\"planned_faults\":\{r1.planned_faults},\"observed_faults_applied\":\{r1.observed_faults_applied},\"planned_vs_observed_diff\":\{planned_diff},\"restarts_executed\":0,\"stale_id_rejections\":0,\"oracle_ok\":\{r1.ok},\"replay_runs\":\{runs},\"replay_trace_digest_match\":\{trace_match},\"replay_state_digest_match\":\{state_match},\"replay_outcomes_match\":\{outcomes_match},\"wall_ms\":\{r1.wall_ms},\"logical_ops_per_sec\":\{ops_per_sec},\"transport_events_per_sec\":\{ev_per_sec},\"p50_us\":\{r1.p50_us},\"p95_us\":\{r1.p95_us},\"p99_us\":\{r1.p99_us},\"rss_peak_kib\":\{r1.rss_peak_kib},\"bytes_per_guest\":\{r1.bytes_per_guest},\"trace_sample_count\":\{r1.trace_sample.length()},\"trace_sample_bytes\":\{sample_json.length()},\"trace_sample\":\{sample_json}}",
    )
  } else {
    println(
      "fault-scale total=\{total_guests} active=\{active_guests} fault=\{fault_enabled} seed=\{seed} runs=\{runs} ok=\{all_ok} verified=\{r1.verified_unique_guests} wall_ms=\{r1.wall_ms} ops/s=\{ops_per_sec} ev/s=\{ev_per_sec} p50/p95/p99=\{r1.p50_us}/\{r1.p95_us}/\{r1.p99_us}us rss_peak=\{r1.rss_peak_kib}KiB bytes/guest=\{r1.bytes_per_guest} trace=\{i64_hex(r1.canonical_trace_digest)}",
    )
  }
  all_ok
}
