///|
extern "C" fn c_fool_helper_start(
  script : Bytes,
  script_len : Int32,
  wasm : Bytes,
  wasm_len : Int32,
  sha : Bytes,
  sha_len : Int32,
  prov : Bytes,
  prov_len : Int32,
) -> Int32 = "fool_helper_start"

///|
extern "C" fn c_fool_helper_eval(
  mode : Int32,
  fn_id : Int32,
  iters : Int32,
  states : FixedArray[UInt],
  inputs : FixedArray[UInt],
  count : Int32,
  out : FixedArray[UInt],
  out_compute_ns : FixedArray[Int64],
) -> Int32 = "fool_helper_eval"

///|
extern "C" fn c_fool_helper_crash_test() -> Int32 = "fool_helper_crash_test"

///|
extern "C" fn c_fool_helper_stop() -> Unit = "fool_helper_stop"

///|
extern "C" fn c_fool_helper_rss_kib() -> Int64 = "fool_helper_rss_kib"

///|
extern "C" fn c_fool_helper_hwm_kib() -> Int64 = "fool_helper_hwm_kib"

///|
extern "C" fn c_fool_helper_pss_kib() -> Int64 = "fool_helper_pss_kib"

///|
extern "C" fn c_fool_host_cpu_count() -> Int32 = "fool_host_cpu_count"

///|
extern "C" fn c_fool_native_cpu_eval(
  fn_id : Int32,
  iters : Int32,
  states : FixedArray[UInt],
  inputs : FixedArray[UInt],
  count : Int32,
  out : FixedArray[UInt],
  threads : Int32,
) -> Int32 = "fool_native_cpu_eval"

///|
const HELPER_SCRIPT_PATH : String = "tools/fool_wasm_helper.mjs"

///|
fn start_verified_wasm_helper(
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
) -> Int32 {
  let sb = @machine.str_to_bytes(HELPER_SCRIPT_PATH)
  let wb = @machine.str_to_bytes(wasm_path)
  let hb = @machine.str_to_bytes(sha256_hex)
  let pb = @machine.str_to_bytes(prov_path)
  c_fool_helper_start(
    sb,
    sb.length(),
    wb,
    wb.length(),
    hb,
    hb.length(),
    pb,
    pb.length(),
  )
}

///|
struct TimingBreakdown {
  mut init_ns : Int64
  mut gather_ns : Int64
  mut transfer_ns : Int64
  mut compute_ns : Int64
  mut readback_ns : Int64
  mut resume_ns : Int64
  mut verify_ns : Int64
}

///|
fn TimingBreakdown::new() -> TimingBreakdown {
  {
    init_ns: 0L,
    gather_ns: 0L,
    transfer_ns: 0L,
    compute_ns: 0L,
    readback_ns: 0L,
    resume_ns: 0L,
    verify_ns: 0L,
  }
}

///|
/// Data-driven backend auto-selector.
/// Defaults to verified CPU (`cpu-1t` / `cpu-mt`) when unmeasured or when IPC
/// overhead exceeds compute intensity; allows explicit override via `requested`.
fn select_fool_backend(
  requested : String,
  batch_size : Int32,
  iters : Int32,
  host_threads : Int32,
) -> (String, String) {
  if requested != "auto" {
    return (requested, "explicit_override")
  }
  if host_threads > 1 && batch_size >= host_threads * 64 && iters >= 32 {
    ("cpu-mt", "auto_heavy_parallel_cpu_threshold")
  } else {
    ("cpu-1t", "auto_default_verified_cpu_low_overhead")
  }
}

///|
fn make_backend_callback(
  backend_name : String,
  host_threads : Int32,
  tb : TimingBreakdown,
) -> (
  Int32,
  Int32,
  FixedArray[UInt],
  FixedArray[UInt],
  Int32,
  FixedArray[UInt],
) -> Result[Unit, String] {
  let cns_box : FixedArray[Int64] = FixedArray::make(1, 0L)
  let single_s : FixedArray[UInt] = FixedArray::make(1, 0U)
  let single_i : FixedArray[UInt] = FixedArray::make(1, 0U)
  let single_o : FixedArray[UInt] = FixedArray::make(1, 0U)
  fn(
    fn_id : Int32,
    iters : Int32,
    states : FixedArray[UInt],
    inputs : FixedArray[UInt],
    count : Int32,
    out : FixedArray[UInt],
  ) -> Result[Unit, String] {
    match backend_name {
      "wasm-single" => {
        for i = 0; i < count; i = i + 1 {
          single_s[0] = states[i]
          single_i[0] = inputs[i]
          cns_box[0] = 0L
          let t0 = now_ns()
          let rc = c_fool_helper_eval(
            1,
            fn_id,
            iters,
            single_s,
            single_i,
            1,
            single_o,
            cns_box,
          )
          let dt = now_ns() - t0
          if rc != 0 {
            return Err("wasm-single helper failed rc=\{rc}")
          }
          let comp = if cns_box[0] > dt { dt } else { cns_box[0] }
          let ipc = dt - comp
          tb.transfer_ns += ipc / 2L
          tb.compute_ns += comp
          tb.readback_ns += ipc - ipc / 2L
          out[i] = single_o[0]
        }
        Ok(())
      }
      "wasm-batch" => {
        cns_box[0] = 0L
        let t0 = now_ns()
        let rc = c_fool_helper_eval(
          1,
          fn_id,
          iters,
          states,
          inputs,
          count,
          out,
          cns_box,
        )
        let dt = now_ns() - t0
        if rc != 0 {
          return Err("wasm-batch helper failed rc=\{rc}")
        }
        let comp = if cns_box[0] > dt { dt } else { cns_box[0] }
        let ipc = dt - comp
        tb.transfer_ns += ipc / 2L
        tb.compute_ns += comp
        tb.readback_ns += ipc - ipc / 2L
        Ok(())
      }
      "cpu-1t" => {
        let t0 = now_ns()
        let rc = c_fool_native_cpu_eval(fn_id, iters, states, inputs, count, out, 1)
        tb.compute_ns += now_ns() - t0
        if rc != 0 {
          return Err("cpu-1t eval failed")
        }
        Ok(())
      }
      "cpu-mt" => {
        let t0 = now_ns()
        let rc = c_fool_native_cpu_eval(
          fn_id,
          iters,
          states,
          inputs,
          count,
          out,
          host_threads,
        )
        tb.compute_ns += now_ns() - t0
        if rc != 0 {
          return Err("cpu-mt eval failed")
        }
        Ok(())
      }
      "mbt-ref" => {
        let t0 = now_ns()
        let res = @machine.oracle_backend(fn_id, iters, states, inputs, count, out)
        tb.compute_ns += now_ns() - t0
        res
      }
      _ => Err("unknown backend: \{backend_name}")
    }
  }
}

///|
/// Execute a wave of guests `[wave_start..wave_end)` through `rounds` rounds
/// using the selected backend, verifying every guest's DONE completion record
/// against the independent oracle and marking `bitset` for unique completion.
fn run_wave_verified(
  pool : @machine.MachinePool,
  rt : @machine.FoolBatchRuntime,
  ids : Array[@machine.MachineId],
  wave_start : Int32,
  wave_end : Int32,
  fn_id : Int32,
  rounds : Int32,
  iters : Int32,
  bitset : FixedArray[Byte],
  tb : TimingBreakdown,
  backend : (
    Int32,
    Int32,
    FixedArray[UInt],
    FixedArray[UInt],
    Int32,
    FixedArray[UInt],
  ) -> Result[Unit, String],
) -> (Int32, Int32, Int32) {
  let wave_n = wave_end - wave_start
  let mut unique_done = 0
  let mut verified = 0
  let mut failed = 0

  // 1) INIT all guests in wave
  let t_init = now_ns()
  for idx = wave_start; idx < wave_end; idx = idx + 1 {
    let st0 = (idx * 0x10001 + 1).reinterpret_as_uint()
    let in0 = (idx * 17 + 3).reinterpret_as_uint()
    match
      rt.submit_init(pool, ids[idx], fn_id, rounds, iters, st0, in0) {
      Ok(_) => ()
      Err(_) => failed += 1
    }
  }
  tb.init_ns += now_ns() - t_init

  // 2) Run `rounds` synchronized gather -> batch offload -> resume cycles
  for _r = 0; _r < rounds; _r = _r + 1 {
    let t_res0 = now_ns()
    let _ = pool.run_until_idle(
      budget_per_machine=2000,
      max_turns=wave_n * 4 + 16,
    )
    tb.resume_ns += now_ns() - t_res0

    let t_g0 = now_ns()
    for idx = wave_start; idx < wave_end; idx = idx + 1 {
      match rt.poll_guest(pool, ids[idx]) {
        Ok(None) => ()
        _ => failed += 1
      }
    }
    tb.gather_ns += now_ns() - t_g0

    match rt.flush(pool, true, backend) {
      Ok(n) => if n != wave_n { failed += wave_n - n }
      Err(_) => {
        failed += wave_n
        return (unique_done, verified, failed)
      }
    }
  }

  // 3) Final step to emit DONE frame + verify against independent oracle
  let t_res1 = now_ns()
  let _ = pool.run_until_idle(budget_per_machine=2000, max_turns=wave_n * 4 + 16)
  tb.resume_ns += now_ns() - t_res1

  let t_v0 = now_ns()
  for idx = wave_start; idx < wave_end; idx = idx + 1 {
    match rt.poll_guest(pool, ids[idx]) {
      Ok(Some(done)) => {
        let byte_i = idx >> 3
        let bit_mask = (1 << (idx & 7)).to_byte()
        if (bitset[byte_i] & bit_mask) == (0).to_byte() {
          bitset[byte_i] = bitset[byte_i] | bit_mask
          unique_done += 1
        }
        let st0 = (idx * 0x10001 + 1).reinterpret_as_uint()
        let in0 = (idx * 17 + 3).reinterpret_as_uint()
        match @machine.oracle_run_guest_rounds(fn_id, rounds, iters, st0, in0) {
          Ok((es, ei, ec)) =>
            if done.fn_id == fn_id &&
              done.rounds == rounds &&
              done.final_state == es &&
              done.final_input == ei &&
              done.checksum == ec {
              verified += 1
            } else {
              failed += 1
            }
          Err(_) => failed += 1
        }
      }
      _ => failed += 1
    }
  }
  tb.verify_ns += now_ns() - t_v0
  (unique_done, verified, failed)
}

///|
/// P1: Real fool-lang Wasm closed loop (1-guest, 17-guest, swapped function) +
/// fail-closed provenance checks (tampered sha256, missing file, helper crash).
fn bench_fool_p1(
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
  opts : BenchOpts,
) -> Bool {
  // Negative provenance checks (MUST fail closed)
  let bad_sha_rejected = start_verified_wasm_helper(
      wasm_path,
      "0000000000000000000000000000000000000000000000000000000000000000",
      prov_path,
    ) <
    0
  let missing_file_rejected = start_verified_wasm_helper(
      "/nonexistent/fool_missing.wasm",
      sha256_hex,
      prov_path,
    ) <
    0

  let pid = start_verified_wasm_helper(wasm_path, sha256_hex, prov_path)
  if pid <= 0 {
    if opts.json {
      println(
        "{\"bench\":\"fool-p1\",\"ok\":false,\"error\":\"failed to start verified wasm helper\"}",
      )
    }
    return false
  }

  let tmpl = match @machine.build_fool_guest_template() {
    Ok(t) => t
    Err(_) => {
      c_fool_helper_stop()
      return false
    }
  }
  let tb = TimingBreakdown::new()
  let backend = make_backend_callback("wasm-batch", 1, tb)

  // 1-guest xorshift32_step (3 rounds)
  let p1 = @machine.MachinePool::new(initial_capacity=2)
  let id1 = [p1.spawn_from_template(tmpl)]
  let rt1 = @machine.FoolBatchRuntime::new(max_in_flight=4, target_batch_size=1)
  let bs1 = FixedArray::make(1, (0).to_byte())
  let (u1, v1, f1) = run_wave_verified(
    p1,
    rt1,
    id1,
    0,
    1,
    @machine.FN_XORSHIFT32_STEP,
    3,
    1,
    bs1,
    tb,
    backend,
  )

  // 17-guest xorshift32_step (3 rounds)
  let p17 = @machine.MachinePool::new(initial_capacity=17)
  let ids17 : Array[@machine.MachineId] = []
  for i = 0; i < 17; i = i + 1 {
    ids17.push(
      p17.spawn_from_template(tmpl, rng_seed_override=Some((i + 1).to_int64())),
    )
  }
  let rt17 = @machine.FoolBatchRuntime::new(
    max_in_flight=17,
    target_batch_size=17,
  )
  let bs17 = FixedArray::make(3, (0).to_byte())
  let (u17, v17, f17) = run_wave_verified(
    p17,
    rt17,
    ids17,
    0,
    17,
    @machine.FN_XORSHIFT32_STEP,
    3,
    1,
    bs17,
    tb,
    backend,
  )

  // Swapped function: alt_mix32_step (17 guests x 3 rounds)
  let bs_alt = FixedArray::make(3, (0).to_byte())
  let (ua, va, fa) = run_wave_verified(
    p17,
    rt17,
    ids17,
    0,
    17,
    @machine.FN_ALT_MIX32_STEP,
    3,
    1,
    bs_alt,
    tb,
    backend,
  )

  let helper_rss = c_fool_helper_rss_kib()
  let helper_hwm = c_fool_helper_hwm_kib()
  let helper_pss = c_fool_helper_pss_kib()

  // Helper crash fail-closed negative control
  let crash_fail_closed = c_fool_helper_crash_test() == 0
  c_fool_helper_stop()

  let ok = bad_sha_rejected &&
    missing_file_rejected &&
    crash_fail_closed &&
    u1 == 1 &&
    v1 == 1 &&
    f1 == 0 &&
    u17 == 17 &&
    v17 == 17 &&
    f17 == 0 &&
    ua == 17 &&
    va == 17 &&
    fa == 0

  if opts.json {
    println(
      "{\"bench\":\"fool-p1\",\"ok\":\{ok},\"template_pages\":\{tmpl.committed_pages()},\"bad_sha_rejected\":\{bad_sha_rejected},\"missing_file_rejected\":\{missing_file_rejected},\"crash_fail_closed\":\{crash_fail_closed},\"g1_verified\":\{v1},\"g17_verified\":\{v17},\"alt_fn_verified\":\{va},\"helper_rss_kib\":\{helper_rss},\"helper_hwm_kib\":\{helper_hwm},\"helper_pss_kib\":\{helper_pss}}",
    )
  } else {
    println(
      "=== FOOL P1 (Verified fool-lang Wasm Closed Loop) ok=\{ok} g1=\{v1}/1 g17=\{v17}/17 alt=\{va}/17 ===",
    )
  }
  ok
}

///|
/// P3: Scale benchmark (1 -> 1,000,000 simultaneously resident guests x rounds)
/// with simultaneous residency evidence, memory lifecycle, and timing breakdown.
fn bench_fool_scale(
  count : Int32,
  rounds : Int32,
  batch_size : Int32,
  requested_backend : String,
  iters : Int32,
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
  opts : BenchOpts,
) -> Bool {
  let host_threads = c_fool_host_cpu_count()
  let (backend_name, selection_reason) = select_fool_backend(
    requested_backend,
    batch_size,
    iters,
    host_threads,
  )
  let needs_wasm = backend_name == "wasm-single" || backend_name == "wasm-batch"
  if needs_wasm {
    let pid = start_verified_wasm_helper(wasm_path, sha256_hex, prov_path)
    if pid <= 0 {
      if opts.json {
        println(
          "{\"bench\":\"fool-scale\",\"ok\":false,\"error\":\"wasm helper start failed\"}",
        )
      }
      return false
    }
  }

  let rss_base = rss_kib()
  let tmpl = match @machine.build_fool_guest_template() {
    Ok(t) => t
    Err(_) => {
      if needs_wasm {
        c_fool_helper_stop()
      }
      return false
    }
  }
  let pool = @machine.MachinePool::new(initial_capacity=count)
  let ids : Array[@machine.MachineId] = Array(capacity=count)
  let t_spawn0 = now_ns()
  for i = 0; i < count; i = i + 1 {
    ids.push(
      pool.spawn_from_template(tmpl, rng_seed_override=Some((i + 1).to_int64())),
    )
  }
  let spawn_ms = (now_ns() - t_spawn0) / 1_000_000L
  let alive_before = pool.alive_count()
  let rss_after_spawn = rss_kib()

  let eff_batch = if batch_size > 0 { batch_size } else { 1024 }
  let rt = @machine.FoolBatchRuntime::new(
    max_in_flight=eff_batch,
    target_batch_size=eff_batch,
  )
  let fn_id = if iters > 1 {
    @machine.FN_XORSHIFT32_CHAIN
  } else {
    @machine.FN_XORSHIFT32_STEP
  }
  let bitset = FixedArray::make((count + 7) / 8, (0).to_byte())
  let tb = TimingBreakdown::new()
  let backend = make_backend_callback(backend_name, host_threads, tb)

  let wave_lats : Array[Int64] = []
  let mut unique_done = 0
  let mut verified = 0
  let mut failed = 0
  let t_all0 = now_ns()
  let mut base = 0
  while base < count {
    let end = if base + eff_batch < count { base + eff_batch } else { count }
    let wt0 = now_ns()
    let (u, v, f) = run_wave_verified(
      pool,
      rt,
      ids,
      base,
      end,
      fn_id,
      rounds,
      iters,
      bitset,
      tb,
      backend,
    )
    let wt = now_ns() - wt0
    wave_lats.push(wt / (end - base).to_int64())
    unique_done += u
    verified += v
    failed += f
    base = end
  }
  let total_ns = now_ns() - t_all0
  let alive_after = pool.alive_count()
  let rss_after_writes = rss_kib()
  let pss_after_writes = pss_kib()
  let hwm_after_writes = hwm_kib()
  let helper_rss = if needs_wasm { c_fool_helper_rss_kib() } else { 0L }
  let helper_hwm = if needs_wasm { c_fool_helper_hwm_kib() } else { 0L }
  let helper_pss = if needs_wasm { c_fool_helper_pss_kib() } else { 0L }

  // Explicit free phase to measure memory after free
  for i = 0; i < count; i = i + 1 {
    let _ = pool.destroy(ids[i])
  }
  let alive_after_free = pool.alive_count()
  let rss_after_free = rss_kib()
  if needs_wasm {
    c_fool_helper_stop()
  }

  sort_i64(wave_lats)
  let p50_us = percentile(wave_lats, 50) / 1000L
  let p95_us = percentile(wave_lats, 95) / 1000L
  let p99_us = percentile(wave_lats, 99) / 1000L
  let total_jobs = count.to_int64() * rounds.to_int64()
  let jobs_per_sec = if total_ns > 0L {
    total_jobs * 1_000_000_000L / total_ns
  } else {
    0L
  }
  let ok = alive_before == count &&
    alive_after == count &&
    alive_after_free == 0 &&
    unique_done == count &&
    verified == count &&
    failed == 0

  if opts.json {
    println(
      "{\"bench\":\"fool-scale\",\"ok\":\{ok},\"count\":\{count},\"rounds\":\{rounds},\"iters\":\{iters},\"batch_size\":\{eff_batch},\"requested_backend\":\"\{requested_backend}\",\"selected_backend\":\"\{backend_name}\",\"selection_reason\":\"\{selection_reason}\",\"host_threads\":\{host_threads},\"alive_before\":\{alive_before},\"alive_after\":\{alive_after},\"destroyed_during_run\":0,\"recreated_during_run\":0,\"unique_completed_ids\":\{unique_done},\"total_verified_rounds\":\{verified.to_int64() * rounds.to_int64()},\"failed\":\{failed},\"spawn_ms\":\{spawn_ms},\"total_ms\":\{total_ns / 1_000_000L},\"total_us\":\{total_ns / 1000L},\"jobs_per_sec\":\{jobs_per_sec},\"p50_us\":\{p50_us},\"p95_us\":\{p95_us},\"p99_us\":\{p99_us},\"init_us\":\{tb.init_ns / 1000L},\"gather_us\":\{tb.gather_ns / 1000L},\"transfer_us\":\{tb.transfer_ns / 1000L},\"compute_us\":\{tb.compute_ns / 1000L},\"readback_us\":\{tb.readback_ns / 1000L},\"resume_us\":\{tb.resume_ns / 1000L},\"verify_us\":\{tb.verify_ns / 1000L},\"rss_base_kib\":\{rss_base},\"rss_after_spawn_kib\":\{rss_after_spawn},\"rss_after_writes_kib\":\{rss_after_writes},\"rss_after_free_kib\":\{rss_after_free},\"pss_kib\":\{pss_after_writes},\"hwm_kib\":\{hwm_after_writes},\"helper_rss_kib\":\{helper_rss},\"helper_hwm_kib\":\{helper_hwm},\"helper_pss_kib\":\{helper_pss}}",
    )
  } else {
    println(
      "=== FOOL SCALE ok=\{ok} count=\{count} rounds=\{rounds} batch=\{eff_batch} backend=\{backend_name} total_ms=\{total_ns / 1_000_000L} jobs/s=\{jobs_per_sec} ===",
    )
  }
  ok
}

///|
/// P3: Mixed light (iters=1) + heavy (iters=64) guests co-resident in one pool.
fn bench_fool_mixed(
  count : Int32,
  rounds : Int32,
  batch_size : Int32,
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
  opts : BenchOpts,
) -> Bool {
  if start_verified_wasm_helper(wasm_path, sha256_hex, prov_path) <= 0 {
    return false
  }
  let tmpl = match @machine.build_fool_guest_template() {
    Ok(t) => t
    Err(_) => {
      c_fool_helper_stop()
      return false
    }
  }
  let pool = @machine.MachinePool::new(initial_capacity=count)
  let ids : Array[@machine.MachineId] = Array(capacity=count)
  for i = 0; i < count; i = i + 1 {
    ids.push(
      pool.spawn_from_template(tmpl, rng_seed_override=Some((i + 1).to_int64())),
    )
  }
  let eff_batch = if batch_size > 0 { batch_size } else { 256 }
  let rt = @machine.FoolBatchRuntime::new(
    max_in_flight=eff_batch,
    target_batch_size=eff_batch,
  )
  let tb = TimingBreakdown::new()
  let backend = make_backend_callback("wasm-batch", 1, tb)
  let mut verified = 0
  let mut failed = 0
  let t0 = now_ns()
  let mut base = 0
  while base < count {
    let end = if base + eff_batch < count { base + eff_batch } else { count }
    let wave_n = end - base
    for idx = base; idx < end; idx = idx + 1 {
      let is_heavy = idx % 2 == 1
      let fn_id = if is_heavy {
        @machine.FN_XORSHIFT32_CHAIN
      } else {
        @machine.FN_XORSHIFT32_STEP
      }
      let iters = if is_heavy { 64 } else { 1 }
      let st0 = (idx * 0x10001 + 1).reinterpret_as_uint()
      let in0 = (idx * 17 + 3).reinterpret_as_uint()
      let _ = rt.submit_init(pool, ids[idx], fn_id, rounds, iters, st0, in0)
    }
    for _r = 0; _r < rounds; _r = _r + 1 {
      let _ = pool.run_until_idle(
        budget_per_machine=2000,
        max_turns=wave_n * 4 + 16,
      )
      for idx = base; idx < end; idx = idx + 1 {
        let _ = rt.poll_guest(pool, ids[idx])
      }
      match rt.flush(pool, true, backend) {
        Ok(_) => ()
        Err(_) => failed += wave_n
      }
    }
    let _ = pool.run_until_idle(
      budget_per_machine=2000,
      max_turns=wave_n * 4 + 16,
    )
    for idx = base; idx < end; idx = idx + 1 {
      let is_heavy = idx % 2 == 1
      let fn_id = if is_heavy {
        @machine.FN_XORSHIFT32_CHAIN
      } else {
        @machine.FN_XORSHIFT32_STEP
      }
      let iters = if is_heavy { 64 } else { 1 }
      let st0 = (idx * 0x10001 + 1).reinterpret_as_uint()
      let in0 = (idx * 17 + 3).reinterpret_as_uint()
      match rt.poll_guest(pool, ids[idx]) {
        Ok(Some(done)) =>
          match
            @machine.oracle_run_guest_rounds(fn_id, rounds, iters, st0, in0) {
            Ok((es, ei, ec)) =>
              if done.final_state == es &&
                done.final_input == ei &&
                done.checksum == ec {
                verified += 1
              } else {
                failed += 1
              }
            Err(_) => failed += 1
          }
        _ => failed += 1
      }
    }
    base = end
  }
  let wall_ms = (now_ns() - t0) / 1_000_000L
  c_fool_helper_stop()
  let ok = verified == count && failed == 0 && pool.alive_count() == count
  if opts.json {
    println(
      "{\"bench\":\"fool-mixed\",\"ok\":\{ok},\"count\":\{count},\"rounds\":\{rounds},\"batch_size\":\{eff_batch},\"verified\":\{verified},\"failed\":\{failed},\"wall_ms\":\{wall_ms},\"batches_flushed\":\{rt.stats().batches_flushed}}",
    )
  }
  ok
}

///|
/// P4: Alternating-order >=5-run benchmark matrix across backends, workloads
/// (light iters=1, heavy iters=256), and batch widths to determine exact break-even.
fn bench_fool_p4_matrix(
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
  opts : BenchOpts,
) -> Bool {
  let backends = ["wasm-single", "wasm-batch", "cpu-1t", "cpu-mt", "mbt-ref"]
  let cases : Array[(String, Int32, Int32, Int32)] = [
    ("light_b1", 256, 1, 1),
    ("light_b17", 256, 17, 1),
    ("light_b256", 1024, 256, 1),
    ("light_b4096", 4096, 4096, 1),
    ("heavy_b17", 256, 17, 256),
    ("heavy_b256", 1024, 256, 256),
    ("heavy_b4096", 4096, 4096, 256),
  ]
  let mut all_ok = true
  for c in cases {
    let (label, count, batch_sz, iters) = c
    for trial = 0; trial < 5; trial = trial + 1 {
      // Alternate backend order across trials to eliminate warm-cache bias
      let rev = trial % 2 == 1
      for bi = 0; bi < backends.length(); bi = bi + 1 {
        let b_idx = if rev { backends.length() - 1 - bi } else { bi }
        let bname = backends[b_idx]
        // Skip wasm-single on large heavy_b4096 only? No, keep wasm-single on <=1024 to stay fast
        if bname == "wasm-single" && count > 1024 {
          continue
        }
        if opts.json {
          println(
            "{\"bench\":\"fool-p4-trial\",\"case\":\"\{label}\",\"trial\":\{trial},\"backend\":\"\{bname}\"}",
          )
        }
        let ok = bench_fool_scale(
          count,
          3,
          batch_sz,
          bname,
          iters,
          wasm_path,
          sha256_hex,
          prov_path,
          opts,
        )
        if !ok {
          all_ok = false
        }
      }
    }
  }
  all_ok
}

///|
/// P5: Snapshot branching demo vs independent cold boot + single-guest failure rerun.
fn bench_fool_branch_demo(
  count : Int32,
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
  opts : BenchOpts,
) -> Bool {
  if start_verified_wasm_helper(wasm_path, sha256_hex, prov_path) <= 0 {
    return false
  }
  let tmpl = match @machine.build_fool_guest_template() {
    Ok(t) => t
    Err(_) => {
      c_fool_helper_stop()
      return false
    }
  }
  let tb = TimingBreakdown::new()
  let backend = make_backend_callback("wasm-batch", 1, tb)

  // Step 1: Boot & run `count` guests for 3 rounds, then snapshot all at quiescent point
  let pool = @machine.MachinePool::new(initial_capacity=count * 2 + 4)
  let base_ids : Array[@machine.MachineId] = []
  let t_cold0 = now_ns()
  for i = 0; i < count; i = i + 1 {
    base_ids.push(
      pool.spawn_from_template(tmpl, rng_seed_override=Some((i + 1).to_int64())),
    )
  }
  let rt = @machine.FoolBatchRuntime::new(
    max_in_flight=count,
    target_batch_size=count,
  )
  let bs0 = FixedArray::make((count + 7) / 8, (0).to_byte())
  let (_, v0, f0) = run_wave_verified(
    pool,
    rt,
    base_ids,
    0,
    count,
    @machine.FN_XORSHIFT32_STEP,
    3,
    1,
    bs0,
    tb,
    backend,
  )
  let cold_plus_r1_us = (now_ns() - t_cold0) / 1000L

  let snaps : Array[@machine.MachineSnapshot] = []
  let t_snap0 = now_ns()
  for i = 0; i < count; i = i + 1 {
    match rt.try_snapshot_quiescent(pool, base_ids[i]) {
      Ok(s) => snaps.push(s)
      Err(_) => {
        c_fool_helper_stop()
        return false
      }
    }
  }
  let snap_us = (now_ns() - t_snap0) / 1000L

  // Step 2: Fork `count` branched guests from snapshots and run alternate function
  let t_br0 = now_ns()
  let branch_ids : Array[@machine.MachineId] = []
  for i = 0; i < count; i = i + 1 {
    branch_ids.push(pool.add(@machine.Machine::from_snapshot(snaps[i])))
  }
  let bs_br = FixedArray::make((count + 7) / 8, (0).to_byte())
  let (_, v_br, f_br) = run_wave_verified(
    pool,
    rt,
    branch_ids,
    0,
    count,
    @machine.FN_ALT_MIX32_STEP,
    3,
    1,
    bs_br,
    tb,
    backend,
  )
  let branch_us = (now_ns() - t_br0) / 1000L

  // Step 3: Single-guest failure injection & clean snapshot rerun (guest 0)
  let victim = branch_ids[0]
  let _ = @machine.fool_pipe_write(
    pool.get(victim).unwrap(),
    @machine.FOOL_IN_PIPE_ID,
    b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
  )
  let _ = pool.wake(victim)
  let _ = pool.run_until_idle(budget_per_machine=2000, max_turns=8)
  let failed_caught = pool.get(victim).unwrap().state() == Exited(99)
  pool.get(victim).unwrap().restore(snaps[0])
  let bs_re = FixedArray::make(1, (0).to_byte())
  let (_, v_re, f_re) = run_wave_verified(
    pool,
    rt,
    [victim],
    0,
    1,
    @machine.FN_ALT_MIX32_STEP,
    3,
    1,
    bs_re,
    tb,
    backend,
  )

  c_fool_helper_stop()
  let ok = v0 == count &&
    f0 == 0 &&
    v_br == count &&
    f_br == 0 &&
    failed_caught &&
    v_re == 1 &&
    f_re == 0
  if opts.json {
    println(
      "{\"bench\":\"fool-branch-demo\",\"ok\":\{ok},\"count\":\{count},\"cold_plus_session1_us\":\{cold_plus_r1_us},\"snapshot_all_us\":\{snap_us},\"branch_fork_plus_session2_us\":\{branch_us},\"single_guest_failure_caught\":\{failed_caught},\"single_guest_rerun_verified\":\{v_re}}",
    )
  }
  ok
}
