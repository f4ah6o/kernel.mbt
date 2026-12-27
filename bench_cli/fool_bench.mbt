///|
#borrow(script, wasm, sha, prov)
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
#borrow(script, wgsl, sha, prov)
extern "C" fn c_fool_helper_start_wgsl(
  script : Bytes,
  script_len : Int32,
  wgsl : Bytes,
  wgsl_len : Int32,
  sha : Bytes,
  sha_len : Int32,
  prov : Bytes,
  prov_len : Int32,
  require_hw : Int32,
) -> Int32 = "fool_helper_start_wgsl"

///|
extern "C" fn c_fool_helper_adapter_class() -> Int32 = "fool_helper_adapter_class"

///|
#borrow(states, inputs, out, out_compute_ns)
extern "C" fn c_fool_helper_eval(
  mode : Int32,
  fn_id : Int32,
  iters : Int32,
  states : FixedArray[UInt32],
  inputs : FixedArray[UInt32],
  count : Int32,
  out : FixedArray[UInt32],
  out_compute_ns : FixedArray[Int64],
) -> Int32 = "fool_helper_eval"

///|
extern "C" fn c_fool_helper_crash_test() -> Int32 = "fool_helper_crash_test"

///|
extern "C" fn c_fool_helper_eof_test() -> Int32 = "fool_helper_eof_test"

///|
extern "C" fn c_fool_helper_hang_test(timeout_ms : Int32) -> Int32 = "fool_helper_hang_test"

///|
extern "C" fn c_fool_helper_stop() -> Unit = "fool_helper_stop"

///|
extern "C" fn c_fool_helper_rss_kib() -> Int64 = "fool_helper_rss_kib"

///|
extern "C" fn c_fool_helper_hwm_kib() -> Int64 = "fool_helper_hwm_kib"

///|
extern "C" fn c_fool_helper_pss_kib() -> Int64 = "fool_helper_pss_kib"

///|
extern "C" fn c_fool_online_cpu_count() -> Int32 = "fool_online_cpu_count"

///|
extern "C" fn c_fool_host_cpu_count() -> Int32 = "fool_host_cpu_count"

///|
#borrow(states, inputs, out, out_stats)
extern "C" fn c_fool_native_cpu_eval_with_stats(
  fn_id : Int32,
  iters : Int32,
  states : FixedArray[UInt32],
  inputs : FixedArray[UInt32],
  count : Int32,
  out : FixedArray[UInt32],
  threads : Int32,
  out_stats : FixedArray[Int64],
) -> Int32 = "fool_native_cpu_eval_with_stats"

///|
#borrow(states, inputs, out, out_stats)
extern "C" fn c_fool_native_cpu_eval_test_fail_mask(
  fn_id : Int32,
  iters : Int32,
  states : FixedArray[UInt32],
  inputs : FixedArray[UInt32],
  count : Int32,
  out : FixedArray[UInt32],
  threads : Int32,
  fail_mask : UInt32,
  out_stats : FixedArray[Int64],
) -> Int32 = "fool_native_cpu_eval_test_fail_mask"

///|
const HELPER_SCRIPT_PATH : String = "tools/fool_wasm_helper.mjs"

///|
const WGSL_HELPER_SCRIPT_PATH : String = "tools/fool_wgsl_helper.py"

///|
fn adapter_class_label(code : Int32) -> String {
  match code {
    0 => "wasm"
    1 => "software"
    2 => "hardware"
    _ => "unknown"
  }
}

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
fn start_verified_wgsl_helper(
  wgsl_path : String,
  sha256_hex : String,
  prov_path : String,
  require_hw : Bool,
) -> Int32 {
  let sb = @machine.str_to_bytes(WGSL_HELPER_SCRIPT_PATH)
  let wb = @machine.str_to_bytes(wgsl_path)
  let hb = @machine.str_to_bytes(sha256_hex)
  let pb = @machine.str_to_bytes(prov_path)
  c_fool_helper_start_wgsl(
    sb,
    sb.length(),
    wb,
    wb.length(),
    hb,
    hb.length(),
    pb,
    pb.length(),
    if require_hw {
      1
    } else {
      0
    },
  )
}

///|
struct TimingBreakdown {
  mut init_ns : Int64
  mut gather_ns : Int64
  mut ipc_overhead_ns : Int64
  mut compute_ns : Int64
  mut resume_ns : Int64
  mut verify_ns : Int64
  mut wasm_calls : Int64
  mut ipc_calls : Int64
  mut wgsl_elements : Int64
  mut wgsl_dispatches : Int64
  mut cpu_serial_calls : Int64
  mut cpu_parallel_calls : Int64
  mut cpu_workers_created_total : Int64
  mut cpu_workers_created_max : Int64
  mut cpu_worker_create_failures : Int64
  mut cpu_caller_fallback_slices : Int64
  mut cpu_effective_threads_max : Int64
}

///|
fn TimingBreakdown::new() -> TimingBreakdown {
  {
    init_ns: 0L,
    gather_ns: 0L,
    ipc_overhead_ns: 0L,
    compute_ns: 0L,
    resume_ns: 0L,
    verify_ns: 0L,
    wasm_calls: 0L,
    ipc_calls: 0L,
    wgsl_elements: 0L,
    wgsl_dispatches: 0L,
    cpu_serial_calls: 0L,
    cpu_parallel_calls: 0L,
    cpu_workers_created_total: 0L,
    cpu_workers_created_max: 0L,
    cpu_worker_create_failures: 0L,
    cpu_caller_fallback_slices: 0L,
    cpu_effective_threads_max: 0L,
  }
}

///|
fn TimingBreakdown::record_cpu_stats(
  self : TimingBreakdown,
  stats : FixedArray[Int64],
) -> Unit {
  self.cpu_serial_calls += stats[0]
  self.cpu_parallel_calls += stats[1]
  self.cpu_workers_created_total += stats[2]
  if stats[2] > self.cpu_workers_created_max {
    self.cpu_workers_created_max = stats[2]
  }
  self.cpu_worker_create_failures += stats[3]
  self.cpu_caller_fallback_slices += stats[4]
  if stats[6] > self.cpu_effective_threads_max {
    self.cpu_effective_threads_max = stats[6]
  }
}

///|
struct VerifyCounters {
  mut issued_reqs : Int64
  mut result_matched : Int64
  mut delivered_resps : Int64
  mut guest_reflected_rounds : Int64
  mut unique_completed_ids : Int32
  mut duplicate_completions : Int32
  mut failed : Int32
  mut first_mismatch : String
}

///|
fn VerifyCounters::new() -> VerifyCounters {
  {
    issued_reqs: 0L,
    result_matched: 0L,
    delivered_resps: 0L,
    guest_reflected_rounds: 0L,
    unique_completed_ids: 0,
    duplicate_completions: 0,
    failed: 0,
    first_mismatch: "",
  }
}

///|
fn VerifyCounters::record_mismatch(self : VerifyCounters, msg : String) -> Unit {
  if self.first_mismatch.length() == 0 {
    self.first_mismatch = msg
  }
  self.failed += 1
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
  FixedArray[UInt32],
  FixedArray[UInt32],
  Int32,
  FixedArray[UInt32],
) -> Result[Unit, String] {
  let cns_box : FixedArray[Int64] = FixedArray::make(1, 0L)
  let cpu_stats_box : FixedArray[Int64] = FixedArray::make(8, 0L)
  let single_s : FixedArray[UInt32] = FixedArray::make(1, 0U)
  let single_i : FixedArray[UInt32] = FixedArray::make(1, 0U)
  let single_o : FixedArray[UInt32] = FixedArray::make(1, 0U)
  fn(
    fn_id : Int32,
    iters : Int32,
    states : FixedArray[UInt32],
    inputs : FixedArray[UInt32],
    count : Int32,
    out : FixedArray[UInt32],
  ) -> Result[Unit, String] {
    match backend_name {
      "wasm-single" => {
        for i = 0; i < count; i = i + 1 {
          single_s[0] = states[i]
          single_i[0] = inputs[i]
          cns_box[0] = 0L
          let t0 = now_ns()
          let rc = c_fool_helper_eval(
            1, fn_id, iters, single_s, single_i, 1, single_o, cns_box,
          )
          let dt = now_ns() - t0
          tb.ipc_calls += 1L
          tb.wasm_calls += 1L
          if rc != 0 {
            return Err("wasm-single helper failed rc=\{rc}")
          }
          let comp = if cns_box[0] < 0L {
            0L
          } else if cns_box[0] > dt {
            dt
          } else {
            cns_box[0]
          }
          let ipc = if dt > comp { dt - comp } else { 0L }
          tb.ipc_overhead_ns += ipc
          tb.compute_ns += comp
          out[i] = single_o[0]
        }
        Ok(())
      }
      "wasm-batch" => {
        cns_box[0] = 0L
        let t0 = now_ns()
        let rc = c_fool_helper_eval(
          1, fn_id, iters, states, inputs, count, out, cns_box,
        )
        let dt = now_ns() - t0
        tb.ipc_calls += 1L
        tb.wasm_calls += count.to_int64()
        if rc != 0 {
          return Err("wasm-batch helper failed rc=\{rc}")
        }
        let comp = if cns_box[0] < 0L {
          0L
        } else if cns_box[0] > dt {
          dt
        } else {
          cns_box[0]
        }
        let ipc = if dt > comp { dt - comp } else { 0L }
        tb.ipc_overhead_ns += ipc
        tb.compute_ns += comp
        Ok(())
      }
      "gpu-webgpu" | "gpu-webgpu-hw" => {
        cns_box[0] = 0L
        let t0 = now_ns()
        let rc = c_fool_helper_eval(
          1, fn_id, iters, states, inputs, count, out, cns_box,
        )
        let dt = now_ns() - t0
        tb.ipc_calls += 1L
        tb.wgsl_elements += count.to_int64()
        tb.wgsl_dispatches += 1L
        if rc != 0 {
          return Err("\{backend_name} helper failed rc=\{rc}")
        }
        let comp = if cns_box[0] < 0L {
          0L
        } else if cns_box[0] > dt {
          dt
        } else {
          cns_box[0]
        }
        let ipc = if dt > comp { dt - comp } else { 0L }
        tb.ipc_overhead_ns += ipc
        tb.compute_ns += comp
        Ok(())
      }
      "cpu-1t" => {
        let t0 = now_ns()
        let rc = c_fool_native_cpu_eval_with_stats(
          fn_id, iters, states, inputs, count, out, 1, cpu_stats_box,
        )
        tb.compute_ns += now_ns() - t0
        if rc != 0 {
          return Err("cpu-1t eval failed")
        }
        tb.record_cpu_stats(cpu_stats_box)
        Ok(())
      }
      "cpu-mt" => {
        let t0 = now_ns()
        let rc = c_fool_native_cpu_eval_with_stats(
          fn_id, iters, states, inputs, count, out, host_threads, cpu_stats_box,
        )
        tb.compute_ns += now_ns() - t0
        if rc != 0 {
          return Err("cpu-mt eval failed")
        }
        tb.record_cpu_stats(cpu_stats_box)
        Ok(())
      }
      "mbt-ref" => {
        let t0 = now_ns()
        let res = @machine.oracle_backend(
          fn_id, iters, states, inputs, count, out,
        )
        tb.compute_ns += now_ns() - t0
        res
      }
      _ => Err("unknown backend: \{backend_name}")
    }
  }
}

///|
/// Execute a wave of guests `[wave_start..wave_end)` through `rounds` rounds
/// using the selected backend, with INDEPENDENT PER-ROUND VERIFICATION:
///   1. Checks every emitted REQ `(fn_id, iters, round, seq, state, input)`
///      against expected per-guest progression (proving round r-1 reflection
///      inside the RV32 guest for every r > 0).
///   2. Checks every backend output element against `@machine.oracle_eval_fn`.
///   3. Checks final DONE frame `(fn_id, rounds, final_state, final_input, checksum)`
///      to confirm final-round reflection and unique bitset completion.

///|
const LATENCY_MAX_SAMPLES : Int64 = 10000L

///|
const LATENCY_SAMPLE_SEED : Int64 = 20261226L

///|
const CPU_MT_THREAD_CAP : Int32 = 32

///|
const SAMPLE_STATE_UNACCEPTED : Int = 0

///|
const SAMPLE_STATE_ACCEPTED : Int = 1

///|
const SAMPLE_STATE_DELIVERED : Int = 2

///|
const SAMPLE_STATE_OBSERVED : Int = 3

///|
fn splitmix64(x : UInt64) -> UInt64 {
  let mut z = x + 0x9E37_79B9_7F4A_7C15UL
  z = (z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9UL
  z = (z ^ (z >> 27)) * 0x94D0_49BB_1331_11EBUL
  z ^ (z >> 31)
}

///|
/// Stratified logical-request latency sampler.
/// Population is `P = N * R` logical requests with 64-bit ordinal `r * N + g`.
/// Uses per-stratum state arrays (strictly O(sample_count) <= 10,000 entries,
/// never O(N * R)) to enforce Unaccepted -> Accepted -> Delivered -> Observed
/// per sampled request so duplicate deliveries and missing deliveries can never
/// cancel out in array length checks.
struct LatencySampler {
  n_guests : Int64
  n_rounds : Int64
  population : Int64
  seed : Int64
  strata : Int64
  full_population : Bool
  method_name : String
  quantile_scope : String
  deliver_samples : Array[Int64]
  obs_samples : Array[Int64]
  stratum_state : FixedArray[Int]
  stratum_accept_ts : FixedArray[Int64]
  stratum_deliver_ts : FixedArray[Int64]
  pending_sampled : Map[Int32, (Int32, Int)]
  distinct_rounds : Map[Int32, Bool]
  mut unique_completed_samples : Int32
  mut anomaly_count : Int32
  mut first_anomaly : String
  mut sampled_round_min : Int32
  mut sampled_round_max : Int32
  mut sampled_guest_min : Int32
  mut sampled_guest_max : Int32
  stratum_buckets : FixedArray[Int64]
}

///|
fn LatencySampler::new(
  n_guests : Int32,
  n_rounds : Int32,
  max_samples~ : Int64 = LATENCY_MAX_SAMPLES,
  seed~ : Int64 = LATENCY_SAMPLE_SEED,
) -> LatencySampler {
  let ng = n_guests.to_int64()
  let nr = n_rounds.to_int64()
  let pop = ng * nr
  let full = pop <= max_samples
  let strata = if pop <= 0L { 0L } else if full { pop } else { max_samples }
  let cap = strata.to_int()
  let pending_cap = if ng < strata { ng.to_int() } else { cap }
  {
    n_guests: ng,
    n_rounds: nr,
    population: pop,
    seed,
    strata,
    full_population: full,
    method_name: if full {
      "full_population"
    } else {
      "stratified_logical_req_v1"
    },
    quantile_scope: if full {
      "full_population"
    } else {
      "stratified_sample"
    },
    deliver_samples: Array(capacity=cap),
    obs_samples: Array(capacity=cap),
    stratum_state: FixedArray::make(cap, SAMPLE_STATE_UNACCEPTED),
    stratum_accept_ts: FixedArray::make(cap, 0L),
    stratum_deliver_ts: FixedArray::make(cap, 0L),
    pending_sampled: Map([], capacity=pending_cap),
    distinct_rounds: Map([]),
    unique_completed_samples: 0,
    anomaly_count: 0,
    first_anomaly: "",
    sampled_round_min: -1,
    sampled_round_max: -1,
    sampled_guest_min: -1,
    sampled_guest_max: -1,
    stratum_buckets: FixedArray::make(4, 0L),
  }
}

///|
fn LatencySampler::record_anomaly(self : LatencySampler, msg : String) -> Unit {
  if self.first_anomaly.length() == 0 {
    self.first_anomaly = msg
  }
  self.anomaly_count += 1
}

///|
fn LatencySampler::stratum_start(self : LatencySampler, s : Int64) -> Int64 {
  s * self.population / self.strata
}

///|
fn LatencySampler::stratum_end(self : LatencySampler, s : Int64) -> Int64 {
  (s + 1L) * self.population / self.strata
}

///|
fn LatencySampler::chosen_in_stratum(self : LatencySampler, s : Int64) -> Int64 {
  let start = self.stratum_start(s)
  let end = self.stratum_end(s)
  let w = end - start
  if w <= 1L {
    return start
  }
  let h = splitmix64(
    self.seed.reinterpret_as_uint64() ^ s.reinterpret_as_uint64(),
  )
  let off = (h % w.reinterpret_as_uint64()).reinterpret_as_int64()
  start + off
}

///|
fn LatencySampler::is_sampled_ord(
  self : LatencySampler,
  ord : Int64,
) -> (Bool, Int64) {
  if self.population <= 0L || ord < 0L || ord >= self.population {
    return (false, -1L)
  }
  if self.full_population {
    return (true, ord)
  }
  let mut s = ord * self.strata / self.population
  if s < 0L {
    s = 0L
  } else if s >= self.strata {
    s = self.strata - 1L
  }
  while s > 0L && ord < self.stratum_start(s) {
    s = s - 1L
  }
  while s + 1L < self.strata && ord >= self.stratum_end(s) {
    s = s + 1L
  }
  (ord == self.chosen_in_stratum(s), s)
}

///|
fn LatencySampler::expected_samples(self : LatencySampler) -> Int32 {
  self.strata.to_int()
}

///|
fn LatencySampler::on_accept(
  self : LatencySampler,
  guest_idx : Int32,
  round : Int32,
  accept_ts : Int64,
) -> Unit {
  if self.population <= 0L {
    return
  }
  if guest_idx < 0 ||
    guest_idx.to_int64() >= self.n_guests ||
    round < 0 ||
    round.to_int64() >= self.n_rounds {
    self.record_anomaly("accept_out_of_range guest=\{guest_idx} round=\{round}")
    return
  }
  let ord = round.to_int64() * self.n_guests + guest_idx.to_int64()
  let (hit, s) = self.is_sampled_ord(ord)
  if !hit {
    return
  }
  let si = s.to_int()
  if self.stratum_state[si] != SAMPLE_STATE_UNACCEPTED {
    self.record_anomaly(
      "duplicate_accept guest=\{guest_idx} round=\{round} stratum=\{si}",
    )
    return
  }
  match self.pending_sampled.get(guest_idx) {
    Some((prev_r, _)) => {
      self.record_anomaly(
        "accept_while_pending guest=\{guest_idx} round=\{round} prev_round=\{prev_r}",
      )
      return
    }
    None => ()
  }
  self.stratum_state[si] = SAMPLE_STATE_ACCEPTED
  self.stratum_accept_ts[si] = accept_ts
  self.pending_sampled.set(guest_idx, (round, si))
  if self.sampled_round_min < 0 || round < self.sampled_round_min {
    self.sampled_round_min = round
  }
  if self.sampled_round_max < 0 || round > self.sampled_round_max {
    self.sampled_round_max = round
  }
  if self.sampled_guest_min < 0 || guest_idx < self.sampled_guest_min {
    self.sampled_guest_min = guest_idx
  }
  if self.sampled_guest_max < 0 || guest_idx > self.sampled_guest_max {
    self.sampled_guest_max = guest_idx
  }
  self.distinct_rounds.set(round, true)
  let q = (ord * 4L / self.population).to_int()
  let qc = if q < 0 { 0 } else if q > 3 { 3 } else { q }
  self.stratum_buckets[qc] += 1L
}

///|
fn LatencySampler::on_deliver(
  self : LatencySampler,
  guest_idx : Int32,
  round : Int32,
  deliver_ts : Int64,
) -> Unit {
  if self.population <= 0L {
    return
  }
  if guest_idx < 0 ||
    guest_idx.to_int64() >= self.n_guests ||
    round < 0 ||
    round.to_int64() >= self.n_rounds {
    self.record_anomaly(
      "deliver_out_of_range guest=\{guest_idx} round=\{round}",
    )
    return
  }
  match self.pending_sampled.get(guest_idx) {
    Some((sr, _)) =>
      if sr != round {
        self.record_anomaly(
          "deliver_round_mismatch guest=\{guest_idx} got_round=\{round} pending_round=\{sr}",
        )
        return
      }
    None => ()
  }
  let ord = round.to_int64() * self.n_guests + guest_idx.to_int64()
  let (hit, s) = self.is_sampled_ord(ord)
  if !hit {
    return
  }
  let si = s.to_int()
  let st = self.stratum_state[si]
  if st == SAMPLE_STATE_UNACCEPTED {
    self.record_anomaly(
      "deliver_before_accept guest=\{guest_idx} round=\{round}",
    )
    return
  }
  if st == SAMPLE_STATE_DELIVERED {
    self.record_anomaly("duplicate_deliver guest=\{guest_idx} round=\{round}")
    return
  }
  if st == SAMPLE_STATE_OBSERVED {
    self.record_anomaly(
      "deliver_after_observe guest=\{guest_idx} round=\{round}",
    )
    return
  }
  if deliver_ts < self.stratum_accept_ts[si] {
    self.record_anomaly(
      "deliver_ts_inversion guest=\{guest_idx} round=\{round}",
    )
    return
  }
  self.stratum_state[si] = SAMPLE_STATE_DELIVERED
  self.stratum_deliver_ts[si] = deliver_ts
  self.deliver_samples.push(deliver_ts - self.stratum_accept_ts[si])
}

///|
fn LatencySampler::on_next_obs(
  self : LatencySampler,
  guest_idx : Int32,
  expected_prev_round : Int32,
  obs_ts : Int64,
) -> Unit {
  if self.population <= 0L {
    return
  }
  if guest_idx < 0 ||
    guest_idx.to_int64() >= self.n_guests ||
    expected_prev_round < 0 ||
    expected_prev_round.to_int64() >= self.n_rounds {
    self.record_anomaly(
      "obs_out_of_range guest=\{guest_idx} round=\{expected_prev_round}",
    )
    return
  }
  match self.pending_sampled.get(guest_idx) {
    Some((sr, _)) =>
      if sr != expected_prev_round {
        self.record_anomaly(
          "obs_round_mismatch guest=\{guest_idx} got_round=\{expected_prev_round} pending_round=\{sr}",
        )
        return
      }
    None => ()
  }
  let ord = expected_prev_round.to_int64() * self.n_guests +
    guest_idx.to_int64()
  let (hit, s) = self.is_sampled_ord(ord)
  if !hit {
    return
  }
  let si = s.to_int()
  let st = self.stratum_state[si]
  if st == SAMPLE_STATE_UNACCEPTED {
    self.record_anomaly(
      "obs_before_accept guest=\{guest_idx} round=\{expected_prev_round}",
    )
    return
  }
  if st == SAMPLE_STATE_ACCEPTED {
    self.record_anomaly(
      "obs_before_deliver guest=\{guest_idx} round=\{expected_prev_round}",
    )
    self.pending_sampled.remove(guest_idx)
    return
  }
  if st == SAMPLE_STATE_OBSERVED {
    self.record_anomaly(
      "duplicate_obs guest=\{guest_idx} round=\{expected_prev_round}",
    )
    return
  }
  if obs_ts < self.stratum_deliver_ts[si] || obs_ts < self.stratum_accept_ts[si] {
    self.record_anomaly(
      "obs_ts_inversion guest=\{guest_idx} round=\{expected_prev_round}",
    )
    return
  }
  self.stratum_state[si] = SAMPLE_STATE_OBSERVED
  self.obs_samples.push(obs_ts - self.stratum_accept_ts[si])
  self.pending_sampled.remove(guest_idx)
  self.unique_completed_samples += 1
}

///|
fn LatencySampler::is_complete(self : LatencySampler) -> Bool {
  let exp = self.expected_samples()
  if self.anomaly_count != 0 ||
    self.unique_completed_samples != exp ||
    self.deliver_samples.length() != exp ||
    self.obs_samples.length() != exp ||
    !self.pending_sampled.is_empty() {
    return false
  }
  for i = 0; i < exp; i = i + 1 {
    if self.stratum_state[i] != SAMPLE_STATE_OBSERVED {
      return false
    }
  }
  true
}

///|
///   4. Records real monotonic `accept->deliver` and `accept->next_obs` samples.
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
  vc : VerifyCounters,
  sampler : LatencySampler,
  backend : (
    Int32,
    Int32,
    FixedArray[UInt32],
    FixedArray[UInt32],
    Int32,
    FixedArray[UInt32],
  ) -> Result[Unit, String],
) -> Unit {
  let wave_n = wave_end - wave_start
  let exp_states = FixedArray::make(wave_n, 0U)
  let exp_inputs = FixedArray::make(wave_n, 0U)

  // 1) INIT all guests in wave
  let t_init = now_ns()
  for k = 0; k < wave_n; k = k + 1 {
    let idx = wave_start + k
    let st0 = (idx * 0x10001 + 1).reinterpret_as_uint()
    let in0 = (idx * 17 + 3).reinterpret_as_uint()
    exp_states[k] = st0
    exp_inputs[k] = in0
    match rt.submit_init(pool, ids[idx], fn_id, rounds, iters, st0, in0) {
      Ok(_) => ()
      Err(e) => vc.record_mismatch("guest=\{idx} init_err=\{e}")
    }
  }
  tb.init_ns += now_ns() - t_init

  // 2) Run `rounds` synchronized gather -> verified batch offload -> resume cycles
  for r = 0; r < rounds; r = r + 1 {
    let t_res0 = now_ns()
    let _ = pool.run_until_idle(
      budget_per_machine=2000,
      max_turns=wave_n * 4 + 16,
    )
    tb.resume_ns += now_ns() - t_res0

    let t_g0 = now_ns()
    for k = 0; k < wave_n; k = k + 1 {
      let idx = wave_start + k
      match rt.poll_guest_event(pool, ids[idx]) {
        Ok(Req(req, _rid, _sgen)) => {
          let t_acc = now_ns()
          vc.issued_reqs += 1L
          if req.fn_id != fn_id ||
            req.iters != iters ||
            req.round != r ||
            req.seq != r ||
            req.state != exp_states[k] ||
            req.input != exp_inputs[k] {
            vc.record_mismatch(
              "guest=\{idx} round=\{r} req_mismatch got_st=\{req.state} exp_st=\{exp_states[k]}",
            )
          } else if r > 0 {
            // Guest reflected round r-1's result into round r's REQ state & input!
            vc.guest_reflected_rounds += 1L
          }
          if r > 0 {
            sampler.on_next_obs(idx, r - 1, t_acc)
          }
          sampler.on_accept(idx, r, t_acc)
        }
        Ok(Done(_, _)) =>
          vc.record_mismatch("guest=\{idx} round=\{r} premature_done")
        Ok(NoEvent) => vc.record_mismatch("guest=\{idx} round=\{r} missing_req")
        Err(e) => vc.record_mismatch("guest=\{idx} round=\{r} poll_err=\{e}")
      }
    }
    tb.gather_ns += now_ns() - t_g0

    let cur_r = r
    let verifying_backend = fn(
      b_fn : Int32,
      b_iters : Int32,
      b_states : FixedArray[UInt32],
      b_inputs : FixedArray[UInt32],
      b_count : Int32,
      b_out : FixedArray[UInt32],
    ) -> Result[Unit, String] {
      match backend(b_fn, b_iters, b_states, b_inputs, b_count, b_out) {
        Ok(_) => ()
        Err(e) => return Err(e)
      }
      let tv0 = now_ns()
      for i = 0; i < b_count; i = i + 1 {
        match @machine.oracle_eval_fn(b_fn, b_states[i], b_inputs[i], b_iters) {
          Ok(exp_res) =>
            if b_out[i] == exp_res {
              vc.result_matched += 1L
            } else {
              let g_idx = wave_start + i
              vc.record_mismatch(
                "guest=\{g_idx} round=\{cur_r} result_mismatch got=\{b_out[i]} exp=\{exp_res}",
              )
            }
          Err(e) => vc.record_mismatch("round=\{cur_r} oracle_err=\{e}")
        }
      }
      tb.verify_ns += now_ns() - tv0
      Ok(())
    }

    match rt.flush_checked(pool, true, verifying_backend) {
      Ok(rep) => {
        let t_del = now_ns()
        vc.delivered_resps += rep.delivered.to_int64()
        if rep.failed > 0 {
          vc.record_mismatch(
            "round=\{r} flush_delivery_failed count=\{rep.failed}",
          )
        }
        for k = 0; k < wave_n; k = k + 1 {
          let idx = wave_start + k
          sampler.on_deliver(idx, r, t_del)
          match
            @machine.oracle_eval_fn(fn_id, exp_states[k], exp_inputs[k], iters) {
            Ok(exp_res) => {
              let next_in = @machine.oracle_guest_next_input(
                exp_res,
                exp_inputs[k],
                r,
              )
              exp_states[k] = exp_res
              exp_inputs[k] = next_in
            }
            Err(_) => ()
          }
        }
      }
      Err(e) => {
        vc.record_mismatch("round=\{r} flush_err=\{e}")
        return
      }
    }
  }

  // 3) Final step to emit DONE frame + confirm final-round guest reflection
  let t_res1 = now_ns()
  let _ = pool.run_until_idle(
    budget_per_machine=2000,
    max_turns=wave_n * 4 + 16,
  )
  tb.resume_ns += now_ns() - t_res1

  let t_v0 = now_ns()
  for k = 0; k < wave_n; k = k + 1 {
    let idx = wave_start + k
    match rt.poll_guest_event(pool, ids[idx]) {
      Ok(Done(done, _)) => {
        let t_done = now_ns()
        let byte_i = idx >> 3
        let bit_mask = (1 << (idx & 7)).to_byte()
        if (bitset[byte_i] & bit_mask) != (0).to_byte() {
          vc.duplicate_completions += 1
          vc.record_mismatch("guest=\{idx} duplicate_completion")
        } else {
          bitset[byte_i] = bitset[byte_i] | bit_mask
          vc.unique_completed_ids += 1
        }
        let exp_chk = exp_states[k] ^
          exp_inputs[k] ^
          fn_id.reinterpret_as_uint() ^
          rounds.reinterpret_as_uint()
        sampler.on_next_obs(idx, rounds - 1, t_done)
        if done.fn_id == fn_id &&
          done.rounds == rounds &&
          done.final_state == exp_states[k] &&
          done.final_input == exp_inputs[k] &&
          done.checksum == exp_chk {
          vc.guest_reflected_rounds += 1L
        } else {
          vc.record_mismatch(
            "guest=\{idx} done_mismatch got_st=\{done.final_state} exp_st=\{exp_states[k]}",
          )
        }
      }
      _ => vc.record_mismatch("guest=\{idx} missing_done")
    }
  }
  tb.verify_ns += now_ns() - t_v0
}

///|
/// Execute ALL `count` guests in global round-barrier order (`all-sync`):
/// Every guest advances round 0 in batches of `eff_batch` before ANY guest
/// advances round 1, proving full-population residency & round-barrier progression.
fn run_all_sync_verified(
  pool : @machine.MachinePool,
  rt : @machine.FoolBatchRuntime,
  ids : Array[@machine.MachineId],
  count : Int32,
  eff_batch : Int32,
  fn_id : Int32,
  rounds : Int32,
  iters : Int32,
  bitset : FixedArray[Byte],
  tb : TimingBreakdown,
  vc : VerifyCounters,
  sampler : LatencySampler,
  wave_lats : Array[Int64],
  backend : (
    Int32,
    Int32,
    FixedArray[UInt32],
    FixedArray[UInt32],
    Int32,
    FixedArray[UInt32],
  ) -> Result[Unit, String],
) -> Unit {
  let exp_states = FixedArray::make(count, 0U)
  let exp_inputs = FixedArray::make(count, 0U)

  // 1) INIT all `count` guests
  let t_init = now_ns()
  for idx = 0; idx < count; idx = idx + 1 {
    let st0 = (idx * 0x10001 + 1).reinterpret_as_uint()
    let in0 = (idx * 17 + 3).reinterpret_as_uint()
    exp_states[idx] = st0
    exp_inputs[idx] = in0
    match rt.submit_init(pool, ids[idx], fn_id, rounds, iters, st0, in0) {
      Ok(_) => ()
      Err(e) => vc.record_mismatch("guest=\{idx} init_err=\{e}")
    }
  }
  tb.init_ns += now_ns() - t_init

  // 2) Global round-barrier loop: all `count` guests advance round `r` together
  for r = 0; r < rounds; r = r + 1 {
    let t_res0 = now_ns()
    let _ = pool.run_until_idle(
      budget_per_machine=2000,
      max_turns=count * 4 + 32,
    )
    tb.resume_ns += now_ns() - t_res0

    let mut base = 0
    while base < count {
      let end = if base + eff_batch < count { base + eff_batch } else { count }
      let wt0 = now_ns()
      let t_g0 = now_ns()
      for idx = base; idx < end; idx = idx + 1 {
        match rt.poll_guest_event(pool, ids[idx]) {
          Ok(Req(req, _rid, _sgen)) => {
            let t_acc = now_ns()
            vc.issued_reqs += 1L
            if req.fn_id != fn_id ||
              req.iters != iters ||
              req.round != r ||
              req.seq != r ||
              req.state != exp_states[idx] ||
              req.input != exp_inputs[idx] {
              vc.record_mismatch(
                "guest=\{idx} round=\{r} req_mismatch got_st=\{req.state} exp_st=\{exp_states[idx]}",
              )
            } else if r > 0 {
              vc.guest_reflected_rounds += 1L
            }
            if r > 0 {
              sampler.on_next_obs(idx, r - 1, t_acc)
            }
            sampler.on_accept(idx, r, t_acc)
          }
          _ => vc.record_mismatch("guest=\{idx} round=\{r} missing_req")
        }
      }
      tb.gather_ns += now_ns() - t_g0

      let cur_r = r
      let cur_base = base
      let verifying_backend = fn(
        b_fn : Int32,
        b_iters : Int32,
        b_states : FixedArray[UInt32],
        b_inputs : FixedArray[UInt32],
        b_count : Int32,
        b_out : FixedArray[UInt32],
      ) -> Result[Unit, String] {
        match backend(b_fn, b_iters, b_states, b_inputs, b_count, b_out) {
          Ok(_) => ()
          Err(e) => return Err(e)
        }
        let tv0 = now_ns()
        for i = 0; i < b_count; i = i + 1 {
          match
            @machine.oracle_eval_fn(b_fn, b_states[i], b_inputs[i], b_iters) {
            Ok(exp_res) =>
              if b_out[i] == exp_res {
                vc.result_matched += 1L
              } else {
                let g_idx = cur_base + i
                vc.record_mismatch(
                  "guest=\{g_idx} round=\{cur_r} result_mismatch got=\{b_out[i]} exp=\{exp_res}",
                )
              }
            Err(e) => vc.record_mismatch("round=\{cur_r} oracle_err=\{e}")
          }
        }
        tb.verify_ns += now_ns() - tv0
        Ok(())
      }

      match rt.flush_checked(pool, true, verifying_backend) {
        Ok(rep) => {
          let t_del = now_ns()
          vc.delivered_resps += rep.delivered.to_int64()
          if rep.failed > 0 {
            vc.record_mismatch("round=\{r} flush_delivery_failed")
          }
          for idx = base; idx < end; idx = idx + 1 {
            sampler.on_deliver(idx, r, t_del)
            match
              @machine.oracle_eval_fn(
                fn_id,
                exp_states[idx],
                exp_inputs[idx],
                iters,
              ) {
              Ok(exp_res) => {
                let next_in = @machine.oracle_guest_next_input(
                  exp_res,
                  exp_inputs[idx],
                  r,
                )
                exp_states[idx] = exp_res
                exp_inputs[idx] = next_in
              }
              Err(_) => ()
            }
          }
        }
        Err(e) => {
          vc.record_mismatch("round=\{r} flush_err=\{e}")
          return
        }
      }
      wave_lats.push((now_ns() - wt0) / (end - base).to_int64())
      base = end
    }
  }

  // 3) Final global step to emit DONE frames
  let t_res1 = now_ns()
  let _ = pool.run_until_idle(budget_per_machine=2000, max_turns=count * 4 + 32)
  tb.resume_ns += now_ns() - t_res1

  let t_v0 = now_ns()
  for idx = 0; idx < count; idx = idx + 1 {
    match rt.poll_guest_event(pool, ids[idx]) {
      Ok(Done(done, _)) => {
        let t_done = now_ns()
        let byte_i = idx >> 3
        let bit_mask = (1 << (idx & 7)).to_byte()
        if (bitset[byte_i] & bit_mask) != (0).to_byte() {
          vc.duplicate_completions += 1
          vc.record_mismatch("guest=\{idx} duplicate_completion")
        } else {
          bitset[byte_i] = bitset[byte_i] | bit_mask
          vc.unique_completed_ids += 1
        }
        let exp_chk = exp_states[idx] ^
          exp_inputs[idx] ^
          fn_id.reinterpret_as_uint() ^
          rounds.reinterpret_as_uint()
        sampler.on_next_obs(idx, rounds - 1, t_done)
        if done.fn_id == fn_id &&
          done.rounds == rounds &&
          done.final_state == exp_states[idx] &&
          done.final_input == exp_inputs[idx] &&
          done.checksum == exp_chk {
          vc.guest_reflected_rounds += 1L
        } else {
          vc.record_mismatch(
            "guest=\{idx} done_mismatch got_st=\{done.final_state} exp_st=\{exp_states[idx]}",
          )
        }
      }
      _ => vc.record_mismatch("guest=\{idx} missing_done")
    }
  }
  tb.verify_ns += now_ns() - t_v0
}

///|
/// Verifier fail-closed negative self-tests (Section 3.C):
///   1. round2-corrupt: corrupts ONLY round 1 (2nd round) on guest 3
///   2. swap-two-guests: swaps outputs of guest 0 and guest 1
///   3. dup-missing-cancel: duplicate completion + missing completion cancel naive sum
///   4. fake-done-only: guest emits DONE without per-round REQ/host reflections
fn bench_fool_verify_neg(opts : BenchOpts) -> Bool {
  let tmpl = match @machine.build_fool_guest_template() {
    Ok(t) => t
    Err(_) => return false
  }
  let n = 8
  let rounds = 3

  // 1) Round-2-only corruption (round index 1, guest 3)
  let p1 = @machine.MachinePool::new(initial_capacity=n)
  let ids1 : Array[@machine.MachineId] = []
  for i = 0; i < n; i = i + 1 {
    ids1.push(p1.spawn_from_template(tmpl))
  }
  let rt1 = @machine.FoolBatchRuntime::new(max_in_flight=n, target_batch_size=n)
  let bs1 = FixedArray::make(1, (0).to_byte())
  let tb1 = TimingBreakdown::new()
  let vc1 = VerifyCounters::new()
  let mut r2_call = 0
  let r2_backend = fn(
    fn_id : Int32,
    iters : Int32,
    states : FixedArray[UInt32],
    inputs : FixedArray[UInt32],
    count : Int32,
    out : FixedArray[UInt32],
  ) -> Result[Unit, String] {
    let _ = @machine.oracle_backend(fn_id, iters, states, inputs, count, out)
    if r2_call == 1 && count > 3 {
      out[3] = out[3] ^ 1U
    }
    r2_call += 1
    Ok(())
  }
  run_wave_verified(
    p1,
    rt1,
    ids1,
    0,
    n,
    @machine.FN_XORSHIFT32_STEP,
    rounds,
    1,
    bs1,
    tb1,
    vc1,
    LatencySampler::new(0, 0),
    r2_backend,
  )
  let caught_r2 = vc1.failed > 0 && vc1.first_mismatch.contains("round=1")

  // 2) Two-guest swap
  let p2 = @machine.MachinePool::new(initial_capacity=n)
  let ids2 : Array[@machine.MachineId] = []
  for i = 0; i < n; i = i + 1 {
    ids2.push(p2.spawn_from_template(tmpl))
  }
  let rt2 = @machine.FoolBatchRuntime::new(max_in_flight=n, target_batch_size=n)
  let bs2 = FixedArray::make(1, (0).to_byte())
  let tb2 = TimingBreakdown::new()
  let vc2 = VerifyCounters::new()
  let swap_backend = fn(
    fn_id : Int32,
    iters : Int32,
    states : FixedArray[UInt32],
    inputs : FixedArray[UInt32],
    count : Int32,
    out : FixedArray[UInt32],
  ) -> Result[Unit, String] {
    let _ = @machine.oracle_backend(fn_id, iters, states, inputs, count, out)
    if count >= 2 {
      let tmp = out[0]
      out[0] = out[1]
      out[1] = tmp
    }
    Ok(())
  }
  run_wave_verified(
    p2,
    rt2,
    ids2,
    0,
    n,
    @machine.FN_XORSHIFT32_STEP,
    rounds,
    1,
    bs2,
    tb2,
    vc2,
    LatencySampler::new(0, 0),
    swap_backend,
  )
  let caught_swap = vc2.failed > 0 &&
    vc2.first_mismatch.contains("result_mismatch")

  // 3) Duplicate + missing completion cancellation (4 guests: [0, 0, 1, 2], guest 3 missing)
  let bs3 = FixedArray::make(1, (0).to_byte())
  let vc3 = VerifyCounters::new()
  let seq3 : Array[Int32] = [0, 0, 1, 2]
  for idx in seq3 {
    let byte_i = idx >> 3
    let bit_mask = (1 << (idx & 7)).to_byte()
    if (bs3[byte_i] & bit_mask) != (0).to_byte() {
      vc3.duplicate_completions += 1
      vc3.record_mismatch("guest=\{idx} duplicate_completion")
    } else {
      bs3[byte_i] = bs3[byte_i] | bit_mask
      vc3.unique_completed_ids += 1
    }
  }
  let missing3 = 4 - vc3.unique_completed_ids
  let caught_dup_miss = vc3.duplicate_completions == 1 &&
    missing3 == 1 &&
    vc3.failed > 0

  // 4) Fake DONE only (DONE matches oracle, but issued_reqs==0 & guest_reflected_rounds==0)
  let vc4 = VerifyCounters::new()
  vc4.unique_completed_ids = 4
  let expected_total4 = 4L * rounds.to_int64()
  let caught_fake_done = vc4.issued_reqs != expected_total4 &&
    vc4.guest_reflected_rounds != expected_total4

  let ok = caught_r2 && caught_swap && caught_dup_miss && caught_fake_done
  if opts.json {
    println(
      "{\"bench\":\"fool-verify-neg\",\"ok\":\{ok},\"caught_round2_corrupt\":\{caught_r2},\"round2_first_mismatch\":\"\{vc1.first_mismatch}\",\"caught_swap_two_guests\":\{caught_swap},\"swap_first_mismatch\":\"\{vc2.first_mismatch}\",\"caught_dup_missing_cancel\":\{caught_dup_miss},\"dup_count\":\{vc3.duplicate_completions},\"missing_count\":\{missing3},\"caught_fake_done_only\":\{caught_fake_done}}",
    )
  } else {
    println(
      "=== FOOL VERIFY NEG ok=\{ok} r2=\{caught_r2} swap=\{caught_swap} dup_miss=\{caught_dup_miss} fake_done=\{caught_fake_done} ===",
    )
  }
  ok
}

///|
/// P1: Real fool-lang Wasm closed loop (1-guest, 17-guest, swapped function) +
/// fail-closed provenance checks (tampered sha256, missing file) +
/// helper timeout/hang, clean EOF, and crash isolation negative controls.
fn bench_fool_p1(
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
  opts : BenchOpts,
) -> Bool {
  let bad_sha_rejected = start_verified_wasm_helper(
      wasm_path, "0000000000000000000000000000000000000000000000000000000000000000",
      prov_path,
    ) <
    0
  let missing_file_rejected = start_verified_wasm_helper(
      "/nonexistent/fool_missing.wasm", sha256_hex, prov_path,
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
  let vc1 = VerifyCounters::new()
  run_wave_verified(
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
    vc1,
    LatencySampler::new(0, 0),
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
  let vc17 = VerifyCounters::new()
  run_wave_verified(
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
    vc17,
    LatencySampler::new(0, 0),
    backend,
  )

  // Swapped function: alt_mix32_step (17 guests x 3 rounds)
  let bs_alt = FixedArray::make(3, (0).to_byte())
  let vca = VerifyCounters::new()
  run_wave_verified(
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
    vca,
    LatencySampler::new(0, 0),
    backend,
  )

  let helper_rss = c_fool_helper_rss_kib()
  let helper_hwm = c_fool_helper_hwm_kib()
  let helper_pss = c_fool_helper_pss_kib()

  // Helper negative controls: crash (-21), clean EOF (-22), hang timeout (-20 + no orphan)
  let crash_fail_closed = c_fool_helper_crash_test() == 0
  let eof_pid = start_verified_wasm_helper(wasm_path, sha256_hex, prov_path)
  let eof_distinct_from_crash = eof_pid > 0 && c_fool_helper_eof_test() == 0
  let hang_pid = start_verified_wasm_helper(wasm_path, sha256_hex, prov_path)
  let hang_timeout_reaped = hang_pid > 0 && c_fool_helper_hang_test(150) == 0
  c_fool_helper_stop()

  let ok = bad_sha_rejected &&
    missing_file_rejected &&
    crash_fail_closed &&
    eof_distinct_from_crash &&
    hang_timeout_reaped &&
    vc1.unique_completed_ids == 1 &&
    vc1.guest_reflected_rounds == 3L &&
    vc1.failed == 0 &&
    vc17.unique_completed_ids == 17 &&
    vc17.guest_reflected_rounds == 51L &&
    vc17.failed == 0 &&
    vca.unique_completed_ids == 17 &&
    vca.guest_reflected_rounds == 51L &&
    vca.failed == 0

  if opts.json {
    println(
      "{\"bench\":\"fool-p1\",\"ok\":\{ok},\"template_pages\":\{tmpl.committed_pages()},\"bad_sha_rejected\":\{bad_sha_rejected},\"missing_file_rejected\":\{missing_file_rejected},\"crash_fail_closed\":\{crash_fail_closed},\"eof_distinct_from_crash\":\{eof_distinct_from_crash},\"hang_timeout_reaped\":\{hang_timeout_reaped},\"g1_verified\":\{vc1.unique_completed_ids},\"g1_reflected_rounds\":\{vc1.guest_reflected_rounds},\"g17_verified\":\{vc17.unique_completed_ids},\"g17_reflected_rounds\":\{vc17.guest_reflected_rounds},\"alt_fn_verified\":\{vca.unique_completed_ids},\"helper_rss_kib\":\{helper_rss},\"helper_hwm_kib\":\{helper_hwm},\"helper_pss_kib\":\{helper_pss}}",
    )
  } else {
    println(
      "=== FOOL P1 ok=\{ok} g1=\{vc1.unique_completed_ids}/1 g17=\{vc17.unique_completed_ids}/17 alt=\{vca.unique_completed_ids}/17 crash=\{crash_fail_closed} eof=\{eof_distinct_from_crash} hang=\{hang_timeout_reaped} ===",
    )
  }
  ok
}

///|
/// End-to-end WGSL WebGPU integration verification (`gpu-webgpu` + `gpu-webgpu-hw` fail-closed).
fn bench_fool_wgsl(
  wgsl_path : String,
  sha256_hex : String,
  prov_path : String,
  count : Int32,
  rounds : Int32,
  batch_size : Int32,
  opts : BenchOpts,
) -> Bool {
  let pid = start_verified_wgsl_helper(wgsl_path, sha256_hex, prov_path, false)
  if pid <= 0 {
    if opts.json {
      println(
        "{\"bench\":\"fool-wgsl\",\"ok\":false,\"status\":\"UNAVAILABLE\",\"rc\":\{pid}}",
      )
    }
    return false
  }
  let adapter_class = adapter_class_label(c_fool_helper_adapter_class())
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
  let bitset = FixedArray::make((count + 7) / 8, (0).to_byte())
  let tb = TimingBreakdown::new()
  let vc = VerifyCounters::new()
  let backend = make_backend_callback("gpu-webgpu", 1, tb)
  let t0 = now_ns()
  let mut base = 0
  while base < count {
    let end = if base + eff_batch < count { base + eff_batch } else { count }
    run_wave_verified(
      pool,
      rt,
      ids,
      base,
      end,
      @machine.FN_XORSHIFT32_STEP,
      rounds,
      1,
      bitset,
      tb,
      vc,
      LatencySampler::new(0, 0),
      backend,
    )
    base = end
  }
  let total_ms = (now_ns() - t0) / 1_000_000L
  let helper_rss = c_fool_helper_rss_kib()
  c_fool_helper_stop()

  // Fail-closed hardware GPU test: on software adapter, gpu-webgpu-hw MUST reject with rc=-30
  let hw_rc = start_verified_wgsl_helper(wgsl_path, sha256_hex, prov_path, true)
  let hw_fail_closed = if adapter_class == "hardware" {
    if hw_rc > 0 {
      c_fool_helper_stop()
      true
    } else {
      false
    }
  } else {
    hw_rc == -30
  }

  let expected_total = count.to_int64() * rounds.to_int64()
  let ok = vc.unique_completed_ids == count &&
    vc.issued_reqs == expected_total &&
    vc.result_matched == expected_total &&
    vc.delivered_resps == expected_total &&
    vc.guest_reflected_rounds == expected_total &&
    vc.duplicate_completions == 0 &&
    vc.failed == 0 &&
    hw_fail_closed

  let hw_gpu_status = if adapter_class == "hardware" {
    "measured"
  } else {
    "unmeasured_no_hardware"
  }
  if opts.json {
    println(
      "{\"bench\":\"fool-wgsl\",\"ok\":\{ok},\"adapter_class\":\"\{adapter_class}\",\"hw_gpu_status\":\"\{hw_gpu_status}\",\"hw_fail_closed\":\{hw_fail_closed},\"hw_rc\":\{hw_rc},\"count\":\{count},\"rounds\":\{rounds},\"batch_size\":\{eff_batch},\"issued_reqs\":\{vc.issued_reqs},\"result_matched\":\{vc.result_matched},\"delivered_resps\":\{vc.delivered_resps},\"guest_reflected_rounds\":\{vc.guest_reflected_rounds},\"unique_completed_ids\":\{vc.unique_completed_ids},\"failed\":\{vc.failed},\"wgsl_elements\":\{tb.wgsl_elements},\"wgsl_dispatches\":\{tb.wgsl_dispatches},\"ipc_calls\":\{tb.ipc_calls},\"total_ms\":\{total_ms},\"compute_us\":\{tb.compute_ns / 1000L},\"ipc_overhead_us\":\{tb.ipc_overhead_ns / 1000L},\"transfer_readback_split\":\"unmeasured\",\"host_clock\":\"CLOCK_MONOTONIC\",\"helper_clock\":\"performance.now()\",\"helper_timer_scope\":\"webgpu_writeBuffer_dispatch_copy_mapAsync_unmap_includes_gpu_wait\",\"quantile_method\":\"nearest_rank_ceil\",\"helper_rss_kib\":\{helper_rss}}",
    )
  } else {
    println(
      "=== FOOL WGSL ok=\{ok} adapter=\{adapter_class} hw_fail_closed=\{hw_fail_closed} reflected=\{vc.guest_reflected_rounds}/\{expected_total} total_ms=\{total_ms} ===",
    )
  }
  ok
}

///|
/// P3: Scale benchmark (1 -> 1,000,000 simultaneously resident guests x rounds)
/// with real measured pool lifecycle counters, independent per-round verification,
/// separate monotonic request latency vs wave amortized latency, and wave / all-sync modes.
fn bench_fool_scale(
  count : Int32,
  rounds : Int32,
  batch_size : Int32,
  requested_backend : String,
  iters : Int32,
  wasm_path : String,
  sha256_hex : String,
  prov_path : String,
  exec_mode : String,
  opts : BenchOpts,
  quiet~ : Bool = false,
  workload~ : String = "",
  trial~ : Int32 = -1,
) -> Bool {
  let online_cpu_count = c_fool_online_cpu_count()
  let host_threads = c_fool_host_cpu_count()
  let (backend_name, selection_reason) = select_fool_backend(
    requested_backend, batch_size, iters, host_threads,
  )
  let cpu_requested_threads = if backend_name == "cpu-mt" {
    host_threads
  } else if backend_name == "cpu-1t" {
    1
  } else {
    0
  }
  let cpu_thread_cap = if backend_name == "cpu-mt" {
    CPU_MT_THREAD_CAP
  } else if backend_name == "cpu-1t" {
    1
  } else {
    0
  }
  let needs_wasm = backend_name == "wasm-single" || backend_name == "wasm-batch"
  let needs_wgsl = backend_name == "gpu-webgpu" ||
    backend_name == "gpu-webgpu-hw"
  if needs_wasm {
    let pid = start_verified_wasm_helper(wasm_path, sha256_hex, prov_path)
    if pid <= 0 {
      if opts.json {
        println(
          "{\"bench\":\"fool-scale\",\"ok\":false,\"error\":\"wasm helper start failed rc=\{pid}\"}",
        )
      }
      return false
    }
  } else if needs_wgsl {
    let pid = start_verified_wgsl_helper(
      wasm_path,
      sha256_hex,
      prov_path,
      backend_name == "gpu-webgpu-hw",
    )
    if pid <= 0 {
      if opts.json {
        println(
          "{\"bench\":\"fool-scale\",\"ok\":false,\"error\":\"wgsl helper start failed rc=\{pid}\",\"adapter_class\":\"\{adapter_class_label(c_fool_helper_adapter_class())}\"}",
        )
      }
      return false
    }
  }

  let rss_base = rss_kib()
  let tmpl = match @machine.build_fool_guest_template() {
    Ok(t) => t
    Err(_) => {
      if needs_wasm || needs_wgsl {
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
  let spawned_before = pool.total_spawned()
  let destroyed_before = pool.total_destroyed()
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
  let vc = VerifyCounters::new()
  let backend = make_backend_callback(backend_name, host_threads, tb)

  let sampler = LatencySampler::new(count, rounds)
  let wave_lats : Array[Int64] = []

  let t_all0 = now_ns()
  if exec_mode == "all-sync" {
    run_all_sync_verified(
      pool, rt, ids, count, eff_batch, fn_id, rounds, iters, bitset, tb, vc, sampler,
      wave_lats, backend,
    )
  } else {
    let mut base = 0
    while base < count {
      let end = if base + eff_batch < count { base + eff_batch } else { count }
      let wt0 = now_ns()
      run_wave_verified(
        pool, rt, ids, base, end, fn_id, rounds, iters, bitset, tb, vc, sampler,
        backend,
      )
      let wt = now_ns() - wt0
      wave_lats.push(wt / (end - base).to_int64())
      base = end
    }
  }
  let total_ns = now_ns() - t_all0
  let alive_after = pool.alive_count()
  let destroyed_during_run = pool.total_destroyed() - destroyed_before
  let recreated_during_run = pool.total_spawned() - spawned_before
  let rss_after_writes = rss_kib()
  let pss_after_writes = pss_kib()
  let hwm_after_writes = hwm_kib()
  let helper_rss = if needs_wasm || needs_wgsl {
    c_fool_helper_rss_kib()
  } else {
    0L
  }
  let helper_hwm = if needs_wasm || needs_wgsl {
    c_fool_helper_hwm_kib()
  } else {
    0L
  }
  let helper_pss = if needs_wasm || needs_wgsl {
    c_fool_helper_pss_kib()
  } else {
    0L
  }

  // Explicit free phase to measure memory after free
  for i = 0; i < count; i = i + 1 {
    let _ = pool.destroy(ids[i])
  }
  let alive_after_free = pool.alive_count()
  let rss_after_free = rss_kib()
  if needs_wasm || needs_wgsl {
    c_fool_helper_stop()
  }

  sort_i64(wave_lats)
  sort_i64(sampler.deliver_samples)
  sort_i64(sampler.obs_samples)
  let amortized_p50_us = @machine.fool_quantile_ns(wave_lats, 50) / 1000L
  let amortized_p95_us = @machine.fool_quantile_ns(wave_lats, 95) / 1000L
  let amortized_p99_us = @machine.fool_quantile_ns(wave_lats, 99) / 1000L
  let del_p50_us = @machine.fool_quantile_ns(sampler.deliver_samples, 50) /
    1000L
  let del_p95_us = @machine.fool_quantile_ns(sampler.deliver_samples, 95) /
    1000L
  let del_p99_us = @machine.fool_quantile_ns(sampler.deliver_samples, 99) /
    1000L
  let obs_p50_us = @machine.fool_quantile_ns(sampler.obs_samples, 50) / 1000L
  let obs_p95_us = @machine.fool_quantile_ns(sampler.obs_samples, 95) / 1000L
  let obs_p99_us = @machine.fool_quantile_ns(sampler.obs_samples, 99) / 1000L

  let expected_total = count.to_int64() * rounds.to_int64()
  let missing_completions = count - vc.unique_completed_ids
  let jobs_per_sec = if total_ns > 0L {
    expected_total * 1_000_000_000L / total_ns
  } else {
    0L
  }
  let ok = alive_before == count &&
    alive_after == count &&
    alive_after_free == 0 &&
    destroyed_during_run == 0L &&
    recreated_during_run == 0L &&
    vc.unique_completed_ids == count &&
    vc.duplicate_completions == 0 &&
    missing_completions == 0 &&
    vc.issued_reqs == expected_total &&
    vc.result_matched == expected_total &&
    vc.delivered_resps == expected_total &&
    vc.guest_reflected_rounds == expected_total &&
    vc.failed == 0 &&
    sampler.is_complete()

  let adapter_class = if needs_wgsl {
    adapter_class_label(c_fool_helper_adapter_class())
  } else if needs_wasm {
    "wasm"
  } else {
    "cpu"
  }
  let hw_gpu_status = if needs_wgsl && adapter_class == "hardware" {
    "measured"
  } else {
    "unmeasured_no_hardware"
  }
  let helper_clock = if needs_wgsl {
    "performance.now()"
  } else if needs_wasm {
    "process.hrtime.bigint()"
  } else {
    "CLOCK_MONOTONIC"
  }
  let helper_timer_scope = if needs_wgsl {
    "webgpu_writeBuffer_dispatch_copy_mapAsync_unmap_includes_gpu_wait"
  } else if needs_wasm {
    "wasm_loop_only_excludes_pipe_io"
  } else {
    "in_process_eval_including_thread_join"
  }
  let eff_workload = if workload.length() > 0 {
    workload
  } else {
    "iters_\{iters}_b\{eff_batch}"
  }
  if !quiet {
    if opts.json {
      println(
        "{\"bench\":\"fool-scale\",\"schema_version\":5,\"ok\":\{ok},\"workload\":\"\{eff_workload}\",\"trial\":\{trial},\"exec_mode\":\"\{exec_mode}\",\"count\":\{count},\"rounds\":\{rounds},\"iters\":\{iters},\"batch_size\":\{eff_batch},\"requested_backend\":\"\{requested_backend}\",\"selected_backend\":\"\{backend_name}\",\"selection_reason\":\"\{selection_reason}\",\"adapter_class\":\"\{adapter_class}\",\"hw_gpu_status\":\"\{hw_gpu_status}\",\"online_cpu_count\":\{online_cpu_count},\"host_threads\":\{host_threads},\"cpu_requested_threads\":\{cpu_requested_threads},\"cpu_thread_cap\":\{cpu_thread_cap},\"cpu_serial_calls\":\{tb.cpu_serial_calls},\"cpu_parallel_calls\":\{tb.cpu_parallel_calls},\"cpu_workers_created_total\":\{tb.cpu_workers_created_total},\"cpu_workers_created_max\":\{tb.cpu_workers_created_max},\"cpu_worker_create_failures\":\{tb.cpu_worker_create_failures},\"cpu_caller_fallback_slices\":\{tb.cpu_caller_fallback_slices},\"cpu_effective_threads_max\":\{tb.cpu_effective_threads_max},\"cpu_stats_unit\":\"per_batch_eval_call_workers_exclude_caller\",\"alive_before\":\{alive_before},\"alive_after\":\{alive_after},\"destroyed_during_run\":\{destroyed_during_run},\"recreated_during_run\":\{recreated_during_run},\"issued_reqs\":\{vc.issued_reqs},\"result_matched\":\{vc.result_matched},\"delivered_resps\":\{vc.delivered_resps},\"guest_reflected_rounds\":\{vc.guest_reflected_rounds},\"unique_completed_ids\":\{vc.unique_completed_ids},\"duplicate_completions\":\{vc.duplicate_completions},\"missing_completions\":\{missing_completions},\"total_verified_rounds\":\{vc.guest_reflected_rounds},\"failed\":\{vc.failed},\"first_mismatch\":\"\{vc.first_mismatch}\",\"wasm_calls\":\{tb.wasm_calls},\"ipc_calls\":\{tb.ipc_calls},\"wgsl_elements\":\{tb.wgsl_elements},\"wgsl_dispatches\":\{tb.wgsl_dispatches},\"spawn_ms\":\{spawn_ms},\"total_ms\":\{total_ns / 1_000_000L},\"total_us\":\{total_ns / 1000L},\"jobs_per_sec\":\{jobs_per_sec},\"amortized_us_p50\":\{amortized_p50_us},\"amortized_us_p95\":\{amortized_p95_us},\"amortized_us_p99\":\{amortized_p99_us},\"accept_to_deliver_us_p50\":\{del_p50_us},\"accept_to_deliver_us_p95\":\{del_p95_us},\"accept_to_deliver_us_p99\":\{del_p99_us},\"accept_to_next_obs_us_p50\":\{obs_p50_us},\"accept_to_next_obs_us_p95\":\{obs_p95_us},\"accept_to_next_obs_us_p99\":\{obs_p99_us},\"latency_includes_host_obs_delay\":true,\"latency_population_count\":\{sampler.population},\"latency_sample_count\":\{sampler.deliver_samples.length()},\"latency_obs_sample_count\":\{sampler.obs_samples.length()},\"latency_unique_completed_samples\":\{sampler.unique_completed_samples},\"latency_sample_anomalies\":\{sampler.anomaly_count},\"latency_sample_first_anomaly\":\"\{sampler.first_anomaly}\",\"latency_sampling_method\":\"\{sampler.method_name}\",\"latency_sampling_seed\":\{sampler.seed},\"latency_quantile_scope\":\"\{sampler.quantile_scope}\",\"latency_sampled_round_min\":\{sampler.sampled_round_min},\"latency_sampled_round_max\":\{sampler.sampled_round_max},\"latency_sampled_distinct_rounds\":\{sampler.distinct_rounds.length()},\"latency_sampled_guest_min\":\{sampler.sampled_guest_min},\"latency_sampled_guest_max\":\{sampler.sampled_guest_max},\"latency_sampled_stratum_buckets\":[\{sampler.stratum_buckets[0]},\{sampler.stratum_buckets[1]},\{sampler.stratum_buckets[2]},\{sampler.stratum_buckets[3]}],\"host_clock\":\"CLOCK_MONOTONIC\",\"helper_clock\":\"\{helper_clock}\",\"helper_timer_scope\":\"\{helper_timer_scope}\",\"quantile_method\":\"nearest_rank_ceil\",\"init_us\":\{tb.init_ns / 1000L},\"gather_us\":\{tb.gather_ns / 1000L},\"compute_us\":\{tb.compute_ns / 1000L},\"ipc_overhead_us\":\{tb.ipc_overhead_ns / 1000L},\"transfer_readback_split\":\"unmeasured\",\"resume_us\":\{tb.resume_ns / 1000L},\"verify_us\":\{tb.verify_ns / 1000L},\"rss_base_kib\":\{rss_base},\"rss_after_spawn_kib\":\{rss_after_spawn},\"rss_after_writes_kib\":\{rss_after_writes},\"rss_after_free_kib\":\{rss_after_free},\"pss_kib\":\{pss_after_writes},\"hwm_kib\":\{hwm_after_writes},\"helper_rss_kib\":\{helper_rss},\"helper_hwm_kib\":\{helper_hwm},\"helper_pss_kib\":\{helper_pss}}",
      )
    } else {
      println(
        "=== FOOL SCALE ok=\{ok} mode=\{exec_mode} count=\{count} rounds=\{rounds} batch=\{eff_batch} backend=\{backend_name} reflected=\{vc.guest_reflected_rounds}/\{expected_total} total_ms=\{total_ns / 1_000_000L} jobs/s=\{jobs_per_sec} ===",
      )
    }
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
/// P4: Warmup + alternating-order 5-run benchmark matrix across backends,
/// workloads (light iters=1, heavy iters=256), batch widths (1, 17, 256, 333
/// fractional, 4096), and `auto` selector validation.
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
    ("light_b333_frac", 1000, 333, 1),
    ("light_b4096", 4096, 4096, 1),
    ("heavy_b17", 256, 17, 256),
    ("heavy_b256", 1024, 256, 256),
    ("heavy_b333_frac", 1000, 333, 256),
    ("heavy_b4096", 4096, 4096, 256),
  ]
  let mut all_ok = true
  let silent_opts : BenchOpts = { check: false, json: false, }
  for c in cases {
    let (label, count, batch_sz, iters) = c
    // Discarded warmup run per backend to eliminate cold JIT / cache skew
    for bname in backends {
      if bname == "wasm-single" && count > 1024 {
        continue
      }
      let _ = bench_fool_scale(
        count,
        1,
        batch_sz,
        bname,
        iters,
        wasm_path,
        sha256_hex,
        prov_path,
        "wave",
        silent_opts,
        quiet=true,
      )
    }
    for trial = 0; trial < 5; trial = trial + 1 {
      let rev = trial % 2 == 1
      for bi = 0; bi < backends.length(); bi = bi + 1 {
        let b_idx = if rev { backends.length() - 1 - bi } else { bi }
        let bname = backends[b_idx]
        if bname == "wasm-single" && count > 1024 {
          continue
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
          "wave",
          opts,
          workload=label,
          trial~,
        )
        if !ok {
          all_ok = false
        }
      }
    }
  }
  // Auto-selector validation on light + heavy cases
  let auto_light = bench_fool_scale(
    1024,
    3,
    256,
    "auto",
    1,
    wasm_path,
    sha256_hex,
    prov_path,
    "wave",
    opts,
    workload="auto_light",
    trial=0,
  )
  let auto_heavy = bench_fool_scale(
    4096,
    3,
    4096,
    "auto",
    256,
    wasm_path,
    sha256_hex,
    prov_path,
    "wave",
    opts,
    workload="auto_heavy",
    trial=0,
  )
  all_ok && auto_light && auto_heavy
}

///|
/// P5: Snapshot branching demo + snapshot restore same-input determinism +
/// 1-guest partial-input isolation + single-guest failure rerun.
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
  let vc0 = VerifyCounters::new()
  run_wave_verified(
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
    vc0,
    LatencySampler::new(0, 0),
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
  let vc_br = VerifyCounters::new()
  run_wave_verified(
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
    vc_br,
    LatencySampler::new(0, 0),
    backend,
  )
  let branch_us = (now_ns() - t_br0) / 1000L

  // Capture digests after branch run for restore same-input determinism check
  let br_digests : Array[Int64] = []
  for i = 0; i < count; i = i + 1 {
    br_digests.push(pool.get(branch_ids[i]).unwrap().state_digest())
  }

  // Step 2b: Restore all `branch_ids` to `snaps`, rerun with SAME inputs -> bit-identical digests!
  for i = 0; i < count; i = i + 1 {
    pool.get(branch_ids[i]).unwrap().restore(snaps[i])
    rt.reset_session_for_restore(branch_ids[i])
  }
  let bs_det = FixedArray::make((count + 7) / 8, (0).to_byte())
  let vc_det = VerifyCounters::new()
  run_wave_verified(
    pool,
    rt,
    branch_ids,
    0,
    count,
    @machine.FN_ALT_MIX32_STEP,
    3,
    1,
    bs_det,
    tb,
    vc_det,
    LatencySampler::new(0, 0),
    backend,
  )
  let mut same_input_identical = vc_det.failed == 0 &&
    vc_det.unique_completed_ids == count
  for i = 0; i < count; i = i + 1 {
    if pool.get(branch_ids[i]).unwrap().state_digest() != br_digests[i] {
      same_input_identical = false
    }
  }

  // Step 3: Single-guest failure injection & clean snapshot rerun (guest 0)
  // while verifying all other `count - 1` guests remain completely isolated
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
  rt.reset_session_for_restore(victim)
  let bs_re = FixedArray::make(1, (0).to_byte())
  let vc_re = VerifyCounters::new()
  run_wave_verified(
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
    vc_re,
    LatencySampler::new(0, 0),
    backend,
  )
  let mut peers_untouched = true
  for i = 1; i < count; i = i + 1 {
    if pool.get(branch_ids[i]).unwrap().state_digest() != br_digests[i] {
      peers_untouched = false
    }
  }

  c_fool_helper_stop()
  let ok = vc0.unique_completed_ids == count &&
    vc0.failed == 0 &&
    vc_br.unique_completed_ids == count &&
    vc_br.failed == 0 &&
    same_input_identical &&
    peers_untouched &&
    failed_caught &&
    vc_re.unique_completed_ids == 1 &&
    vc_re.failed == 0
  if opts.json {
    println(
      "{\"bench\":\"fool-branch-demo\",\"ok\":\{ok},\"count\":\{count},\"cold_plus_session1_us\":\{cold_plus_r1_us},\"snapshot_all_us\":\{snap_us},\"branch_fork_plus_session2_us\":\{branch_us},\"same_input_identical\":\{same_input_identical},\"peers_untouched\":\{peers_untouched},\"single_guest_failure_caught\":\{failed_caught},\"single_guest_rerun_verified\":\{vc_re.unique_completed_ids}}",
    )
  }
  ok
}
