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
fn collect_sampled_ords_via_membership(n : Int32, r : Int32) -> Array[Int64] {
  let s = LatencySampler::new(n, r)
  let out : Array[Int64] = []
  let pop = n.to_int64() * r.to_int64()
  for ord = 0L; ord < pop; ord = ord + 1L {
    let (hit, _st) = s.is_sampled_ord(ord)
    if hit {
      out.push(ord)
    }
  }
  out
}

///|
test "sampler edge cases: P=1, 9999, 10000, 10001 and non-divisible N,R" {
  let cases : Array[(Int32, Int32, Bool, Int32)] = [
    (1, 1, true, 1),
    (999, 10, true, 9990),
    (3333, 3, true, 9999),
    (100, 100, true, 10000),
    (10001, 1, false, 10000),
    (17, 100, true, 1700),
    (333, 31, false, 10000),
    (8192, 3, false, 10000),
  ]
  for c in cases {
    let (n, r, exp_full, exp_k) = c
    let s = LatencySampler::new(n, r)
    assert_eq(s.full_population, exp_full)
    assert_eq(
      s.method_name,
      if exp_full {
        "full_population"
      } else {
        "stratified_logical_req_v1"
      },
    )
    assert_eq(
      s.quantile_scope,
      if exp_full {
        "full_population"
      } else {
        "stratified_sample"
      },
    )
    let ords = collect_sampled_ords_via_membership(n, r)
    assert_eq(ords.length(), exp_k)
    for i = 1; i < ords.length(); i = i + 1 {
      assert_true(ords[i] > ords[i - 1])
    }
    for st = 0L; st < s.strata; st = st + 1L {
      let chosen = s.chosen_in_stratum(st)
      assert_eq(ords[st.to_int()], chosen)
      let (hit, got_st) = s.is_sampled_ord(chosen)
      assert_true(hit)
      assert_eq(got_st, st)
    }
  }
}

///|
test "wave vs all-sync produce identical logical request set across batch widths" {
  let configs : Array[(Int32, Int32, Int32)] = [
    (333, 37, 17),
    (500, 10, 333),
    (4096, 3, 8192),
  ]
  for cfg in configs {
    let (n, r, batch) = cfg
    let wave_s = LatencySampler::new(n, r)
    let sync_s = LatencySampler::new(n, r)
    let mut base = 0
    while base < n {
      let end = if base + batch < n { base + batch } else { n }
      for round = 0; round < r; round = round + 1 {
        for g = base; g < end; g = g + 1 {
          if round > 0 {
            wave_s.on_next_obs(g, round - 1, 100L)
          }
          wave_s.on_accept(g, round, 10L)
        }
        for g = base; g < end; g = g + 1 {
          wave_s.on_deliver(g, round, 50L)
        }
      }
      for g = base; g < end; g = g + 1 {
        wave_s.on_next_obs(g, r - 1, 100L)
      }
      base = end
    }
    for round = 0; round < r; round = round + 1 {
      for g = 0; g < n; g = g + 1 {
        if round > 0 {
          sync_s.on_next_obs(g, round - 1, 100L)
        }
        sync_s.on_accept(g, round, 10L)
        sync_s.on_deliver(g, round, 50L)
      }
    }
    for g = 0; g < n; g = g + 1 {
      sync_s.on_next_obs(g, r - 1, 100L)
    }
    assert_true(wave_s.is_complete())
    assert_true(sync_s.is_complete())
    assert_eq(wave_s.anomaly_count, 0)
    assert_eq(sync_s.anomaly_count, 0)
    assert_eq(wave_s.unique_completed_samples, sync_s.unique_completed_samples)
    assert_eq(wave_s.deliver_samples.length(), sync_s.deliver_samples.length())
    assert_eq(wave_s.obs_samples.length(), sync_s.obs_samples.length())
    assert_eq(wave_s.sampled_round_min, sync_s.sampled_round_min)
    assert_eq(wave_s.sampled_round_max, sync_s.sampled_round_max)
    assert_eq(wave_s.distinct_rounds.length(), sync_s.distinct_rounds.length())
    assert_eq(wave_s.sampled_guest_min, sync_s.sampled_guest_min)
    assert_eq(wave_s.sampled_guest_max, sync_s.sampled_guest_max)
    for q = 0; q < 4; q = q + 1 {
      assert_eq(wave_s.stratum_buckets[q], sync_s.stratum_buckets[q])
    }
  }
}

///|
test "1_000_000 x 100 stratum coverage spans all 100 rounds and late guests" {
  let n = 1_000_000
  let r = 100
  let s = LatencySampler::new(n, r)
  assert_eq(s.population, 100_000_000L)
  assert_eq(s.strata, 10000L)
  assert_true(!s.full_population)
  let mut late_guest_hits = 0
  let rounds_seen : Map[Int32, Bool] = Map([])
  for st = 0L; st < s.strata; st = st + 1L {
    let ord = s.chosen_in_stratum(st)
    let (hit, got_st) = s.is_sampled_ord(ord)
    assert_true(hit)
    assert_eq(got_st, st)
    let rr = (ord / n.to_int64()).to_int()
    let gg = (ord % n.to_int64()).to_int()
    rounds_seen.set(rr, true)
    if gg >= 900_000 {
      late_guest_hits += 1
    }
    let q = (ord * 4L / s.population).to_int()
    s.stratum_buckets[q] += 1L
  }
  assert_eq(rounds_seen.length(), 100)
  assert_true(late_guest_hits > 800)
  for q = 0; q < 4; q = q + 1 {
    assert_eq(s.stratum_buckets[q], 2500L)
  }
}

///|
test "synthetic late slowdown: stratified tracks p99 while head-biased misses" {
  let n = 500
  let r = 100
  let pop = n * r
  let full_lats : Array[Int64] = Array(capacity=pop)
  let head_lats : Array[Int64] = Array(capacity=10000)
  let strat = LatencySampler::new(n, r)
  for round = 0; round < r; round = round + 1 {
    for g = 0; g < n; g = g + 1 {
      let lat = if round >= 95 { 100_000L } else { 1_000L }
      full_lats.push(lat)
      if head_lats.length() < 10000 {
        head_lats.push(lat)
      }
      if round > 0 {
        strat.on_next_obs(g, round - 1, 1000L + lat)
      }
      strat.on_accept(g, round, 0L)
      strat.on_deliver(g, round, lat)
    }
  }
  for g = 0; g < n; g = g + 1 {
    strat.on_next_obs(g, r - 1, 101_000L)
  }
  assert_true(strat.is_complete())
  sort_i64(full_lats)
  sort_i64(head_lats)
  sort_i64(strat.deliver_samples)
  sort_i64(strat.obs_samples)
  assert_true(strat.is_complete())
  assert_eq(@machine.fool_quantile_ns(full_lats, 99), 100_000L)
  assert_eq(@machine.fool_quantile_ns(head_lats, 99), 1_000L)
  assert_eq(@machine.fool_quantile_ns(strat.deliver_samples, 99), 100_000L)
}

///|
test "dropped or one-sided sample fails completeness check" {
  let s = LatencySampler::new(4, 2)
  s.on_accept(0, 0, 10L)
  s.on_deliver(0, 0, 20L)
  assert_true(!s.is_complete())
  assert_true(!s.pending_sampled.is_empty())
}

///|
test "select_fool_backend boundary cases" {
  let cases : Array[(Int32, Int32, Int32, String)] = [
    (1, 64, 32, "cpu-1t"),
    (1, 4096, 256, "cpu-1t"),
    (2, 127, 32, "cpu-1t"),
    (2, 128, 31, "cpu-1t"),
    (2, 128, 32, "cpu-mt"),
    (4, 255, 32, "cpu-1t"),
    (4, 256, 32, "cpu-mt"),
    (64, 4095, 32, "cpu-1t"),
    (64, 4096, 32, "cpu-mt"),
    (65, 4159, 32, "cpu-1t"),
    (65, 4160, 32, "cpu-mt"),
    (128, 8191, 32, "cpu-1t"),
    (128, 8192, 32, "cpu-mt"),
    (128, 8192, 33, "cpu-mt"),
  ]
  for c in cases {
    let (threads, batch, iters, exp) = c
    let (sel, reason) = select_fool_backend("auto", batch, iters, threads)
    assert_eq(sel, exp)
    if exp == "cpu-mt" {
      assert_eq(reason, "auto_heavy_parallel_cpu_threshold")
    } else {
      assert_eq(reason, "auto_default_verified_cpu_low_overhead")
    }
  }
  let (ov, ov_reason) = select_fool_backend("wasm-batch", 8192, 256, 128)
  assert_eq(ov, "wasm-batch")
  assert_eq(ov_reason, "explicit_override")
}

///|
test "repro r4 bug: double-deliver A + omitted-deliver B must not complete" {
  let s = LatencySampler::new(2, 1)
  s.on_accept(0, 0, 100L)
  s.on_accept(1, 0, 100L)
  s.on_deliver(0, 0, 150L)
  s.on_deliver(0, 0, 160L)
  s.on_next_obs(0, 0, 200L)
  s.on_next_obs(1, 0, 200L)
  assert_true(!s.is_complete())
  assert_eq(s.unique_completed_samples, 1)
  assert_eq(s.anomaly_count, 2)
  assert_true(s.first_anomaly.contains("duplicate_deliver"))
}

///|
test "sampler rejects re-accept, post-complete re-deliver, round mismatch, obs-before-deliver, ts inversion" {
  // 1) Re-accept of same sample
  let s1 = LatencySampler::new(2, 1)
  s1.on_accept(0, 0, 10L)
  s1.on_accept(0, 0, 11L)
  assert_true(s1.anomaly_count > 0)
  assert_true(s1.first_anomaly.contains("duplicate_accept"))
  assert_true(!s1.is_complete())

  // 2) Deliver after observation
  let s2 = LatencySampler::new(1, 1)
  s2.on_accept(0, 0, 10L)
  s2.on_deliver(0, 0, 20L)
  s2.on_next_obs(0, 0, 30L)
  assert_true(s2.is_complete())
  s2.on_deliver(0, 0, 40L)
  assert_true(s2.anomaly_count == 1)
  assert_true(s2.first_anomaly.contains("deliver_after_observe"))
  assert_true(!s2.is_complete())

  // 3) Round mismatch on deliver and obs
  let s3 = LatencySampler::new(1, 2)
  s3.on_accept(0, 0, 10L)
  s3.on_deliver(0, 1, 20L)
  assert_true(s3.anomaly_count == 1)
  assert_true(s3.first_anomaly.contains("deliver_round_mismatch"))
  s3.on_next_obs(0, 1, 30L)
  assert_true(s3.anomaly_count == 2)
  assert_true(!s3.is_complete())

  // 4) Observe before deliver
  let s4 = LatencySampler::new(1, 1)
  s4.on_accept(0, 0, 10L)
  s4.on_next_obs(0, 0, 30L)
  assert_eq(s4.anomaly_count, 1)
  assert_true(s4.first_anomaly.contains("obs_before_deliver"))
  assert_true(!s4.is_complete())

  // 5) Timestamp inversions (deliver < accept and obs < deliver)
  let s5 = LatencySampler::new(1, 1)
  s5.on_accept(0, 0, 100L)
  s5.on_deliver(0, 0, 99L)
  assert_eq(s5.anomaly_count, 1)
  assert_true(s5.first_anomaly.contains("deliver_ts_inversion"))
  s5.on_deliver(0, 0, 120L)
  s5.on_next_obs(0, 0, 119L)
  assert_eq(s5.anomaly_count, 2)
  assert_true(!s5.is_complete())

  // 6) Out-of-range guest/round
  let s6 = LatencySampler::new(2, 1)
  s6.on_accept(2, 0, 10L)
  s6.on_deliver(-1, 0, 20L)
  s6.on_next_obs(0, 1, 30L)
  assert_eq(s6.anomaly_count, 3)
  assert_true(!s6.is_complete())
}

///|
test "sampler allows unsampled events and out-of-order independent guests" {
  // Out-of-order independent guests (guest 2 completes before guest 0)
  let s = LatencySampler::new(3, 1)
  s.on_accept(2, 0, 10L)
  s.on_accept(0, 0, 12L)
  s.on_accept(1, 0, 15L)
  s.on_deliver(2, 0, 20L)
  s.on_next_obs(2, 0, 30L)
  s.on_deliver(1, 0, 25L)
  s.on_deliver(0, 0, 40L)
  s.on_next_obs(0, 0, 50L)
  s.on_next_obs(1, 0, 60L)
  assert_true(s.is_complete())
  assert_eq(s.anomaly_count, 0)
  assert_eq(s.unique_completed_samples, 3)
  sort_i64(s.deliver_samples)
  sort_i64(s.obs_samples)
  assert_true(s.is_complete())
  assert_eq(@machine.fool_quantile_ns(s.deliver_samples, 50), 10L)
  assert_eq(@machine.fool_quantile_ns(s.deliver_samples, 99), 28L)

  // Stratified (> 10000): unsampled events must not trigger anomalies
  let s_big = LatencySampler::new(10001, 1)
  for g = 0; g < 10001; g = g + 1 {
    s_big.on_accept(g, 0, 100L)
    s_big.on_deliver(g, 0, 150L)
    s_big.on_next_obs(g, 0, 200L)
  }
  assert_true(s_big.is_complete())
  assert_eq(s_big.anomaly_count, 0)
  assert_eq(s_big.unique_completed_samples, 10000)
}

///|
test "c cpu eval stats: threshold-before-cap order, fractional batches, fail_mask, error zeroing" {
  let stats : FixedArray[Int64] = FixedArray::make(8, 999L)
  // 1) FFI error & count=0 must zero-initialize out_stats (no stale reuse)
  let dummy = FixedArray::make(4, 1U)
  let rc_err = c_fool_native_cpu_eval_with_stats(
    99, 1, dummy, dummy, 4, dummy, 4, stats,
  )
  assert_eq(rc_err, -1)
  for i = 0; i < 8; i = i + 1 {
    assert_eq(stats[i], 0L)
  }
  stats[0] = 77L
  let rc_zero = c_fool_native_cpu_eval_with_stats(
    1, 1, dummy, dummy, 0, dummy, 4, stats,
  )
  assert_eq(rc_zero, 0)
  for i = 0; i < 8; i = i + 1 {
    assert_eq(stats[i], 0L)
  }

  // 2) Boundary counts at threads=4: 17, 255 -> serial; 256, 257 -> parallel
  for c in [1, 17, 255, 256, 257] {
    let st = FixedArray::make(c, 123U)
    let inp = FixedArray::make(c, 456U)
    let out = FixedArray::make(c, 0U)
    let rc = c_fool_native_cpu_eval_with_stats(1, 1, st, inp, c, out, 4, stats)
    assert_eq(rc, 0)
    if c < 256 {
      assert_eq(stats[0], 1L)
      assert_eq(stats[1], 0L)
      assert_eq(stats[2], 0L)
      assert_eq(stats[6], 1L)
      assert_eq(stats[7], 1L)
    } else {
      assert_eq(stats[0], 0L)
      assert_eq(stats[1], 1L)
      assert_eq(stats[2], 3L)
      assert_eq(stats[3], 0L)
      assert_eq(stats[4], 0L)
      assert_eq(stats[6], 4L)
      assert_eq(stats[7], 4L)
    }
  }

  // 3) Threshold checked BEFORE 32-thread cap:
  // threads=65, count=4096 (< 65*64=4160) -> serial; count=4160 -> parallel capped at 32 (31 workers)
  let st4096 = FixedArray::make(4096, 1U)
  let in4096 = FixedArray::make(4096, 2U)
  let out4096 = FixedArray::make(4096, 0U)
  assert_eq(
    c_fool_native_cpu_eval_with_stats(
      1, 1, st4096, in4096, 4096, out4096, 65, stats,
    ),
    0,
  )
  assert_eq(stats[0], 1L)
  assert_eq(stats[1], 0L)
  assert_eq(stats[6], 1L)

  let st4160 = FixedArray::make(4160, 1U)
  let in4160 = FixedArray::make(4160, 2U)
  let out4160 = FixedArray::make(4160, 0U)
  assert_eq(
    c_fool_native_cpu_eval_with_stats(
      1, 1, st4160, in4160, 4160, out4160, 65, stats,
    ),
    0,
  )
  assert_eq(stats[0], 0L)
  assert_eq(stats[1], 1L)
  assert_eq(stats[2], 31L)
  assert_eq(stats[6], 32L)
  assert_eq(stats[7], 32L)

  // 4) Fractional multi-batch (1000 split by 333 -> 333, 333, 333 parallel + 1 serial)
  let tb = TimingBreakdown::new()
  for bsz in [333, 333, 333, 1] {
    let st = FixedArray::make(bsz, 7U)
    let inp = FixedArray::make(bsz, 11U)
    let out = FixedArray::make(bsz, 0U)
    assert_eq(
      c_fool_native_cpu_eval_with_stats(1, 1, st, inp, bsz, out, 4, stats),
      0,
    )
    tb.record_cpu_stats(stats)
  }
  assert_eq(tb.cpu_parallel_calls, 3L)
  assert_eq(tb.cpu_serial_calls, 1L)
  assert_eq(tb.cpu_workers_created_total, 9L)
  assert_eq(tb.cpu_effective_threads_max, 4L)

  // 5) Sparse pthread_create failure (bit 1 fails, bits 2 & 3 succeed) + oracle equivalence
  let n_fail = 300
  let sf = FixedArray::make(n_fail, 0U)
  let inf = FixedArray::make(n_fail, 0U)
  let outf = FixedArray::make(n_fail, 0U)
  let expf = FixedArray::make(n_fail, 0U)
  for i = 0; i < n_fail; i = i + 1 {
    sf[i] = (i * 17 + 5).reinterpret_as_uint()
    inf[i] = (i * 31 + 9).reinterpret_as_uint()
  }
  let _ = @machine.oracle_backend(1, 1, sf, inf, n_fail, expf)
  assert_eq(
    c_fool_native_cpu_eval_test_fail_mask(
      1, 1, sf, inf, n_fail, outf, 4, 2U, stats,
    ),
    0,
  )
  assert_eq(stats[1], 1L)
  assert_eq(stats[2], 2L)
  assert_eq(stats[3], 1L)
  assert_eq(stats[4], 1L)
  assert_eq(stats[6], 3L)
  for i = 0; i < n_fail; i = i + 1 {
    assert_eq(outf[i], expf[i])
  }
}
