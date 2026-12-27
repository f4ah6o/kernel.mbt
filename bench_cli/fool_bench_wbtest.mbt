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
test "select_fool_backend and used_threads boundary cases" {
  let cases : Array[(Int32, Int32, Int32, String, Int32)] = [
    (1, 64, 32, "cpu-1t", 1),
    (1, 4096, 256, "cpu-1t", 1),
    (2, 127, 32, "cpu-1t", 1),
    (2, 128, 31, "cpu-1t", 1),
    (2, 128, 32, "cpu-mt", 2),
    (4, 255, 32, "cpu-1t", 1),
    (4, 256, 32, "cpu-mt", 4),
    (64, 4095, 32, "cpu-1t", 1),
    (64, 4096, 32, "cpu-mt", 32),
    (65, 4159, 32, "cpu-1t", 1),
    (65, 4160, 32, "cpu-mt", 32),
    (128, 8191, 32, "cpu-1t", 1),
    (128, 8192, 32, "cpu-mt", 32),
    (128, 8192, 33, "cpu-mt", 32),
  ]
  for c in cases {
    let (threads, batch, iters, exp, exp_used) = c
    let (sel, reason) = select_fool_backend("auto", batch, iters, threads)
    assert_eq(sel, exp)
    assert_eq(compute_used_threads(sel, threads), exp_used)
    if exp == "cpu-mt" {
      assert_eq(reason, "auto_heavy_parallel_cpu_threshold")
    } else {
      assert_eq(reason, "auto_default_verified_cpu_low_overhead")
    }
  }
  let (ov, ov_reason) = select_fool_backend("wasm-batch", 8192, 256, 128)
  assert_eq(ov, "wasm-batch")
  assert_eq(ov_reason, "explicit_override")
  assert_eq(compute_used_threads(ov, 128), 1)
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
}

