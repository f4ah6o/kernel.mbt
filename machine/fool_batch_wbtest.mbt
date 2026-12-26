///|
/// Cross-target (native, js, wasm-gc) verification suite for P1, P2, and P5:
/// - 1-guest & 17-guest 3-round closed loop with RV32 guest memory state & input derivation
/// - Edge vectors (0, 0xFFFFFFFF, 0x80000000), swapped function, swapped-response detection
/// - Negative controls: stale gen after destroy/reuse, duplicate, dropped, truncated,
///   corrupted/mismatched fn_id/round/seq, mixed fn_id coalescing isolation
/// - Quiescent snapshot vs rejected in-flight snapshot
/// - Order & batch-width determinism (sequential, reverse, shuffled, non-divisors)
/// - Snapshot branching & single-guest failure rerun

///|
fn run_guests_to_done(
  pool : MachinePool,
  rt : FoolBatchRuntime,
  mids : Array[MachineId],
  order : Array[Int32],
  backend : (
    Int32,
    Int32,
    FixedArray[UInt32],
    FixedArray[UInt32],
    Int32,
    FixedArray[UInt32],
  ) -> Result[Unit, String],
) -> Result[Array[FoolDoneFrame?], String] {
  let n = mids.length()
  let dones : Array[FoolDoneFrame?] = Array::make(n, None)
  let mut completed = 0
  let mut steps = 0
  while completed < n && steps < 1000 {
    steps += 1
    let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=n * 8 + 32)
    for k = 0; k < order.length(); k = k + 1 {
      let idx = order[k]
      if dones[idx] is Some(_) {
        continue
      }
      match rt.poll_guest(pool, mids[idx]) {
        Ok(Some(d)) => {
          dones[idx] = Some(d)
          completed += 1
        }
        Ok(None) => ()
        Err(e) => return Err(e)
      }
      let _ = match rt.flush(pool, false, backend) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
    }
    let _ = match rt.flush(pool, true, backend) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
  }
  if completed != n {
    return Err("not all guests completed")
  }
  Ok(dones)
}

///|
test "p1 1-guest 3-round closed loop edge vectors and swapped function" {
  let tmpl = build_fool_guest_template().unwrap()
  assert_true(tmpl.committed_pages() <= 3)

  let cases : Array[(Int32, Int32, Int32, UInt32, UInt32)] = [
    (FN_XORSHIFT32_STEP, 3, 1, 0U, 0U),
    (FN_XORSHIFT32_STEP, 3, 1, 0xFFFF_FFFFU, 0xFFFF_FFFFU),
    (FN_XORSHIFT32_STEP, 3, 1, 0x8000_0000U, 1U),
    (FN_XORSHIFT32_CHAIN, 3, 8, 0x1234_5678U, 0x9ABC_DEF0U),
    (FN_ALT_MIX32_STEP, 3, 1, 0xDEAD_BEEFU, 0xCAFE_BABEU),
  ]
  for c in cases {
    let (fn_id, rounds, iters, st0, in0) = c
    let pool = MachinePool::new(initial_capacity=2)
    let mid = pool.spawn_from_template(tmpl)
    let rt = FoolBatchRuntime::new(max_in_flight=4, target_batch_size=1)
    assert_true(
      rt.submit_init(pool, mid, fn_id, rounds, iters, st0, in0) is Ok(_),
    )
    let dones = run_guests_to_done(pool, rt, [mid], [0], oracle_backend).unwrap()
    let d = dones[0].unwrap()
    let (exp_st, exp_in, exp_chk) = oracle_run_guest_rounds(
      fn_id, rounds, iters, st0, in0,
    ).unwrap()
    assert_eq(d.fn_id, fn_id)
    assert_eq(d.rounds, rounds)
    assert_eq(d.final_state, exp_st)
    assert_eq(d.final_input, exp_in)
    assert_eq(d.checksum, exp_chk)
    // Guest must return cleanly to Blocked(PipeRead(0)) and be snapshottable
    assert_true(rt.try_snapshot_quiescent(pool, mid) is Ok(_))
  }
}

///|
test "p1 17-guest closed loop and deliberate response swap detection" {
  let tmpl = build_fool_guest_template().unwrap()
  let n = 17
  let pool = MachinePool::new(initial_capacity=n)
  let mids : Array[MachineId] = []
  let order : Array[Int32] = []
  let rt = FoolBatchRuntime::new(max_in_flight=8, target_batch_size=5)
  for i = 0; i < n; i = i + 1 {
    let mid = pool.spawn_from_template(
      tmpl,
      rng_seed_override=Some((i + 1).to_int64()),
    )
    mids.push(mid)
    order.push(i)
    let st0 = (i * 0x10001 + 1).reinterpret_as_uint()
    let in0 = (i * 17 + 3).reinterpret_as_uint()
    assert_true(
      rt.submit_init(pool, mid, FN_XORSHIFT32_STEP, 3, 1, st0, in0) is Ok(_),
    )
  }
  // Poll all 17 ready guests before flushing to exercise max_in_flight=8 backpressure
  let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=n * 8 + 32)
  for i = 0; i < n; i = i + 1 {
    assert_true(rt.poll_guest(pool, mids[i]) is Ok(None))
  }
  assert_true(rt.stats().backpressure_stalls > 0L)
  let dones = run_guests_to_done(pool, rt, mids, order, oracle_backend).unwrap()
  assert_true(rt.stats().partial_flushes > 0L)
  for i = 0; i < n; i = i + 1 {
    let d = dones[i].unwrap()
    let st0 = (i * 0x10001 + 1).reinterpret_as_uint()
    let in0 = (i * 17 + 3).reinterpret_as_uint()
    let (exp_st, exp_in, exp_chk) = oracle_run_guest_rounds(
      FN_XORSHIFT32_STEP,
      3,
      1,
      st0,
      in0,
    ).unwrap()
    assert_eq(d.final_state, exp_st)
    assert_eq(d.final_input, exp_in)
    assert_eq(d.checksum, exp_chk)
  }

  // Deliberate swap negative control: swap outputs of index 0 and 1 in backend
  let pool2 = MachinePool::new(initial_capacity=4)
  let m0 = pool2.spawn_from_template(tmpl)
  let m1 = pool2.spawn_from_template(tmpl)
  let rt2 = FoolBatchRuntime::new(max_in_flight=4, target_batch_size=2)
  assert_true(
    rt2.submit_init(pool2, m0, FN_XORSHIFT32_STEP, 3, 1, 1U, 2U) is Ok(_),
  )
  assert_true(
    rt2.submit_init(pool2, m1, FN_XORSHIFT32_STEP, 3, 1, 100U, 200U) is Ok(_),
  )
  let swapped_backend = fn(
    fn_id : Int32,
    iters : Int32,
    states : FixedArray[UInt32],
    inputs : FixedArray[UInt32],
    count : Int32,
    out : FixedArray[UInt32],
  ) -> Result[Unit, String] {
    let _ = oracle_backend(fn_id, iters, states, inputs, count, out)
    if count >= 2 {
      let tmp = out[0]
      out[0] = out[1]
      out[1] = tmp
    }
    Ok(())
  }
  let bad_dones = run_guests_to_done(
    pool2,
    rt2,
    [m0, m1],
    [0, 1],
    swapped_backend,
  ).unwrap()
  let (e0, _, _) = oracle_run_guest_rounds(FN_XORSHIFT32_STEP, 3, 1, 1U, 2U).unwrap()
  let (e1, _, _) = oracle_run_guest_rounds(FN_XORSHIFT32_STEP, 3, 1, 100U, 200U).unwrap()
  assert_true(bad_dones[0].unwrap().final_state != e0)
  assert_true(bad_dones[1].unwrap().final_state != e1)
}

///|
test "p2 negative controls stale gen duplicate dropped truncated corrupted mixed fn" {
  let tmpl = build_fool_guest_template().unwrap()

  // 1) Stale generation after destroy + slot reuse
  let pool = MachinePool::new(initial_capacity=2)
  let old_mid = pool.spawn_from_template(tmpl)
  let rt = FoolBatchRuntime::new(max_in_flight=4, target_batch_size=4)
  assert_true(
    rt.submit_init(pool, old_mid, FN_XORSHIFT32_STEP, 3, 1, 11U, 22U) is Ok(_),
  )
  let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt.poll_guest(pool, old_mid) is Ok(None))
  assert_true(rt.is_in_flight(old_mid))
  // In-flight snapshot MUST be rejected
  assert_true(rt.try_snapshot_quiescent(pool, old_mid) is Err(_))
  // Destroy old guest and reuse slot
  assert_true(pool.destroy(old_mid))
  let new_mid = pool.spawn_from_template(tmpl)
  assert_eq(new_mid.index, old_mid.index)
  assert_true(new_mid.gen != old_mid.gen)
  // Delivering old response to old_mid or new_mid MUST be rejected
  assert_true(
    rt.deliver_response(pool, old_mid, FN_XORSHIFT32_STEP, 0, 0, 999U) is Err(_),
  )
  assert_true(
    rt.deliver_response(pool, new_mid, FN_XORSHIFT32_STEP, 0, 0, 999U) is Err(_),
  )

  // 2) Duplicate delivery & mismatched metadata rejected
  assert_true(
    rt.submit_init(pool, new_mid, FN_XORSHIFT32_STEP, 3, 1, 5U, 6U) is Ok(_),
  )
  let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt.poll_guest(pool, new_mid) is Ok(None))
  // Wrong fn_id rejected
  assert_true(
    rt.deliver_response(pool, new_mid, FN_ALT_MIX32_STEP, 0, 0, 1U) is Err(_),
  )
  // Wrong round rejected
  assert_true(
    rt.deliver_response(pool, new_mid, FN_XORSHIFT32_STEP, 1, 0, 1U) is Err(_),
  )
  // Valid delivery succeeds once
  let r0 = oracle_xorshift32_step(5U, 6U)
  assert_true(
    rt.deliver_response(pool, new_mid, FN_XORSHIFT32_STEP, 0, 0, r0) is Ok(_),
  )
  // Second (duplicate) delivery rejected
  assert_true(
    rt.deliver_response(pool, new_mid, FN_XORSHIFT32_STEP, 0, 0, r0) is Err(_),
  )

  // 3) Dropped response leaves guest blocked (never completes)
  let pool_drop = MachinePool::new(initial_capacity=2)
  let md = pool_drop.spawn_from_template(tmpl)
  let rt_drop = FoolBatchRuntime::new(max_in_flight=4, target_batch_size=4)
  assert_true(
    rt_drop.submit_init(pool_drop, md, FN_XORSHIFT32_STEP, 3, 1, 7U, 8U)
    is Ok(_),
  )
  let _ = pool_drop.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt_drop.poll_guest(pool_drop, md) is Ok(None))
  assert_true(pool_drop.get(md).unwrap().state() is Blocked(PipeRead(0)))

  // 4) Truncated & corrupted RESP frame causes guest to fail-closed (exit 99)
  let pool_bad = MachinePool::new(initial_capacity=2)
  let mb = pool_bad.spawn_from_template(tmpl)
  let rt_bad = FoolBatchRuntime::new(max_in_flight=4, target_batch_size=4)
  assert_true(
    rt_bad.submit_init(pool_bad, mb, FN_XORSHIFT32_STEP, 3, 1, 9U, 10U) is Ok(_),
  )
  let _ = pool_bad.run_until_idle(budget_per_machine=5000, max_turns=8)
  let _ = fool_pipe_read(pool_bad.get(mb).unwrap(), FOOL_OUT_PIPE_ID, 28)
  // Write truncated 8-byte response directly into pipe
  let _ = fool_pipe_write(
    pool_bad.get(mb).unwrap(),
    FOOL_IN_PIPE_ID,
    b"\x03\x00\x01\x00\x01\x00\x00\x00",
  )
  let _ = pool_bad.wake(mb)
  let _ = pool_bad.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_eq(pool_bad.get(mb).unwrap().state(), Exited(99))

  // 5) Mixed fn_id + iters coalescing isolation
  let pool_mix = MachinePool::new(initial_capacity=6)
  let rt_mix = FoolBatchRuntime::new(max_in_flight=6, target_batch_size=3)
  let mm : Array[MachineId] = []
  let specs : Array[(Int32, Int32, UInt32, UInt32)] = [
    (FN_XORSHIFT32_STEP, 1, 1U, 2U),
    (FN_ALT_MIX32_STEP, 1, 3U, 4U),
    (FN_XORSHIFT32_CHAIN, 4, 5U, 6U),
    (FN_XORSHIFT32_STEP, 1, 7U, 8U),
    (FN_ALT_MIX32_STEP, 1, 9U, 10U),
    (FN_XORSHIFT32_CHAIN, 16, 11U, 12U),
  ]
  let ord : Array[Int32] = []
  for i = 0; i < specs.length(); i = i + 1 {
    let mid = pool_mix.spawn_from_template(tmpl)
    mm.push(mid)
    ord.push(i)
    let (fn_id, iters, s0, i0) = specs[i]
    assert_true(
      rt_mix.submit_init(pool_mix, mid, fn_id, 3, iters, s0, i0) is Ok(_),
    )
  }
  let mix_dones = run_guests_to_done(pool_mix, rt_mix, mm, ord, oracle_backend).unwrap()
  for i = 0; i < specs.length(); i = i + 1 {
    let (fn_id, iters, s0, i0) = specs[i]
    let (es, ei, ec) = oracle_run_guest_rounds(fn_id, 3, iters, s0, i0).unwrap()
    let d = mix_dones[i].unwrap()
    assert_eq(d.final_state, es)
    assert_eq(d.final_input, ei)
    assert_eq(d.checksum, ec)
  }
}

///|
test "p2 order and batch-width determinism across sequential reverse shuffled" {
  let tmpl = build_fool_guest_template().unwrap()
  let n = 17
  let seq_ord : Array[Int32] = []
  let rev_ord : Array[Int32] = []
  let shuf_ord : Array[Int32] = []
  for i = 0; i < n; i = i + 1 {
    seq_ord.push(i)
    rev_ord.push(n - 1 - i)
    shuf_ord.push((i * 7 + 3) % n)
  }
  let configs : Array[(Array[Int32], Int32)] = [
    (seq_ord, 1),
    (rev_ord, 3),
    (shuf_ord, 7),
    (shuf_ord, 17),
  ]
  let mut baseline : Array[FoolDoneFrame?] = []
  for c_idx = 0; c_idx < configs.length(); c_idx = c_idx + 1 {
    let (ord, bw) = configs[c_idx]
    let pool = MachinePool::new(initial_capacity=n)
    let rt = FoolBatchRuntime::new(max_in_flight=n, target_batch_size=bw)
    let mids : Array[MachineId] = []
    for i = 0; i < n; i = i + 1 {
      let mid = pool.spawn_from_template(tmpl)
      mids.push(mid)
      let st0 = (i * 31 + 101).reinterpret_as_uint()
      let in0 = (i * 13 + 7).reinterpret_as_uint()
      assert_true(
        rt.submit_init(pool, mid, FN_XORSHIFT32_STEP, 3, 1, st0, in0) is Ok(_),
      )
    }
    let dones = run_guests_to_done(pool, rt, mids, ord, oracle_backend).unwrap()
    if c_idx == 0 {
      baseline = dones
    } else {
      for i = 0; i < n; i = i + 1 {
        assert_eq(dones[i], baseline[i])
      }
    }
  }
}

///|
test "p5 snapshot branching and single-guest failure rerun" {
  let tmpl = build_fool_guest_template().unwrap()
  let pool = MachinePool::new(initial_capacity=4)
  let mid = pool.spawn_from_template(tmpl)
  let rt = FoolBatchRuntime::new(max_in_flight=4, target_batch_size=1)

  // Complete session 1 (3 rounds) -> guest returns cleanly to quiescent Blocked(PipeRead(0))
  assert_true(
    rt.submit_init(pool, mid, FN_XORSHIFT32_STEP, 3, 1, 0x1111U, 0x2222U)
    is Ok(_),
  )
  let d1 = run_guests_to_done(pool, rt, [mid], [0], oracle_backend).unwrap()[0].unwrap()
  let snap = rt.try_snapshot_quiescent(pool, mid).unwrap()

  // Branch A: run xorshift32_step from d1.final_state
  let branch_a = pool.add(Machine::from_snapshot(snap))
  // Branch B: run alt_mix32_step from d1.final_state
  let branch_b = pool.add(Machine::from_snapshot(snap))

  assert_true(
    rt.submit_init(
      pool,
      branch_a,
      FN_XORSHIFT32_STEP,
      3,
      1,
      d1.final_state,
      0xAAA1U,
    )
    is Ok(_),
  )
  assert_true(
    rt.submit_init(
      pool,
      branch_b,
      FN_ALT_MIX32_STEP,
      3,
      1,
      d1.final_state,
      0xBBB2U,
    )
    is Ok(_),
  )
  let bdones = run_guests_to_done(
    pool,
    rt,
    [branch_a, branch_b],
    [0, 1],
    oracle_backend,
  ).unwrap()
  let da = bdones[0].unwrap()
  let db = bdones[1].unwrap()
  let (ea, _, _) = oracle_run_guest_rounds(
    FN_XORSHIFT32_STEP,
    3,
    1,
    d1.final_state,
    0xAAA1U,
  ).unwrap()
  let (eb, _, _) = oracle_run_guest_rounds(
    FN_ALT_MIX32_STEP,
    3,
    1,
    d1.final_state,
    0xBBB2U,
  ).unwrap()
  assert_eq(da.final_state, ea)
  assert_eq(db.final_state, eb)
  assert_true(da.final_state != db.final_state)

  // Single-guest failure rerun: corrupt branch_a by feeding bad frame -> Exited(99),
  // then restore from `snap` and rerun cleanly without affecting branch_b!
  let _ = fool_pipe_write(
    pool.get(branch_a).unwrap(),
    FOOL_IN_PIPE_ID,
    b"\xFF\xFF\xFF\xFF\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
  )
  let _ = pool.wake(branch_a)
  let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_eq(pool.get(branch_a).unwrap().state(), Exited(99))

  pool.get(branch_a).unwrap().restore(snap)
  assert_true(rt.try_snapshot_quiescent(pool, branch_a) is Ok(_))
  assert_true(
    rt.submit_init(
      pool,
      branch_a,
      FN_XORSHIFT32_STEP,
      3,
      1,
      d1.final_state,
      0xAAA1U,
    )
    is Ok(_),
  )
  let rerun = run_guests_to_done(pool, rt, [branch_a], [0], oracle_backend).unwrap()[0].unwrap()
  assert_eq(rerun.final_state, ea)
}

///|
test "r2 repro max_in_flight slot leak and stall on destroy reuse" {
  let tmpl = build_fool_guest_template().unwrap()
  let pool = MachinePool::new(initial_capacity=2)
  let mid_a = pool.spawn_from_template(tmpl)
  let rt = FoolBatchRuntime::new(max_in_flight=2, target_batch_size=2)
  assert_true(
    rt.submit_init(pool, mid_a, FN_XORSHIFT32_STEP, 3, 1, 1U, 2U) is Ok(_),
  )
  let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt.poll_guest(pool, mid_a) is Ok(None))
  assert_eq(rt.in_flight_count(), 1)
  assert_true(pool.destroy(mid_a))
  let mid_b = pool.spawn_from_template(tmpl)
  assert_eq(mid_b.index, mid_a.index)
  assert_true(mid_b.gen != mid_a.gen)
  assert_true(
    rt.submit_init(pool, mid_b, FN_XORSHIFT32_STEP, 3, 1, 3U, 4U) is Ok(_),
  )
  let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt.poll_guest(pool, mid_b) is Ok(None))
  // A's orphaned slot must have been reclaimed once so in_flight_count == 1
  assert_eq(rt.in_flight_count(), 1)

  // At max_in_flight=1, destroying A must allow B to make progress
  let pool1 = MachinePool::new(initial_capacity=2)
  let a1 = pool1.spawn_from_template(tmpl)
  let rt1 = FoolBatchRuntime::new(max_in_flight=1, target_batch_size=1)
  assert_true(
    rt1.submit_init(pool1, a1, FN_XORSHIFT32_STEP, 3, 1, 1U, 2U) is Ok(_),
  )
  let _ = pool1.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt1.poll_guest(pool1, a1) is Ok(None))
  assert_true(pool1.destroy(a1))
  let b1 = pool1.spawn_from_template(tmpl)
  assert_true(
    rt1.submit_init(pool1, b1, FN_XORSHIFT32_STEP, 3, 1, 3U, 4U) is Ok(_),
  )
  let _ = pool1.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt1.poll_guest(pool1, b1) is Ok(None))
  assert_true(rt1.is_in_flight(b1))
}

///|
test "r2 repro deliver_response must not clear in_flight before write" {
  let tmpl = build_fool_guest_template().unwrap()
  let pool = MachinePool::new(initial_capacity=2)
  let mid = pool.spawn_from_template(tmpl)
  let rt = FoolBatchRuntime::new(max_in_flight=2, target_batch_size=2)
  assert_true(
    rt.submit_init(pool, mid, FN_XORSHIFT32_STEP, 3, 1, 1U, 2U) is Ok(_),
  )
  let _ = pool.run_until_idle(budget_per_machine=5000, max_turns=8)
  assert_true(rt.poll_guest(pool, mid) is Ok(None))
  assert_eq(rt.in_flight_count(), 1)
  let filler = Bytes::make(4096, b'\x00')
  let m = pool.get(mid).unwrap()
  for _i = 0; _i < 16; _i = _i + 1 {
    let _ = fool_pipe_write(m, FOOL_IN_PIPE_ID, filler)
  }
  assert_true(
    rt.deliver_response(pool, mid, FN_XORSHIFT32_STEP, 0, 0, 123U) is Err(_),
  )
  assert_true(rt.is_in_flight(mid))
  assert_eq(rt.in_flight_count(), 1)
}

///|
test "r2 repro mid-flight double init must be rejected" {
  let tmpl = build_fool_guest_template().unwrap()
  let pool = MachinePool::new(initial_capacity=2)
  let mid = pool.spawn_from_template(tmpl)
  let rt = FoolBatchRuntime::new(max_in_flight=2, target_batch_size=2)
  assert_true(
    rt.submit_init(pool, mid, FN_XORSHIFT32_STEP, 3, 1, 1U, 2U) is Ok(_),
  )
  assert_true(
    rt.submit_init(pool, mid, FN_XORSHIFT32_STEP, 3, 1, 3U, 4U) is Err(_),
  )
}
