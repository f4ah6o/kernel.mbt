///|
/// Phase 8C scheduler & virtual clock regression tests.

///|
fn make_idle_machine(start_ns : Int64) -> Machine {
  let m = Machine::new(mem_size=65536, realtime_ns=start_ns)
  // Minimal valid init_pid so state transitions work cleanly in pool tests.
  let pid = m.kernel.spawn()
  m.init_pid = pid
  m.state = Blocked(@proc.WaitReason::PtyRead(0))
  m
}

///|
fn make_running_machine(start_ns : Int64) -> Machine {
  let m = make_idle_machine(start_ns)
  m.state = Running
  m
}

///|
test "phase8c: ready queue ABA and same-gen stale entry prevention" {
  let t0 = 1_700_000_000_000_000_000L
  let pool = MachinePool::new(initial_capacity=8, start_time_ns=t0)
  // 1. Add Running machine A -> enqueued at slot 0, gen 1.
  let id_a = pool.add(make_running_machine(t0))
  assert_eq(pool.ready_count(), 1)
  // 2. Destroy A while still in ready queue -> live_ready_count must drop to 0.
  assert_true(pool.destroy(id_a))
  assert_eq(pool.ready_count(), 0)
  // 3. Reuse slot 0 with Blocked machine B (gen 2).
  let id_b = pool.add(make_idle_machine(t0))
  assert_eq(id_b.index, id_a.index)
  assert_true(id_b.gen > id_a.gen)
  assert_eq(pool.ready_count(), 0)
  // 4. Wake B -> enqueued at gen 2. Stale gen-1 entry must NOT corrupt B's in_ready flag.
  assert_true(pool.wake(id_b))
  assert_eq(pool.ready_count(), 1)
  // 5. Same-gen stale entry: put B to sleep while ready -> ready_count must drop to 0.
  assert_true(pool.sleep_for(id_b, 50L))
  assert_eq(pool.ready_count(), 0)
  // 6. run_round must not execute sleeping B despite earlier stale entries in ring buffer.
  assert_eq(pool.run_round(budget_per_machine=10, max_machines=16), 0)
  match pool.get(id_b) {
    Some(m) => assert_eq(m.state(), Sleeping(t0 + 50L))
    None => fail("B must still exist")
  }
}

///|
test "phase8c: timer invalidation on wake, re-sleep, destroy, and FIFO tie-break" {
  let t0 = 1_000_000L
  let pool = MachinePool::new(initial_capacity=8, start_time_ns=t0)
  let a = pool.add(make_idle_machine(t0))
  let b = pool.add(make_idle_machine(t0))
  // A sleeps for 100ns, then is woken early and re-slept for 500ns.
  assert_true(pool.sleep_for(a, 100L))
  assert_true(pool.wake(a))
  assert_true(pool.sleep_for(a, 500L))
  // B sleeps for 100ns, then is destroyed; slot reused by C sleeping for 500ns.
  assert_true(pool.sleep_for(b, 100L))
  assert_true(pool.destroy(b))
  let c = pool.add(make_idle_machine(t0))
  assert_eq(c.index, b.index)
  assert_true(pool.sleep_for(c, 500L))
  // Advancing by 100ns must wake 0 machines (both old 100ns timers are invalidated).
  assert_eq(pool.advance_time(100L), 0)
  assert_eq(pool.ready_count(), 0)
  // Advancing by 400ns more (total 500ns) must wake both A and C in FIFO order.
  assert_eq(pool.advance_time(400L), 2)
  assert_eq(pool.ready_count(), 2)
  assert_eq(pool.get(a).unwrap().state(), Running)
  assert_eq(pool.get(c).unwrap().state(), Running)
}

///|
test "phase8c: virtual clock invariance across advance_time granularity" {
  let t0 = 1_700_000_000_000_000_000L
  // Pool 1: single 100ns advance
  let p1 = MachinePool::new(start_time_ns=t0)
  let id1 = p1.add(make_idle_machine(t0))
  assert_true(p1.sleep_for(id1, 100L))
  assert_eq(p1.advance_time(100L), 1)
  let m1 = p1.get(id1).unwrap()
  // Pool 2: 10 x 10ns advances
  let p2 = MachinePool::new(start_time_ns=t0)
  let id2 = p2.add(make_idle_machine(t0))
  assert_true(p2.sleep_for(id2, 100L))
  let mut total_woken = 0
  for _i = 0; _i < 10; _i = _i + 1 {
    total_woken = total_woken + p2.advance_time(10L)
  }
  assert_eq(total_woken, 1)
  let m2 = p2.get(id2).unwrap()
  assert_eq(m1.kernel().realtime_ns(), m2.kernel().realtime_ns())
  assert_eq(m1.kernel().monotonic_ns(), m2.kernel().monotonic_ns())
  assert_eq(m1.kernel().realtime_ns(), t0 + 100L)
  assert_eq(m1.kernel().monotonic_ns(), 100L)
  // Also verify wake via deliver_input syncs clock accurately after time passes.
  let id3 = p2.add(make_idle_machine(t0 + 100L))
  assert_eq(p2.advance_time(250L), 0)
  assert_true(p2.wake(id3))
  let m3 = p2.get(id3).unwrap()
  assert_eq(m3.kernel().realtime_ns(), t0 + 350L)
  assert_eq(m3.kernel().monotonic_ns(), 250L)
}

///|
test "phase8c: terminal state guards and saturating overflow/non-positive guards" {
  let t0 = 1_700_000_000_000_000_000L
  let pool = MachinePool::new(start_time_ns=t0)
  let m = make_idle_machine(t0)
  m.state = Exited(0)
  let id_exited = pool.add(m)
  assert_false(pool.wake(id_exited))
  assert_false(pool.sleep_for(id_exited, 100L))
  assert_eq(pool.deliver_input(id_exited, b"hi\n"), 0)
  assert_eq(pool.ready_count(), 0)
  // Non-positive duration / delta guards
  let id_live = pool.add(make_idle_machine(t0))
  assert_false(pool.sleep_for(id_live, 0L))
  assert_false(pool.sleep_for(id_live, -50L))
  assert_eq(pool.advance_time(0L), 0)
  assert_eq(pool.advance_time(-100L), 0)
  assert_eq(pool.now_ns(), t0)
  // Saturating overflow guard: huge sleep must NOT wrap negative and expire early.
  assert_true(pool.sleep_for(id_live, 0x7FFF_FFFF_FFFF_FFFFL))
  assert_eq(pool.advance_time(1_000_000L), 0)
  assert_eq(pool.ready_count(), 0)
}

///|
/// Reference oracle scheduler for randomized differential testing.
#derive(Eq, Debug)
enum RefState {
  RefBlocked
  RefReady
  RefSleeping(Int64)
  RefDead
}

///|
struct RefSlot {
  id : MachineId
  mut state : RefState
  mut mono_ns : Int64
  mut last_sync_ns : Int64
}

///|
fn xorshift64(s : Int64) -> Int64 {
  let mut x = s
  x = x ^ (x << 13)
  x = x ^ (x.reinterpret_as_uint64() >> 7).reinterpret_as_int64()
  x = x ^ (x << 17)
  x
}

///|
test "phase8c: 1500-step fixed-seed randomized differential test vs RefScheduler" {
  let t0 = 1_000_000L
  let pool = MachinePool::new(initial_capacity=16, start_time_ns=t0)
  let refs : Array[RefSlot] = []
  let mut rng = 0x5EED_C0DE_1234_5678L
  let mut ref_now = t0
  for step = 0; step < 1500; step = step + 1 {
    rng = xorshift64(rng)
    let op = (rng & 0x7FFF_FFFFL).to_int() % 6
    if op == 0 && refs.length() < 48 {
      // Spawn idle or running machine
      let start_running = ((rng >> 8) & 1L) == 1L
      let m = if start_running {
        make_running_machine(ref_now)
      } else {
        make_idle_machine(ref_now)
      }
      let id = pool.add(m)
      refs.push({
        id,
        state: if start_running {
          RefReady
        } else {
          RefBlocked
        },
        mono_ns: 0L,
        last_sync_ns: ref_now,
      })
    } else if op == 1 && !refs.is_empty() {
      // Destroy random slot (may already be dead -> must return false)
      let k = ((rng >> 4) & 0x7FFF_FFFFL).to_int() % refs.length()
      let r = refs[k]
      let ok = pool.destroy(r.id)
      let expected_ok = r.state != RefDead
      assert_eq(ok, expected_ok)
      r.state = RefDead
    } else if op == 2 && !refs.is_empty() {
      // Wake random slot
      let k = ((rng >> 4) & 0x7FFF_FFFFL).to_int() % refs.length()
      let r = refs[k]
      let ok = pool.wake(r.id)
      let expected_ok = r.state != RefDead
      assert_eq(ok, expected_ok)
      if expected_ok {
        r.mono_ns = r.mono_ns + (ref_now - r.last_sync_ns)
        r.last_sync_ns = ref_now
        r.state = RefReady
      }
    } else if op == 3 && !refs.is_empty() {
      // Sleep random slot for duration in [-5, 50]
      let k = ((rng >> 4) & 0x7FFF_FFFFL).to_int() % refs.length()
      let dur = (((rng >> 12) & 0x3FL).to_int() - 5).to_int64()
      let r = refs[k]
      let ok = pool.sleep_for(r.id, dur)
      let expected_ok = r.state != RefDead && dur > 0L
      assert_eq(ok, expected_ok)
      if expected_ok {
        r.mono_ns = r.mono_ns + (ref_now - r.last_sync_ns)
        r.last_sync_ns = ref_now
        r.state = RefSleeping(ref_now + dur)
      }
    } else if op == 4 {
      // Advance time by delta in [-2, 25]
      let delta = (((rng >> 10) & 0x1FL).to_int() - 2).to_int64()
      let woken = pool.advance_time(delta)
      let mut expected_woken = 0
      if delta > 0L {
        ref_now = ref_now + delta
        for r in refs {
          match r.state {
            RefSleeping(target) =>
              if target <= ref_now {
                r.mono_ns = r.mono_ns + (ref_now - r.last_sync_ns)
                r.last_sync_ns = ref_now
                r.state = RefReady
                expected_woken = expected_woken + 1
              }
            _ => ()
          }
        }
      }
      assert_eq(woken, expected_woken)
    } else {
      // Check invariants across all slots
      let mut ref_alive = 0
      let mut ref_ready = 0
      for r in refs {
        match r.state {
          RefDead => assert_true(pool.get(r.id) is None)
          RefReady => {
            ref_alive = ref_alive + 1
            ref_ready = ref_ready + 1
            let m = pool.get(r.id).unwrap()
            assert_eq(m.state(), Running)
            assert_eq(m.kernel().monotonic_ns(), r.mono_ns)
          }
          RefBlocked => {
            ref_alive = ref_alive + 1
            let m = pool.get(r.id).unwrap()
            match m.state() {
              Blocked(_) => ()
              _ => fail("expected Blocked")
            }
          }
          RefSleeping(target) => {
            ref_alive = ref_alive + 1
            let m = pool.get(r.id).unwrap()
            assert_eq(m.state(), Sleeping(target))
          }
        }
      }
      assert_eq(pool.alive_count(), ref_alive)
      assert_eq(pool.ready_count(), ref_ready)
      assert_eq(pool.now_ns(), ref_now)
    }
  }
}
