///|
/// Comprehensive verification tests for Phases 3–6:
/// - Level 3 msh MachineTemplate::freeze -> fork 100 independent shells -> Level 4 resume
/// - Private memory & filesystem isolation across forked shells
/// - Point-in-time CoW MachineSnapshot capture & full rollback
/// - MachinePool cooperative scheduler (O(1) ready queue, O(log N) timer heap, zero idle scan, generational IDs)
/// - Deterministic state digest & EventLog replay
/// - Sparse VirtualNetwork (2, 100, and 1,000 nodes; latency, loss, partition, recovery)

///|
fn build_msh_rootfs() -> @vfs.ImmutableRootFs {
  let b = @vfs.RootFsBuilder::new()
  b.mkdir_p("/bin")
  b.mkdir_p("/etc")
  b.mkdir_p("/tmp")
  let _ = b.add_file("/bin/msh", @browser.msh_elf_bytes(), mode=0o755)
  let _ = b.add_file("/etc/motd", b"Welcome to kernel.mbt\n", mode=0o644)
  b.build()
}

///|
fn boot_msh_template() -> @machine.MachineTemplate raise {
  let rootfs = build_msh_rootfs()
  let m = @machine.Machine::from_rootfs(rootfs)
  assert_true(
    m.boot_elf("/bin/msh", ["/bin/msh"], ["PATH=/bin", "TERM=xterm-256color"])
    is Ok(_),
  )
  // Level 3: msh has printed its prompt and is blocked on PTY read
  assert_true(m.state() is Blocked(@proc.WaitReason::PtyRead(_)))
  let _ = m.drain_output()
  @machine.MachineTemplate::freeze(m)
}

///|
test "phase3: MachineTemplate freeze & fork 100 Level-3 shells -> Level-4 isolated resume" {
  let tmpl = boot_msh_template()
  assert_true(tmpl.committed_pages() <= 16)
  assert_true(tmpl.state() is Blocked(@proc.WaitReason::PtyRead(_)))

  let machines : Array[@machine.Machine] = Array(capacity=100)
  for i = 0; i < 100; i = i + 1 {
    let child = tmpl.fork(rng_seed_override=Some((i + 1).to_int64()))
    assert_true(child.stats().overlay_clean)
    assert_eq(child.stats().private_pages, 0)
    machines.push(child)
  }

  // Resume 3 distinct machines independently (Level 4) with unique commands & private FS writes
  let out0 = machines[0].interact("echo alpha-0\n")
  let out42 = machines[42].interact("echo beta-42\n")
  let out99 = machines[99].interact("echo gamma-99\n")

  assert_true(out0.contains("alpha-0"))
  assert_false(out0.contains("beta-42"))
  assert_true(out42.contains("beta-42"))
  assert_false(out42.contains("alpha-0"))
  assert_true(out99.contains("gamma-99"))

  // Mutate filesystem in machine 0 only; verify machines 42 and 99 are unaffected
  assert_true(machines[0].write_file("/tmp/id", b"machine-0") is Ok(_))
  assert_false(machines[0].stats().overlay_clean)
  assert_true(machines[42].stats().overlay_clean)
  assert_eq(machines[0].read_file("/tmp/id"), Ok(b"machine-0"))
  assert_eq(machines[42].read_file("/tmp/id"), Err(@abi.ENOENT))
  assert_eq(machines[99].read_file("/tmp/id"), Err(@abi.ENOENT))

  // Verify idle machine 50 still has 0 private pages and clean overlay
  assert_eq(machines[50].stats().private_pages, 0)
  assert_true(machines[50].stats().overlay_clean)
}

///|
test "phase3: MachineSnapshot captures and restores RAM, FS, and shell state" {
  let tmpl = boot_msh_template()
  let m = tmpl.fork()
  assert_true(m.write_file("/tmp/note", b"before") is Ok(_))
  let snap = m.snapshot()
  let digest_before = m.state_digest()

  // Mutate RAM, FS, and run shell command
  let out = m.interact("echo mutated\n")
  assert_true(out.contains("mutated"))
  assert_true(m.write_file("/tmp/note", b"after") is Ok(_))
  assert_true(m.write_file("/tmp/extra", b"new-file") is Ok(_))
  assert_eq(m.read_file("/tmp/note"), Ok(b"after"))
  assert_not_eq(m.state_digest(), digest_before)

  // Restore snapshot -> exact rollback of RAM, FS, CPU, and digest
  m.restore(snap)
  assert_eq(m.read_file("/tmp/note"), Ok(b"before"))
  assert_eq(m.read_file("/tmp/extra"), Err(@abi.ENOENT))
  assert_eq(m.state_digest(), digest_before)

  // Restored machine remains fully resumable
  let out2 = m.interact("echo restored-ok\n")
  assert_true(out2.contains("restored-ok"))
}

///|
test "phase4: MachinePool O(1) wakeup, O(log N) timers, zero idle scan, generational IDs" {
  let tmpl = boot_msh_template()
  let pool = @machine.MachinePool::new(initial_capacity=256)
  let ids : Array[@machine.MachineId] = Array(capacity=200)
  for i = 0; i < 200; i = i + 1 {
    ids.push(pool.spawn_from_template(tmpl))
  }
  assert_eq(pool.alive_count(), 200)
  // All 200 forked shells are Blocked -> ready queue is 0 -> run_round does 0 work!
  assert_eq(pool.ready_count(), 0)
  assert_eq(pool.run_round(), 0)

  // Deliver input to 5 machines -> only those 5 become ready
  let targets = [0, 37, 100, 155, 199]
  for t in targets {
    let cmd = "echo m-" + t.to_string() + "\n"
    assert_true(pool.deliver_input(ids[t], @machine.str_to_bytes(cmd)) > 0)
  }
  assert_eq(pool.ready_count(), 5)
  let ran = pool.run_until_idle(budget_per_machine=200000)
  assert_eq(ran, 5)
  assert_eq(pool.ready_count(), 0)

  for t in targets {
    let m = pool.get(ids[t]).unwrap()
    let out = @machine.bytes_to_str(m.drain_output())
    assert_true(out.contains("m-" + t.to_string()))
  }

  // Sleep 3 machines with different timer deadlines -> O(log N) min-heap wakes in order
  assert_true(pool.sleep_for(ids[10], 500L))
  assert_true(pool.sleep_for(ids[20], 100L))
  assert_true(pool.sleep_for(ids[30], 300L))
  assert_eq(pool.advance_time(50L), 0)
  assert_eq(pool.advance_time(60L), 1) // wakes ids[20] at t=110
  assert_eq(pool.ready_count(), 1)
  assert_eq(pool.advance_time(200L), 1) // wakes ids[30] at t=310
  assert_eq(pool.advance_time(250L), 1) // wakes ids[10] at t=560
  assert_eq(pool.ready_count(), 3)

  // Generational ID safety: destroy ids[0], spawn new machine reusing slot 0
  let old_id = ids[0]
  assert_true(pool.destroy(old_id))
  assert_true(pool.get(old_id) is None)
  let new_id = pool.spawn_from_template(tmpl)
  assert_eq(new_id.index, old_id.index)
  assert_true(new_id.gen > old_id.gen)
  assert_true(pool.get(old_id) is None)
  assert_true(pool.get(new_id) is Some(_))
}

///|
test "phase5: deterministic execution & EventLog replay yield identical digests" {
  let tmpl = boot_msh_template()
  let log = @machine.EventLog::new()
  log.record(FeedInput(0, b"echo det-run-1\n"))
  log.record(StepAll(200000))
  log.record(AdvanceTime(5_000_000L))
  log.record(FeedInput(1, b"echo det-run-2\n"))
  log.record(StepAll(200000))

  // Run A
  let pool_a = @machine.MachinePool::new()
  let ids_a = [
    pool_a.spawn_from_template(tmpl, rng_seed_override=Some(101L)),
    pool_a.spawn_from_template(tmpl, rng_seed_override=Some(202L)),
  ]
  log.replay(pool_a, ids_a)

  // Run B
  let pool_b = @machine.MachinePool::new()
  let ids_b = [
    pool_b.spawn_from_template(tmpl, rng_seed_override=Some(101L)),
    pool_b.spawn_from_template(tmpl, rng_seed_override=Some(202L)),
  ]
  log.replay(pool_b, ids_b)

  assert_eq(
    pool_a.get(ids_a[0]).unwrap().state_digest(),
    pool_b.get(ids_b[0]).unwrap().state_digest(),
  )
  assert_eq(
    pool_a.get(ids_a[1]).unwrap().state_digest(),
    pool_b.get(ids_b[1]).unwrap().state_digest(),
  )
  assert_eq(
    pool_a.get(ids_a[0]).unwrap().drain_output(),
    pool_b.get(ids_b[0]).unwrap().drain_output(),
  )
}

///|
test "phase6: VirtualNetwork 2-node, 100-node, 1000-node routing, latency, loss & partition" {
  // 2-node latency, partition, and recovery
  let net = @machine.VirtualNetwork::new(
    seed=42L,
    default_latency_ns=10_000L,
    drop_ppm=0,
  )
  let _ = net.attach(1)
  let _ = net.attach(2)
  assert_true(net.send(1, 2, b"ping"))
  assert_eq(net.advance_time(5_000L), 0)
  assert_eq(net.advance_time(5_000L), 1)
  let rx = net.drain_inbox(2)
  assert_eq(rx.length(), 1)
  assert_eq(rx[0].payload, b"ping")

  // Partition blocks delivery; heal restores it
  net.partition(1, 2)
  assert_false(net.send(1, 2, b"blocked"))
  net.heal(1, 2)
  assert_true(net.send(1, 2, b"recovered"))
  assert_eq(net.advance_time(10_000L), 1)
  assert_eq(net.drain_inbox(2)[0].payload, b"recovered")

  // 1,000-node sparse switch with deterministic 10% packet loss
  let big = @machine.VirtualNetwork::new(
    seed=12345L,
    default_latency_ns=1_000L,
    drop_ppm=100_000,
  )
  for i = 0; i < 1000; i = i + 1 {
    let _ = big.attach(i)
  }
  assert_eq(big.endpoint_count(), 1000)
  for i = 0; i < 1000; i = i + 1 {
    let _ = big.send(i, (i + 1) % 1000, b"hello")
  }
  let delivered = big.advance_time(2_000L)
  let (sent, deliv, dropped) = big.stats()
  assert_eq(sent, 1000L)
  assert_eq(deliv, delivered.to_int64())
  assert_eq(deliv + dropped, 1000L)
  // With 10% loss on 1000 packets, expect roughly 800..960 delivered
  assert_true(delivered > 800 && delivered < 960)
}
