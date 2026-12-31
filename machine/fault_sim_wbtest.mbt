///|
/// Multi-target (native / js / wasm-gc) deterministic fault simulation,
/// 5-scenario distributed RV32IMAC fixture, independent oracle, replay
/// determinism, seed divergence, and fail-closed negative control tests.

///|
test "r6_all_five_scenarios_oracle_and_replay_determinism" {
  let scenarios = [
    "normal_req_resp", "resp_drop_retry_idempotent", "delay_reorder_duplicate",
    "partition_heal_converge", "crash_restart_recovery",
  ]
  for sc in scenarios {
    match verify_scenario_replay(sc, 42L, fault_enabled=true) {
      Ok(rep) => {
        assert_true(rep.all_ok)
        assert_true(rep.run1.oracle_ok)
        assert_true(rep.trace_digest_match)
        assert_true(rep.state_digest_match)
        assert_true(rep.outcomes_match)
        assert_eq(rep.run1.unexplained_missing, 0L)
        assert_eq(rep.run1.double_commits, 0L)
        assert_eq(
          rep.run1.unique_commits + rep.run1.timed_out_ops,
          rep.run1.issued_ops,
        )
      }
      Err(e) => abort("scenario \{sc} failed: \{e}")
    }
    // Fault-disabled control must also pass and complete all ops with 0 faults applied
    match verify_scenario_replay(sc, 42L, fault_enabled=false) {
      Ok(ctrl) => {
        assert_true(ctrl.all_ok)
        assert_eq(ctrl.run1.observed_faults_applied, 0L)
        assert_eq(ctrl.run1.timed_out_ops, 0L)
        assert_eq(ctrl.run1.unique_commits, ctrl.run1.issued_ops)
      }
      Err(e) => abort("control scenario \{sc} failed: \{e}")
    }
  }
}

///|
test "r6_seed_divergence_changes_fault_schedule_and_trace_digest" {
  let r_a = run_fault_scenario(
    "delay_reorder_duplicate",
    101L,
    fault_enabled=true,
  ).unwrap()
  let r_b = run_fault_scenario(
    "delay_reorder_duplicate",
    202L,
    fault_enabled=true,
  ).unwrap()
  let r_c = run_fault_scenario(
    "delay_reorder_duplicate",
    99991L,
    fault_enabled=true,
  ).unwrap()
  assert_true(r_a.oracle_ok && r_b.oracle_ok && r_c.oracle_ok)
  assert_true(r_a.fault_schedule_digest != r_b.fault_schedule_digest)
  assert_true(r_a.canonical_trace_digest != r_b.canonical_trace_digest)
  assert_true(r_b.canonical_trace_digest != r_c.canonical_trace_digest)
  // Independent of jitter seed, all 3 operations still converge cleanly with 0 double commits
  assert_eq(r_a.unique_commits, 3L)
  assert_eq(r_b.unique_commits, 3L)
  assert_eq(r_c.unique_commits, 3L)
  assert_eq(r_a.double_commits, 0L)
  assert_eq(r_b.double_commits, 0L)
  assert_eq(r_c.double_commits, 0L)
}

///|
test "r6_crash_restart_preserves_wal_and_rejects_stale_machine_id" {
  let r = run_fault_scenario(
    "crash_restart_recovery",
    777L,
    fault_enabled=true,
  ).unwrap()
  assert_true(r.oracle_ok)
  assert_eq(r.restarts_executed, 1)
  assert_eq(r.stale_id_rejections, 1)
  // Op 1 committed before crash -> replayed idempotently after restart
  assert_true(r.op_outcomes[0].committed)
  assert_true(!r.op_outcomes[0].timed_out)
  assert_true(r.op_outcomes[0].idempotent_replays >= 1)
  // Op 2 lost during crash -> recovered on post-restart retry
  assert_true(r.op_outcomes[1].committed)
  assert_true(!r.op_outcomes[1].timed_out)
  // Op 3 tight retry budget during outage -> deterministically timed out
  assert_true(!r.op_outcomes[2].committed)
  assert_true(r.op_outcomes[2].timed_out)
  assert_eq(r.unique_commits, 2L)
  assert_eq(r.timed_out_ops, 1L)
  assert_eq(r.double_commits, 0L)
}

///|
test "r6_negative_controls_oracle_and_snapshot_guard_preserved" {
  // 1. Oracle mix detects 1-bit value corruption
  let clean = oracle_kv_mix(KV_INIT_STATE_ACC, 1, 10, 0x1010_0001U)
  let tampered = oracle_kv_mix(KV_INIT_STATE_ACC, 1, 10, 0x1010_0002U)
  assert_true(clean != tampered)

  // 2. Snapshot guard for OpenSockets is NOT bypassed
  let caps = Machine::snapshot_capabilities()
  assert_true(!caps.sockets)
  assert_true(!caps.epoll)
  let m = Machine::new()
  let pid = m.kernel().spawn()
  let _ = m.kernel().create_socket(pid, @abi.AF_INET, @abi.SOCK_STREAM, 0)
  match m.try_snapshot() {
    Err(OpenSockets(_)) => ()
    _ => abort("try_snapshot must continue rejecting OpenSockets")
  }
}

///|
test "r6_edge_counts_zero_and_one_fault_bus_tie_break" {
  // 0 rules -> 0 planned / 0 applied
  let bus0 = FaultBus::new(1L, [])
  assert_eq(bus0.planned_faults, 0L)
  assert_eq(bus0.observed_faults_applied, 0L)
  assert_true(bus0.drain_due(0L).is_empty())

  // Same deliver_at_ns tie-break strictly follows event_id
  let bus1 = FaultBus::new(1L, [], base_latency_ns=5_000_000L)
  assert_true(bus1.send(0L, 0, 1, 10, 1, 1, b"a"))
  assert_true(bus1.send(0L, 0, 1, 20, 1, 1, b"b"))
  let due = bus1.drain_due(5_000_000L)
  assert_eq(due.length(), 2)
  assert_eq(due[0].op_id, 10)
  assert_eq(due[1].op_id, 20)
  assert_true(due[0].event_id < due[1].event_id)
}
