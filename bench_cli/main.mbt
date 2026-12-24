///|
extern "C" fn rss_kib() -> Int64 = "kernel_bench_rss_kib"

///|
extern "C" fn hwm_kib() -> Int64 = "kernel_bench_hwm_kib"

///|
extern "C" fn pss_kib() -> Int64 = "kernel_bench_pss_kib"

///|
extern "C" fn now_ns() -> Int64 = "kernel_bench_now_ns"

///|
extern "C" fn cpu_ns() -> Int64 = "kernel_bench_cpu_ns"

///|
fn parse_int(s : String, fallback : Int32) -> Int32 {
  let mut neg = false
  let mut i = 0
  let len = s.length()
  if len == 0 {
    return fallback
  }
  if s[0] == '-' {
    neg = true
    i = 1
  }
  if i >= len {
    return fallback
  }
  let mut acc = 0
  while i < len {
    let ch = s[i].to_int()
    if ch < 48 || ch > 57 {
      return fallback
    }
    acc = acc * 10 + (ch - 48)
    i += 1
  }
  if neg {
    -acc
  } else {
    acc
  }
}

///|
fn build_msh_template() -> (@machine.MachineTemplate, Int64) {
  let t0 = now_ns()
  let rb = @vfs.RootFsBuilder::new()
  rb.mkdir_p("/bin", mode=0o755)
  rb.mkdir_p("/tmp", mode=0o777)
  rb.mkdir_p("/etc", mode=0o755)
  let _ = rb.add_file("/bin/msh", @browser.msh_elf_bytes(), mode=0o755)
  let _ = rb.add_file("/etc/hostname", b"kernel-mbt\n", mode=0o644)
  let rootfs = rb.build()
  let proto = @machine.Machine::from_rootfs(rootfs)
  match
    proto.boot_elf("/bin/msh", ["/bin/msh"], ["PATH=/bin"], boot_budget=200000) {
    Ok(_) => ()
    Err(e) => {
      println("FATAL: boot_elf(/bin/msh) failed with errno=\{e}")
      panic()
    }
  }
  let _ = proto.drain_output()
  let tmpl = @machine.MachineTemplate::freeze(proto)
  let elapsed = now_ns() - t0
  (tmpl, elapsed)
}

///|
fn sort_i64(arr : Array[Int64]) -> Unit {
  // Simple shellsort / heapsort for latency percentiles
  let n = arr.length()
  let mut gap = n / 2
  while gap > 0 {
    let mut i = gap
    while i < n {
      let temp = arr[i]
      let mut j = i
      while j >= gap && arr[j - gap] > temp {
        arr[j] = arr[j - gap]
        j -= gap
      }
      arr[j] = temp
      i += 1
    }
    gap = gap / 2
  }
}

///|
fn percentile(sorted : Array[Int64], pct : Int32) -> Int64 {
  let n = sorted.length()
  if n == 0 {
    return 0L
  }
  let mut idx = n * pct / 100
  if idx >= n {
    idx = n - 1
  }
  sorted[idx]
}

///|
fn bench_density(count : Int32) -> Unit {
  let rss0 = rss_kib()
  let pss0 = pss_kib()
  let (tmpl, boot_ns) = build_msh_template()
  let rss_after_tmpl = rss_kib()
  let pool = @machine.MachinePool::new(initial_capacity=count)
  let t0 = now_ns()
  let c0 = cpu_ns()
  let mut i = 0
  while i < count {
    let _ = pool.spawn_from_template(
      tmpl,
      rng_seed_override=Some((i + 1).to_int64()),
    )
    i += 1
  }
  let wall_ns = now_ns() - t0
  let proc_cpu_ns = cpu_ns() - c0
  let rss1 = rss_kib()
  let pss1 = pss_kib()
  let hwm1 = hwm_kib()
  let stats = pool.stats()

  // Measure idle CPU across 1000 scheduler rounds when all machines are blocked
  let it0 = now_ns()
  let ic0 = cpu_ns()
  let mut r = 0
  let mut idle_ran = 0
  while r < 1000 {
    idle_ran += pool.run_round()
    r += 1
  }
  let idle_wall_ns = now_ns() - it0
  let idle_cpu_ns = cpu_ns() - ic0
  // Keep pool alive until after idle measurement so Perceus does not drop it inside the timed block
  let alive_after_idle = pool.alive_count()

  let rss_delta = rss1 - rss_after_tmpl
  let pss_delta = pss1 - pss0
  let per_kib_x100 = if count > 0 {
    rss_delta * 100L / count.to_int64()
  } else {
    0L
  }
  let per_us_x100 = if count > 0 {
    wall_ns / 10L / count.to_int64()
  } else {
    0L
  }

  println("=== DENSITY (Level 3: msh ELF booted & blocked on read(0)) ===")
  println(
    "count=\{count} template_boot_us=\{boot_ns / 1000L} template_pages=\{tmpl.committed_pages()}",
  )
  println(
    "create_wall_ms=\{wall_ns / 1000000L} create_cpu_ms=\{proc_cpu_ns / 1000000L} us_per_machine_x100=\{per_us_x100}",
  )
  println(
    "rss_base_kib=\{rss0} rss_after_tmpl_kib=\{rss_after_tmpl} rss_after_pool_kib=\{rss1} rss_delta_kib=\{rss_delta}",
  )
  println(
    "pss_delta_kib=\{pss_delta} hwm_kib=\{hwm1} kib_per_machine_x100=\{per_kib_x100}",
  )
  println(
    "pool_alive=\{stats.alive_count} blocked=\{stats.blocked_count} ready=\{stats.ready_count}",
  )
  println(
    "pages_committed=\{stats.total_committed_pages} shared=\{stats.total_shared_pages} private=\{stats.total_private_pages} cow_faults=\{stats.total_cow_faults}",
  )
  println(
    "idle_1000_rounds_ran=\{idle_ran} idle_wall_us=\{idle_wall_ns / 1000L} idle_cpu_us=\{idle_cpu_ns / 1000L} alive_after_idle=\{alive_after_idle}",
  )
}

///|
fn bench_level4(count : Int32, active : Int32) -> Unit {
  let (tmpl, _) = build_msh_template()
  let rss_after_tmpl = rss_kib()
  let pool = @machine.MachinePool::new(initial_capacity=count)
  let ids : Array[@machine.MachineId] = Array(capacity=count)
  let t0 = now_ns()
  let mut i = 0
  while i < count {
    ids.push(
      pool.spawn_from_template(tmpl, rng_seed_override=Some((i + 1).to_int64())),
    )
    i += 1
  }
  let create_wall_ns = now_ns() - t0
  let rss_idle = rss_kib()

  let actual_active = if active > count { count } else { active }
  let step = if actual_active > 0 { count / actual_active } else { 1 }
  let latencies : Array[Int64] = Array(capacity=actual_active)
  let mut verified = 0
  let mut failed = 0
  let act_t0 = now_ns()
  let mut k = 0
  while k < actual_active {
    let idx = k * step
    let mid = ids[idx]
    let tag = "m\{idx}"
    let cmd = "write /tmp/id \{tag}\ncat /tmp/id\n"
    let rt0 = now_ns()
    let _ = pool.deliver_input(mid, @machine.str_to_bytes(cmd))
    let _ = pool.run_until_idle(budget_per_machine=200000, max_turns=20)
    let lat_ns = now_ns() - rt0
    latencies.push(lat_ns)
    match pool.get(mid) {
      Some(m) => {
        let out = @machine.bytes_to_str(m.drain_output())
        if out.contains(tag) {
          verified += 1
        } else {
          failed += 1
        }
      }
      None => failed += 1
    }
    k += 1
  }
  let act_wall_ns = now_ns() - act_t0
  let rss_after_active = rss_kib()
  let hwm = hwm_kib()
  let stats = pool.stats()

  // Isolation check: verify an untouched machine does NOT have /tmp/id and has 0 private pages
  let mut isolation_ok = true
  if count > 1 && actual_active < count {
    let probe_idx = if step > 1 { 1 } else { count - 1 }
    match pool.get(ids[probe_idx]) {
      Some(m) => {
        match m.read_file("/tmp/id") {
          Ok(_) => isolation_ok = false
          Err(_) => ()
        }
        if m.stats().private_pages != 0 {
          isolation_ok = false
        }
      }
      None => isolation_ok = false
    }
  }

  sort_i64(latencies)
  let p50 = percentile(latencies, 50)
  let p95 = percentile(latencies, 95)
  let p99 = percentile(latencies, 99)

  println("=== LEVEL 4 (Independently Resumable & Isolated msh Shells) ===")
  println(
    "count=\{count} active=\{actual_active} verified=\{verified} failed=\{failed} isolation_ok=\{isolation_ok}",
  )
  println(
    "create_wall_ms=\{create_wall_ns / 1000000L} active_wall_ms=\{act_wall_ns / 1000000L}",
  )
  println(
    "resume_p50_us=\{p50 / 1000L} resume_p95_us=\{p95 / 1000L} resume_p99_us=\{p99 / 1000L}",
  )
  println(
    "rss_idle_delta_kib=\{rss_idle - rss_after_tmpl} rss_active_delta_kib=\{rss_after_active - rss_after_tmpl} hwm_kib=\{hwm}",
  )
  println(
    "total_shared_pages=\{stats.total_shared_pages} total_private_pages=\{stats.total_private_pages} total_cow_faults=\{stats.total_cow_faults}",
  )
}

///|
fn bench_fork(count : Int32) -> Unit {
  let (tmpl, _) = build_msh_template()
  let latencies : Array[Int64] = Array(capacity=count)
  let t0 = now_ns()
  let mut i = 0
  while i < count {
    let ft0 = now_ns()
    let m = tmpl.fork(rng_seed_override=Some((i + 1).to_int64()))
    let ft1 = now_ns()
    latencies.push(ft1 - ft0)
    m.destroy()
    i += 1
  }
  let wall_ns = now_ns() - t0
  sort_i64(latencies)
  println("=== FORK (MachineTemplate::fork) ===")
  println(
    "count=\{count} wall_ms=\{wall_ns / 1000000L} p50_ns=\{percentile(latencies, 50)} p95_ns=\{percentile(latencies, 95)} p99_ns=\{percentile(latencies, 99)}",
  )
}

///|
fn bench_snapshot(count : Int32) -> Unit {
  let (tmpl, _) = build_msh_template()
  let m = tmpl.fork()
  let _ = m.interact("write /tmp/s0 hello\n")
  let digest0 = m.state_digest()
  let snap_lats : Array[Int64] = Array(capacity=count)
  let rest_lats : Array[Int64] = Array(capacity=count)
  let mut verified = 0
  let mut i = 0
  while i < count {
    let st0 = now_ns()
    let snap = m.snapshot()
    let st1 = now_ns()
    snap_lats.push(st1 - st0)
    let _ = m.write_file("/tmp/dirty", b"mutated")
    let rt0 = now_ns()
    m.restore(snap)
    let rt1 = now_ns()
    rest_lats.push(rt1 - rt0)
    if m.state_digest() == digest0 {
      verified += 1
    }
    i += 1
  }
  sort_i64(snap_lats)
  sort_i64(rest_lats)
  println("=== SNAPSHOT / RESTORE ===")
  println("count=\{count} verified=\{verified}")
  println(
    "snapshot_p50_ns=\{percentile(snap_lats, 50)} snapshot_p95_ns=\{percentile(snap_lats, 95)}",
  )
  println(
    "restore_p50_ns=\{percentile(rest_lats, 50)} restore_p95_ns=\{percentile(rest_lats, 95)}",
  )
}

///|
fn bench_network(nodes : Int32, msgs : Int32) -> Unit {
  let net = @machine.VirtualNetwork::new(
    seed=42L,
    default_latency_ns=1_000_000L,
  )
  let t0 = now_ns()
  let mut i = 0
  while i < nodes {
    let _ = net.attach(i)
    i += 1
  }
  let mut m = 0
  while m < msgs {
    let src = m % nodes
    let dst = (m + 1) % nodes
    let _ = net.send(src, dst, b"ping")
    m += 1
  }
  let delivered = net.advance_time(2_000_000L)
  let wall_ns = now_ns() - t0
  let (sent, deliv, dropped) = net.stats()
  println("=== VIRTUAL NETWORK ===")
  println(
    "nodes=\{nodes} msgs=\{msgs} delivered=\{delivered} stats_sent=\{sent} stats_delivered=\{deliv} stats_dropped=\{dropped} wall_us=\{wall_ns / 1000L}",
  )
}

///|
fn bench_lifecycle(count : Int32, rounds : Int32) -> Unit {
  let (tmpl, _) = build_msh_template()
  let rss_start = rss_kib()
  println("=== LIFECYCLE (Create & Destroy Reclamation) ===")
  println("count=\{count} rounds=\{rounds} rss_start_kib=\{rss_start}")
  let mut r = 0
  while r < rounds {
    let pool = @machine.MachinePool::new(initial_capacity=count)
    let ids : Array[@machine.MachineId] = Array(capacity=count)
    let t0 = now_ns()
    let mut i = 0
    while i < count {
      ids.push(pool.spawn_from_template(tmpl))
      i += 1
    }
    let mut j = 0
    while j < count {
      let _ = pool.destroy(ids[j])
      j += 1
    }
    let wall_ms = (now_ns() - t0) / 1000000L
    println(
      "round=\{r} wall_ms=\{wall_ms} alive=\{pool.alive_count()} rss_kib=\{rss_kib()} hwm_kib=\{hwm_kib()}",
    )
    r += 1
  }
}

///|
fn main {
  let args = @env.args()
  let cmd = if args.length() >= 2 { args[1] } else { "all" }
  match cmd {
    "density" => {
      let n = if args.length() >= 3 { parse_int(args[2], 1000) } else { 1000 }
      bench_density(n)
    }
    "level4" => {
      let n = if args.length() >= 3 { parse_int(args[2], 1000) } else { 1000 }
      let active = if args.length() >= 4 { parse_int(args[3], 50) } else { 50 }
      bench_level4(n, active)
    }
    "fork" => {
      let n = if args.length() >= 3 { parse_int(args[2], 1000) } else { 1000 }
      bench_fork(n)
    }
    "snapshot" => {
      let n = if args.length() >= 3 { parse_int(args[2], 200) } else { 200 }
      bench_snapshot(n)
    }
    "network" => {
      let nodes = if args.length() >= 3 {
        parse_int(args[2], 1000)
      } else {
        1000
      }
      let msgs = if args.length() >= 4 {
        parse_int(args[3], 10000)
      } else {
        10000
      }
      bench_network(nodes, msgs)
    }
    "lifecycle" => {
      let n = if args.length() >= 3 { parse_int(args[2], 1000) } else { 1000 }
      let rounds = if args.length() >= 4 { parse_int(args[3], 5) } else { 5 }
      bench_lifecycle(n, rounds)
    }
    _ => {
      bench_density(100)
      bench_level4(100, 10)
      bench_fork(500)
      bench_snapshot(100)
      bench_network(500, 2000)
      bench_lifecycle(200, 3)
    }
  }
}
