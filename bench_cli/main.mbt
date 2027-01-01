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
extern "C" fn bench_exit(code : Int32) -> Unit = "kernel_bench_exit"

///|
struct BenchOpts {
  check : Bool
  json : Bool
}

///|
struct FaultRunMeta {
  git_sha : String
  base_sha : String
  toolchain : String
}

///|
fn strip_opt_prefix(s : String, prefix : String) -> String? {
  if s.length() < prefix.length() {
    return None
  }
  for i = 0; i < prefix.length(); i = i + 1 {
    if s[i] != prefix[i] {
      return None
    }
  }
  let sb = StringBuilder()
  for i = prefix.length(); i < s.length(); i = i + 1 {
    sb.write_char(s[i].to_int().unsafe_to_char())
  }
  Some(sb.to_string())
}

///|
fn parse_int_strict(s : String) -> Int32? {
  let mut neg = false
  let mut i = 0
  let len = s.length()
  if len == 0 {
    return None
  }
  if s[0] == '-' {
    neg = true
    i = 1
  }
  if i >= len {
    return None
  }
  let mut acc : Int64 = 0L
  while i < len {
    let ch = s[i].to_int()
    if ch < 48 || ch > 57 {
      return None
    }
    acc = acc * 10L + (ch - 48).to_int64()
    if acc > 2147483647L {
      return None
    }
    i += 1
  }
  let v = acc.to_int()
  Some(if neg { -v } else { v })
}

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
/// Line-framed exact matcher for `msh` command output.
/// Splits `out` by `\n` (trimming `\r`) and requires at least one line equal to
/// `expected` or `expected + "msh$ "` (since `msh`'s `write` omits trailing `\n`).
/// Never matches command echo lines such as `"echo <tag>"` or `"write /tmp/id <tag>"`.
fn has_exact_output_line(out : String, expected : String) -> Bool {
  let with_prompt = expected + "msh$ "
  let sb = StringBuilder()
  let len = out.length()
  for i = 0; i <= len; i = i + 1 {
    if i == len || out[i] == '\n' {
      let line = sb.to_string()
      if line == expected || line == with_prompt {
        return true
      }
      sb.reset()
    } else if out[i] != '\r' {
      sb.write_char(out[i].to_int().unsafe_to_char())
    }
  }
  false
}

///|
fn is_blocked_pty_read(state : @machine.MachineState) -> Bool {
  match state {
    @machine.MachineState::Blocked(@proc.WaitReason::PtyRead(0)) => true
    _ => false
  }
}

///|
/// Strictly boot `/bin/msh` and verify banner, prompt, Blocked(PtyRead(0)),
/// instret > 0, and committed_pages > 0 before freezing into `MachineTemplate`.
fn build_msh_template() -> (@machine.MachineTemplate, Int64, Int64) {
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
      bench_exit(1)
    }
  }
  let boot_out = @machine.bytes_to_str(proto.drain_output())
  let boot_instret = proto.stats().instret
  if !boot_out.contains("kernel.mbt rv32imac msh") ||
    !boot_out.contains("msh$ ") ||
    !is_blocked_pty_read(proto.state()) ||
    boot_instret <= 0L {
    println(
      "FATAL: strict msh boot check failed: instret=\{boot_instret} state_ok=\{is_blocked_pty_read(proto.state())}",
    )
    bench_exit(1)
  }
  let tmpl = match @machine.MachineTemplate::try_freeze(proto) {
    Ok(t) => t
    Err(_e) => {
      println("FATAL: MachineTemplate::try_freeze failed")
      bench_exit(1)
      abort("try_freeze failed")
    }
  }
  if tmpl.committed_pages() <= 0 {
    println("FATAL: template committed_pages <= 0")
    bench_exit(1)
  }
  let elapsed = now_ns() - t0
  (tmpl, elapsed, boot_instret)
}

///|
/// Execute two distinct interactive commands (`write /tmp/id <tag>` then `cat /tmp/id`)
/// on a machine inside `pool`, verifying:
/// 1. Line-framed `cat /tmp/id` stdout equals `<tag>` (or `<tag>msh$ `),
/// 2. Independent VFS `read_file("/tmp/id")` equals `<tag>`,
/// 3. Machine returned cleanly to `Blocked(PtyRead(0))`,
/// 4. `instret` strictly increased.
fn exec_msh_write_and_cat(
  pool : @machine.MachinePool,
  mid : @machine.MachineId,
  tag : String,
  min_instret : Int64,
) -> (Bool, Int64) {
  let rt0 = now_ns()
  let cmd1 = "write /tmp/id \{tag}\n"
  let _ = pool.deliver_input(mid, @machine.str_to_bytes(cmd1))
  let _ = pool.run_until_idle(budget_per_machine=200000, max_turns=20)
  match pool.get(mid) {
    Some(m) => {
      let _ = m.drain_output()
    }
    None => return (false, now_ns() - rt0)
  }
  let cmd2 = "cat /tmp/id\n"
  let _ = pool.deliver_input(mid, @machine.str_to_bytes(cmd2))
  let _ = pool.run_until_idle(budget_per_machine=200000, max_turns=20)
  let lat_ns = now_ns() - rt0
  match pool.get(mid) {
    Some(m) => {
      let cat_out = @machine.bytes_to_str(m.drain_output())
      let out_ok = has_exact_output_line(cat_out, tag)
      let fs_ok = match m.read_file("/tmp/id") {
        Ok(b) => {
          let s = @machine.bytes_to_str(b)
          s == tag || s == tag + "\n"
        }
        Err(_) => false
      }
      let st_ok = is_blocked_pty_read(m.state())
      let ins_ok = m.stats().instret > min_instret
      (out_ok && fs_ok && st_ok && ins_ok, lat_ns)
    }
    None => (false, lat_ns)
  }
}

///|
/// Execute read-only `echo <tag>` command on a machine inside `pool`, verifying
/// line-framed output, clean `Blocked(PtyRead(0))`, `instret` progress, and `overlay_clean`.
fn exec_msh_echo_readonly(
  pool : @machine.MachinePool,
  mid : @machine.MachineId,
  tag : String,
  min_instret : Int64,
) -> (Bool, Int64) {
  let rt0 = now_ns()
  let cmd = "echo \{tag}\n"
  let _ = pool.deliver_input(mid, @machine.str_to_bytes(cmd))
  let _ = pool.run_until_idle(budget_per_machine=200000, max_turns=20)
  let lat_ns = now_ns() - rt0
  match pool.get(mid) {
    Some(m) => {
      let out = @machine.bytes_to_str(m.drain_output())
      let out_ok = has_exact_output_line(out, tag)
      let st_ok = is_blocked_pty_read(m.state())
      let stats = m.stats()
      let clean_ok = stats.overlay_clean && stats.instret > min_instret
      (out_ok && st_ok && clean_ok, lat_ns)
    }
    None => (false, lat_ns)
  }
}

///|
fn sort_i64(arr : Array[Int64]) -> Unit {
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
fn gcd_i32(a : Int32, b : Int32) -> Int32 {
  let mut x = if a < 0 { -a } else { a }
  let mut y = if b < 0 { -b } else { b }
  while y != 0 {
    let t = x % y
    x = y
    y = t
  }
  x
}

///|
fn pick_coprime_stride(n : Int32) -> Int32 {
  if n <= 2 {
    return 1
  }
  let mut s = n * 618 / 1000
  if s < 1 {
    s = 1
  }
  while gcd_i32(s, n) != 1 {
    s += 1
    if s >= n {
      s = 1
    }
  }
  s
}

///|
fn bench_density(count : Int32, opts : BenchOpts) -> Bool {
  let rss0 = rss_kib()
  let pss0 = pss_kib()
  let (tmpl, boot_ns, _boot_instret) = build_msh_template()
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

  // Measure empty scheduler call overhead across 1000 rounds when ready_count == 0
  let it0 = now_ns()
  let ic0 = cpu_ns()
  let mut r = 0
  let mut empty_ran = 0
  while r < 1000 {
    empty_ran += pool.run_round()
    r += 1
  }
  let empty_wall_ns = now_ns() - it0
  let empty_cpu_ns = cpu_ns() - ic0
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
  let ok = stats.alive_count == count &&
    stats.blocked_count == count &&
    stats.ready_count == 0 &&
    stats.total_private_pages == 0L &&
    empty_ran == 0 &&
    alive_after_idle == count

  if opts.json {
    println(
      "{\"bench\":\"density\",\"ok\":\{ok},\"count\":\{count},\"template_boot_us\":\{boot_ns / 1000L},\"template_unique_pages\":\{tmpl.committed_pages()},\"create_wall_ms\":\{wall_ns / 1000000L},\"create_cpu_ms\":\{proc_cpu_ns / 1000000L},\"us_per_machine_x100\":\{per_us_x100},\"rss_base_kib\":\{rss0},\"rss_after_tmpl_kib\":\{rss_after_tmpl},\"rss_after_pool_kib\":\{rss1},\"rss_delta_kib\":\{rss_delta},\"pss_delta_kib\":\{pss_delta},\"hwm_kib\":\{hwm1},\"kib_per_machine_x100\":\{per_kib_x100},\"alive\":\{stats.alive_count},\"blocked\":\{stats.blocked_count},\"ready\":\{stats.ready_count},\"logical_shared_mappings\":\{stats.total_shared_pages},\"private_pages\":\{stats.total_private_pages},\"cow_faults\":\{stats.total_cow_faults},\"empty_1000_rounds_ran\":\{empty_ran},\"empty_1000_rounds_wall_us\":\{empty_wall_ns / 1000L},\"empty_1000_rounds_cpu_us\":\{empty_cpu_ns / 1000L}}",
    )
  } else {
    println("=== DENSITY (Level 3: msh ELF booted & blocked on read(0)) ===")
    println(
      "ok=\{ok} count=\{count} template_boot_us=\{boot_ns / 1000L} template_unique_pages=\{tmpl.committed_pages()}",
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
      "logical_shared_mappings=\{stats.total_shared_pages} private=\{stats.total_private_pages} cow_faults=\{stats.total_cow_faults}",
    )
    println(
      "empty_1000_rounds_ran=\{empty_ran} empty_1000_rounds_wall_us=\{empty_wall_ns / 1000L} empty_1000_rounds_cpu_us=\{empty_cpu_ns / 1000L} alive_after_idle=\{alive_after_idle}",
    )
  }
  ok
}

///|
fn bench_level4(count : Int32, active : Int32, opts : BenchOpts) -> Bool {
  let (tmpl, _, boot_instret) = build_msh_template()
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
    let (passed, lat_ns) = exec_msh_write_and_cat(pool, mid, tag, boot_instret)
    latencies.push(lat_ns)
    if passed {
      verified += 1
    } else {
      failed += 1
    }
    k += 1
  }
  let act_wall_ns = now_ns() - act_t0
  let rss_after_active = rss_kib()
  let hwm = hwm_kib()
  let stats = pool.stats()

  // Isolation check: untouched probe machine has no /tmp/id, 0 private pages, clean overlay.
  let mut isolation_ok = true
  if count > 1 && actual_active < count {
    let probe_idx = if step > 1 { 1 } else { count - 1 }
    match pool.get(ids[probe_idx]) {
      Some(m) => {
        match m.read_file("/tmp/id") {
          Ok(_) => isolation_ok = false
          Err(_) => ()
        }
        let st = m.stats()
        if st.private_pages != 0 || !st.overlay_clean {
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
  let ok = verified == actual_active && failed == 0 && isolation_ok

  if opts.json {
    println(
      "{\"bench\":\"level4\",\"ok\":\{ok},\"count\":\{count},\"active\":\{actual_active},\"verified\":\{verified},\"failed\":\{failed},\"isolation_ok\":\{isolation_ok},\"create_wall_ms\":\{create_wall_ns / 1000000L},\"active_wall_ms\":\{act_wall_ns / 1000000L},\"resume_p50_us\":\{p50 / 1000L},\"resume_p95_us\":\{p95 / 1000L},\"resume_p99_us\":\{p99 / 1000L},\"rss_idle_delta_kib\":\{rss_idle - rss_after_tmpl},\"rss_active_delta_kib\":\{rss_after_active - rss_after_tmpl},\"hwm_kib\":\{hwm},\"logical_shared_mappings\":\{stats.total_shared_pages},\"total_private_pages\":\{stats.total_private_pages},\"total_cow_faults\":\{stats.total_cow_faults}}",
    )
  } else {
    println("=== LEVEL 4 (Independently Resumable & Isolated msh Shells) ===")
    println(
      "ok=\{ok} count=\{count} active=\{actual_active} verified=\{verified} failed=\{failed} isolation_ok=\{isolation_ok}",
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
      "logical_shared_mappings=\{stats.total_shared_pages} total_private_pages=\{stats.total_private_pages} total_cow_faults=\{stats.total_cow_faults}",
    )
  }
  ok
}

///|
/// Stage A–G cross-machine isolation verification suite.
fn bench_isolation(opts : BenchOpts) -> Bool {
  let (tmpl, _, _) = build_msh_template()
  let base_probe = tmpl.fork(rng_seed_override=Some(1L))
  let base_digest = base_probe.state_digest()
  base_probe.destroy()

  // Stage A: Guest memory CoW isolation
  let ma0 = tmpl.fork(rng_seed_override=Some(10L))
  let ma1 = tmpl.fork(rng_seed_override=Some(10L))
  let ma1_digest0 = ma1.state_digest()
  let _ = ma0.interact("write /tmp/a alpha\n")
  let stage_a = ma0.stats().private_pages > 0 &&
    ma1.stats().private_pages == 0 &&
    ma1.stats().overlay_clean &&
    ma1.state_digest() == ma1_digest0

  // Stage B: VFS overlay isolation
  let _ = ma0.write_file("/tmp/only_m0", b"zero")
  let _ = ma1.write_file("/tmp/only_m1", b"one")
  let mb2 = tmpl.fork(rng_seed_override=Some(11L))
  let stage_b = ma0.read_file("/tmp/only_m1") is Err(_) &&
    ma1.read_file("/tmp/only_m0") is Err(_) &&
    mb2.read_file("/tmp/only_m0") is Err(_) &&
    mb2.read_file("/tmp/only_m1") is Err(_)
  mb2.destroy()

  // Stage C: PTY queue isolation
  let mc0 = tmpl.fork(rng_seed_override=Some(20L))
  let mc1 = tmpl.fork(rng_seed_override=Some(21L))
  let _ = mc0.feed_input(b"echo secret_mc0\n")
  let mc1_drained_before = mc1.drain_output()
  let mc1_out = mc1.interact("echo clean_mc1\n")
  let stage_c = mc1_drained_before.length() == 0 &&
    has_exact_output_line(mc1_out, "clean_mc1") &&
    !mc1_out.contains("secret_mc0")
  mc0.destroy()
  mc1.destroy()

  // Stage D: FD / OFD offset isolation across fork
  let md0 = tmpl.fork(rng_seed_override=Some(30L))
  let stage_d = match md0.kernel().fs.resolve("/etc/hostname") {
    Ok(ino) =>
      match md0.kernel().procs.get(md0.init_pid()) {
        Some(p0) => {
          let ofd = @proc.OpenFileDescription::new(
            99,
            @proc.FdKind::RegularFile(ino),
            0,
            offset=0,
          )
          match p0.alloc_fd({ desc: ofd, cloexec: false, }) {
            Ok(fd_num) => {
              let md1 = md0.fork(rng_seed_override=Some(31L))
              ofd.offset = 5
              let ok = match md1.kernel().procs.get(md1.init_pid()) {
                Some(p1) =>
                  match p1.get_fd(fd_num) {
                    Some(e1) => e1.desc.offset == 0
                    None => false
                  }
                None => false
              }
              md1.destroy()
              ok
            }
            Err(_) => false
          }
        }
        None => false
      }
    Err(_) => false
  }
  md0.destroy()

  // Stage E: RNG & virtual clock isolation
  let me0 = tmpl.fork(rng_seed_override=Some(101L))
  let me1 = tmpl.fork(rng_seed_override=Some(202L))
  let me1_real0 = me1.kernel().realtime_ns()
  me0.kernel().set_clock(me1_real0 + 999_999L, 999_999L)
  let stage_e = me0.kernel().rng_state() != me1.kernel().rng_state() &&
    me1.kernel().realtime_ns() == me1_real0
  me0.destroy()
  me1.destroy()

  // Stage F: Template immutability after child mutations & destroys
  ma0.destroy()
  ma1.destroy()
  let mf = tmpl.fork(rng_seed_override=Some(1L))
  let stage_f = mf.state_digest() == base_digest
  mf.destroy()

  // Stage G: Snapshot / Restore isolation
  let mg0 = tmpl.fork(rng_seed_override=Some(40L))
  let snap0 = mg0.snapshot()
  let snap0_digest = mg0.state_digest()
  let _ = mg0.write_file("/tmp/mut", b"dirty")
  let mg_clone = mg0.fork(rng_seed_override=Some(40L))
  mg0.restore(snap0)
  let stage_g = mg0.state_digest() == snap0_digest &&
    mg0.read_file("/tmp/mut") is Err(_) &&
    (match mg_clone.read_file("/tmp/mut") {
      Ok(b) => @machine.bytes_to_str(b) == "dirty"
      Err(_) => false
    })
  mg0.destroy()
  mg_clone.destroy()

  let ok = stage_a &&
    stage_b &&
    stage_c &&
    stage_d &&
    stage_e &&
    stage_f &&
    stage_g
  if opts.json {
    println(
      "{\"bench\":\"isolation\",\"ok\":\{ok},\"stage_a_mem\":\{stage_a},\"stage_b_vfs\":\{stage_b},\"stage_c_pty\":\{stage_c},\"stage_d_fd\":\{stage_d},\"stage_e_rng_clock\":\{stage_e},\"stage_f_template\":\{stage_f},\"stage_g_snapshot\":\{stage_g}}",
    )
  } else {
    println("=== ISOLATION (Stages A-G Cross-Machine Verification) ===")
    println(
      "ok=\{ok} A_mem=\{stage_a} B_vfs=\{stage_b} C_pty=\{stage_c} D_fd=\{stage_d} E_rng_clock=\{stage_e} F_template=\{stage_f} G_snapshot=\{stage_g}",
    )
  }
  ok
}

///|
/// Execute a single negative control. Returns `true` ONLY IF the broken scenario
/// unexpectedly PASSED verification (so under `--check` a working verifier MUST return `false` / exit 1).
fn run_single_neg_control(kind : String) -> Bool {
  let (tmpl, _, boot_instret) = build_msh_template()
  match kind {
    "wrong-tag" => {
      let pool = @machine.MachinePool::new(initial_capacity=2)
      let mid = pool.spawn_from_template(tmpl)
      let _ = pool.deliver_input(mid, b"write /tmp/id right_tag\n")
      let _ = pool.run_until_idle(budget_per_machine=200000, max_turns=20)
      let _ = pool.get(mid).unwrap().drain_output()
      let _ = pool.deliver_input(mid, b"cat /tmp/id\n")
      let _ = pool.run_until_idle(budget_per_machine=200000, max_turns=20)
      let out = @machine.bytes_to_str(pool.get(mid).unwrap().drain_output())
      has_exact_output_line(out, "wrong_tag")
    }
    "echo-only" => {
      // Pre-Phase-8 bug: single-shot 2-line input only echoes command without running cat.
      let pool = @machine.MachinePool::new(initial_capacity=2)
      let mid = pool.spawn_from_template(tmpl)
      let _ = pool.deliver_input(mid, b"write /tmp/id tag123\ncat /tmp/id\n")
      let _ = pool.run_until_idle(budget_per_machine=200000, max_turns=20)
      let out = @machine.bytes_to_str(pool.get(mid).unwrap().drain_output())
      has_exact_output_line(out, "tag123")
    }
    "stale-fs" => {
      let m = tmpl.fork()
      let _ = m.write_file("/tmp/id", b"stale_old")
      match m.read_file("/tmp/id") {
        Ok(b) => @machine.bytes_to_str(b) == "fresh_new"
        Err(_) => false
      }
    }
    "missing-file" => {
      let m = tmpl.fork()
      match m.read_file("/tmp/id") {
        Ok(_) => true
        Err(_) => false
      }
    }
    "cross-leak" => {
      let m = tmpl.fork()
      // Deliberately inject cross-machine leak into probe
      let _ = m.write_file("/tmp/id", b"leaked")
      let clean_ok = m.read_file("/tmp/id") is Err(_) &&
        m.stats().overlay_clean &&
        m.stats().instret == boot_instret
      clean_ok
    }
    "bad-digest" => {
      let m = tmpl.fork()
      let d0 = m.state_digest()
      let _ = m.write_file("/tmp/dirty", b"mut")
      // Forgot to restore -> digest MUST NOT match
      m.state_digest() == d0
    }
    _ => {
      println("Unknown negative control: \{kind}")
      true
    }
  }
}

///|
fn bench_neg_controls(opts : BenchOpts) -> Bool {
  let kinds = [
    "wrong-tag", "echo-only", "stale-fs", "missing-file", "cross-leak", "bad-digest",
  ]
  let mut caught = 0
  for kind in kinds {
    let falsely_passed = run_single_neg_control(kind)
    if !falsely_passed {
      caught += 1
    }
  }
  let ok = caught == kinds.length()
  if opts.json {
    println(
      "{\"bench\":\"neg-controls\",\"ok\":\{ok},\"total\":\{kinds.length()},\"caught\":\{caught}}",
    )
  } else {
    println("=== NEGATIVE CONTROLS (Verifier Fail-Closed Self-Test) ===")
    println("ok=\{ok} caught=\{caught}/\{kinds.length()}")
  }
  ok
}

///|
/// Phase 10: Full-sweep verification across ALL `count` resident machines using a
/// coprime bijection + 1-bit-per-machine bitset (125 KiB for 1M) proving every machine
/// `0..count-1` was independently resumed and verified exactly once.
/// Modes:
///   - `readonly`: `echo m<idx>` + line-framed check + `overlay_clean`
///   - `restore`: `write /tmp/id m<idx>` + `cat /tmp/id` + `read_file` check, then
///     batch-restore to baseline snapshot every `batch_size` machines to bound CoW RAM
///   - `persistent`: full `write` + `cat` + `read_file` with NO restore (retains CoW pages)
fn bench_full_sweep(
  count : Int32,
  mode : String,
  batch_size : Int32,
  opts : BenchOpts,
) -> Bool {
  let (tmpl, _, boot_instret) = build_msh_template()
  let base_snap = if mode == "restore" {
    let probe = tmpl.fork()
    let s = probe.snapshot()
    probe.destroy()
    Some(s)
  } else {
    None
  }
  let rss_after_tmpl = rss_kib()
  let pool = @machine.MachinePool::new(initial_capacity=count)
  let ids : Array[@machine.MachineId] = Array(capacity=count)
  let c_t0 = now_ns()
  let mut i = 0
  while i < count {
    ids.push(
      pool.spawn_from_template(tmpl, rng_seed_override=Some((i + 1).to_int64())),
    )
    i += 1
  }
  let create_wall_ns = now_ns() - c_t0
  let rss_idle = rss_kib()

  // 1-bit-per-machine visited bitset (125 KiB for 1,000,000 machines)
  let bitset = FixedArray::make((count + 7) / 8, (0).to_byte())
  let stride = pick_coprime_stride(count)
  let offset = if count > 1 { 13 % count } else { 0 }

  // Sample up to 10,000 latencies evenly to avoid large percentile arrays at 1M scale
  let sample_step = if count > 10000 { count / 10000 } else { 1 }
  let lat_samples : Array[Int64] = Array(capacity=10000)
  let eff_batch = if batch_size > 0 { batch_size } else { 1000 }
  let batch_ids : Array[@machine.MachineId] = if mode == "restore" {
    Array(capacity=eff_batch)
  } else {
    []
  }

  let mut visited_unique = 0
  let mut duplicate_visits = 0
  let mut verified = 0
  let mut failed = 0
  let s_t0 = now_ns()
  let mut k = 0
  while k < count {
    let idx = ((k.to_int64() * stride.to_int64() + offset.to_int64()) %
    count.to_int64()).to_int()
    let byte_i = idx >> 3
    let bit_mask = (1 << (idx & 7)).to_byte()
    if (bitset[byte_i] & bit_mask) != (0).to_byte() {
      duplicate_visits += 1
    } else {
      bitset[byte_i] = bitset[byte_i] | bit_mask
      visited_unique += 1
    }
    let mid = ids[idx]
    let tag = "m\{idx}"
    let (passed, lat_ns) = if mode == "readonly" {
      exec_msh_echo_readonly(pool, mid, tag, boot_instret)
    } else {
      exec_msh_write_and_cat(pool, mid, tag, boot_instret)
    }
    if passed {
      verified += 1
    } else {
      failed += 1
    }
    if k % sample_step == 0 {
      lat_samples.push(lat_ns)
    }
    match base_snap {
      Some(snap) => {
        batch_ids.push(mid)
        if batch_ids.length() >= eff_batch {
          for bid in batch_ids {
            match pool.get(bid) {
              Some(m) => m.restore(snap)
              None => ()
            }
          }
          batch_ids.clear()
        }
      }
      None => ()
    }
    k += 1
  }
  match base_snap {
    Some(snap) => {
      for bid in batch_ids {
        match pool.get(bid) {
          Some(m) => m.restore(snap)
          None => ()
        }
      }
      batch_ids.clear()
    }
    None => ()
  }
  let sweep_wall_ns = now_ns() - s_t0
  let rss_end = rss_kib()
  let hwm = hwm_kib()
  sort_i64(lat_samples)
  let p50 = percentile(lat_samples, 50)
  let p95 = percentile(lat_samples, 95)
  let p99 = percentile(lat_samples, 99)
  let tput = if sweep_wall_ns > 0L {
    count.to_int64() * 1_000_000_000L / sweep_wall_ns
  } else {
    0L
  }
  let ok = visited_unique == count &&
    duplicate_visits == 0 &&
    verified == count &&
    failed == 0 &&
    pool.alive_count() == count

  if opts.json {
    println(
      "{\"bench\":\"full-sweep\",\"ok\":\{ok},\"count\":\{count},\"mode\":\"\{mode}\",\"batch_size\":\{eff_batch},\"visited_unique\":\{visited_unique},\"duplicate_visits\":\{duplicate_visits},\"verified\":\{verified},\"failed\":\{failed},\"create_wall_ms\":\{create_wall_ns / 1000000L},\"sweep_wall_ms\":\{sweep_wall_ns / 1000000L},\"throughput_per_sec\":\{tput},\"p50_us\":\{p50 / 1000L},\"p95_us\":\{p95 / 1000L},\"p99_us\":\{p99 / 1000L},\"rss_idle_delta_kib\":\{rss_idle - rss_after_tmpl},\"rss_end_delta_kib\":\{rss_end - rss_after_tmpl},\"hwm_kib\":\{hwm}}",
    )
  } else {
    println("=== FULL-SWEEP (mode=\{mode}, count=\{count}) ===")
    println(
      "ok=\{ok} visited_unique=\{visited_unique}/\{count} duplicates=\{duplicate_visits} verified=\{verified} failed=\{failed}",
    )
    println(
      "create_wall_ms=\{create_wall_ns / 1000000L} sweep_wall_ms=\{sweep_wall_ns / 1000000L} throughput_per_sec=\{tput}",
    )
    println("p50_us=\{p50 / 1000L} p95_us=\{p95 / 1000L} p99_us=\{p99 / 1000L}")
    println(
      "rss_idle_delta_kib=\{rss_idle - rss_after_tmpl} rss_end_delta_kib=\{rss_end - rss_after_tmpl} hwm_kib=\{hwm}",
    )
  }
  ok
}

///|
/// Phase 11: Active-ratio benchmark (`seq` vs `batch`) on `pool_count` resident machines.
fn bench_active_ratio(
  pool_count : Int32,
  active_count : Int32,
  mode : String,
  opts : BenchOpts,
) -> Bool {
  let (tmpl, _, boot_instret) = build_msh_template()
  let rss_after_tmpl = rss_kib()
  let pool = @machine.MachinePool::new(initial_capacity=pool_count)
  let ids : Array[@machine.MachineId] = Array(capacity=pool_count)
  let c_t0 = now_ns()
  let mut i = 0
  while i < pool_count {
    ids.push(
      pool.spawn_from_template(tmpl, rng_seed_override=Some((i + 1).to_int64())),
    )
    i += 1
  }
  let create_wall_ns = now_ns() - c_t0
  let rss_idle = rss_kib()

  let actual_active = if active_count > pool_count {
    pool_count
  } else {
    active_count
  }
  let step = if actual_active > 0 { pool_count / actual_active } else { 1 }
  let latencies : Array[Int64] = Array(capacity=actual_active)
  let mut verified = 0
  let mut failed = 0
  let act_t0 = now_ns()

  if mode == "batch" {
    let chunk = 256
    let mut base = 0
    while base < actual_active {
      let end = if base + chunk < actual_active {
        base + chunk
      } else {
        actual_active
      }
      let bt0 = now_ns()
      // Pass 1: write /tmp/id for all machines in chunk
      let mut k = base
      while k < end {
        let idx = k * step
        let tag = "m\{idx}"
        let _ = pool.deliver_input(
          ids[idx],
          @machine.str_to_bytes("write /tmp/id \{tag}\n"),
        )
        k += 1
      }
      let _ = pool.run_until_idle(
        budget_per_machine=200000,
        max_turns=(end - base) * 20,
      )
      // Drain pass 1 and send pass 2: cat /tmp/id
      k = base
      while k < end {
        let idx = k * step
        match pool.get(ids[idx]) {
          Some(m) => {
            let _ = m.drain_output()
          }
          None => ()
        }
        let _ = pool.deliver_input(ids[idx], b"cat /tmp/id\n")
        k += 1
      }
      let _ = pool.run_until_idle(
        budget_per_machine=200000,
        max_turns=(end - base) * 20,
      )
      let batch_ns = now_ns() - bt0
      let per_m_ns = if end > base {
        batch_ns / (end - base).to_int64()
      } else {
        0L
      }
      // Verify all machines in chunk
      k = base
      while k < end {
        let idx = k * step
        let tag = "m\{idx}"
        latencies.push(per_m_ns)
        match pool.get(ids[idx]) {
          Some(m) => {
            let cat_out = @machine.bytes_to_str(m.drain_output())
            let out_ok = has_exact_output_line(cat_out, tag)
            let fs_ok = match m.read_file("/tmp/id") {
              Ok(b) => {
                let s = @machine.bytes_to_str(b)
                s == tag || s == tag + "\n"
              }
              Err(_) => false
            }
            let st_ok = is_blocked_pty_read(m.state()) &&
              m.stats().instret > boot_instret
            if out_ok && fs_ok && st_ok {
              verified += 1
            } else {
              failed += 1
            }
          }
          None => failed += 1
        }
        k += 1
      }
      base = end
    }
  } else {
    let mut k = 0
    while k < actual_active {
      let idx = k * step
      let tag = "m\{idx}"
      let (passed, lat_ns) = exec_msh_write_and_cat(
        pool,
        ids[idx],
        tag,
        boot_instret,
      )
      latencies.push(lat_ns)
      if passed {
        verified += 1
      } else {
        failed += 1
      }
      k += 1
    }
  }

  let act_wall_ns = now_ns() - act_t0
  let rss_end = rss_kib()
  let hwm = hwm_kib()
  // Keep pool and ids alive past timing and RSS snapshot so Perceus does not reclaim inside the timed region.
  let alive_end = pool.alive_count()
  let ids_len = ids.length()
  sort_i64(latencies)
  let p50 = percentile(latencies, 50)
  let p95 = percentile(latencies, 95)
  let p99 = percentile(latencies, 99)
  let tput = if act_wall_ns > 0L {
    actual_active.to_int64() * 1_000_000_000L / act_wall_ns
  } else {
    0L
  }
  let extra_kib = rss_end - rss_idle
  let extra_per_active_x100 = if actual_active > 0 {
    extra_kib * 100L / actual_active.to_int64()
  } else {
    0L
  }
  let ok = verified == actual_active &&
    failed == 0 &&
    alive_end == pool_count &&
    ids_len == pool_count

  if opts.json {
    println(
      "{\"bench\":\"active-ratio\",\"ok\":\{ok},\"pool_count\":\{pool_count},\"active_count\":\{actual_active},\"mode\":\"\{mode}\",\"verified\":\{verified},\"failed\":\{failed},\"create_wall_ms\":\{create_wall_ns / 1000000L},\"active_wall_ms\":\{act_wall_ns / 1000000L},\"throughput_per_sec\":\{tput},\"p50_us\":\{p50 / 1000L},\"p95_us\":\{p95 / 1000L},\"p99_us\":\{p99 / 1000L},\"rss_idle_delta_kib\":\{rss_idle - rss_after_tmpl},\"rss_end_delta_kib\":\{rss_end - rss_after_tmpl},\"rss_extra_active_kib\":\{extra_kib},\"extra_kib_per_active_x100\":\{extra_per_active_x100},\"hwm_kib\":\{hwm}}",
    )
  } else {
    println(
      "=== ACTIVE-RATIO (pool=\{pool_count}, active=\{actual_active}, mode=\{mode}) ===",
    )
    println("ok=\{ok} verified=\{verified}/\{actual_active} failed=\{failed}")
    println(
      "create_wall_ms=\{create_wall_ns / 1000000L} active_wall_ms=\{act_wall_ns / 1000000L} throughput_per_sec=\{tput}",
    )
    println("p50_us=\{p50 / 1000L} p95_us=\{p95 / 1000L} p99_us=\{p99 / 1000L}")
    println(
      "rss_idle_delta_kib=\{rss_idle - rss_after_tmpl} rss_end_delta_kib=\{rss_end - rss_after_tmpl} extra_active_kib=\{extra_kib} extra_kib_per_active_x100=\{extra_per_active_x100} hwm_kib=\{hwm}",
    )
  }
  ok
}

///|
fn bench_fork(count : Int32, opts : BenchOpts) -> Bool {
  let (tmpl, _, _) = build_msh_template()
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
  let p50 = percentile(latencies, 50)
  let p95 = percentile(latencies, 95)
  let p99 = percentile(latencies, 99)
  let ok = latencies.length() == count
  if opts.json {
    println(
      "{\"bench\":\"fork\",\"ok\":\{ok},\"count\":\{count},\"wall_ms\":\{wall_ns / 1000000L},\"p50_ns\":\{p50},\"p95_ns\":\{p95},\"p99_ns\":\{p99}}",
    )
  } else {
    println("=== FORK (MachineTemplate::fork) ===")
    println(
      "ok=\{ok} count=\{count} wall_ms=\{wall_ns / 1000000L} p50_ns=\{p50} p95_ns=\{p95} p99_ns=\{p99}",
    )
  }
  ok
}

///|
fn bench_snapshot(count : Int32, opts : BenchOpts) -> Bool {
  let (tmpl, _, _) = build_msh_template()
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
    if m.state_digest() == digest0 && m.read_file("/tmp/dirty") is Err(_) {
      verified += 1
    }
    i += 1
  }
  sort_i64(snap_lats)
  sort_i64(rest_lats)
  let ok = verified == count
  if opts.json {
    println(
      "{\"bench\":\"snapshot\",\"ok\":\{ok},\"count\":\{count},\"verified\":\{verified},\"snapshot_p50_ns\":\{percentile(snap_lats, 50)},\"snapshot_p95_ns\":\{percentile(snap_lats, 95)},\"restore_p50_ns\":\{percentile(rest_lats, 50)},\"restore_p95_ns\":\{percentile(rest_lats, 95)}}",
    )
  } else {
    println("=== SNAPSHOT / RESTORE ===")
    println("ok=\{ok} count=\{count} verified=\{verified}")
    println(
      "snapshot_p50_ns=\{percentile(snap_lats, 50)} snapshot_p95_ns=\{percentile(snap_lats, 95)}",
    )
    println(
      "restore_p50_ns=\{percentile(rest_lats, 50)} restore_p95_ns=\{percentile(rest_lats, 95)}",
    )
  }
  ok
}

///|
fn bench_network(nodes : Int32, msgs : Int32, opts : BenchOpts) -> Bool {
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
  let ok = delivered == msgs &&
    sent == msgs.to_int64() &&
    deliv == msgs.to_int64() &&
    dropped == 0L
  if opts.json {
    println(
      "{\"bench\":\"network\",\"ok\":\{ok},\"nodes\":\{nodes},\"msgs\":\{msgs},\"delivered\":\{delivered},\"stats_sent\":\{sent},\"stats_delivered\":\{deliv},\"stats_dropped\":\{dropped},\"wall_us\":\{wall_ns / 1000L}}",
    )
  } else {
    println("=== VIRTUAL NETWORK ===")
    println(
      "ok=\{ok} nodes=\{nodes} msgs=\{msgs} delivered=\{delivered} stats_sent=\{sent} stats_delivered=\{deliv} stats_dropped=\{dropped} wall_us=\{wall_ns / 1000L}",
    )
  }
  ok
}

///|
fn bench_lifecycle(count : Int32, rounds : Int32, opts : BenchOpts) -> Bool {
  let (tmpl, _, _) = build_msh_template()
  let rss_start = rss_kib()
  let mut all_ok = true
  let mut total_wall_ms = 0L
  if !opts.json {
    println("=== LIFECYCLE (Create & Destroy Reclamation) ===")
    println("count=\{count} rounds=\{rounds} rss_start_kib=\{rss_start}")
  }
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
      if !pool.destroy(ids[j]) {
        all_ok = false
      }
      j += 1
    }
    if pool.alive_count() != 0 {
      all_ok = false
    }
    let wall_ms = (now_ns() - t0) / 1000000L
    total_wall_ms += wall_ms
    if !opts.json {
      println(
        "round=\{r} wall_ms=\{wall_ms} alive=\{pool.alive_count()} rss_kib=\{rss_kib()} hwm_kib=\{hwm_kib()}",
      )
    }
    r += 1
  }
  if opts.json {
    println(
      "{\"bench\":\"lifecycle\",\"ok\":\{all_ok},\"count\":\{count},\"rounds\":\{rounds},\"total_wall_ms\":\{total_wall_ms},\"rss_start_kib\":\{rss_start},\"rss_end_kib\":\{rss_kib()},\"hwm_kib\":\{hwm_kib()}}",
    )
  }
  all_ok
}

///|
fn main {
  let raw_args = @env.args()
  let pos : Array[String] = []
  let mut check = false
  let mut json = false
  let mut git_sha = "unknown"
  let mut base_sha = "unknown"
  let mut toolchain = "unknown"
  let mut stream_dir = ""
  for i = 1; i < raw_args.length(); i = i + 1 {
    let a = raw_args[i]
    if a == "--check" {
      check = true
    } else if a == "--json" {
      json = true
    } else {
      match strip_opt_prefix(a, "--git-sha=") {
        Some(v) => git_sha = v
        None =>
          match strip_opt_prefix(a, "--base-sha=") {
            Some(v) => base_sha = v
            None =>
              match strip_opt_prefix(a, "--toolchain=") {
                Some(v) => toolchain = v
                None =>
                  match strip_opt_prefix(a, "--stream-dir=") {
                    Some(v) => stream_dir = v
                    None => pos.push(a)
                  }
              }
          }
      }
    }
  }
  let opts : BenchOpts = { check, json, }
  let fault_meta : FaultRunMeta = { git_sha, base_sha, toolchain, }
  let cmd = if pos.length() >= 1 { pos[0] } else { "all" }
  let ok = match cmd {
    "density" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 1000) } else { 1000 }
      bench_density(n, opts)
    }
    "level4" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 1000) } else { 1000 }
      let active = if pos.length() >= 3 { parse_int(pos[2], 50) } else { 50 }
      bench_level4(n, active, opts)
    }
    "isolation" => bench_isolation(opts)
    "neg-controls" => bench_neg_controls(opts)
    "neg-control" => {
      let kind = if pos.length() >= 2 { pos[1] } else { "wrong-tag" }
      let passed = run_single_neg_control(kind)
      if opts.json {
        println(
          "{\"bench\":\"neg-control\",\"kind\":\"\{kind}\",\"ok\":\{passed}}",
        )
      } else {
        println("neg-control kind=\{kind} ok=\{passed}")
      }
      passed
    }
    "full-sweep" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 1000) } else { 1000 }
      let mode = if pos.length() >= 3 { pos[2] } else { "restore" }
      let batch = if pos.length() >= 4 { parse_int(pos[3], 1000) } else { 1000 }
      bench_full_sweep(n, mode, batch, opts)
    }
    "active-ratio" => {
      let pool_n = if pos.length() >= 2 {
        parse_int(pos[1], 1000)
      } else {
        1000
      }
      let active_n = if pos.length() >= 3 {
        parse_int(pos[2], 100)
      } else {
        100
      }
      let mode = if pos.length() >= 4 { pos[3] } else { "seq" }
      bench_active_ratio(pool_n, active_n, mode, opts)
    }
    "fork" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 1000) } else { 1000 }
      bench_fork(n, opts)
    }
    "snapshot" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 200) } else { 200 }
      bench_snapshot(n, opts)
    }
    "network" => {
      let nodes = if pos.length() >= 2 { parse_int(pos[1], 1000) } else { 1000 }
      let msgs = if pos.length() >= 3 {
        parse_int(pos[2], 10000)
      } else {
        10000
      }
      bench_network(nodes, msgs, opts)
    }
    "lifecycle" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 1000) } else { 1000 }
      let rounds = if pos.length() >= 3 { parse_int(pos[2], 5) } else { 5 }
      bench_lifecycle(n, rounds, opts)
    }
    "fool-p1" => {
      let wasm = if pos.length() >= 2 { pos[1] } else { "" }
      let sha = if pos.length() >= 3 { pos[2] } else { "" }
      let prov = if pos.length() >= 4 { pos[3] } else { "" }
      bench_fool_p1(wasm, sha, prov, opts)
    }
    "fool-verify-neg" => bench_fool_verify_neg(opts)
    "fool-wgsl" => {
      let wgsl = if pos.length() >= 2 { pos[1] } else { "" }
      let sha = if pos.length() >= 3 { pos[2] } else { "" }
      let prov = if pos.length() >= 4 { pos[3] } else { "" }
      let n = if pos.length() >= 5 { parse_int(pos[4], 256) } else { 256 }
      let rounds = if pos.length() >= 6 { parse_int(pos[5], 3) } else { 3 }
      let batch = if pos.length() >= 7 { parse_int(pos[6], 256) } else { 256 }
      bench_fool_wgsl(wgsl, sha, prov, n, rounds, batch, opts)
    }
    "fool-scale" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 17) } else { 17 }
      let rounds = if pos.length() >= 3 { parse_int(pos[2], 3) } else { 3 }
      let batch = if pos.length() >= 4 { parse_int(pos[3], 256) } else { 256 }
      let backend = if pos.length() >= 5 { pos[4] } else { "auto" }
      let iters = if pos.length() >= 6 { parse_int(pos[5], 1) } else { 1 }
      let wasm = if pos.length() >= 7 { pos[6] } else { "" }
      let sha = if pos.length() >= 8 { pos[7] } else { "" }
      let prov = if pos.length() >= 9 { pos[8] } else { "" }
      let exec_mode = if pos.length() >= 10 { pos[9] } else { "wave" }
      bench_fool_scale(
        n, rounds, batch, backend, iters, wasm, sha, prov, exec_mode, opts,
      )
    }
    "fool-mixed" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 256) } else { 256 }
      let rounds = if pos.length() >= 3 { parse_int(pos[2], 3) } else { 3 }
      let batch = if pos.length() >= 4 { parse_int(pos[3], 64) } else { 64 }
      let wasm = if pos.length() >= 5 { pos[4] } else { "" }
      let sha = if pos.length() >= 6 { pos[5] } else { "" }
      let prov = if pos.length() >= 7 { pos[6] } else { "" }
      bench_fool_mixed(n, rounds, batch, wasm, sha, prov, opts)
    }
    "fool-p4-matrix" => {
      let wasm = if pos.length() >= 2 { pos[1] } else { "" }
      let sha = if pos.length() >= 3 { pos[2] } else { "" }
      let prov = if pos.length() >= 4 { pos[3] } else { "" }
      bench_fool_p4_matrix(wasm, sha, prov, opts)
    }
    "fool-branch-demo" => {
      let n = if pos.length() >= 2 { parse_int(pos[1], 256) } else { 256 }
      let wasm = if pos.length() >= 3 { pos[2] } else { "" }
      let sha = if pos.length() >= 4 { pos[3] } else { "" }
      let prov = if pos.length() >= 5 { pos[4] } else { "" }
      bench_fool_branch_demo(n, wasm, sha, prov, opts)
    }
    "fault-scenarios" => {
      let seed_opt = if pos.length() >= 2 {
        parse_int_strict(pos[1])
      } else {
        Some(42)
      }
      match seed_opt {
        Some(s) => bench_fault_scenarios(s.to_int64(), opts, fault_meta)
        None => {
          println("ERROR: invalid seed for fault-scenarios")
          false
        }
      }
    }
    "fault-scale" => {
      let total_opt = if pos.length() >= 2 {
        parse_int_strict(pos[1])
      } else {
        Some(1000)
      }
      let active_opt = if pos.length() >= 3 {
        parse_int_strict(pos[2])
      } else {
        total_opt
      }
      let fault_mode = if pos.length() >= 4 { pos[3] } else { "on" }
      let seed_opt = if pos.length() >= 5 {
        parse_int_strict(pos[4])
      } else {
        Some(42)
      }
      let runs_opt = if pos.length() >= 6 {
        parse_int_strict(pos[5])
      } else {
        Some(2)
      }
      match (total_opt, active_opt, seed_opt, runs_opt) {
        (Some(total_n), Some(active_n), Some(seed_n), Some(runs_n)) =>
          bench_fault_scale(
            total_n,
            active_n,
            fault_mode,
            seed_n.to_int64(),
            runs_n,
            stream_dir,
            opts,
            fault_meta,
          )
        _ => {
          println("ERROR: invalid numeric argument for fault-scale")
          false
        }
      }
    }
    _ => {
      let ok1 = bench_density(100, opts)
      let ok2 = bench_level4(100, 20, opts)
      let ok3 = bench_isolation(opts)
      let ok4 = bench_neg_controls(opts)
      let ok5 = bench_full_sweep(100, "restore", 25, opts)
      let ok6 = bench_active_ratio(100, 20, "seq", opts)
      let ok7 = bench_active_ratio(100, 20, "batch", opts)
      let ok8 = bench_fork(500, opts)
      let ok9 = bench_snapshot(100, opts)
      let ok10 = bench_network(500, 2000, opts)
      let ok11 = bench_lifecycle(200, 3, opts)
      ok1 &&
      ok2 &&
      ok3 &&
      ok4 &&
      ok5 &&
      ok6 &&
      ok7 &&
      ok8 &&
      ok9 &&
      ok10 &&
      ok11
    }
  }
  if opts.check && !ok {
    bench_exit(1)
  }
}
