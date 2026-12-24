///|
/// Deterministic Simulation primitives:
/// - `VirtualClock`: monotonic + realtime virtual clock with zero host clock dependency.
/// - `DeterministicRng`: xorshift64* PRNG with reproducible state.
/// - `Machine::state_digest()`: 64-bit FNV-1a digest over CPU registers, PC, instret,
///   committed guest memory pages, kernel clock/RNG, and process brk/state.
/// - `EventLog`: record & replay sequence for deterministic execution verification.

///|
pub struct VirtualClock {
  mut realtime_ns : Int64
  mut monotonic_ns : Int64
}

///|
pub fn VirtualClock::new(
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
) -> VirtualClock {
  { realtime_ns, monotonic_ns: 0L, }
}

///|
pub fn VirtualClock::advance(self : VirtualClock, delta_ns : Int64) -> Unit {
  if delta_ns > 0L {
    self.realtime_ns = self.realtime_ns + delta_ns
    self.monotonic_ns = self.monotonic_ns + delta_ns
  }
}

///|
pub fn VirtualClock::realtime_ns(self : VirtualClock) -> Int64 {
  self.realtime_ns
}

///|
pub fn VirtualClock::monotonic_ns(self : VirtualClock) -> Int64 {
  self.monotonic_ns
}

///|
pub struct DeterministicRng {
  mut state : Int64
}

///|
pub fn DeterministicRng::new(seed : Int64) -> DeterministicRng {
  { state: if seed == 0L { 0x9e3779b97f4a7c15L } else { seed }, }
}

///|
pub fn DeterministicRng::next_u64(self : DeterministicRng) -> Int64 {
  let mut x = self.state
  x = x ^ (x >> 12)
  x = x ^ (x << 25)
  x = x ^ (x >> 27)
  self.state = x
  x * 0x2545_F491_4F6C_DD1DL
}

///|
/// Return a deterministic non-negative integer in `[0, bound)`.
pub fn DeterministicRng::next_bounded(
  self : DeterministicRng,
  bound : Int32,
) -> Int32 {
  if bound <= 1 {
    return 0
  }
  let v = (self.next_u64() & 0x7fff_ffffL).to_int()
  v % bound
}

///|
const FNV_OFFSET_BASIS : Int64 = -3750763034362895579L // 0xcbf29ce484222325

///|
const FNV_PRIME : Int64 = 1099511628211L // 0x100000001b3

///|
fn fnv_mix_byte(h : Int64, b : Byte) -> Int64 {
  (h ^ b.to_int().to_int64()) * FNV_PRIME
}

///|
fn fnv_mix_i32(h : Int64, v : Int32) -> Int64 {
  let mut x = fnv_mix_byte(h, (v & 0xff).to_byte())
  x = fnv_mix_byte(x, ((v >> 8) & 0xff).to_byte())
  x = fnv_mix_byte(x, ((v >> 16) & 0xff).to_byte())
  fnv_mix_byte(x, ((v >> 24) & 0xff).to_byte())
}

///|
fn fnv_mix_i64(h : Int64, v : Int64) -> Int64 {
  let lo = (v & 0xffff_ffffL).to_int()
  let hi = ((v >> 32) & 0xffff_ffffL).to_int()
  fnv_mix_i32(fnv_mix_i32(h, lo), hi)
}

///|
fn fnv_mix_str(h : Int64, s : String) -> Int64 {
  let mut acc = fnv_mix_i32(h, s.length())
  for i = 0; i < s.length(); i = i + 1 {
    acc = fnv_mix_i32(acc, s[i].to_int())
  }
  acc
}

///|
fn fnv_mix_bytes(h : Int64, b : Bytes) -> Int64 {
  let mut acc = fnv_mix_i32(h, b.length())
  for i = 0; i < b.length(); i = i + 1 {
    acc = fnv_mix_byte(acc, b[i])
  }
  acc
}

///|
fn fnv_mix_ring_snap(h : Int64, r : @proc.RingPipeSnapshot) -> Int64 {
  let mut acc = fnv_mix_i32(h, r.cap)
  acc = fnv_mix_bytes(acc, r.bytes)
  acc = fnv_mix_i32(acc, r.readers)
  acc = fnv_mix_i32(acc, r.writers)
  acc = fnv_mix_i32(acc, r.read_gen)
  fnv_mix_i32(acc, r.write_gen)
}

///|
fn fnv_mix_fd_kind(h : Int64, kind : @proc.FdKind) -> Int64 {
  match kind {
    StdioIn => fnv_mix_i32(h, 1)
    StdioOut => fnv_mix_i32(h, 2)
    StdioErr => fnv_mix_i32(h, 3)
    RegularFile(ino) => fnv_mix_i32(fnv_mix_i32(h, 4), ino)
    Directory(ino) => fnv_mix_i32(fnv_mix_i32(h, 5), ino)
    PipeRead(pid) => fnv_mix_i32(fnv_mix_i32(h, 6), pid)
    PipeWrite(pid) => fnv_mix_i32(fnv_mix_i32(h, 7), pid)
    Epoll(eid) => fnv_mix_i32(fnv_mix_i32(h, 11), eid)
    Socket(sid) => fnv_mix_i32(fnv_mix_i32(h, 12), sid)
    PtyMaster(id) => fnv_mix_i32(fnv_mix_i32(h, 13), id)
    PtySlave(id) => fnv_mix_i32(fnv_mix_i32(h, 14), id)
  }
}

///|
fn fnv_mix_machine_state(h : Int64, st : MachineState) -> Int64 {
  match st {
    Created => fnv_mix_i32(h, 1)
    Running => fnv_mix_i32(h, 2)
    Blocked(r) =>
      match r {
        PipeRead(id) => fnv_mix_i32(fnv_mix_i32(h, 30), id)
        PipeWrite(id) => fnv_mix_i32(fnv_mix_i32(h, 31), id)
        PtyRead(id) => fnv_mix_i32(fnv_mix_i32(h, 32), id)
        PtyWrite(id) => fnv_mix_i32(fnv_mix_i32(h, 33), id)
        SocketRead(id) => fnv_mix_i32(fnv_mix_i32(h, 34), id)
        SocketWrite(id) => fnv_mix_i32(fnv_mix_i32(h, 35), id)
        SocketAccept(id) => fnv_mix_i32(fnv_mix_i32(h, 36), id)
        Futex(addr) => fnv_mix_i32(fnv_mix_i32(h, 37), addr)
        WaitChild(pid) => fnv_mix_i32(fnv_mix_i32(h, 38), pid)
        Poll(n) => fnv_mix_i32(fnv_mix_i32(h, 39), n)
        EpollWait(id) => fnv_mix_i32(fnv_mix_i32(h, 40), id)
      }
    Sleeping(ns) => fnv_mix_i64(fnv_mix_i32(h, 4), ns)
    Exited(code) => fnv_mix_i32(fnv_mix_i32(h, 5), code)
    Faulted(k, addr) => fnv_mix_i32(fnv_mix_i32(fnv_mix_i32(h, 6), k), addr)
    Destroyed => fnv_mix_i32(h, 7)
  }
}

///|
/// Compute a deterministic 64-bit state digest over CPU registers, PC, instret,
/// machine state, virtual clock & RNG, full process/FsContext/VMA/signal/FD/OFD/
/// pipe/PTY state, filesystem state, and committed guest memory pages.
pub fn Machine::state_digest(self : Machine) -> Int64 {
  let mut h = FNV_OFFSET_BASIS
  h = fnv_mix_i32(h, self.engine.cpu.pc)
  h = fnv_mix_i32(h, self.engine.cpu.lr_addr)
  h = fnv_mix_i64(h, self.engine.cpu.instret)
  for i = 0; i < 32; i = i + 1 {
    h = fnv_mix_i32(h, self.engine.cpu.regs[i])
  }
  h = fnv_mix_machine_state(h, self.state)
  h = fnv_mix_i32(h, self.init_pid)
  h = fnv_mix_i32(h, self.pty_id)
  h = fnv_mix_i32(h, self.kernel.tty_rows)
  h = fnv_mix_i32(h, self.kernel.tty_cols)
  h = fnv_mix_i64(h, self.kernel.realtime_ns())
  h = fnv_mix_i64(h, self.kernel.monotonic_ns())
  h = fnv_mix_i64(h, self.kernel.rng_state())
  h = fnv_mix_i64(h, self.kernel.fs.state_digest())

  match self.kernel.procs.try_snapshot() {
    Ok(psnap) => {
      h = fnv_mix_i32(h, psnap.next_pid)
      match psnap.proc {
        Some(p) => {
          h = fnv_mix_i32(h, p.pid)
          h = fnv_mix_i32(h, p.tgid)
          h = fnv_mix_i32(h, p.ppid)
          h = fnv_mix_str(h, p.fs_ctx.cwd)
          h = fnv_mix_i32(h, p.fs_ctx.cwd_ino)
          h = fnv_mix_i32(h, p.fs_ctx.root_ino)
          h = fnv_mix_i32(h, p.fs_ctx.umask)
          h = fnv_mix_i32(h, p.brk_base)
          h = fnv_mix_i32(h, p.brk_cur)
          h = fnv_mix_i32(h, p.entry_pc)
          h = fnv_mix_i32(h, p.stack_sp)
          h = fnv_mix_i32(h, p.tls)
          h = fnv_mix_i32(h, p.clear_child_tid)
          h = fnv_mix_i32(h, p.robust_list_head)
          h = fnv_mix_i32(h, p.vma.mmap_next)
          h = fnv_mix_i32(h, p.vma.high_water)
          h = fnv_mix_i32(h, p.vma.mappings.length())
          for m in p.vma.mappings {
            h = fnv_mix_i32(h, m.0)
            h = fnv_mix_i32(h, m.1)
            h = fnv_mix_i32(h, m.2)
          }
          h = fnv_mix_i64(h, p.signals.blocked)
          h = fnv_mix_i64(h, p.signals.pending)
          match p.signals.actions {
            None => h = fnv_mix_i32(h, 0)
            Some(acts) => {
              h = fnv_mix_i32(h, 1)
              for a in acts {
                h = fnv_mix_i32(h, a.handler)
                h = fnv_mix_i32(h, a.flags)
                h = fnv_mix_i32(h, a.restorer)
                h = fnv_mix_i64(h, a.mask)
              }
            }
          }
          h = fnv_mix_i32(h, p.fd_table.ofds.length())
          for o in p.fd_table.ofds {
            h = fnv_mix_i32(h, o.ofd_id)
            h = fnv_mix_fd_kind(h, o.kind)
            h = fnv_mix_i32(h, o.offset)
            h = fnv_mix_i32(h, o.flags)
          }
          h = fnv_mix_i32(h, p.fd_table.slots.length())
          for s in p.fd_table.slots {
            h = fnv_mix_i32(h, s.fd)
            h = fnv_mix_i32(h, s.ofd_id)
            h = fnv_mix_i32(h, if s.cloexec { 1 } else { 0 })
          }
          h = fnv_mix_bytes(h, p.stdin_remaining)
          h = fnv_mix_bytes(h, p.stdout_pending)
          h = fnv_mix_bytes(h, p.stderr_pending)
        }
        None => ()
      }
      h = fnv_mix_i32(h, psnap.pipes.length())
      for pipe in psnap.pipes {
        h = fnv_mix_i32(h, pipe.pipe_id)
        h = fnv_mix_ring_snap(h, pipe.ring)
      }
      h = fnv_mix_i32(h, psnap.ptys.length())
      for pty in psnap.ptys {
        h = fnv_mix_i32(h, pty.id)
        h = fnv_mix_ring_snap(h, pty.m2s)
        h = fnv_mix_ring_snap(h, pty.s2m)
        h = fnv_mix_bytes(h, pty.canon_buf)
        h = fnv_mix_bytes(h, pty.pending_m2s)
        h = fnv_mix_bytes(h, pty.pending_s2m)
        h = fnv_mix_i32(h, if pty.pending_eof { 1 } else { 0 })
        h = fnv_mix_i32(h, pty.iflag)
        h = fnv_mix_i32(h, pty.oflag)
        h = fnv_mix_i32(h, pty.cflag)
        h = fnv_mix_i32(h, pty.lflag)
        h = fnv_mix_bytes(h, pty.cc)
        h = fnv_mix_i32(h, pty.rows)
        h = fnv_mix_i32(h, pty.cols)
        h = fnv_mix_i32(h, pty.pgid)
        h = fnv_mix_i32(h, if pty.locked { 1 } else { 0 })
        h = fnv_mix_i32(h, pty.master_refs)
        h = fnv_mix_i32(h, pty.slave_refs)
      }
    }
    Err(_) =>
      match self.kernel.procs.get(self.init_pid) {
        Some(p) => {
          h = fnv_mix_i32(h, p.brk_cur)
          h = fnv_mix_i32(h, p.entry_pc)
          h = fnv_mix_i32(h, p.stack_sp)
        }
        None => ()
      }
  }

  // Hash committed guest memory pages in deterministic ascending page-index order
  let snap = self.guest.snapshot()
  let page_ids : Array[Int32] = Array(capacity=snap.pages.length())
  snap.pages.each(fn(k, _v) { page_ids.push(k) })
  page_ids.sort()
  for pid in page_ids {
    h = fnv_mix_i32(h, pid)
    match snap.pages.get(pid) {
      Some(pg) =>
        for i = 0; i < pg.length(); i = i + 1 {
          h = fnv_mix_byte(h, pg[i])
        }
      None => ()
    }
  }
  h
}

///|
#derive(Debug, Eq)
pub(all) enum ReplayEvent {
  FeedInput(Int32, Bytes)
  AdvanceTime(Int64)
  StepAll(Int32)
}

///|
pub struct EventLog {
  events : Array[ReplayEvent]
}

///|
pub fn EventLog::new() -> EventLog {
  { events: [], }
}

///|
pub fn EventLog::record(self : EventLog, ev : ReplayEvent) -> Unit {
  self.events.push(ev)
}

///|
pub fn EventLog::len(self : EventLog) -> Int32 {
  self.events.length()
}

///|
/// Replay all recorded events against a list of `MachineId`s inside `pool`.
pub fn EventLog::replay(
  self : EventLog,
  pool : MachinePool,
  ids : Array[MachineId],
) -> Unit {
  for ev in self.events {
    match ev {
      FeedInput(idx, data) =>
        if idx >= 0 && idx < ids.length() {
          let _ = pool.deliver_input(ids[idx], data)
        }
      AdvanceTime(dt) => {
        let _ = pool.advance_time(dt)
      }
      StepAll(budget) => {
        let _ = pool.run_until_idle(budget_per_machine=budget)
      }
    }
  }
}
