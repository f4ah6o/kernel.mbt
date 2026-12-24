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
/// Compute a deterministic 64-bit state digest over CPU registers, PC, instret,
/// kernel virtual clock & RNG, process brk/entry, and committed guest memory pages.
pub fn Machine::state_digest(self : Machine) -> Int64 {
  let mut h = FNV_OFFSET_BASIS
  h = fnv_mix_i32(h, self.engine.cpu.pc)
  h = fnv_mix_i32(h, self.engine.cpu.lr_addr)
  h = fnv_mix_i64(h, self.engine.cpu.instret)
  for i = 0; i < 32; i = i + 1 {
    h = fnv_mix_i32(h, self.engine.cpu.regs[i])
  }
  h = fnv_mix_i64(h, self.kernel.realtime_ns())
  h = fnv_mix_i64(h, self.kernel.monotonic_ns())
  h = fnv_mix_i64(h, self.kernel.rng_state())
  match self.kernel.procs.get(self.init_pid) {
    Some(p) => {
      h = fnv_mix_i32(h, p.brk_cur)
      h = fnv_mix_i32(h, p.entry_pc)
      h = fnv_mix_i32(h, p.stack_sp)
    }
    None => ()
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
