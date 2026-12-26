///|
/// Cooperative single-process scheduler (`MachinePool`) for massive machine density.
/// - Generational `MachineId` (slot index + generation) prevents stale handle reuse.
/// - O(1) circular ring-buffer ready queue with `(index, gen, ready_epoch)` validation
///   so destroyed/reused/re-slept slots can never produce ABA or stale wakeups.
/// - O(log N) binary min-heap timer queue with `(wake_ns, seq)` FIFO tie-breaking and
///   `timer_epoch` invalidation.
/// - Lazy O(1) per-slot virtual clock synchronization (`last_sync_ns`) so `realtime_ns`
///   and `monotonic_ns` are invariant to `advance_time` step granularity with zero O(N) scan.

///|
const MAX_I64 : Int64 = 0x7FFF_FFFF_FFFF_FFFFL

///|
fn saturating_add_i64(a : Int64, b : Int64) -> Int64 {
  if b > 0L && a > MAX_I64 - b {
    MAX_I64
  } else {
    a + b
  }
}

///|
fn is_terminal_state(state : MachineState) -> Bool {
  match state {
    Exited(_) | Faulted(_, _) | Destroyed => true
    _ => false
  }
}

///|
#derive(Debug, Eq)
pub(all) struct MachineId {
  index : Int32
  gen : Int32
}

///|
struct PoolSlot {
  mut gen : Int32
  mut ready_epoch : Int32
  mut timer_epoch : Int32
  mut machine : Machine?
  mut in_ready : Bool
  mut wake_at_ns : Int64?
  mut last_sync_ns : Int64
}

///|
struct TimerEntry {
  wake_ns : Int64
  seq : Int64
  index : Int32
  gen : Int32
  timer_epoch : Int32
}

///|
fn timer_less(a : TimerEntry, b : TimerEntry) -> Bool {
  a.wake_ns < b.wake_ns || (a.wake_ns == b.wake_ns && a.seq < b.seq)
}

///|
#derive(Debug, Eq)
pub(all) struct PoolStats {
  total_slots : Int32
  alive_count : Int32
  ready_count : Int32
  blocked_count : Int32
  sleeping_count : Int32
  exited_count : Int32
  total_committed_pages : Int64
  total_shared_pages : Int64
  total_private_pages : Int64
  total_cow_faults : Int64
  total_steps : Int64
}

///|
pub struct MachinePool {
  slots : Array[PoolSlot]
  free_indices : Array[Int32]
  mut ready_idx_buf : FixedArray[Int32]
  mut ready_gen_buf : FixedArray[Int32]
  mut ready_epoch_buf : FixedArray[Int32]
  mut ready_head : Int32
  mut ready_tail : Int32
  mut ready_len : Int32
  mut live_ready_count : Int32
  timers : Array[TimerEntry]
  mut next_timer_seq : Int64
  mut now_ns : Int64
  mut alive_count : Int32
  mut total_steps : Int64
  mut total_spawned : Int64
  mut total_destroyed : Int64
}

///|
pub fn MachinePool::new(
  initial_capacity~ : Int32 = 256,
  start_time_ns~ : Int64 = 1_700_000_000_000_000_000L,
) -> MachinePool {
  let mut cap = 64
  while cap < initial_capacity {
    cap = cap * 2
  }
  {
    slots: Array(capacity=initial_capacity),
    free_indices: [],
    ready_idx_buf: FixedArray::make(cap, -1),
    ready_gen_buf: FixedArray::make(cap, 0),
    ready_epoch_buf: FixedArray::make(cap, 0),
    ready_head: 0,
    ready_tail: 0,
    ready_len: 0,
    live_ready_count: 0,
    timers: [],
    next_timer_seq: 0L,
    now_ns: start_time_ns,
    alive_count: 0,
    total_steps: 0L,
    total_spawned: 0L,
    total_destroyed: 0L,
  }
}

///|
pub fn MachinePool::total_spawned(self : MachinePool) -> Int64 {
  self.total_spawned
}

///|
pub fn MachinePool::total_destroyed(self : MachinePool) -> Int64 {
  self.total_destroyed
}

///|
pub fn MachinePool::now_ns(self : MachinePool) -> Int64 {
  self.now_ns
}

///|
pub fn MachinePool::alive_count(self : MachinePool) -> Int32 {
  self.alive_count
}

///|
pub fn MachinePool::ready_count(self : MachinePool) -> Int32 {
  self.live_ready_count
}

///|
fn MachinePool::sync_slot_clock(
  self : MachinePool,
  slot : PoolSlot,
  m : Machine,
) -> Unit {
  let elapsed = self.now_ns - slot.last_sync_ns
  if elapsed > 0L {
    let next_real = saturating_add_i64(m.kernel.realtime_ns(), elapsed)
    let next_mono = saturating_add_i64(m.kernel.monotonic_ns(), elapsed)
    m.kernel.set_clock(next_real, next_mono)
    slot.last_sync_ns = self.now_ns
  }
}

///|
fn MachinePool::invalidate_ready(self : MachinePool, slot : PoolSlot) -> Unit {
  if slot.in_ready {
    slot.in_ready = false
    slot.ready_epoch = slot.ready_epoch + 1
    if self.live_ready_count > 0 {
      self.live_ready_count = self.live_ready_count - 1
    }
  }
}

///|
fn MachinePool::enqueue_ready_idx(self : MachinePool, idx : Int32) -> Unit {
  if idx < 0 || idx >= self.slots.length() {
    return
  }
  let slot = self.slots[idx]
  if slot.in_ready {
    return
  }
  match slot.machine {
    Some(m) => if m.state() != Running { return }
    None => return
  }
  let cap = self.ready_idx_buf.length()
  if self.ready_len == cap {
    // Compact live entries first; double capacity only if still >= half full.
    let next_cap = if self.live_ready_count * 2 >= cap { cap * 2 } else { cap }
    let next_idx = FixedArray::make(next_cap, -1)
    let next_gen = FixedArray::make(next_cap, 0)
    let next_epoch = FixedArray::make(next_cap, 0)
    let mut dst = 0
    for i = 0; i < self.ready_len; i = i + 1 {
      let pos = (self.ready_head + i) & (cap - 1)
      let e_idx = self.ready_idx_buf[pos]
      let e_gen = self.ready_gen_buf[pos]
      let e_epoch = self.ready_epoch_buf[pos]
      if e_idx >= 0 && e_idx < self.slots.length() {
        let s = self.slots[e_idx]
        if s.gen == e_gen && s.ready_epoch == e_epoch && s.in_ready {
          next_idx[dst] = e_idx
          next_gen[dst] = e_gen
          next_epoch[dst] = e_epoch
          dst = dst + 1
        }
      }
    }
    self.ready_idx_buf = next_idx
    self.ready_gen_buf = next_gen
    self.ready_epoch_buf = next_epoch
    self.ready_head = 0
    self.ready_tail = dst
    self.ready_len = dst
  }
  slot.ready_epoch = slot.ready_epoch + 1
  let mask = self.ready_idx_buf.length() - 1
  self.ready_idx_buf[self.ready_tail] = idx
  self.ready_gen_buf[self.ready_tail] = slot.gen
  self.ready_epoch_buf[self.ready_tail] = slot.ready_epoch
  self.ready_tail = (self.ready_tail + 1) & mask
  self.ready_len = self.ready_len + 1
  self.live_ready_count = self.live_ready_count + 1
  slot.in_ready = true
}

///|
fn MachinePool::dequeue_ready_idx(self : MachinePool) -> Int32 {
  while self.ready_len > 0 {
    let mask = self.ready_idx_buf.length() - 1
    let idx = self.ready_idx_buf[self.ready_head]
    let gen = self.ready_gen_buf[self.ready_head]
    let epoch = self.ready_epoch_buf[self.ready_head]
    self.ready_head = (self.ready_head + 1) & mask
    self.ready_len = self.ready_len - 1
    if idx >= 0 && idx < self.slots.length() {
      let slot = self.slots[idx]
      if slot.gen == gen && slot.ready_epoch == epoch && slot.in_ready {
        slot.in_ready = false
        if self.live_ready_count > 0 {
          self.live_ready_count = self.live_ready_count - 1
        }
        return idx
      }
    }
  }
  -1
}

///|
fn MachinePool::timer_push(self : MachinePool, entry : TimerEntry) -> Unit {
  self.timers.push(entry)
  let mut i = self.timers.length() - 1
  while i > 0 {
    let p = (i - 1) >> 1
    if !timer_less(self.timers[i], self.timers[p]) {
      break
    }
    let tmp = self.timers[p]
    self.timers[p] = self.timers[i]
    self.timers[i] = tmp
    i = p
  }
}

///|
fn MachinePool::timer_pop(self : MachinePool) -> TimerEntry? {
  let n = self.timers.length()
  if n == 0 {
    return None
  }
  let top = self.timers[0]
  let last = self.timers.pop().unwrap()
  let m = self.timers.length()
  if m > 0 {
    self.timers[0] = last
    let mut i = 0
    while true {
      let l = (i << 1) + 1
      let r = l + 1
      let mut smallest = i
      if l < m && timer_less(self.timers[l], self.timers[smallest]) {
        smallest = l
      }
      if r < m && timer_less(self.timers[r], self.timers[smallest]) {
        smallest = r
      }
      if smallest == i {
        break
      }
      let tmp = self.timers[i]
      self.timers[i] = self.timers[smallest]
      self.timers[smallest] = tmp
      i = smallest
    }
  }
  Some(top)
}

///|
/// Register a `Machine` in the pool and return its generational `MachineId`.
/// Automatically enqueues into the ready queue if its state is `Running`.
pub fn MachinePool::add(self : MachinePool, machine : Machine) -> MachineId {
  let idx = match self.free_indices.pop() {
    Some(i) => {
      let slot = self.slots[i]
      slot.gen = slot.gen + 1
      slot.ready_epoch = slot.ready_epoch + 1
      slot.timer_epoch = slot.timer_epoch + 1
      slot.machine = Some(machine)
      slot.in_ready = false
      slot.wake_at_ns = None
      slot.last_sync_ns = self.now_ns
      i
    }
    None => {
      let i = self.slots.length()
      self.slots.push({
        gen: 1,
        ready_epoch: 0,
        timer_epoch: 0,
        machine: Some(machine),
        in_ready: false,
        wake_at_ns: None,
        last_sync_ns: self.now_ns,
      })
      i
    }
  }
  self.alive_count = self.alive_count + 1
  self.total_spawned = self.total_spawned + 1L
  if machine.state() == Running {
    self.enqueue_ready_idx(idx)
  }
  { index: idx, gen: self.slots[idx].gen, }
}

///|
/// Spawn a new machine directly from a `MachineTemplate` and register it in the pool.
pub fn MachinePool::spawn_from_template(
  self : MachinePool,
  template : MachineTemplate,
  rng_seed_override~ : Int64? = None,
) -> MachineId {
  let m = template.fork(rng_seed_override~)
  self.add(m)
}

///|
/// Look up a live `Machine` by generational `MachineId`.
pub fn MachinePool::get(self : MachinePool, id : MachineId) -> Machine? {
  if id.index < 0 || id.index >= self.slots.length() {
    return None
  }
  let slot = self.slots[id.index]
  if slot.gen != id.gen {
    return None
  }
  slot.machine
}

///|
/// Destroy and reclaim a machine slot. Stale `MachineId`s safely become `None`,
/// and any stale ready-queue or timer-heap entries for the slot are invalidated.
pub fn MachinePool::destroy(self : MachinePool, id : MachineId) -> Bool {
  if id.index < 0 || id.index >= self.slots.length() {
    return false
  }
  let slot = self.slots[id.index]
  if slot.gen != id.gen {
    return false
  }
  match slot.machine {
    Some(m) => {
      self.invalidate_ready(slot)
      slot.timer_epoch = slot.timer_epoch + 1
      m.destroy()
      slot.machine = None
      slot.wake_at_ns = None
      self.alive_count = self.alive_count - 1
      self.total_destroyed = self.total_destroyed + 1L
      self.free_indices.push(id.index)
      true
    }
    None => false
  }
}

///|
/// Wake a blocked or sleeping machine and enqueue it in O(1).
pub fn MachinePool::wake(self : MachinePool, id : MachineId) -> Bool {
  match self.get(id) {
    Some(m) => {
      if is_terminal_state(m.state()) {
        return false
      }
      let slot = self.slots[id.index]
      self.sync_slot_clock(slot, m)
      slot.timer_epoch = slot.timer_epoch + 1
      slot.wake_at_ns = None
      m.state = Running
      self.enqueue_ready_idx(id.index)
      true
    }
    None => false
  }
}

///|
/// Put a machine to sleep until `self.now_ns + duration_ns` (O(log N) timer insert).
/// Rejects terminal machines and non-positive durations (`duration_ns <= 0`).
pub fn MachinePool::sleep_for(
  self : MachinePool,
  id : MachineId,
  duration_ns : Int64,
) -> Bool {
  if duration_ns <= 0L {
    return false
  }
  match self.get(id) {
    Some(m) => {
      if is_terminal_state(m.state()) {
        return false
      }
      let slot = self.slots[id.index]
      self.sync_slot_clock(slot, m)
      self.invalidate_ready(slot)
      slot.timer_epoch = slot.timer_epoch + 1
      let wake_ns = saturating_add_i64(self.now_ns, duration_ns)
      m.state = Sleeping(wake_ns)
      slot.wake_at_ns = Some(wake_ns)
      let seq = self.next_timer_seq
      self.next_timer_seq = self.next_timer_seq + 1L
      self.timer_push({
        wake_ns,
        seq,
        index: id.index,
        gen: id.gen,
        timer_epoch: slot.timer_epoch,
      })
      true
    }
    None => false
  }
}

///|
/// Deliver input bytes to a machine and wake it in O(1) without scanning other machines.
pub fn MachinePool::deliver_input(
  self : MachinePool,
  id : MachineId,
  data : Bytes,
) -> Int32 {
  if data.length() == 0 {
    return 0
  }
  match self.get(id) {
    Some(m) => {
      if is_terminal_state(m.state()) {
        return 0
      }
      let n = m.feed_input(data)
      if n > 0 {
        let slot = self.slots[id.index]
        self.sync_slot_clock(slot, m)
        slot.timer_epoch = slot.timer_epoch + 1
        slot.wake_at_ns = None
        if m.state() == Running {
          self.enqueue_ready_idx(id.index)
        }
      }
      n
    }
    None => 0
  }
}

///|
/// Advance virtual pool time by `delta_ns`, waking only machines whose timers
/// expired (`O(k log N)` for `k` expired timers; `O(1)` when no timer expires).
/// Non-positive `delta_ns` is a no-op and returns `0`.
pub fn MachinePool::advance_time(self : MachinePool, delta_ns : Int64) -> Int32 {
  if delta_ns <= 0L {
    return 0
  }
  self.now_ns = saturating_add_i64(self.now_ns, delta_ns)
  let mut woken : Int32 = 0
  while !self.timers.is_empty() && self.timers[0].wake_ns <= self.now_ns {
    let entry = self.timer_pop().unwrap()
    if entry.index >= 0 && entry.index < self.slots.length() {
      let slot = self.slots[entry.index]
      if slot.gen == entry.gen && slot.timer_epoch == entry.timer_epoch {
        match (slot.machine, slot.wake_at_ns) {
          (Some(m), Some(target)) =>
            if !is_terminal_state(m.state()) && target <= self.now_ns {
              self.sync_slot_clock(slot, m)
              m.state = Running
              slot.wake_at_ns = None
              slot.timer_epoch = slot.timer_epoch + 1
              self.enqueue_ready_idx(entry.index)
              woken = woken + 1
            }
          _ => ()
        }
      }
    }
  }
  woken
}

///|
/// Execute up to `max_machines` ready machines, each for up to `budget_per_machine`
/// instructions. Yielded machines are re-enqueued at the tail for round-robin fairness.
/// Returns the number of machine turns executed (0 if no machines are ready).
pub fn MachinePool::run_round(
  self : MachinePool,
  budget_per_machine~ : Int32 = 50000,
  max_machines~ : Int32 = 1024,
) -> Int32 {
  if max_machines <= 0 || budget_per_machine <= 0 {
    return 0
  }
  let mut ran : Int32 = 0
  let limit = if max_machines < self.live_ready_count {
    max_machines
  } else {
    self.live_ready_count
  }
  while ran < limit {
    let idx = self.dequeue_ready_idx()
    if idx < 0 {
      break
    }
    let slot = self.slots[idx]
    match slot.machine {
      Some(m) =>
        if m.state() == Running {
          self.sync_slot_clock(slot, m)
          let outcome = m.step_budget(budget_per_machine)
          self.total_steps = self.total_steps + 1L
          ran = ran + 1
          match outcome {
            Yielded => self.enqueue_ready_idx(idx)
            _ => ()
          }
        }
      None => ()
    }
  }
  ran
}

///|
/// Drain the ready queue until all ready machines block, exit, or `max_turns` is reached.
pub fn MachinePool::run_until_idle(
  self : MachinePool,
  budget_per_machine~ : Int32 = 50000,
  max_turns~ : Int32 = 100000,
) -> Int32 {
  if max_turns <= 0 || budget_per_machine <= 0 {
    return 0
  }
  let mut total : Int32 = 0
  while self.live_ready_count > 0 && total < max_turns {
    let batch = self.run_round(
      budget_per_machine~,
      max_machines=max_turns - total,
    )
    if batch == 0 {
      break
    }
    total = total + batch
  }
  total
}

///|
/// Aggregate statistics across all live machines in the pool.
pub fn MachinePool::stats(self : MachinePool) -> PoolStats {
  let mut blocked : Int32 = 0
  let mut sleeping : Int32 = 0
  let mut exited : Int32 = 0
  let mut committed : Int64 = 0L
  let mut shared : Int64 = 0L
  let mut priv_pages : Int64 = 0L
  let mut cow_faults : Int64 = 0L
  for slot in self.slots {
    match slot.machine {
      Some(m) => {
        match m.state() {
          Blocked(_) => blocked = blocked + 1
          Sleeping(_) => sleeping = sleeping + 1
          Exited(_) | Faulted(_, _) => exited = exited + 1
          _ => ()
        }
        let ms = m.guest.stats()
        committed = committed + ms.committed_pages.to_int64()
        shared = shared + ms.shared_pages.to_int64()
        priv_pages = priv_pages + ms.private_pages.to_int64()
        cow_faults = cow_faults + ms.cow_faults
      }
      None => ()
    }
  }
  {
    total_slots: self.slots.length(),
    alive_count: self.alive_count,
    ready_count: self.live_ready_count,
    blocked_count: blocked,
    sleeping_count: sleeping,
    exited_count: exited,
    total_committed_pages: committed,
    total_shared_pages: shared,
    total_private_pages: priv_pages,
    total_cow_faults: cow_faults,
    total_steps: self.total_steps,
  }
}
