///|
/// Cooperative single-process scheduler (`MachinePool`) for massive machine density.
/// - Generational `MachineId` (slot index + generation) prevents stale handle reuse.
/// - O(1) circular ring-buffer ready queue (no O(N) scan over blocked/idle machines).
/// - O(log N) binary min-heap timer queue for sleeping machines.
/// - Event-driven wakeup (`deliver_input`, `wake`, `advance_time`) with zero idle CPU.

///|
#derive(Debug, Eq)
pub(all) struct MachineId {
  index : Int32
  gen : Int32
}

///|
struct PoolSlot {
  mut gen : Int32
  mut machine : Machine?
  mut in_ready : Bool
  mut wake_at_ns : Int64?
}

///|
struct TimerEntry {
  wake_ns : Int64
  index : Int32
  gen : Int32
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
  mut ready_buf : FixedArray[Int32]
  mut ready_head : Int32
  mut ready_tail : Int32
  mut ready_len : Int32
  timers : Array[TimerEntry]
  mut now_ns : Int64
  mut alive_count : Int32
  mut total_steps : Int64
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
    ready_buf: FixedArray::make(cap, -1),
    ready_head: 0,
    ready_tail: 0,
    ready_len: 0,
    timers: [],
    now_ns: start_time_ns,
    alive_count: 0,
    total_steps: 0L,
  }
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
  self.ready_len
}

///|
fn MachinePool::enqueue_ready_idx(self : MachinePool, idx : Int32) -> Unit {
  if idx < 0 || idx >= self.slots.length() {
    return
  }
  let slot = self.slots[idx]
  if slot.in_ready || slot.machine is None {
    return
  }
  let cap = self.ready_buf.length()
  if self.ready_len == cap {
    let next_cap = cap * 2
    let next = FixedArray::make(next_cap, -1)
    for i = 0; i < self.ready_len; i = i + 1 {
      next[i] = self.ready_buf[(self.ready_head + i) & (cap - 1)]
    }
    self.ready_buf = next
    self.ready_head = 0
    self.ready_tail = self.ready_len
  }
  let mask = self.ready_buf.length() - 1
  self.ready_buf[self.ready_tail] = idx
  self.ready_tail = (self.ready_tail + 1) & mask
  self.ready_len = self.ready_len + 1
  slot.in_ready = true
}

///|
fn MachinePool::dequeue_ready_idx(self : MachinePool) -> Int32 {
  if self.ready_len == 0 {
    return -1
  }
  let mask = self.ready_buf.length() - 1
  let idx = self.ready_buf[self.ready_head]
  self.ready_head = (self.ready_head + 1) & mask
  self.ready_len = self.ready_len - 1
  if idx >= 0 && idx < self.slots.length() {
    self.slots[idx].in_ready = false
  }
  idx
}

///|
fn MachinePool::timer_push(self : MachinePool, entry : TimerEntry) -> Unit {
  self.timers.push(entry)
  let mut i = self.timers.length() - 1
  while i > 0 {
    let p = (i - 1) >> 1
    if self.timers[p].wake_ns <= self.timers[i].wake_ns {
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
      if l < m && self.timers[l].wake_ns < self.timers[smallest].wake_ns {
        smallest = l
      }
      if r < m && self.timers[r].wake_ns < self.timers[smallest].wake_ns {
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
      slot.machine = Some(machine)
      slot.in_ready = false
      slot.wake_at_ns = None
      i
    }
    None => {
      let i = self.slots.length()
      self.slots.push({
        gen: 1,
        machine: Some(machine),
        in_ready: false,
        wake_at_ns: None,
      })
      i
    }
  }
  self.alive_count = self.alive_count + 1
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
/// Destroy and reclaim a machine slot. Stale `MachineId`s safely become `None`.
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
      m.destroy()
      slot.machine = None
      slot.wake_at_ns = None
      self.alive_count = self.alive_count - 1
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
      match m.state() {
        Exited(_) | Faulted(_, _) | Destroyed => return false
        _ => ()
      }
      m.state = Running
      self.slots[id.index].wake_at_ns = None
      self.enqueue_ready_idx(id.index)
      true
    }
    None => false
  }
}

///|
/// Put a machine to sleep until `self.now_ns + duration_ns` (O(log N) timer insert).
pub fn MachinePool::sleep_for(
  self : MachinePool,
  id : MachineId,
  duration_ns : Int64,
) -> Bool {
  match self.get(id) {
    Some(m) => {
      let wake_ns = self.now_ns + duration_ns
      m.state = Sleeping(wake_ns)
      self.slots[id.index].wake_at_ns = Some(wake_ns)
      self.timer_push({ wake_ns, index: id.index, gen: id.gen, })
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
  match self.get(id) {
    Some(m) => {
      let n = m.feed_input(data)
      if n > 0 {
        self.slots[id.index].wake_at_ns = None
        self.enqueue_ready_idx(id.index)
      }
      n
    }
    None => 0
  }
}

///|
/// Advance virtual pool time by `delta_ns`, waking only machines whose timers
/// expired (`O(k log N)` for `k` expired timers; `O(1)` when no timer expires).
pub fn MachinePool::advance_time(self : MachinePool, delta_ns : Int64) -> Int32 {
  if delta_ns > 0L {
    self.now_ns = self.now_ns + delta_ns
  }
  let mut woken : Int32 = 0
  while !self.timers.is_empty() && self.timers[0].wake_ns <= self.now_ns {
    let entry = self.timer_pop().unwrap()
    if entry.index >= 0 && entry.index < self.slots.length() {
      let slot = self.slots[entry.index]
      if slot.gen == entry.gen {
        match (slot.machine, slot.wake_at_ns) {
          (Some(m), Some(target)) =>
            if target <= self.now_ns {
              m.kernel.set_clock(
                self.now_ns,
                m.kernel.monotonic_ns() + delta_ns,
              )
              m.state = Running
              slot.wake_at_ns = None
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
/// Returns the number of machine turns executed (0 if no machines are ready -> 0 idle CPU).
pub fn MachinePool::run_round(
  self : MachinePool,
  budget_per_machine~ : Int32 = 50000,
  max_machines~ : Int32 = 1024,
) -> Int32 {
  let mut ran : Int32 = 0
  let limit = if max_machines < self.ready_len {
    max_machines
  } else {
    self.ready_len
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
  let mut total : Int32 = 0
  while self.ready_len > 0 && total < max_turns {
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
    ready_count: self.ready_len,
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
