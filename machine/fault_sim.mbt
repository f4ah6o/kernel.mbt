///|
/// Deterministic opt-in fault injection, virtual delivery, and replay engine
/// built directly on `MachinePool` (generational `MachineId`, lazy virtual clock,
/// ready queue) and `DeterministicRng` (xorshift64*).
///
/// Guarantees:
/// - Zero dependency on host wall clock or thread completion order.
/// - Total deterministic ordering on transport events via
///   `(deliver_at_ns, event_id, src_node, dst_node, seq)`.
/// - Explicit separation of planned fault rules vs. observed applied outcomes.
/// - Streaming canonical FNV-1a trace digest + bounded sample (`<= 256` entries)
///   with an independent `trace_sample_digest` over the sample prefix so both
///   small full-trace runs and 1M-guest bounded-sample runs are tamper-evident.
/// - Schedule and trace digests hash ONLY actual expanded rules and observed
///   events (never seeded with the raw seed value), so seed divergence proves
///   genuine schedule/timestamp/effect divergence.
/// - Never bypasses `Machine::try_snapshot()` capability guards (`OpenSockets`,
///   `OpenEpoll`); crash/restart uses `MachinePool::destroy` + `MachineTemplate::fork`
///   plus explicit durable fixture state recovery.

///|
pub const FAULT_SIM_SCHEMA_VERSION : Int32 = 1

///|
pub const FAULT_SIM_MANIFEST_KIND : String = "kernel_mbt_fault_sim_v1"

///|
pub const FAULT_TRACE_SAMPLE_LIMIT : Int32 = 256

///|
#derive(Debug, Eq)
pub(all) enum FaultKind {
  Drop
  Delay(Int64)
  Reorder(Int64)
  Duplicate(Int64)
  Partition(Int32, Int32, Int64, Int64)
  CrashRestart(Int32, Int64, Int64, Bool)
}

///|
#derive(Debug, Eq)
pub(all) struct FaultRule {
  rule_id : Int32
  kind : FaultKind
  /// Target node (-1 = wildcard), target op_id (-1 = wildcard), target seq (-1 = wildcard)
  target_node : Int32
  target_op_id : Int32
  target_seq : Int32
  /// Direction filter: 0 = any, 1 = req (client -> service), 2 = resp (service -> client)
  direction : Int32
  /// Planned maximum applications (<= 0 means unlimited for window rules like Partition)
  planned_count : Int32
}

///|
#derive(Debug, Eq)
pub(all) struct FaultRuleObservation {
  rule_id : Int32
  planned_count : Int32
  mut observed_applied : Int32
  mut observed_skipped : Int32
}

///|
#derive(Debug, Eq)
pub(all) enum EventOutcome {
  Enqueued
  Delivered
  AppliedDrop
  AppliedPartitionDrop
  AppliedDelay(Int64)
  AppliedReorder(Int64)
  AppliedDuplicate(Int64)
  AppliedCrash(Int32)
  AppliedRestart(Int32)
  StaleIdRejected(Int32)
  ClientRetry(Int32)
  ClientTimeout(Int32)
  GuestCommitted(Int32)
  GuestIdempotentReplay(Int32)
  GuestRecovered(Int32)
}

///|
#derive(Debug, Eq)
pub(all) struct FaultTraceEvent {
  event_id : Int64
  logical_tick_ns : Int64
  src_node : Int32
  dst_node : Int32
  op_id : Int32
  seq : Int32
  target_site : String
  outcome : EventOutcome
}

///|
#derive(Debug, Eq)
pub(all) struct ScheduledMessage {
  event_id : Int64
  deliver_at_ns : Int64
  src_node : Int32
  dst_node : Int32
  op_id : Int32
  seq : Int32
  direction : Int32
  payload : Bytes
}

///|
fn msg_less(a : ScheduledMessage, b : ScheduledMessage) -> Bool {
  if a.deliver_at_ns != b.deliver_at_ns {
    return a.deliver_at_ns < b.deliver_at_ns
  }
  if a.event_id != b.event_id {
    return a.event_id < b.event_id
  }
  if a.src_node != b.src_node {
    return a.src_node < b.src_node
  }
  if a.dst_node != b.dst_node {
    return a.dst_node < b.dst_node
  }
  a.seq < b.seq
}

///|
fn fnv_mix_outcome(h : Int64, out : EventOutcome) -> Int64 {
  match out {
    Enqueued => fnv_mix_i32(h, 1)
    Delivered => fnv_mix_i32(h, 2)
    AppliedDrop => fnv_mix_i32(h, 3)
    AppliedPartitionDrop => fnv_mix_i32(h, 4)
    AppliedDelay(d) => fnv_mix_i64(fnv_mix_i32(h, 5), d)
    AppliedReorder(d) => fnv_mix_i64(fnv_mix_i32(h, 6), d)
    AppliedDuplicate(d) => fnv_mix_i64(fnv_mix_i32(h, 7), d)
    AppliedCrash(n) => fnv_mix_i32(fnv_mix_i32(h, 8), n)
    AppliedRestart(n) => fnv_mix_i32(fnv_mix_i32(h, 9), n)
    StaleIdRejected(n) => fnv_mix_i32(fnv_mix_i32(h, 10), n)
    ClientRetry(s) => fnv_mix_i32(fnv_mix_i32(h, 11), s)
    ClientTimeout(o) => fnv_mix_i32(fnv_mix_i32(h, 12), o)
    GuestCommitted(o) => fnv_mix_i32(fnv_mix_i32(h, 13), o)
    GuestIdempotentReplay(o) => fnv_mix_i32(fnv_mix_i32(h, 14), o)
    GuestRecovered(o) => fnv_mix_i32(fnv_mix_i32(h, 15), o)
  }
}

///|
fn fnv_mix_fault_rule(h : Int64, r : FaultRule) -> Int64 {
  let mut x = fnv_mix_i32(h, r.rule_id)
  x = fnv_mix_i32(x, r.target_node)
  x = fnv_mix_i32(x, r.target_op_id)
  x = fnv_mix_i32(x, r.target_seq)
  x = fnv_mix_i32(x, r.direction)
  x = fnv_mix_i32(x, r.planned_count)
  match r.kind {
    Drop => fnv_mix_i32(x, 101)
    Delay(d) => fnv_mix_i64(fnv_mix_i32(x, 102), d)
    Reorder(d) => fnv_mix_i64(fnv_mix_i32(x, 103), d)
    Duplicate(d) => fnv_mix_i64(fnv_mix_i32(x, 104), d)
    Partition(a, b, s, e) =>
      fnv_mix_i64(
        fnv_mix_i64(fnv_mix_i32(fnv_mix_i32(fnv_mix_i32(x, 105), a), b), s),
        e,
      )
    CrashRestart(n, c, r_at, p) =>
      fnv_mix_i32(
        fnv_mix_i64(fnv_mix_i64(fnv_mix_i32(fnv_mix_i32(x, 106), n), c), r_at),
        if p {
          1
        } else {
          0
        },
      )
  }
}

///|
/// Canonical FNV-1a digest over the actual expanded fault rules ONLY
/// (does NOT mix the seed directly into the offset basis).
pub fn fault_schedule_digest(rules : Array[FaultRule]) -> Int64 {
  let mut h = fnv_mix_i32(FNV_OFFSET_BASIS, rules.length())
  for r in rules {
    h = fnv_mix_fault_rule(h, r)
  }
  h
}

///|
pub fn fault_rule_summary(r : FaultRule) -> String {
  let kind_str = match r.kind {
    Drop => "drop"
    Delay(d) => "delay(\{d})"
    Reorder(d) => "reorder(\{d})"
    Duplicate(d) => "duplicate(\{d})"
    Partition(a, b, s, e) => "partition(\{a},\{b},\{s},\{e})"
    CrashRestart(n, c, r_at, p) => "crash_restart(\{n},\{c},\{r_at},\{p})"
  }
  "r\{r.rule_id}:\{kind_str}@node=\{r.target_node},op=\{r.target_op_id},seq=\{r.target_seq},dir=\{r.direction},plan=\{r.planned_count}"
}

///|
pub fn outcome_label(out : EventOutcome) -> String {
  match out {
    Enqueued => "enqueued"
    Delivered => "delivered"
    AppliedDrop => "applied_drop"
    AppliedPartitionDrop => "applied_partition_drop"
    AppliedDelay(_) => "applied_delay"
    AppliedReorder(_) => "applied_reorder"
    AppliedDuplicate(_) => "applied_duplicate"
    AppliedCrash(_) => "applied_crash"
    AppliedRestart(_) => "applied_restart"
    StaleIdRejected(_) => "stale_id_rejected"
    ClientRetry(_) => "client_retry"
    ClientTimeout(_) => "client_timeout"
    GuestCommitted(_) => "guest_committed"
    GuestIdempotentReplay(_) => "guest_idempotent_replay"
    GuestRecovered(_) => "guest_recovered"
  }
}

///|
pub fn outcome_arg(out : EventOutcome) -> Int64 {
  match out {
    Enqueued | Delivered | AppliedDrop | AppliedPartitionDrop => 0L
    AppliedDelay(d) | AppliedReorder(d) | AppliedDuplicate(d) => d
    AppliedCrash(n)
    | AppliedRestart(n)
    | StaleIdRejected(n)
    | ClientRetry(n)
    | ClientTimeout(n)
    | GuestCommitted(n)
    | GuestIdempotentReplay(n)
    | GuestRecovered(n) => n.to_int64()
  }
}

///|
/// Stable numeric tag for an event outcome, matching the canonical FNV-1a
/// trace digest encoding (1..15).
pub fn outcome_tag(out : EventOutcome) -> Int32 {
  match out {
    Enqueued => 1
    Delivered => 2
    AppliedDrop => 3
    AppliedPartitionDrop => 4
    AppliedDelay(_) => 5
    AppliedReorder(_) => 6
    AppliedDuplicate(_) => 7
    AppliedCrash(_) => 8
    AppliedRestart(_) => 9
    StaleIdRejected(_) => 10
    ClientRetry(_) => 11
    ClientTimeout(_) => 12
    GuestCommitted(_) => 13
    GuestIdempotentReplay(_) => 14
    GuestRecovered(_) => 15
  }
}

///|
/// Pending trace event plus the exact transport payload (when one exists) so a
/// streaming evidence sink can persist every actual send/receive/fault action
/// without retaining the full trace in memory.
pub(all) struct FaultPendingEvent {
  event : FaultTraceEvent
  payload : Bytes?
}

///|
/// Deterministic opt-in fault bus with streaming trace digest and bounded trace sample.
pub struct FaultBus {
  seed : Int64
  rng : DeterministicRng
  base_latency_ns : Int64
  rules : Array[FaultRule]
  observations : Array[FaultRuleObservation]
  queue : Array[ScheduledMessage]
  trace_sample : Array[FaultTraceEvent]
  trace_sample_limit : Int32
  pending : Array[FaultPendingEvent]
  mut next_event_id : Int64
  mut trace_digest : Int64
  mut trace_sample_digest : Int64
  mut total_trace_events : Int64
  mut transport_events : Int64
  mut intentional_drops : Int64
  mut partition_drops : Int64
  mut intentional_duplicates : Int64
  mut delayed_events : Int64
  mut reordered_events : Int64
  mut observed_faults_applied : Int64
  planned_faults : Int64
}

///|
pub fn FaultBus::new(
  seed : Int64,
  rules : Array[FaultRule],
  base_latency_ns~ : Int64 = 1_000_000L,
  trace_sample_limit~ : Int32 = FAULT_TRACE_SAMPLE_LIMIT,
) -> FaultBus {
  let obs : Array[FaultRuleObservation] = Array(capacity=rules.length())
  let mut planned = 0L
  for r in rules {
    obs.push({
      rule_id: r.rule_id,
      planned_count: r.planned_count,
      observed_applied: 0,
      observed_skipped: 0,
    })
    if r.planned_count > 0 {
      planned += r.planned_count.to_int64()
    }
  }
  let cap = if trace_sample_limit > 0 { trace_sample_limit } else { 0 }
  {
    seed,
    rng: DeterministicRng::new(seed),
    base_latency_ns: if base_latency_ns < 0L {
      0L
    } else {
      base_latency_ns
    },
    rules,
    observations: obs,
    queue: [],
    trace_sample: Array(capacity=cap),
    trace_sample_limit: cap,
    pending: [],
    next_event_id: 1L,
    trace_digest: FNV_OFFSET_BASIS,
    trace_sample_digest: FNV_OFFSET_BASIS,
    total_trace_events: 0L,
    transport_events: 0L,
    intentional_drops: 0L,
    partition_drops: 0L,
    intentional_duplicates: 0L,
    delayed_events: 0L,
    reordered_events: 0L,
    observed_faults_applied: 0L,
    planned_faults: planned,
  }
}

///|
/// Replace the active per-guest rule slice while preserving cumulative
/// trace digests, bounded sample, RNG state, and observed fault counters.
pub fn FaultBus::set_active_rules(
  self : FaultBus,
  new_rules : Array[FaultRule],
) -> Unit {
  self.rules.clear()
  self.observations.clear()
  for r in new_rules {
    self.rules.push(r)
    self.observations.push({
      rule_id: r.rule_id,
      planned_count: r.planned_count,
      observed_applied: 0,
      observed_skipped: 0,
    })
  }
}

///|
pub fn FaultBus::record_event(
  self : FaultBus,
  logical_tick_ns : Int64,
  src_node : Int32,
  dst_node : Int32,
  op_id : Int32,
  seq : Int32,
  target_site : String,
  outcome : EventOutcome,
  payload~ : Bytes? = None,
) -> Int64 {
  let eid = self.next_event_id
  self.next_event_id = self.next_event_id + 1L
  self.total_trace_events = self.total_trace_events + 1L
  let mut h = self.trace_digest
  h = fnv_mix_i64(h, eid)
  h = fnv_mix_i64(h, logical_tick_ns)
  h = fnv_mix_i32(h, src_node)
  h = fnv_mix_i32(h, dst_node)
  h = fnv_mix_i32(h, op_id)
  h = fnv_mix_i32(h, seq)
  h = fnv_mix_str(h, target_site)
  h = fnv_mix_outcome(h, outcome)
  self.trace_digest = h
  let ev : FaultTraceEvent = {
    event_id: eid,
    logical_tick_ns,
    src_node,
    dst_node,
    op_id,
    seq,
    target_site,
    outcome,
  }
  self.pending.push({ event: ev, payload, })
  if self.trace_sample.length() < self.trace_sample_limit {
    self.trace_sample_digest = h
    self.trace_sample.push(ev)
  }
  eid
}

///|
/// Drain and clear pending events recorded since the previous call. The caller
/// persists them to a bounded streaming evidence file before the next step so
/// memory stays O(events per operation), never O(total trace events).
pub fn FaultBus::take_pending(self : FaultBus) -> Array[FaultPendingEvent] {
  let out : Array[FaultPendingEvent] = Array(capacity=self.pending.length())
  for p in self.pending {
    out.push(p)
  }
  self.pending.clear()
  out
}

///|
pub fn FaultBus::pending_count(self : FaultBus) -> Int32 {
  self.pending.length()
}

///|
fn FaultBus::heap_push(self : FaultBus, msg : ScheduledMessage) -> Unit {
  self.queue.push(msg)
  let mut i = self.queue.length() - 1
  while i > 0 {
    let p = (i - 1) >> 1
    if !msg_less(self.queue[i], self.queue[p]) {
      break
    }
    let tmp = self.queue[p]
    self.queue[p] = self.queue[i]
    self.queue[i] = tmp
    i = p
  }
}

///|
fn FaultBus::heap_pop(self : FaultBus) -> ScheduledMessage? {
  if self.queue.is_empty() {
    return None
  }
  let top = self.queue[0]
  let last = self.queue.pop().unwrap()
  let m = self.queue.length()
  if m > 0 {
    self.queue[0] = last
    let mut i = 0
    while true {
      let l = (i << 1) + 1
      let r = l + 1
      let mut smallest = i
      if l < m && msg_less(self.queue[l], self.queue[smallest]) {
        smallest = l
      }
      if r < m && msg_less(self.queue[r], self.queue[smallest]) {
        smallest = r
      }
      if smallest == i {
        break
      }
      let tmp = self.queue[i]
      self.queue[i] = self.queue[smallest]
      self.queue[smallest] = tmp
      i = smallest
    }
  }
  Some(top)
}

///|
pub fn FaultBus::is_partitioned(
  self : FaultBus,
  a : Int32,
  b : Int32,
  now_ns : Int64,
) -> Int32 {
  for i = 0; i < self.rules.length(); i = i + 1 {
    match self.rules[i].kind {
      Partition(na, nb, start_ns, end_ns) =>
        if ((na == a && nb == b) || (na == b && nb == a)) &&
          now_ns >= start_ns &&
          now_ns < end_ns {
          return i
        }
      _ => ()
    }
  }
  -1
}

///|
fn rule_matches(
  r : FaultRule,
  dst_node : Int32,
  op_id : Int32,
  seq : Int32,
  direction : Int32,
) -> Bool {
  if r.target_node >= 0 && r.target_node != dst_node {
    return false
  }
  if r.target_op_id >= 0 && r.target_op_id != op_id {
    return false
  }
  if r.target_seq >= 0 && r.target_seq != seq {
    return false
  }
  if r.direction != 0 && r.direction != direction {
    return false
  }
  true
}

///|
/// Send a message through the deterministic fault bus at `now_ns`.
/// Applies matching partition, drop, delay, reorder, and duplicate rules in
/// deterministic rule order, recording every actual applied effect.
pub fn FaultBus::send(
  self : FaultBus,
  now_ns : Int64,
  src_node : Int32,
  dst_node : Int32,
  op_id : Int32,
  seq : Int32,
  direction : Int32,
  payload : Bytes,
) -> Bool {
  self.transport_events = self.transport_events + 1L
  let part_idx = self.is_partitioned(src_node, dst_node, now_ns)
  if part_idx >= 0 {
    self.partition_drops = self.partition_drops + 1L
    self.observed_faults_applied = self.observed_faults_applied + 1L
    self.observations[part_idx].observed_applied += 1
    let _ = self.record_event(
      now_ns,
      src_node,
      dst_node,
      op_id,
      seq,
      "transport:send",
      AppliedPartitionDrop,
      payload=Some(payload),
    )
    return false
  }

  let mut dropped = false
  let mut extra_delay = 0L
  let mut duplicate_delay : Int64? = None
  for i = 0; i < self.rules.length(); i = i + 1 {
    let r = self.rules[i]
    let obs = self.observations[i]
    if r.planned_count > 0 && obs.observed_applied >= r.planned_count {
      continue
    }
    if !rule_matches(r, dst_node, op_id, seq, direction) {
      continue
    }
    match r.kind {
      Drop => {
        obs.observed_applied += 1
        self.intentional_drops = self.intentional_drops + 1L
        self.observed_faults_applied = self.observed_faults_applied + 1L
        let _ = self.record_event(
          now_ns,
          src_node,
          dst_node,
          op_id,
          seq,
          "transport:send",
          AppliedDrop,
          payload=Some(payload),
        )
        dropped = true
        break
      }
      Delay(d) => {
        let jitter = self.rng.next_bounded(1000).to_int64()
        let actual_d = d + jitter
        obs.observed_applied += 1
        self.delayed_events = self.delayed_events + 1L
        self.observed_faults_applied = self.observed_faults_applied + 1L
        extra_delay = extra_delay + actual_d
        let _ = self.record_event(
          now_ns,
          src_node,
          dst_node,
          op_id,
          seq,
          "transport:send",
          AppliedDelay(actual_d),
          payload=Some(payload),
        )
      }
      Reorder(d) => {
        let jitter = self.rng.next_bounded(500).to_int64()
        let actual_d = d + jitter
        obs.observed_applied += 1
        self.reordered_events = self.reordered_events + 1L
        self.observed_faults_applied = self.observed_faults_applied + 1L
        extra_delay = extra_delay + actual_d
        let _ = self.record_event(
          now_ns,
          src_node,
          dst_node,
          op_id,
          seq,
          "transport:send",
          AppliedReorder(actual_d),
          payload=Some(payload),
        )
      }
      Duplicate(d) => {
        let jitter = self.rng.next_bounded(500).to_int64()
        let actual_d = d + jitter
        obs.observed_applied += 1
        self.intentional_duplicates = self.intentional_duplicates + 1L
        self.observed_faults_applied = self.observed_faults_applied + 1L
        duplicate_delay = Some(actual_d)
        let _ = self.record_event(
          now_ns,
          src_node,
          dst_node,
          op_id,
          seq,
          "transport:send",
          AppliedDuplicate(actual_d),
          payload=Some(payload),
        )
      }
      Partition(_, _, _, _) | CrashRestart(_, _, _, _) => ()
    }
  }

  if dropped {
    return false
  }

  let deliver_at = saturating_add_i64(
    now_ns,
    saturating_add_i64(self.base_latency_ns, extra_delay),
  )
  let eid = self.record_event(
    now_ns,
    src_node,
    dst_node,
    op_id,
    seq,
    "transport:enqueue",
    Enqueued,
    payload=Some(payload),
  )
  self.heap_push({
    event_id: eid,
    deliver_at_ns: deliver_at,
    src_node,
    dst_node,
    op_id,
    seq,
    direction,
    payload,
  })
  match duplicate_delay {
    Some(dd) => {
      self.transport_events = self.transport_events + 1L
      let dup_at = saturating_add_i64(deliver_at, dd)
      let dup_eid = self.record_event(
        now_ns,
        src_node,
        dst_node,
        op_id,
        seq,
        "transport:enqueue_dup",
        Enqueued,
        payload=Some(payload),
      )
      self.heap_push({
        event_id: dup_eid,
        deliver_at_ns: dup_at,
        src_node,
        dst_node,
        op_id,
        seq,
        direction,
        payload,
      })
    }
    None => ()
  }
  true
}

///|
/// Pop all messages due at or before `now_ns` in strict deterministic order.
/// Re-checks active partitions at delivery time.
pub fn FaultBus::drain_due(
  self : FaultBus,
  now_ns : Int64,
) -> Array[ScheduledMessage] {
  let out : Array[ScheduledMessage] = []
  while !self.queue.is_empty() && self.queue[0].deliver_at_ns <= now_ns {
    let msg = self.heap_pop().unwrap()
    let part_idx = self.is_partitioned(msg.src_node, msg.dst_node, now_ns)
    if part_idx >= 0 {
      self.partition_drops = self.partition_drops + 1L
      self.observed_faults_applied = self.observed_faults_applied + 1L
      self.observations[part_idx].observed_applied += 1
      let _ = self.record_event(
        now_ns,
        msg.src_node,
        msg.dst_node,
        msg.op_id,
        msg.seq,
        "transport:deliver",
        AppliedPartitionDrop,
        payload=Some(msg.payload),
      )
    } else {
      let _ = self.record_event(
        now_ns,
        msg.src_node,
        msg.dst_node,
        msg.op_id,
        msg.seq,
        "transport:deliver",
        Delivered,
        payload=Some(msg.payload),
      )
      out.push(msg)
    }
  }
  out
}

///|
pub fn FaultBus::next_delivery_ns(self : FaultBus) -> Int64? {
  if self.queue.is_empty() {
    None
  } else {
    Some(self.queue[0].deliver_at_ns)
  }
}

///|
pub fn FaultBus::in_flight_count(self : FaultBus) -> Int32 {
  self.queue.length()
}

///|
pub fn FaultBus::trace_digest(self : FaultBus) -> Int64 {
  self.trace_digest
}

///|
pub fn FaultBus::trace_sample_digest(self : FaultBus) -> Int64 {
  self.trace_sample_digest
}
