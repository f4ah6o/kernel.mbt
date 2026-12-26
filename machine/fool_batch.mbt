///|
/// Deterministic host batching, isolation, backpressure, once-only delivery,
/// quiescent snapshot guard, and independent MoonBit reference oracle for
/// `fool-lang` pure-function offload.

///|
pub fn oracle_xorshift32_step(state : UInt32, input : UInt32) -> UInt32 {
  let mut x = state ^ input
  x = x ^ (x << 13)
  x = x ^ (x >> 17)
  x = x ^ (x << 5)
  x
}

///|
pub fn oracle_xorshift32_chain(
  state : UInt32,
  input : UInt32,
  iters : Int32,
) -> UInt32 {
  let mut x = oracle_xorshift32_step(state, input)
  for i = 1; i < iters; i = i + 1 {
    x = oracle_xorshift32_step(x, i.reinterpret_as_uint())
  }
  x
}

///|
pub fn oracle_alt_mix32_step(state : UInt32, input : UInt32) -> UInt32 {
  let mut x = state * 1664525U + input + 1013904223U
  x = x ^ (x >> 16)
  x * 2246822519U
}

///|
pub fn oracle_eval_fn(
  fn_id : Int32,
  state : UInt32,
  input : UInt32,
  iters : Int32,
) -> Result[UInt32, String] {
  match fn_id {
    1 => Ok(oracle_xorshift32_step(state, input))
    2 => Ok(oracle_xorshift32_chain(state, input, iters))
    3 => Ok(oracle_alt_mix32_step(state, input))
    _ => Err("unknown fn_id")
  }
}

///|
/// Exact match of the RV32 guest's internal next-round input derivation.
pub fn oracle_guest_next_input(
  result : UInt32,
  cur_input : UInt32,
  round : Int32,
) -> UInt32 {
  (result ^ cur_input) + 0x9E37_79B9U + round.reinterpret_as_uint()
}

///|
/// Independent multi-round oracle returning `(final_state, final_input, checksum)`.
pub fn oracle_run_guest_rounds(
  fn_id : Int32,
  rounds : Int32,
  iters : Int32,
  init_state : UInt32,
  init_input : UInt32,
) -> Result[(UInt32, UInt32, UInt32), String] {
  let mut state = init_state
  let mut input = init_input
  for r = 0; r < rounds; r = r + 1 {
    let res = match oracle_eval_fn(fn_id, state, input, iters) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    state = res
    input = oracle_guest_next_input(res, input, r)
  }
  let checksum = state ^
    input ^
    fn_id.reinterpret_as_uint() ^
    rounds.reinterpret_as_uint()
  Ok((state, input, checksum))
}

///|
/// Pure percentile selector over a pre-sorted nanosecond sample array.
/// Uses nearest-rank indexing (`ceil(pct / 100 * n) - 1`, clamped to `[0, n-1]`).
pub fn fool_quantile_ns(sorted : Array[Int64], pct : Int32) -> Int64 {
  let n = sorted.length()
  if n == 0 {
    return 0L
  }
  if pct <= 0 {
    return sorted[0]
  }
  if pct >= 100 {
    return sorted[n - 1]
  }
  let idx = (n * pct + 99) / 100 - 1
  if idx < 0 {
    sorted[0]
  } else if idx >= n {
    sorted[n - 1]
  } else {
    sorted[idx]
  }
}

///|
#derive(Debug, Eq)
pub(all) enum DeliveryFailureReason {
  UnknownSlot
  StaleOrInactive
  MetadataMismatch
  GuestDestroyed
  PipeFull
  ShortWrite(Int32, Int32)
}

///|
#derive(Debug, Eq)
pub(all) struct DeliveryError {
  req_id : Int64
  mid : MachineId
  reason : DeliveryFailureReason
  message : String
}

///|
#derive(Debug, Eq)
pub(all) struct FlushReport {
  delivered : Int32
  failed : Int32
  errors : Array[DeliveryError]
}

///|
#derive(Debug, Eq)
pub(all) enum PollEvent {
  NoEvent
  Req(FoolReqFrame, Int64, Int64)
  Done(FoolDoneFrame, Int64)
}

///|
struct PendingDelivery {
  req_id : Int64
  mid : MachineId
  session_gen : Int64
  fn_id : Int32
  round : Int32
  seq : Int32
  result : UInt32
}

///|
struct InFlightEntry {
  mut active : Bool
  mut session_open : Bool
  mut gen : Int32
  mut session_gen : Int64
  mut req_id : Int64
  mut fn_id : Int32
  mut round : Int32
  mut seq : Int32
  mut pending_resp : Bytes?
  mut pending_written : Int32
}

///|
pub struct BatchGroup {
  fn_id : Int32
  iters : Int32
  mids : Array[MachineId]
  req_ids : Array[Int64]
  session_gens : Array[Int64]
  rounds : Array[Int32]
  seqs : Array[Int32]
  states : Array[UInt32]
  inputs : Array[UInt32]
}

///|
#derive(Debug, Eq)
pub(all) struct BatchStats {
  mut submitted_reqs : Int64
  mut delivered_resps : Int64
  mut rejected_resps : Int64
  mut reclaimed_slots : Int64
  mut backpressure_stalls : Int64
  mut batches_flushed : Int64
  mut partial_flushes : Int64
  mut completions : Int64
}

///|
pub struct FoolBatchRuntime {
  max_in_flight : Int32
  target_batch_size : Int32
  mut in_flight_count : Int32
  mut next_req_id : Int64
  mut next_session_gen : Int64
  slots : Array[InFlightEntry]
  active_indices : Array[Int32]
  groups : Array[BatchGroup]
  pending_deliveries : Array[PendingDelivery]
  stats : BatchStats
}

///|
pub fn FoolBatchRuntime::new(
  max_in_flight~ : Int32 = 4096,
  target_batch_size~ : Int32 = 256,
) -> FoolBatchRuntime {
  {
    max_in_flight: if max_in_flight > 0 {
      max_in_flight
    } else {
      1
    },
    target_batch_size: if target_batch_size > 0 {
      target_batch_size
    } else {
      1
    },
    in_flight_count: 0,
    next_req_id: 1L,
    next_session_gen: 1L,
    slots: [],
    active_indices: [],
    groups: [],
    pending_deliveries: [],
    stats: {
      submitted_reqs: 0L,
      delivered_resps: 0L,
      rejected_resps: 0L,
      reclaimed_slots: 0L,
      backpressure_stalls: 0L,
      batches_flushed: 0L,
      partial_flushes: 0L,
      completions: 0L,
    },
  }
}

///|
fn FoolBatchRuntime::ensure_slot(self : FoolBatchRuntime, idx : Int32) -> Unit {
  while self.slots.length() <= idx {
    self.slots.push({
      active: false,
      session_open: false,
      gen: 0,
      session_gen: 0L,
      req_id: 0L,
      fn_id: 0,
      round: 0,
      seq: 0,
      pending_resp: None,
      pending_written: 0,
    })
  }
}

///|
fn clear_slot_in_flight(self : FoolBatchRuntime, s : InFlightEntry) -> Unit {
  if s.active {
    s.active = false
    s.pending_resp = None
    s.pending_written = 0
    if self.in_flight_count > 0 {
      self.in_flight_count = self.in_flight_count - 1
    }
  }
}

///|
/// Reclaim any in-flight slots whose owning `MachineId` has been destroyed in `pool`.
/// Each orphaned slot is decremented at most once.
pub fn FoolBatchRuntime::reclaim_destroyed(
  self : FoolBatchRuntime,
  pool : MachinePool,
) -> Int32 {
  let mut reclaimed = 0
  let kept : Array[Int32] = []
  for idx in self.active_indices {
    if idx < 0 || idx >= self.slots.length() {
      continue
    }
    let s = self.slots[idx]
    if !s.active {
      continue
    }
    let owner : MachineId = { index: idx, gen: s.gen, }
    match pool.get(owner) {
      Some(_) => kept.push(idx)
      None => {
        clear_slot_in_flight(self, s)
        s.session_open = false
        self.stats.reclaimed_slots = self.stats.reclaimed_slots + 1L
        reclaimed += 1
      }
    }
  }
  self.active_indices.clear()
  for idx in kept {
    self.active_indices.push(idx)
  }
  reclaimed
}

///|
/// Reset session state for a `MachineId` after an explicit `Machine::restore`
/// to a quiescent snapshot so a fresh `submit_init` can proceed safely.
pub fn FoolBatchRuntime::reset_session_for_restore(
  self : FoolBatchRuntime,
  mid : MachineId,
) -> Unit {
  if mid.index < 0 || mid.index >= self.slots.length() {
    return
  }
  let s = self.slots[mid.index]
  if s.gen == mid.gen {
    clear_slot_in_flight(self, s)
    s.session_open = false
    s.req_id = 0L
  }
}

///|
pub fn FoolBatchRuntime::in_flight_count(self : FoolBatchRuntime) -> Int32 {
  self.in_flight_count
}

///|
pub fn FoolBatchRuntime::pending_delivery_count(
  self : FoolBatchRuntime,
) -> Int32 {
  self.pending_deliveries.length()
}

///|
pub fn FoolBatchRuntime::is_in_flight(
  self : FoolBatchRuntime,
  mid : MachineId,
) -> Bool {
  if mid.index < 0 || mid.index >= self.slots.length() {
    return false
  }
  let s = self.slots[mid.index]
  s.active && s.gen == mid.gen
}

///|
pub fn FoolBatchRuntime::current_req_id(
  self : FoolBatchRuntime,
  mid : MachineId,
) -> Int64? {
  if mid.index < 0 || mid.index >= self.slots.length() {
    return None
  }
  let s = self.slots[mid.index]
  if s.active && s.gen == mid.gen {
    Some(s.req_id)
  } else {
    None
  }
}

///|
pub fn FoolBatchRuntime::current_session_gen(
  self : FoolBatchRuntime,
  mid : MachineId,
) -> Int64? {
  if mid.index < 0 || mid.index >= self.slots.length() {
    return None
  }
  let s = self.slots[mid.index]
  if s.gen == mid.gen && s.session_open {
    Some(s.session_gen)
  } else {
    None
  }
}

///|
pub fn FoolBatchRuntime::stats(self : FoolBatchRuntime) -> BatchStats {
  self.stats
}

///|
/// Quiescent snapshot guard: explicitly rejects snapshotting any machine with an
/// open session, in-flight batch request, or unread pipe bytes.
pub fn FoolBatchRuntime::try_snapshot_quiescent(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
) -> Result[MachineSnapshot, String] {
  if self.is_in_flight(mid) {
    return Err("snapshot rejected: guest has in-flight batch request")
  }
  if mid.index >= 0 && mid.index < self.slots.length() {
    let s = self.slots[mid.index]
    if s.gen == mid.gen && s.session_open {
      return Err("snapshot rejected: guest has an active offload session")
    }
  }
  match pool.get(mid) {
    Some(m) => {
      if fool_pipe_readable(m, FOOL_IN_PIPE_ID) > 0 ||
        fool_pipe_readable(m, FOOL_OUT_PIPE_ID) > 0 {
        return Err("snapshot rejected: guest pipe has unread bytes")
      }
      match m.state() {
        Blocked(PipeRead(id)) =>
          if id != FOOL_IN_PIPE_ID {
            return Err("snapshot rejected: guest not blocked on in_pipe")
          }
        _ => return Err("snapshot rejected: guest is not quiescent")
      }
      match m.try_snapshot() {
        Ok(snap) => Ok(snap)
        Err(_) => Err("snapshot rejected: Machine::try_snapshot failed")
      }
    }
    None => Err("snapshot rejected: stale or destroyed MachineId")
  }
}

///|
/// Send INIT frame to a guest over `in_pipe` and wake it in `pool`.
/// Rejects mid-flight double INIT on the same live guest until DONE or restore.
pub fn FoolBatchRuntime::submit_init(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
  fn_id : Int32,
  rounds : Int32,
  iters : Int32,
  init_state : UInt32,
  init_input : UInt32,
) -> Result[Unit, String] {
  match pool.get(mid) {
    Some(m) => {
      self.ensure_slot(mid.index)
      let s = self.slots[mid.index]
      if s.gen != mid.gen {
        if s.active {
          clear_slot_in_flight(self, s)
          self.stats.reclaimed_slots = self.stats.reclaimed_slots + 1L
        }
        s.session_open = false
        s.gen = mid.gen
      } else if s.active || s.session_open {
        return Err("guest already has active session or in-flight request")
      }
      if fool_pipe_writable(m, FOOL_IN_PIPE_ID) < FOOL_INIT_BYTES {
        return Err("failed to write INIT frame: in_pipe full")
      }
      let frame = fool_encode_init(fn_id, rounds, iters, init_state, init_input)
      let n = fool_pipe_write(m, FOOL_IN_PIPE_ID, frame)
      if n != FOOL_INIT_BYTES {
        return Err("failed to write INIT frame")
      }
      s.gen = mid.gen
      s.session_open = true
      s.session_gen = self.next_session_gen
      self.next_session_gen = self.next_session_gen + 1L
      let _ = pool.wake(mid)
      Ok(())
    }
    None => Err("stale MachineId")
  }
}

///|
fn FoolBatchRuntime::find_or_create_group(
  self : FoolBatchRuntime,
  fn_id : Int32,
  iters : Int32,
) -> Int32 {
  for i = 0; i < self.groups.length(); i = i + 1 {
    if self.groups[i].fn_id == fn_id && self.groups[i].iters == iters {
      return i
    }
  }
  let idx = self.groups.length()
  self.groups.push({
    fn_id,
    iters,
    mids: [],
    req_ids: [],
    session_gens: [],
    rounds: [],
    seqs: [],
    states: [],
    inputs: [],
  })
  idx
}

///|
/// Poll a single guest's `out_pipe` and return a structured `PollEvent`:
///   - `PollEvent::Req(req, req_id, session_gen)` when a 28-byte REQ is admitted
///   - `PollEvent::Done(done, session_gen)` when a 24-byte DONE completes the session
///   - `PollEvent::NoEvent` when no frame is ready or backpressure stalls admission
pub fn FoolBatchRuntime::poll_guest_event(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
) -> Result[PollEvent, String] {
  match pool.get(mid) {
    Some(m) => {
      let avail = fool_pipe_readable(m, FOOL_OUT_PIPE_ID)
      if avail == 0 {
        return Ok(NoEvent)
      }
      if avail == FOOL_DONE_BYTES {
        let raw = fool_pipe_read(m, FOOL_OUT_PIPE_ID, FOOL_DONE_BYTES)
        match fool_decode_done(raw) {
          Ok(done) => {
            let mut sgen = 0L
            if mid.index >= 0 && mid.index < self.slots.length() {
              let s = self.slots[mid.index]
              if s.gen == mid.gen {
                sgen = s.session_gen
                clear_slot_in_flight(self, s)
                s.session_open = false
              }
            }
            self.stats.completions = self.stats.completions + 1L
            return Ok(Done(done, sgen))
          }
          Err(e) => return Err(e)
        }
      }
      if avail >= FOOL_REQ_BYTES {
        self.ensure_slot(mid.index)
        let s = self.slots[mid.index]
        // Reclaim orphaned slot on same index before backpressure check
        if s.active && s.gen != mid.gen {
          clear_slot_in_flight(self, s)
          s.session_open = false
          self.stats.reclaimed_slots = self.stats.reclaimed_slots + 1L
        }
        if self.in_flight_count >= self.max_in_flight {
          let _ = self.reclaim_destroyed(pool)
        }
        if self.in_flight_count >= self.max_in_flight {
          self.stats.backpressure_stalls = self.stats.backpressure_stalls + 1L
          return Ok(NoEvent)
        }
        if s.active && s.gen == mid.gen {
          return Err("duplicate in-flight request from guest")
        }
        let raw = fool_pipe_read(m, FOOL_OUT_PIPE_ID, FOOL_REQ_BYTES)
        let req = match fool_decode_req(raw) {
          Ok(r) => r
          Err(e) => return Err(e)
        }
        let req_id = self.next_req_id
        self.next_req_id = self.next_req_id + 1L
        if s.gen != mid.gen {
          s.gen = mid.gen
          s.session_open = true
          s.session_gen = self.next_session_gen
          self.next_session_gen = self.next_session_gen + 1L
        } else if !s.session_open {
          s.session_open = true
          s.session_gen = self.next_session_gen
          self.next_session_gen = self.next_session_gen + 1L
        }
        s.active = true
        s.req_id = req_id
        s.fn_id = req.fn_id
        s.round = req.round
        s.seq = req.seq
        s.pending_resp = None
        s.pending_written = 0
        self.in_flight_count = self.in_flight_count + 1
        self.active_indices.push(mid.index)
        self.stats.submitted_reqs = self.stats.submitted_reqs + 1L
        let g_idx = self.find_or_create_group(req.fn_id, req.iters)
        let g = self.groups[g_idx]
        g.mids.push(mid)
        g.req_ids.push(req_id)
        g.session_gens.push(s.session_gen)
        g.rounds.push(req.round)
        g.seqs.push(req.seq)
        g.states.push(req.state)
        g.inputs.push(req.input)
        return Ok(Req(req, req_id, s.session_gen))
      }
      Err("truncated frame in guest out_pipe")
    }
    None => Err("stale MachineId")
  }
}

///|
/// Poll a single guest's `out_pipe` (compatibility wrapper around `poll_guest_event`).
pub fn FoolBatchRuntime::poll_guest(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
) -> Result[FoolDoneFrame?, String] {
  match self.poll_guest_event(pool, mid) {
    Ok(Done(done, _)) => Ok(Some(done))
    Ok(_) => Ok(None)
    Err(e) => Err(e)
  }
}

///|
fn default_resp_writer(
  m : Machine,
  data : Bytes,
  offset : Int32,
  len : Int32,
) -> Int32 {
  if offset == 0 && fool_pipe_writable(m, FOOL_IN_PIPE_ID) < len {
    return 0
  }
  fool_pipe_write_slice(m, FOOL_IN_PIPE_ID, data, offset, len)
}

///|
/// Verified, atomic/resumable once-only response delivery keyed on
/// `(MachineId, req_id, session_gen, fn_id, round, seq)`.
/// - Never clears `active` or decrements `in_flight_count` until the full
///   20-byte RESP frame has been written.
/// - Never double-writes byte 0 on retry after a partial write (resumes from
///   `pending_written`).
/// - Rejects stale `MachineId` generations, prior `session_gen` replays,
///   mismatched `req_id`, duplicates, and destroyed guests.
pub fn FoolBatchRuntime::deliver_response_checked(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
  req_id : Int64,
  session_gen : Int64,
  fn_id : Int32,
  round : Int32,
  seq : Int32,
  result : UInt32,
  writer~ : (Machine, Bytes, Int32, Int32) -> Int32 = default_resp_writer,
) -> Result[Unit, DeliveryError] {
  if mid.index < 0 || mid.index >= self.slots.length() {
    self.stats.rejected_resps = self.stats.rejected_resps + 1L
    return Err({ req_id, mid, reason: UnknownSlot, message: "unknown slot", })
  }
  let s = self.slots[mid.index]
  if !s.active || s.gen != mid.gen {
    self.stats.rejected_resps = self.stats.rejected_resps + 1L
    return Err({
      req_id,
      mid,
      reason: StaleOrInactive,
      message: "stale or inactive in-flight entry (duplicate or reused slot)",
    })
  }
  if req_id <= 0L ||
    session_gen <= 0L ||
    s.req_id != req_id ||
    s.session_gen != session_gen ||
    s.fn_id != fn_id ||
    s.round != round ||
    s.seq != seq {
    self.stats.rejected_resps = self.stats.rejected_resps + 1L
    return Err({
      req_id,
      mid,
      reason: MetadataMismatch,
      message: "response metadata mismatch (req_id/session_gen/fn_id/round/seq)",
    })
  }
  match pool.get(mid) {
    Some(m) => {
      let resp = match s.pending_resp {
        Some(buf) => buf
        None => fool_encode_resp(fn_id, round, seq, result)
      }
      let off = s.pending_written
      let rem = FOOL_RESP_BYTES - off
      let n = writer(m, resp, off, rem)
      if n <= 0 {
        // Keep in-flight state intact so caller can retry once pipe drains
        if s.pending_resp is None {
          s.pending_resp = Some(resp)
        }
        return Err({
          req_id: s.req_id,
          mid,
          reason: PipeFull,
          message: "in_pipe full: RESP frame not written",
        })
      }
      let new_written = off + n
      if new_written < FOOL_RESP_BYTES {
        s.pending_resp = Some(resp)
        s.pending_written = new_written
        return Err({
          req_id: s.req_id,
          mid,
          reason: ShortWrite(new_written, FOOL_RESP_BYTES),
          message: "short write to in_pipe: partial RESP buffered for resume",
        })
      }
      // Full 20-byte frame written -> now clear in-flight once and wake guest
      clear_slot_in_flight(self, s)
      let _ = pool.wake(mid)
      self.stats.delivered_resps = self.stats.delivered_resps + 1L
      Ok(())
    }
    None => {
      // Guest was destroyed while in-flight: reclaim slot once and report error
      let rid = s.req_id
      clear_slot_in_flight(self, s)
      s.session_open = false
      self.stats.reclaimed_slots = self.stats.reclaimed_slots + 1L
      self.stats.rejected_resps = self.stats.rejected_resps + 1L
      Err({
        req_id: rid,
        mid,
        reason: GuestDestroyed,
        message: "guest destroyed before response delivery",
      })
    }
  }
}

///|
/// Disabled compatibility wrapper that always fails closed because it lacks
/// `(req_id, session_gen)`. Call `deliver_response_checked` with the IDs
/// returned by `poll_guest_event` (`PollEvent::Req`).
pub fn FoolBatchRuntime::deliver_response(
  self : FoolBatchRuntime,
  _pool : MachinePool,
  _mid : MachineId,
  _fn_id : Int32,
  _round : Int32,
  _seq : Int32,
  _result : UInt32,
) -> Result[Unit, String] {
  self.stats.rejected_resps = self.stats.rejected_resps + 1L
  Err(
    "deliver_response rejected: req_id and session_gen are required; use deliver_response_checked",
  )
}

///|
/// Retry any buffered pending deliveries that previously failed with `PipeFull`
/// or `ShortWrite`. Never double-writes bytes already written to `in_pipe`.
pub fn FoolBatchRuntime::retry_pending_deliveries(
  self : FoolBatchRuntime,
  pool : MachinePool,
  writer~ : (Machine, Bytes, Int32, Int32) -> Int32 = default_resp_writer,
) -> FlushReport {
  let mut delivered = 0
  let mut failed = 0
  let errors : Array[DeliveryError] = []
  let still_pending : Array[PendingDelivery] = []
  for p in self.pending_deliveries {
    match
      self.deliver_response_checked(
        pool,
        p.mid,
        p.req_id,
        p.session_gen,
        p.fn_id,
        p.round,
        p.seq,
        p.result,
        writer~,
      ) {
      Ok(_) => delivered += 1
      Err(e) => {
        failed += 1
        errors.push(e)
        match e.reason {
          PipeFull | ShortWrite(_, _) => still_pending.push(p)
          _ => ()
        }
      }
    }
  }
  self.pending_deliveries.clear()
  for p in still_pending {
    self.pending_deliveries.push(p)
  }
  { delivered, failed, errors, }
}

///|
/// Flush coalesced batches via `backend` and return a structured `FlushReport`
/// that never swallows delivery failures. Retryable write failures (`PipeFull` /
/// `ShortWrite`) are buffered into `pending_deliveries` for `retry_pending_deliveries`.
pub fn FoolBatchRuntime::flush_checked(
  self : FoolBatchRuntime,
  pool : MachinePool,
  force_partial : Bool,
  backend : (
    Int32,
    Int32,
    FixedArray[UInt32],
    FixedArray[UInt32],
    Int32,
    FixedArray[UInt32],
  ) -> Result[Unit, String],
  writer~ : (Machine, Bytes, Int32, Int32) -> Int32 = default_resp_writer,
) -> Result[FlushReport, String] {
  let mut total_delivered = 0
  let mut total_failed = 0
  let errors : Array[DeliveryError] = []
  for g in self.groups {
    let n = g.mids.length()
    if n == 0 {
      continue
    }
    if !force_partial && n < self.target_batch_size {
      continue
    }
    let active_pos : Array[Int32] = []
    for i = 0; i < n; i = i + 1 {
      let mid = g.mids[i]
      if mid.index >= 0 && mid.index < self.slots.length() {
        let s = self.slots[mid.index]
        if s.active &&
          s.gen == mid.gen &&
          g.req_ids[i] > 0L &&
          g.session_gens[i] > 0L &&
          s.req_id == g.req_ids[i] &&
          s.session_gen == g.session_gens[i] {
          active_pos.push(i)
        }
      }
    }
    let m_len = active_pos.length()
    if m_len == 0 {
      g.mids.clear()
      g.req_ids.clear()
      g.session_gens.clear()
      g.rounds.clear()
      g.seqs.clear()
      g.states.clear()
      g.inputs.clear()
      continue
    }
    let states = FixedArray::make(m_len, 0U)
    let inputs = FixedArray::make(m_len, 0U)
    let results = FixedArray::make(m_len, 0U)
    for j = 0; j < m_len; j = j + 1 {
      let i = active_pos[j]
      states[j] = g.states[i]
      inputs[j] = g.inputs[i]
    }
    match backend(g.fn_id, g.iters, states, inputs, m_len, results) {
      Ok(_) => ()
      Err(e) => return Err(e)
    }
    self.stats.batches_flushed = self.stats.batches_flushed + 1L
    if m_len < self.target_batch_size {
      self.stats.partial_flushes = self.stats.partial_flushes + 1L
    }
    for j = 0; j < m_len; j = j + 1 {
      let i = active_pos[j]
      match
        self.deliver_response_checked(
          pool,
          g.mids[i],
          g.req_ids[i],
          g.session_gens[i],
          g.fn_id,
          g.rounds[i],
          g.seqs[i],
          results[j],
          writer~,
        ) {
        Ok(_) => total_delivered += 1
        Err(e) => {
          total_failed += 1
          errors.push(e)
          match e.reason {
            PipeFull | ShortWrite(_, _) =>
              self.pending_deliveries.push({
                req_id: g.req_ids[i],
                mid: g.mids[i],
                session_gen: g.session_gens[i],
                fn_id: g.fn_id,
                round: g.rounds[i],
                seq: g.seqs[i],
                result: results[j],
              })
            _ => ()
          }
        }
      }
    }
    g.mids.clear()
    g.req_ids.clear()
    g.session_gens.clear()
    g.rounds.clear()
    g.seqs.clear()
    g.states.clear()
    g.inputs.clear()
  }
  Ok({ delivered: total_delivered, failed: total_failed, errors, })
}

///|
/// Flush coalesced batches via `backend`. Fails closed (`Err`) if the backend
/// fails or if any response delivery fails (never swallows delivery errors).
pub fn FoolBatchRuntime::flush(
  self : FoolBatchRuntime,
  pool : MachinePool,
  force_partial : Bool,
  backend : (
    Int32,
    Int32,
    FixedArray[UInt32],
    FixedArray[UInt32],
    Int32,
    FixedArray[UInt32],
  ) -> Result[Unit, String],
) -> Result[Int32, String] {
  match self.flush_checked(pool, force_partial, backend) {
    Ok(rep) =>
      if rep.failed > 0 {
        let first_msg = if rep.errors.length() > 0 {
          rep.errors[0].message
        } else {
          "delivery failed"
        }
        Err("flush delivery failed (\{rep.failed} errors): \{first_msg}")
      } else {
        Ok(rep.delivered)
      }
    Err(e) => Err(e)
  }
}

///|
/// Reference MoonBit backend callback (for cross-target unit tests & control baseline;
/// never silently used as a fallback for Wasm/WGSL).
pub fn oracle_backend(
  fn_id : Int32,
  iters : Int32,
  states : FixedArray[UInt32],
  inputs : FixedArray[UInt32],
  count : Int32,
  out : FixedArray[UInt32],
) -> Result[Unit, String] {
  for i = 0; i < count; i = i + 1 {
    match oracle_eval_fn(fn_id, states[i], inputs[i], iters) {
      Ok(v) => out[i] = v
      Err(e) => return Err(e)
    }
  }
  Ok(())
}
