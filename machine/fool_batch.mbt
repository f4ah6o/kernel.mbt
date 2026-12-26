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
struct InFlightEntry {
  mut active : Bool
  mut gen : Int32
  mut fn_id : Int32
  mut round : Int32
  mut seq : Int32
}

///|
pub struct BatchGroup {
  fn_id : Int32
  iters : Int32
  mids : Array[MachineId]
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
  slots : Array[InFlightEntry]
  groups : Array[BatchGroup]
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
    slots: [],
    groups: [],
    stats: {
      submitted_reqs: 0L,
      delivered_resps: 0L,
      rejected_resps: 0L,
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
    self.slots.push({ active: false, gen: 0, fn_id: 0, round: 0, seq: 0, })
  }
}

///|
pub fn FoolBatchRuntime::in_flight_count(self : FoolBatchRuntime) -> Int32 {
  self.in_flight_count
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
pub fn FoolBatchRuntime::stats(self : FoolBatchRuntime) -> BatchStats {
  self.stats
}

///|
/// Quiescent snapshot guard: explicitly rejects snapshotting any machine with an
/// in-flight batch request or unread pipe bytes.
pub fn FoolBatchRuntime::try_snapshot_quiescent(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
) -> Result[MachineSnapshot, String] {
  if self.is_in_flight(mid) {
    return Err("snapshot rejected: guest has in-flight batch request")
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
  if self.is_in_flight(mid) {
    return Err("guest already has in-flight request")
  }
  match pool.get(mid) {
    Some(m) => {
      let frame = fool_encode_init(fn_id, rounds, iters, init_state, init_input)
      let n = fool_pipe_write(m, FOOL_IN_PIPE_ID, frame)
      if n != FOOL_INIT_BYTES {
        return Err("failed to write INIT frame")
      }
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
    rounds: [],
    seqs: [],
    states: [],
    inputs: [],
  })
  idx
}

///|
/// Poll a single guest's `out_pipe`:
///   - If a 28-byte REQ frame is present, admit into coalescing batch (subject to
///     bounded `max_in_flight` backpressure).
///   - If a 24-byte DONE frame is present, return `Ok(Some(done))`.
///   - Otherwise return `Ok(None)`.
pub fn FoolBatchRuntime::poll_guest(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
) -> Result[FoolDoneFrame?, String] {
  match pool.get(mid) {
    Some(m) => {
      let avail = fool_pipe_readable(m, FOOL_OUT_PIPE_ID)
      if avail == 0 {
        return Ok(None)
      }
      if avail == FOOL_DONE_BYTES {
        let raw = fool_pipe_read(m, FOOL_OUT_PIPE_ID, FOOL_DONE_BYTES)
        match fool_decode_done(raw) {
          Ok(done) => {
            self.stats.completions = self.stats.completions + 1L
            return Ok(Some(done))
          }
          Err(e) => return Err(e)
        }
      }
      if avail >= FOOL_REQ_BYTES {
        if self.in_flight_count >= self.max_in_flight {
          self.stats.backpressure_stalls = self.stats.backpressure_stalls + 1L
          return Ok(None)
        }
        let raw = fool_pipe_read(m, FOOL_OUT_PIPE_ID, FOOL_REQ_BYTES)
        let req = match fool_decode_req(raw) {
          Ok(r) => r
          Err(e) => return Err(e)
        }
        self.ensure_slot(mid.index)
        let s = self.slots[mid.index]
        if s.active && s.gen == mid.gen {
          return Err("duplicate in-flight request from guest")
        }
        s.active = true
        s.gen = mid.gen
        s.fn_id = req.fn_id
        s.round = req.round
        s.seq = req.seq
        self.in_flight_count = self.in_flight_count + 1
        self.stats.submitted_reqs = self.stats.submitted_reqs + 1L
        let g_idx = self.find_or_create_group(req.fn_id, req.iters)
        let g = self.groups[g_idx]
        g.mids.push(mid)
        g.rounds.push(req.round)
        g.seqs.push(req.seq)
        g.states.push(req.state)
        g.inputs.push(req.input)
        return Ok(None)
      }
      Err("truncated frame in guest out_pipe")
    }
    None => Err("stale MachineId")
  }
}

///|
/// Once-only verified response delivery to a specific `(MachineId, fn_id, round, seq)`.
/// Rejects stale generations, duplicate deliveries, unsolicited responses, and
/// mismatched `(fn_id, round, seq)`.
pub fn FoolBatchRuntime::deliver_response(
  self : FoolBatchRuntime,
  pool : MachinePool,
  mid : MachineId,
  fn_id : Int32,
  round : Int32,
  seq : Int32,
  result : UInt32,
) -> Result[Unit, String] {
  if mid.index < 0 || mid.index >= self.slots.length() {
    self.stats.rejected_resps = self.stats.rejected_resps + 1L
    return Err("unknown slot")
  }
  let s = self.slots[mid.index]
  if !s.active || s.gen != mid.gen {
    self.stats.rejected_resps = self.stats.rejected_resps + 1L
    return Err("stale or inactive in-flight entry (duplicate or reused slot)")
  }
  if s.fn_id != fn_id || s.round != round || s.seq != seq {
    self.stats.rejected_resps = self.stats.rejected_resps + 1L
    return Err("response metadata mismatch (fn_id/round/seq)")
  }
  match pool.get(mid) {
    Some(m) => {
      // Clear in-flight BEFORE writing to guarantee once-only delivery
      s.active = false
      self.in_flight_count = self.in_flight_count - 1
      let resp = fool_encode_resp(fn_id, round, seq, result)
      let n = fool_pipe_write(m, FOOL_IN_PIPE_ID, resp)
      if n != FOOL_RESP_BYTES {
        self.stats.rejected_resps = self.stats.rejected_resps + 1L
        return Err("failed to write RESP frame")
      }
      let _ = pool.wake(mid)
      self.stats.delivered_resps = self.stats.delivered_resps + 1L
      Ok(())
    }
    None => {
      // Guest was destroyed while in-flight: reclaim slot and reject delivery
      s.active = false
      self.in_flight_count = self.in_flight_count - 1
      self.stats.rejected_resps = self.stats.rejected_resps + 1L
      Err("guest destroyed before response delivery")
    }
  }
}

///|
/// Flush coalesced batches via `backend`.
/// When `force_partial` is `true`, flushes all non-empty groups even when smaller
/// than `target_batch_size` (prevents starvation on non-divisor tail batches).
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
  let mut total_delivered = 0
  for g in self.groups {
    let n = g.mids.length()
    if n == 0 {
      continue
    }
    if !force_partial && n < self.target_batch_size {
      continue
    }
    let states = FixedArray::make(n, 0U)
    let inputs = FixedArray::make(n, 0U)
    let results = FixedArray::make(n, 0U)
    for i = 0; i < n; i = i + 1 {
      states[i] = g.states[i]
      inputs[i] = g.inputs[i]
    }
    match backend(g.fn_id, g.iters, states, inputs, n, results) {
      Ok(_) => ()
      Err(e) => return Err(e)
    }
    self.stats.batches_flushed = self.stats.batches_flushed + 1L
    if n < self.target_batch_size {
      self.stats.partial_flushes = self.stats.partial_flushes + 1L
    }
    for i = 0; i < n; i = i + 1 {
      match
        self.deliver_response(
          pool,
          g.mids[i],
          g.fn_id,
          g.rounds[i],
          g.seqs[i],
          results[i],
        ) {
        Ok(_) => total_delivered += 1
        Err(_) => ()
      }
    }
    g.mids.clear()
    g.rounds.clear()
    g.seqs.clear()
    g.states.clear()
    g.inputs.clear()
  }
  Ok(total_delivered)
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
