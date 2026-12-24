///|
/// Sparse O(N) Virtual Network & Switch for deterministic multi-machine simulation.
/// - Zero O(N^2) adjacency matrices: endpoints are indexed in a sparse Map[Int32, NetEndpoint].
/// - Supports configurable latency, deterministic packet loss (drop_ppm),
///   node isolation and bidirectional partitions, and partition recovery.
/// - Binary min-heap packet delivery queue ordered by `deliver_at_ns`.

///|
#derive(Debug, Eq)
pub(all) struct Packet {
  src : Int32
  dst : Int32
  src_port : Int32
  dst_port : Int32
  payload : Bytes
  sent_at_ns : Int64
  deliver_at_ns : Int64
}

///|
pub struct NetEndpoint {
  node_id : Int32
  ipv4 : Int32
  machine_id : MachineId?
  inbox : Array[Packet]
  mut isolated : Bool
  mut rx_count : Int64
  mut tx_count : Int64
}

///|
pub struct VirtualNetwork {
  endpoints : Map[Int32, NetEndpoint]
  blocked_links : Map[Int64, Bool]
  in_flight : Array[Packet]
  rng : DeterministicRng
  mut now_ns : Int64
  mut default_latency_ns : Int64
  mut drop_ppm : Int32
  mut total_sent : Int64
  mut total_delivered : Int64
  mut total_dropped : Int64
}

///|
pub fn VirtualNetwork::new(
  seed~ : Int64 = 0x517cc1b727220a95L,
  default_latency_ns~ : Int64 = 1_000_000L,
  drop_ppm~ : Int32 = 0,
) -> VirtualNetwork {
  {
    endpoints: Map([]),
    blocked_links: Map([]),
    in_flight: [],
    rng: DeterministicRng::new(seed),
    now_ns: 0L,
    default_latency_ns,
    drop_ppm,
    total_sent: 0L,
    total_delivered: 0L,
    total_dropped: 0L,
  }
}

///|
fn link_key(a : Int32, b : Int32) -> Int64 {
  let lo = if a < b { a } else { b }
  let hi = if a < b { b } else { a }
  (lo.to_int64() << 32) | (hi.to_int64() & 0xffff_ffffL)
}

///|
/// Register a virtual endpoint for `node_id` with IPv4 `10.0.(id/256).(id%256)`.
pub fn VirtualNetwork::attach(
  self : VirtualNetwork,
  node_id : Int32,
  machine_id~ : MachineId? = None,
) -> Int32 {
  let ipv4 = (10 << 24) | (((node_id >> 8) & 0xff) << 8) | (node_id & 0xff)
  self.endpoints[node_id] = {
    node_id,
    ipv4,
    machine_id,
    inbox: [],
    isolated: false,
    rx_count: 0L,
    tx_count: 0L,
  }
  ipv4
}

///|
pub fn VirtualNetwork::detach(self : VirtualNetwork, node_id : Int32) -> Unit {
  self.endpoints.remove(node_id)
}

///|
pub fn VirtualNetwork::endpoint_count(self : VirtualNetwork) -> Int32 {
  self.endpoints.length()
}

///|
pub fn VirtualNetwork::set_latency_ns(
  self : VirtualNetwork,
  latency_ns : Int64,
) -> Unit {
  self.default_latency_ns = if latency_ns < 0L { 0L } else { latency_ns }
}

///|
/// Set deterministic packet loss rate in parts per million (`0` = 0%, `1_000_000` = 100%).
pub fn VirtualNetwork::set_drop_ppm(
  self : VirtualNetwork,
  drop_ppm : Int32,
) -> Unit {
  self.drop_ppm = if drop_ppm < 0 {
    0
  } else if drop_ppm > 1_000_000 {
    1_000_000
  } else {
    drop_ppm
  }
}

///|
/// Partition two nodes bidirectionally.
pub fn VirtualNetwork::partition(
  self : VirtualNetwork,
  a : Int32,
  b : Int32,
) -> Unit {
  self.blocked_links[link_key(a, b)] = true
}

///|
/// Heal a bidirectional partition between `a` and `b`.
pub fn VirtualNetwork::heal(
  self : VirtualNetwork,
  a : Int32,
  b : Int32,
) -> Unit {
  self.blocked_links.remove(link_key(a, b))
}

///|
/// Isolate a single node from all peers (`isolated = true`) or reconnect (`false`).
pub fn VirtualNetwork::set_isolated(
  self : VirtualNetwork,
  node_id : Int32,
  isolated : Bool,
) -> Unit {
  match self.endpoints.get(node_id) {
    Some(ep) => ep.isolated = isolated
    None => ()
  }
}

///|
pub fn VirtualNetwork::heal_all(self : VirtualNetwork) -> Unit {
  self.blocked_links.clear()
  self.endpoints.each(fn(_k, ep) { ep.isolated = false })
}

///|
fn VirtualNetwork::heap_push(self : VirtualNetwork, pkt : Packet) -> Unit {
  self.in_flight.push(pkt)
  let mut i = self.in_flight.length() - 1
  while i > 0 {
    let p = (i - 1) >> 1
    if self.in_flight[p].deliver_at_ns <= self.in_flight[i].deliver_at_ns {
      break
    }
    let tmp = self.in_flight[p]
    self.in_flight[p] = self.in_flight[i]
    self.in_flight[i] = tmp
    i = p
  }
}

///|
fn VirtualNetwork::heap_pop(self : VirtualNetwork) -> Packet? {
  if self.in_flight.is_empty() {
    return None
  }
  let top = self.in_flight[0]
  let last = self.in_flight.pop().unwrap()
  let m = self.in_flight.length()
  if m > 0 {
    self.in_flight[0] = last
    let mut i = 0
    while true {
      let l = (i << 1) + 1
      let r = l + 1
      let mut smallest = i
      if l < m &&
        self.in_flight[l].deliver_at_ns < self.in_flight[smallest].deliver_at_ns {
        smallest = l
      }
      if r < m &&
        self.in_flight[r].deliver_at_ns < self.in_flight[smallest].deliver_at_ns {
        smallest = r
      }
      if smallest == i {
        break
      }
      let tmp = self.in_flight[i]
      self.in_flight[i] = self.in_flight[smallest]
      self.in_flight[smallest] = tmp
      i = smallest
    }
  }
  Some(top)
}

///|
/// Enqueue a packet from `src` to `dst`. Returns `true` if queued, `false` if dropped
/// due to missing endpoint, partition, isolation, or configured `drop_ppm`.
pub fn VirtualNetwork::send(
  self : VirtualNetwork,
  src : Int32,
  dst : Int32,
  payload : Bytes,
  src_port~ : Int32 = 0,
  dst_port~ : Int32 = 0,
  latency_override_ns~ : Int64? = None,
) -> Bool {
  self.total_sent = self.total_sent + 1L
  let src_ep = match self.endpoints.get(src) {
    Some(ep) => ep
    None => {
      self.total_dropped = self.total_dropped + 1L
      return false
    }
  }
  let dst_ep = match self.endpoints.get(dst) {
    Some(ep) => ep
    None => {
      self.total_dropped = self.total_dropped + 1L
      return false
    }
  }
  src_ep.tx_count = src_ep.tx_count + 1L
  if src_ep.isolated ||
    dst_ep.isolated ||
    self.blocked_links.get(link_key(src, dst)) is Some(true) {
    self.total_dropped = self.total_dropped + 1L
    return false
  }
  if self.drop_ppm > 0 && self.rng.next_bounded(1_000_000) < self.drop_ppm {
    self.total_dropped = self.total_dropped + 1L
    return false
  }
  let lat = match latency_override_ns {
    Some(v) => if v < 0L { 0L } else { v }
    None => self.default_latency_ns
  }
  self.heap_push({
    src,
    dst,
    src_port,
    dst_port,
    payload,
    sent_at_ns: self.now_ns,
    deliver_at_ns: self.now_ns + lat,
  })
  true
}

///|
/// Advance virtual network time by `delta_ns`, delivering all due packets to
/// destination inboxes (and waking destination machines in `pool` if provided).
pub fn VirtualNetwork::advance_time(
  self : VirtualNetwork,
  delta_ns : Int64,
  pool~ : MachinePool? = None,
) -> Int32 {
  if delta_ns > 0L {
    self.now_ns = self.now_ns + delta_ns
  }
  let mut delivered : Int32 = 0
  while !self.in_flight.is_empty() &&
        self.in_flight[0].deliver_at_ns <= self.now_ns {
    let pkt = self.heap_pop().unwrap()
    match self.endpoints.get(pkt.dst) {
      Some(ep) =>
        if ep.isolated ||
          self.blocked_links.get(link_key(pkt.src, pkt.dst)) is Some(true) {
          self.total_dropped = self.total_dropped + 1L
        } else {
          ep.inbox.push(pkt)
          ep.rx_count = ep.rx_count + 1L
          self.total_delivered = self.total_delivered + 1L
          delivered = delivered + 1
          match (pool, ep.machine_id) {
            (Some(p), Some(mid)) => {
              let _ = p.wake(mid)
            }
            _ => ()
          }
        }
      None => self.total_dropped = self.total_dropped + 1L
    }
  }
  delivered
}

///|
/// Drain all received packets for `node_id`.
pub fn VirtualNetwork::drain_inbox(
  self : VirtualNetwork,
  node_id : Int32,
) -> Array[Packet] {
  match self.endpoints.get(node_id) {
    Some(ep) => {
      let out = Array(capacity=ep.inbox.length())
      for p in ep.inbox {
        out.push(p)
      }
      ep.inbox.clear()
      out
    }
    None => []
  }
}

///|
pub fn VirtualNetwork::stats(self : VirtualNetwork) -> (Int64, Int64, Int64) {
  (self.total_sent, self.total_delivered, self.total_dropped)
}
