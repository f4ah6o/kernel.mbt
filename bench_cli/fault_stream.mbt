///|
/// Bounded streaming evidence writer for R006 fault-scale runs.
///
/// Format (little-endian binary, documented in tools/audit_fault_sim.py):
///   header line: "KMBT_FAULT_STREAM_V1\n" + one JSON object line + "\n"
///   fixed 80-byte records:
///     type 1 = trace event (exact canonical trace fields + transport payload)
///     type 2 = guest result (op/key/val/oracle acc/guest outcome + timings)
///   footer line: one JSON object line ("type":"terminal", digests + counters)
///
/// Memory is O(1): each record is written through a buffered FILE* and hashed
/// incrementally with SHA-256; nothing retains the full trace.

///|
#borrow(path)
extern "C" fn c_stream_open(path : Bytes, path_len : Int32) -> Int64 = "kernel_stream_open"

///|
#borrow(data)
extern "C" fn c_stream_write_bytes(
  handle : Int64,
  data : Bytes,
  data_len : Int32,
) -> Int64 = "kernel_stream_write"

///|
#borrow(data)
extern "C" fn c_stream_write_fixed(
  handle : Int64,
  data : FixedArray[Byte],
  data_len : Int32,
) -> Int64 = "kernel_stream_write"

///|
#borrow(out)
extern "C" fn c_stream_finish(handle : Int64, out : FixedArray[Byte]) -> Int64 = "kernel_stream_finish"

///|
const FAULT_STREAM_SCHEMA_VERSION : Int32 = 1

///|
const FAULT_STREAM_HEADER_MAGIC : String = "KMBT_FAULT_STREAM_V1"

///|
const FAULT_STREAM_RECORD_BYTES : Int32 = 80

///|
const FAULT_STREAM_MAX_PAYLOAD : Int32 = 32

///|
struct FaultStream {
  mut handle : Int64
  mut bytes : Int64
  mut records : Int64
  mut failed : Bool
}

///|
struct FaultStreamSummary {
  bytes : Int64
  sha256 : String
  ok : Bool
  records : Int64
}

///|
struct FaultGuestResultRecord {
  idx : Int32
  op_id : Int32
  key : Int32
  val : UInt32
  expected_acc : UInt32
  guest_ok : Bool
  guest_commits : Int32
  guest_replays : Int32
  retried : Int32
  guest_reqs : Int32
  first_deliver_ns : Int64
  t_send : Int64
}

///|
fn fault_site_code(site : String) -> Int32 {
  if site == "transport:send" {
    1
  } else if site == "transport:enqueue" {
    2
  } else if site == "transport:enqueue_dup" {
    3
  } else if site == "transport:deliver" {
    4
  } else if site == "client:retry" {
    5
  } else {
    0
  }
}

///|
fn FaultStream::open(path : String) -> FaultStream? {
  let pb = @machine.str_to_bytes(path)
  let h = c_stream_open(pb, pb.length())
  if h < 0L {
    None
  } else {
    Some({ handle: h, bytes: 0L, records: 0L, failed: false, })
  }
}

///|
fn FaultStream::write_bytes(self : FaultStream, data : Bytes) -> Unit {
  if self.failed || self.handle < 0L {
    return
  }
  let w = c_stream_write_bytes(self.handle, data, data.length())
  if w != data.length().to_int64() {
    self.failed = true
  } else {
    self.bytes += w
  }
}

///|
fn FaultStream::write_line(self : FaultStream, line : String) -> Unit {
  let sb = StringBuilder()
  sb.write_string(line)
  sb.write_char('\n')
  self.write_bytes(@machine.str_to_bytes(sb.to_string()))
}

///|
fn FaultStream::write_record(
  self : FaultStream,
  rec : FixedArray[Byte],
) -> Unit {
  if self.failed || self.handle < 0L {
    return
  }
  let w = c_stream_write_fixed(self.handle, rec, FAULT_STREAM_RECORD_BYTES)
  if w != FAULT_STREAM_RECORD_BYTES.to_int64() {
    self.failed = true
  } else {
    self.bytes += w
    self.records += 1L
  }
}

///|
fn FaultStream::write_event(
  self : FaultStream,
  ev : @machine.FaultTraceEvent,
  payload : Bytes?,
) -> Unit {
  let rec = FixedArray::make(FAULT_STREAM_RECORD_BYTES, b'\x00')
  rec[0] = b'\x01'
  let sc = fault_site_code(ev.target_site)
  if sc == 0 {
    self.failed = true
    return
  }
  rec[1] = sc.to_byte()
  rec[2] = @machine.outcome_tag(ev.outcome).to_byte()
  let mut plen = 0
  match payload {
    Some(pb) => {
      plen = pb.length()
      if plen > FAULT_STREAM_MAX_PAYLOAD {
        self.failed = true
        return
      }
      for i = 0; i < plen; i = i + 1 {
        rec[48 + i] = pb[i]
      }
    }
    None => ()
  }
  rec[3] = plen.to_byte()
  @abi.write_u32_le(rec, 4, ev.src_node)
  @abi.write_u32_le(rec, 8, ev.dst_node)
  @abi.write_u32_le(rec, 12, ev.op_id)
  @abi.write_u32_le(rec, 16, ev.seq)
  @abi.write_u64_le(rec, 24, ev.event_id)
  @abi.write_u64_le(rec, 32, ev.logical_tick_ns)
  @abi.write_u64_le(rec, 40, @machine.outcome_arg(ev.outcome))
  self.write_record(rec)
}

///|
fn FaultStream::write_guest_result(
  self : FaultStream,
  g : FaultGuestResultRecord,
) -> Unit {
  let rec = FixedArray::make(FAULT_STREAM_RECORD_BYTES, b'\x00')
  rec[0] = b'\x02'
  rec[1] = (if g.guest_ok { 1 } else { 0 }).to_byte()
  rec[2] = g.guest_commits.to_byte()
  rec[3] = g.guest_replays.to_byte()
  @abi.write_u32_le(rec, 4, g.idx)
  @abi.write_u32_le(rec, 8, g.op_id)
  @abi.write_u32_le(rec, 12, g.key)
  @abi.write_u32_le(rec, 16, g.val.reinterpret_as_int())
  @abi.write_u32_le(rec, 20, g.expected_acc.reinterpret_as_int())
  @abi.write_u32_le(rec, 24, g.retried)
  @abi.write_u32_le(rec, 28, g.guest_reqs)
  @abi.write_u64_le(rec, 32, g.first_deliver_ns)
  @abi.write_u64_le(rec, 40, g.t_send)
  self.write_record(rec)
}

///|
fn bytes_to_hex32(raw : FixedArray[Byte]) -> String {
  let digits = "0123456789abcdef"
  let sb = StringBuilder()
  for i = 0; i < 32; i = i + 1 {
    let v = raw[i].to_int()
    sb.write_char(digits[(v >> 4) & 0xF].to_int().unsafe_to_char())
    sb.write_char(digits[v & 0xF].to_int().unsafe_to_char())
  }
  sb.to_string()
}

///|
fn FaultStream::finish(self : FaultStream) -> FaultStreamSummary {
  if self.failed || self.handle < 0L {
    if self.handle >= 0L {
      let out = FixedArray::make(32, b'\x00')
      let _ = c_stream_finish(self.handle, out)
      self.handle = -1L
    }
    self.failed = true
    { bytes: -1L, sha256: "", ok: false, records: self.records, }
  } else {
    let out = FixedArray::make(32, b'\x00')
    let total = c_stream_finish(self.handle, out)
    self.handle = -1L
    if total < 0L || total != self.bytes {
      self.failed = true
      { bytes: total, sha256: "", ok: false, records: self.records, }
    } else {
      {
        bytes: total,
        sha256: bytes_to_hex32(out),
        ok: true,
        records: self.records,
      }
    }
  }
}
