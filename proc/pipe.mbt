///|
/// Power-of-two ring-buffer pipe with zero-shift wrap-around blits
/// and reader/writer reference counting.

///|
pub const DEFAULT_PIPE_CAP : Int32 = 65536

///|
pub struct RingPipe {
  buf : FixedArray[Byte]
  cap : Int32
  mask : Int32
  mut head : Int32
  mut tail : Int32
  mut len : Int32
  mut readers : Int32
  mut writers : Int32
}

///|
pub fn RingPipe::new(capacity~ : Int32 = DEFAULT_PIPE_CAP) -> RingPipe {
  let mut cap = 64
  while cap < capacity {
    cap = cap * 2
  }
  {
    buf: FixedArray::make(cap, b'\x00'),
    cap,
    mask: cap - 1,
    head: 0,
    tail: 0,
    len: 0,
    readers: 1,
    writers: 1,
  }
}

///|
pub fn RingPipe::readable_bytes(self : RingPipe) -> Int32 {
  self.len
}

///|
pub fn RingPipe::writable_bytes(self : RingPipe) -> Int32 {
  self.cap - self.len
}

///|
pub fn RingPipe::is_closed(self : RingPipe) -> Bool {
  self.readers <= 0 && self.writers <= 0
}

///|
/// Write up to `count` bytes from `src[src_off..]` into the ring buffer.
/// Returns `Err(EPIPE)` if no readers remain, `Err(EAGAIN)` if full.
pub fn RingPipe::write_from(
  self : RingPipe,
  src : FixedArray[Byte],
  src_off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  if self.readers <= 0 {
    return Err(@abi.EPIPE)
  }
  if count <= 0 {
    return Ok(0)
  }
  let space = self.cap - self.len
  if space == 0 {
    return Err(@abi.EAGAIN)
  }
  let n = if count < space { count } else { space }
  let first = self.cap - self.tail
  if n <= first {
    @abi.blit_bytes(self.buf, self.tail, src, src_off, n)
  } else {
    @abi.blit_bytes(self.buf, self.tail, src, src_off, first)
    @abi.blit_bytes(self.buf, 0, src, src_off + first, n - first)
  }
  self.tail = (self.tail + n) & self.mask
  self.len = self.len + n
  Ok(n)
}

///|
/// Read up to `count` bytes from the ring buffer into `dst[dst_off..]`.
/// Returns `Ok(0)` on EOF (empty & no writers), `Err(EAGAIN)` if empty with active writers.
pub fn RingPipe::read_into(
  self : RingPipe,
  dst : FixedArray[Byte],
  dst_off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  if count <= 0 {
    return Ok(0)
  }
  if self.len == 0 {
    if self.writers <= 0 {
      return Ok(0)
    }
    return Err(@abi.EAGAIN)
  }
  let n = if count < self.len { count } else { self.len }
  let first = self.cap - self.head
  if n <= first {
    @abi.blit_bytes(dst, dst_off, self.buf, self.head, n)
  } else {
    @abi.blit_bytes(dst, dst_off, self.buf, self.head, first)
    @abi.blit_bytes(dst, dst_off + first, self.buf, 0, n - first)
  }
  self.head = (self.head + n) & self.mask
  self.len = self.len - n
  Ok(n)
}
