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
  mut read_gen : Int32
  mut write_gen : Int32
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
    read_gen: 0,
    write_gen: 0,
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
  if count <= 0 {
    return Ok(0)
  }
  if self.readers <= 0 {
    return Err(@abi.EPIPE)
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
  let was_empty = self.len == 0
  self.tail = (self.tail + n) & self.mask
  self.len = self.len + n
  if was_empty && n > 0 {
    self.read_gen = self.read_gen + 1
  }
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
  let was_full = self.len == self.cap
  self.head = (self.head + n) & self.mask
  self.len = self.len - n
  if was_full && n > 0 {
    self.write_gen = self.write_gen + 1
  }
  Ok(n)
}
