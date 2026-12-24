///|
/// Power-of-two ring-buffer pipe with lazy buffer allocation (0 B until first
/// write, growing 256 B -> 512 B -> ... -> max_cap), zero-shift wrap-around
/// blits, and reader/writer reference counting.

///|
pub const DEFAULT_PIPE_CAP : Int32 = 65536

///|
const MIN_PIPE_ALLOC : Int32 = 256

///|
let empty_pipe_buf : FixedArray[Byte] = FixedArray::make(0, b'\x00')

///|
pub struct RingPipe {
  mut buf : FixedArray[Byte]
  cap : Int32
  mut alloc_cap : Int32
  mut mask : Int32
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
    buf: empty_pipe_buf,
    cap,
    alloc_cap: 0,
    mask: 0,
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
pub fn RingPipe::allocated_bytes(self : RingPipe) -> Int32 {
  self.alloc_cap
}

///|
fn RingPipe::ensure_capacity(self : RingPipe, needed : Int32) -> Unit {
  if needed <= self.alloc_cap {
    return
  }
  let mut next_cap = if self.alloc_cap == 0 {
    if self.cap < MIN_PIPE_ALLOC {
      self.cap
    } else {
      MIN_PIPE_ALLOC
    }
  } else {
    self.alloc_cap * 2
  }
  while next_cap < needed && next_cap < self.cap {
    next_cap = next_cap * 2
  }
  if next_cap > self.cap {
    next_cap = self.cap
  }
  let next_buf = FixedArray::make(next_cap, b'\x00')
  if self.len > 0 {
    let first = self.alloc_cap - self.head
    if self.len <= first {
      @abi.blit_bytes(next_buf, 0, self.buf, self.head, self.len)
    } else {
      @abi.blit_bytes(next_buf, 0, self.buf, self.head, first)
      @abi.blit_bytes(next_buf, first, self.buf, 0, self.len - first)
    }
  }
  self.buf = next_buf
  self.alloc_cap = next_cap
  self.mask = next_cap - 1
  self.head = 0
  self.tail = if self.len == next_cap { 0 } else { self.len }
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
  self.ensure_capacity(self.len + n)
  let first = self.alloc_cap - self.tail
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
  let first = self.alloc_cap - self.head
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
