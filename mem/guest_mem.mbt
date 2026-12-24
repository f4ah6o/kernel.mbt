///|
/// Zero-copy flat linear memory abstraction for guest processes.
/// Backed directly by a `FixedArray[Byte]` so kernel syscalls operate
/// without intermediate array copies across JS, Wasm, and Native targets.

///|
pub struct GuestMem {
  mut data : FixedArray[Byte]
  mut len : Int32
  max_len : Int32
}

///|
/// Create a new guest linear memory with initial `size` bytes (rounded up to PAGE_SIZE).
pub fn GuestMem::new(
  size : Int32,
  max_size~ : Int32 = 64 * 1024 * 1024,
) -> GuestMem {
  let aligned = align_up_page(
    if size < @abi.PAGE_SIZE {
      @abi.PAGE_SIZE
    } else {
      size
    },
  )
  let cap = if max_size < aligned { aligned } else { max_size }
  { data: FixedArray::make(aligned, b'\x00'), len: aligned, max_len: cap, }
}

///|
/// Align `n` up to 4 KiB page boundary.
pub fn align_up_page(n : Int32) -> Int32 {
  let mask = @abi.PAGE_SIZE - 1
  (n + mask) & mask.lnot()
}

///|
/// Current byte length of guest memory.
pub fn GuestMem::size(self : GuestMem) -> Int32 {
  self.len
}

///|
/// Maximum allowed byte length.
pub fn GuestMem::max_size(self : GuestMem) -> Int32 {
  self.max_len
}

///|
/// Direct access to backing buffer (for zero-copy encoders/decoders).
pub fn GuestMem::raw(self : GuestMem) -> FixedArray[Byte] {
  self.data
}

///|
/// Check if `[addr, addr + count)` is within guest memory bounds.
pub fn GuestMem::in_bounds(
  self : GuestMem,
  addr : Int32,
  count : Int32,
) -> Bool {
  addr >= 0 && count >= 0 && addr <= self.len - count
}

///|
/// Grow guest linear memory to at least `min_size` bytes (page-aligned).
/// Returns `true` on success, `false` if it exceeds `max_len`.
pub fn GuestMem::grow_to(self : GuestMem, min_size : Int32) -> Bool {
  if min_size <= self.len {
    return true
  }
  let target = align_up_page(min_size)
  if target > self.max_len || target < 0 {
    return false
  }
  let mut new_cap = self.len
  while new_cap < target {
    let doubled = new_cap * 2
    new_cap = if doubled > self.max_len || doubled < new_cap {
      self.max_len
    } else {
      doubled
    }
  }
  let next = FixedArray::make(new_cap, b'\x00')
  @abi.blit_bytes(next, 0, self.data, 0, self.len)
  self.data = next
  self.len = new_cap
  true
}

///|
pub fn GuestMem::read_u8(self : GuestMem, addr : Int32) -> Int32? {
  if !self.in_bounds(addr, 1) {
    return None
  }
  Some(self.data[addr].to_int())
}

///|
pub fn GuestMem::write_u8(self : GuestMem, addr : Int32, v : Int32) -> Bool {
  if !self.in_bounds(addr, 1) {
    return false
  }
  self.data[addr] = (v & 0xff).to_byte()
  true
}

///|
pub fn GuestMem::read_u32(self : GuestMem, addr : Int32) -> Int32? {
  if !self.in_bounds(addr, 4) {
    return None
  }
  Some(@abi.read_u32_le(self.data, addr))
}

///|
pub fn GuestMem::write_u32(self : GuestMem, addr : Int32, v : Int32) -> Bool {
  if !self.in_bounds(addr, 4) {
    return false
  }
  @abi.write_u32_le(self.data, addr, v)
  true
}

///|
pub fn GuestMem::read_u64(self : GuestMem, addr : Int32) -> Int64? {
  if !self.in_bounds(addr, 8) {
    return None
  }
  Some(@abi.read_u64_le(self.data, addr))
}

///|
pub fn GuestMem::write_u64(self : GuestMem, addr : Int32, v : Int64) -> Bool {
  if !self.in_bounds(addr, 8) {
    return false
  }
  @abi.write_u64_le(self.data, addr, v)
  true
}

///|
/// Copy `count` bytes from guest memory into `dst` at `dst_off`.
pub fn GuestMem::read_into(
  self : GuestMem,
  addr : Int32,
  dst : FixedArray[Byte],
  dst_off : Int32,
  count : Int32,
) -> Bool {
  if !self.in_bounds(addr, count) ||
    dst_off < 0 ||
    dst_off > dst.length() - count {
    return false
  }
  if count > 0 {
    @abi.blit_bytes(dst, dst_off, self.data, addr, count)
  }
  true
}

///|
/// Copy `count` bytes from `src` at `src_off` into guest memory.
pub fn GuestMem::write_from(
  self : GuestMem,
  addr : Int32,
  src : FixedArray[Byte],
  src_off : Int32,
  count : Int32,
) -> Bool {
  if !self.in_bounds(addr, count) ||
    src_off < 0 ||
    src_off > src.length() - count {
    return false
  }
  if count > 0 {
    @abi.blit_bytes(self.data, addr, src, src_off, count)
  }
  true
}

///|
/// Copy a `Bytes` slice into guest memory at `addr`.
pub fn GuestMem::write_bytes(
  self : GuestMem,
  addr : Int32,
  src : Bytes,
) -> Bool {
  let n = src.length()
  if !self.in_bounds(addr, n) {
    return false
  }
  for i = 0; i < n; i = i + 1 {
    self.data[addr + i] = src[i]
  }
  true
}

///|
/// Read a NUL-terminated UTF-8/ASCII path string from guest memory (max `max_len` bytes).
pub fn GuestMem::read_cstr(
  self : GuestMem,
  addr : Int32,
  max_len~ : Int32 = 4096,
) -> String? {
  if addr < 0 || addr >= self.len {
    return None
  }
  let limit = if addr + max_len < self.len { addr + max_len } else { self.len }
  let buf = StringBuilder()
  for i = addr; i < limit; i = i + 1 {
    let b = self.data[i].to_int()
    if b == 0 {
      return Some(buf.to_string())
    }
    buf.write_char(b.unsafe_to_char())
  }
  None
}

///|
/// Write a NUL-terminated ASCII/UTF-8 string into guest memory.
pub fn GuestMem::write_cstr(self : GuestMem, addr : Int32, s : String) -> Bool {
  let n = s.length()
  if !self.in_bounds(addr, n + 1) {
    return false
  }
  for i = 0; i < n; i = i + 1 {
    self.data[addr + i] = (s[i].to_int() & 0xff).to_byte()
  }
  self.data[addr + n] = b'\x00'
  true
}

///|
/// Read `count` bytes from guest memory as an immutable `Bytes`.
pub fn GuestMem::read_bytes(
  self : GuestMem,
  addr : Int32,
  count : Int32,
) -> Bytes? {
  if !self.in_bounds(addr, count) {
    return None
  }
  let out = FixedArray::make(count, b'\x00')
  if count > 0 {
    @abi.blit_bytes(out, 0, self.data, addr, count)
  }
  Some(Bytes::from_array(out))
}
