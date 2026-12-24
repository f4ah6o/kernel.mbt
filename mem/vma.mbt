///|
/// Coalescing Free-List Virtual Memory Allocator (VMA) for `GuestMem`.
/// Supports `mmap`, `munmap` (full & partial), `mprotect`, and `mremap`
/// with page-aligned address recycling, adjacent span coalescing,
/// tail-trimming back to `mmap_next`, and Linux anonymous-mmap zeroing.

///|
#derive(Debug, Eq)
pub(all) struct FreeSpan {
  mut addr : Int32
  mut len : Int32
}

///|
#derive(Debug, Eq)
pub(all) struct VmaMapping {
  mut addr : Int32
  mut len : Int32
  mut prot : Int32
}

///|
pub struct VmaAllocator {
  mmap_base : Int32
  mut mmap_next : Int32
  mut high_water : Int32
  free_spans : Array[FreeSpan]
  mappings : Array[VmaMapping]
}

///|
pub fn VmaAllocator::new(mmap_base~ : Int32 = 0x400000) -> VmaAllocator {
  let aligned_base = align_up_page(mmap_base)
  {
    mmap_base: aligned_base,
    mmap_next: aligned_base,
    high_water: aligned_base,
    free_spans: [],
    mappings: [],
  }
}

///|
pub fn VmaAllocator::next_addr(self : VmaAllocator) -> Int32 {
  self.mmap_next
}

///|
pub fn VmaAllocator::reset(self : VmaAllocator) -> Unit {
  self.mmap_next = self.mmap_base
  self.free_spans.clear()
  self.mappings.clear()
}

///|
pub fn VmaAllocator::mapped_bytes(self : VmaAllocator) -> Int32 {
  let mut total = 0
  for m in self.mappings {
    total = total + m.len
  }
  total
}

///|
pub fn VmaAllocator::free_bytes(self : VmaAllocator) -> Int32 {
  let mut total = 0
  for s in self.free_spans {
    total = total + s.len
  }
  total
}

///|
pub fn VmaAllocator::free_span_count(self : VmaAllocator) -> Int32 {
  self.free_spans.length()
}

///|
fn is_page_aligned(addr : Int32) -> Bool {
  (addr & (@abi.PAGE_SIZE - 1)) == 0
}

///|
fn VmaAllocator::insert_mapping(
  self : VmaAllocator,
  addr : Int32,
  len : Int32,
  prot : Int32,
) -> Unit {
  self.mappings.push({ addr, len, prot, })
}

///|
fn VmaAllocator::insert_free_span(
  self : VmaAllocator,
  addr : Int32,
  len : Int32,
) -> Unit {
  if len <= 0 {
    return
  }
  // Keep `free_spans` sorted by `addr` and coalesce adjacent/overlapping spans.
  let mut idx = 0
  while idx < self.free_spans.length() && self.free_spans[idx].addr < addr {
    idx = idx + 1
  }
  // Check merge with previous span.
  let mut cur_idx = idx
  if idx > 0 {
    let prev = self.free_spans[idx - 1]
    if prev.addr + prev.len >= addr {
      let new_end = if prev.addr + prev.len > addr + len {
        prev.addr + prev.len
      } else {
        addr + len
      }
      prev.len = new_end - prev.addr
      cur_idx = idx - 1
    } else {
      self.free_spans.insert(idx, { addr, len, })
    }
  } else {
    self.free_spans.insert(0, { addr, len, })
  }
  // Coalesce forward with any following spans.
  while cur_idx + 1 < self.free_spans.length() {
    let cur = self.free_spans[cur_idx]
    let next = self.free_spans[cur_idx + 1]
    if cur.addr + cur.len >= next.addr {
      let end = if cur.addr + cur.len > next.addr + next.len {
        cur.addr + cur.len
      } else {
        next.addr + next.len
      }
      cur.len = end - cur.addr
      let _ = self.free_spans.remove(cur_idx + 1)
    } else {
      break
    }
  }
  // Shrink `mmap_next` if the last free span touches the bump frontier.
  if self.free_spans.length() > 0 {
    let last_idx = self.free_spans.length() - 1
    let last = self.free_spans[last_idx]
    if last.addr + last.len == self.mmap_next {
      self.mmap_next = last.addr
      let _ = self.free_spans.pop()
    }
  }
}

///|
/// Allocate `length` bytes (page-aligned) using first-fit free-list recycling,
/// falling back to bumping `mmap_next` and growing `guest`.
pub fn VmaAllocator::mmap(
  self : VmaAllocator,
  guest : GuestMem,
  length : Int32,
  prot~ : Int32 = @abi.PROT_READ | @abi.PROT_WRITE,
) -> Result[Int32, Int32] {
  if length <= 0 {
    return Err(@abi.EINVAL)
  }
  let aligned = align_up_page(length)
  if aligned <= 0 {
    return Err(@abi.ENOMEM)
  }
  // First-fit search in coalesced free-list.
  for i = 0; i < self.free_spans.length(); i = i + 1 {
    let span = self.free_spans[i]
    if span.len >= aligned {
      let base = span.addr
      if span.len == aligned {
        let _ = self.free_spans.remove(i)
      } else {
        span.addr = span.addr + aligned
        span.len = span.len - aligned
      }
      if !guest.grow_to(base + aligned) {
        return Err(@abi.ENOMEM)
      }
      let _ = guest.zero_range(base, aligned)
      self.insert_mapping(base, aligned, prot)
      return Ok(base)
    }
  }
  // Bump fallback.
  let base = self.mmap_next
  let end = base + aligned
  if end < base || !guest.grow_to(end) {
    return Err(@abi.ENOMEM)
  }
  if base < self.high_water {
    let dirty_end = if end < self.high_water { end } else { self.high_water }
    let _ = guest.zero_range(base, dirty_end - base)
  }
  if end > self.high_water {
    self.high_water = end
  }
  self.mmap_next = end
  self.insert_mapping(base, aligned, prot)
  Ok(base)
}

///|
/// Unmap `[addr, align_up_page(addr + length))`, supporting full or partial splits,
/// and return freed pages to the coalescing free-list.
pub fn VmaAllocator::munmap(
  self : VmaAllocator,
  addr : Int32,
  length : Int32,
) -> Result[Unit, Int32] {
  if length <= 0 || addr < 0 || !is_page_aligned(addr) {
    return Err(@abi.EINVAL)
  }
  let aligned = align_up_page(length)
  let unmap_end = addr + aligned
  if unmap_end < addr {
    return Err(@abi.EINVAL)
  }
  let mut i = 0
  while i < self.mappings.length() {
    let m = self.mappings[i]
    let m_end = m.addr + m.len
    if m_end <= addr || m.addr >= unmap_end {
      i = i + 1
      continue
    }
    let ov_start = if m.addr > addr { m.addr } else { addr }
    let ov_end = if m_end < unmap_end { m_end } else { unmap_end }
    if m.addr < ov_start && m_end > ov_end {
      // Split mapping into left and right pieces.
      let right_addr = ov_end
      let right_len = m_end - ov_end
      let prot = m.prot
      m.len = ov_start - m.addr
      self.mappings.push({ addr: right_addr, len: right_len, prot, })
      i = i + 1
    } else if m.addr < ov_start {
      m.len = ov_start - m.addr
      i = i + 1
    } else if m_end > ov_end {
      m.addr = ov_end
      m.len = m_end - ov_end
      i = i + 1
    } else {
      let _ = self.mappings.remove(i)
    }
    self.insert_free_span(ov_start, ov_end - ov_start)
  }
  Ok(())
}

///|
/// Update protection flags on mapped pages overlapping `[addr, align_up_page(addr + length))`.
pub fn VmaAllocator::mprotect(
  self : VmaAllocator,
  addr : Int32,
  length : Int32,
  prot : Int32,
) -> Result[Unit, Int32] {
  if length < 0 || addr < 0 || !is_page_aligned(addr) {
    return Err(@abi.EINVAL)
  }
  if length == 0 {
    return Ok(())
  }
  let aligned = align_up_page(length)
  let end = addr + aligned
  if end < addr {
    return Err(@abi.EINVAL)
  }
  let mut matched = false
  for m in self.mappings {
    let m_end = m.addr + m.len
    if m_end > addr && m.addr < end {
      m.prot = prot
      matched = true
    }
  }
  if matched {
    Ok(())
  } else {
    Err(@abi.ENOMEM)
  }
}

///|
/// Resize a mapping: shrinks in-place (returning tail pages to free-list),
/// or allocates a new region, blits existing bytes, and unmaps the old region.
pub fn VmaAllocator::mremap(
  self : VmaAllocator,
  guest : GuestMem,
  old_addr : Int32,
  old_size : Int32,
  new_size : Int32,
) -> Result[Int32, Int32] {
  if old_addr < 0 ||
    !is_page_aligned(old_addr) ||
    old_size <= 0 ||
    new_size <= 0 {
    return Err(@abi.EINVAL)
  }
  let old_aligned = align_up_page(old_size)
  let new_aligned = align_up_page(new_size)
  if new_aligned == old_aligned {
    return Ok(old_addr)
  }
  if new_aligned < old_aligned {
    let tail_addr = old_addr + new_aligned
    let tail_len = old_aligned - new_aligned
    match self.munmap(tail_addr, tail_len) {
      Ok(_) => return Ok(old_addr)
      Err(e) => return Err(e)
    }
  }
  // Find existing protection flags if tracked.
  let mut prot = @abi.PROT_READ | @abi.PROT_WRITE
  for m in self.mappings {
    if m.addr == old_addr {
      prot = m.prot
      break
    }
  }
  let new_base = match self.mmap(guest, new_aligned, prot~) {
    Ok(b) => b
    Err(e) => return Err(e)
  }
  let copy_len = if old_size < new_size { old_size } else { new_size }
  if copy_len > 0 && guest.in_bounds(old_addr, copy_len) {
    let _ = guest.copy_within(new_base, old_addr, copy_len)
  }
  let _ = self.munmap(old_addr, old_aligned)
  Ok(new_base)
}

///|
/// Query current protection flags at `addr` (returns `None` if unmapped).
pub fn VmaAllocator::query_prot(self : VmaAllocator, addr : Int32) -> Int32? {
  for m in self.mappings {
    if addr >= m.addr && addr < m.addr + m.len {
      return Some(m.prot)
    }
  }
  None
}

///|
/// Copy allocator state and active mappings from `src` (used by Machine fork/snapshot).
pub fn VmaAllocator::copy_from(self : VmaAllocator, src : VmaAllocator) -> Unit {
  self.mmap_next = src.mmap_next
  self.high_water = src.high_water
  self.mappings.clear()
  for m in src.mappings {
    self.mappings.push({ addr: m.addr, len: m.len, prot: m.prot, })
  }
  self.free_spans.clear()
  for f in src.free_spans {
    self.free_spans.push({ addr: f.addr, len: f.len, })
  }
}

///|
/// Immutable owned snapshot of `VmaAllocator` state (zero shared mutable arrays).
pub(all) struct VmaSnapshot {
  mmap_base : Int32
  mmap_next : Int32
  high_water : Int32
  free_spans : Array[(Int32, Int32)]
  mappings : Array[(Int32, Int32, Int32)]
}

///|
/// Capture an owned immutable snapshot of active VMA mappings and free spans.
pub fn VmaAllocator::to_snapshot(self : VmaAllocator) -> VmaSnapshot {
  let free_spans : Array[(Int32, Int32)] = Array(
    capacity=self.free_spans.length(),
  )
  for f in self.free_spans {
    free_spans.push((f.addr, f.len))
  }
  let mappings : Array[(Int32, Int32, Int32)] = Array(
    capacity=self.mappings.length(),
  )
  for m in self.mappings {
    mappings.push((m.addr, m.len, m.prot))
  }
  {
    mmap_base: self.mmap_base,
    mmap_next: self.mmap_next,
    high_water: self.high_water,
    free_spans,
    mappings,
  }
}

///|
/// Restore `VmaAllocator` from an owned `VmaSnapshot`.
pub fn VmaAllocator::restore_snapshot(
  self : VmaAllocator,
  snap : VmaSnapshot,
) -> Unit {
  self.mmap_next = snap.mmap_next
  self.high_water = snap.high_water
  self.free_spans.clear()
  for f in snap.free_spans {
    self.free_spans.push({ addr: f.0, len: f.1, })
  }
  self.mappings.clear()
  for m in snap.mappings {
    self.mappings.push({ addr: m.0, len: m.1, prot: m.2, })
  }
}
