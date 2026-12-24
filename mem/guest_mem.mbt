///|
/// Hybrid linear guest memory supporting `Flat` (zero-copy contiguous buffer),
/// `Sparse` (4 KiB demand-zero paged memory), and `CopyOnWrite` (shared immutable
/// backing pages with copy-on-write materialization on first write).

///|
pub const PAGE_SIZE : Int32 = 4096

///|
pub const PAGE_SHIFT : Int32 = 12

///|
pub const PAGE_MASK : Int32 = 4095

///|
/// Global immutable 4 KiB zero page shared across all Sparse/CoW instances.
/// NEVER mutated.
let shared_zero_page : FixedArray[Byte] = FixedArray::make(4096, b'\x00')

///|
/// Memory accounting snapshot for a `GuestMem` instance.
#derive(Debug, Eq)
pub(all) struct MemStats {
  is_sparse : Bool
  logical_bytes : Int32
  committed_pages : Int32
  shared_pages : Int32
  private_pages : Int32
  dirty_pages : Int32
  cow_faults : Int64
}

///|
priv struct PageSlot {
  mut data : FixedArray[Byte]
  mut shared : Bool
}

///|
priv struct PagedMem {
  pages : Map[Int32, PageSlot]
  mut committed_pages : Int32
  mut shared_pages : Int32
  mut private_pages : Int32
  mut dirty_pages : Int32
  mut cow_faults : Int64
  mut tlb_gen : Int32
}

///|
priv enum MemBackend {
  Flat(FixedArray[Byte])
  Paged(PagedMem)
}

///|
pub struct GuestMem {
  priv mut backend : MemBackend
  mut len : Int32
  max_len : Int32
}

///|
/// Immutable CoW snapshot of a `GuestMem` (can be restored or forked multiple times).
pub struct MemSnapshot {
  len : Int32
  max_len : Int32
  pages : Map[Int32, FixedArray[Byte]]
}

///|
fn PagedMem::new() -> PagedMem {
  {
    pages: Map([]),
    committed_pages: 0,
    shared_pages: 0,
    private_pages: 0,
    dirty_pages: 0,
    cow_faults: 0L,
    tlb_gen: 1,
  }
}

///|
/// Align `n` up to 4 KiB page boundary.
pub fn align_up_page(n : Int32) -> Int32 {
  let mask = @abi.PAGE_SIZE - 1
  (n + mask) & mask.lnot()
}

///|
/// Create a new flat guest linear memory with initial `size` bytes (rounded up to PAGE_SIZE).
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
  {
    backend: Flat(FixedArray::make(aligned, b'\x00')),
    len: aligned,
    max_len: cap,
  }
}

///|
/// Create a new sparse demand-zero paged guest memory with `size` logical bytes
/// and zero initially committed physical pages.
pub fn GuestMem::new_sparse(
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
  { backend: Paged(PagedMem::new()), len: aligned, max_len: cap, }
}

///|
pub fn GuestMem::is_flat(self : GuestMem) -> Bool {
  match self.backend {
    Flat(_) => true
    Paged(_) => false
  }
}

///|
pub fn GuestMem::is_sparse(self : GuestMem) -> Bool {
  !self.is_flat()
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
/// Current TLB generation counter (incremented on CoW fork, discard, or resize).
pub fn GuestMem::tlb_gen(self : GuestMem) -> Int32 {
  match self.backend {
    Flat(_) => 0
    Paged(pm) => pm.tlb_gen
  }
}

///|
/// Direct access to backing buffer (valid for `Flat` mode; aborts on `Sparse`/`CoW`).
pub fn GuestMem::raw(self : GuestMem) -> FixedArray[Byte] {
  match self.backend {
    Flat(buf) => buf
    Paged(_) => abort("GuestMem::raw() called on Sparse/CoW GuestMem")
  }
}

///|
/// Return page-level memory accounting statistics.
pub fn GuestMem::stats(self : GuestMem) -> MemStats {
  match self.backend {
    Flat(_) => {
      let pages = (self.len + PAGE_MASK) >> PAGE_SHIFT
      {
        is_sparse: false,
        logical_bytes: self.len,
        committed_pages: pages,
        shared_pages: 0,
        private_pages: pages,
        dirty_pages: pages,
        cow_faults: 0L,
      }
    }
    Paged(pm) =>
      {
        is_sparse: true,
        logical_bytes: self.len,
        committed_pages: pm.committed_pages,
        shared_pages: pm.shared_pages,
        private_pages: pm.private_pages,
        dirty_pages: pm.dirty_pages,
        cow_faults: pm.cow_faults,
      }
  }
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
/// In `Sparse`/`CoW` mode, only updates logical length without allocating pages.
pub fn GuestMem::grow_to(self : GuestMem, min_size : Int32) -> Bool {
  if min_size <= self.len {
    return true
  }
  let target = align_up_page(min_size)
  if target > self.max_len || target < 0 {
    return false
  }
  match self.backend {
    Flat(buf) => {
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
      @abi.blit_bytes(next, 0, buf, 0, self.len)
      self.backend = Flat(next)
      self.len = new_cap
      true
    }
    Paged(pm) => {
      self.len = target
      pm.tlb_gen = pm.tlb_gen + 1
      true
    }
  }
}

///|
/// Return a read-only 4 KiB page for `vpn` (never allocates; returns `shared_zero_page` if absent).
pub fn GuestMem::page_for_read(
  self : GuestMem,
  vpn : Int32,
) -> FixedArray[Byte] {
  match self.backend {
    Flat(_) => abort("page_for_read called on Flat GuestMem")
    Paged(pm) =>
      match pm.pages.get(vpn) {
        Some(slot) => slot.data
        None => shared_zero_page
      }
  }
}

///|
/// Return whether `vpn` is currently backed by a private writable page (no CoW needed).
pub fn GuestMem::is_page_writable(self : GuestMem, vpn : Int32) -> Bool {
  match self.backend {
    Flat(_) => true
    Paged(pm) =>
      match pm.pages.get(vpn) {
        Some(slot) => !slot.shared
        None => false
      }
  }
}

///|
/// Materialize and return a private writable 4 KiB page for `vpn`.
/// Performs Copy-on-Write if the page is currently shared, or allocates a fresh zero page if absent.
pub fn GuestMem::page_for_write(
  self : GuestMem,
  vpn : Int32,
) -> FixedArray[Byte] {
  match self.backend {
    Flat(_) => abort("page_for_write called on Flat GuestMem")
    Paged(pm) =>
      match pm.pages.get(vpn) {
        Some(slot) =>
          if !slot.shared {
            slot.data
          } else {
            let copy = FixedArray::make(PAGE_SIZE, b'\x00')
            @abi.blit_bytes(copy, 0, slot.data, 0, PAGE_SIZE)
            slot.data = copy
            slot.shared = false
            pm.shared_pages = pm.shared_pages - 1
            pm.private_pages = pm.private_pages + 1
            pm.dirty_pages = pm.dirty_pages + 1
            pm.cow_faults = pm.cow_faults + 1L
            pm.tlb_gen = pm.tlb_gen + 1
            copy
          }
        None => {
          let fresh = FixedArray::make(PAGE_SIZE, b'\x00')
          pm.pages[vpn] = { data: fresh, shared: false, }
          pm.committed_pages = pm.committed_pages + 1
          pm.private_pages = pm.private_pages + 1
          pm.dirty_pages = pm.dirty_pages + 1
          pm.tlb_gen = pm.tlb_gen + 1
          fresh
        }
      }
  }
}

///|
/// Create a Copy-on-Write fork of this `GuestMem`.
/// Shares all currently committed pages as immutable backing pages in O(committed_pages).
pub fn GuestMem::fork_cow(self : GuestMem) -> GuestMem {
  match self.backend {
    Paged(pm) => {
      let child_pm = PagedMem::new()
      let mut moved_to_shared = 0
      pm.pages.each(fn(vpn, slot) {
        if !slot.shared {
          slot.shared = true
          moved_to_shared = moved_to_shared + 1
        }
        child_pm.pages[vpn] = { data: slot.data, shared: true, }
      })
      if moved_to_shared > 0 {
        pm.shared_pages = pm.shared_pages + moved_to_shared
        pm.private_pages = pm.private_pages - moved_to_shared
      }
      pm.dirty_pages = 0
      pm.tlb_gen = pm.tlb_gen + 1
      child_pm.committed_pages = pm.committed_pages
      child_pm.shared_pages = pm.committed_pages
      child_pm.private_pages = 0
      child_pm.dirty_pages = 0
      { backend: Paged(child_pm), len: self.len, max_len: self.max_len, }
    }
    Flat(buf) => {
      let child_pm = PagedMem::new()
      let num_pages = (self.len + PAGE_MASK) >> PAGE_SHIFT
      for vpn = 0; vpn < num_pages; vpn = vpn + 1 {
        let base = vpn << PAGE_SHIFT
        let mut nonzero = false
        for i = 0; i < PAGE_SIZE; i = i + 1 {
          if buf[base + i] != b'\x00' {
            nonzero = true
            break
          }
        }
        if nonzero {
          let page = FixedArray::make(PAGE_SIZE, b'\x00')
          @abi.blit_bytes(page, 0, buf, base, PAGE_SIZE)
          child_pm.pages[vpn] = { data: page, shared: true, }
          child_pm.committed_pages = child_pm.committed_pages + 1
          child_pm.shared_pages = child_pm.shared_pages + 1
        }
      }
      { backend: Paged(child_pm), len: self.len, max_len: self.max_len, }
    }
  }
}

///|
/// Capture an immutable CoW snapshot of this `GuestMem` in O(committed_pages).
pub fn GuestMem::snapshot(self : GuestMem) -> MemSnapshot {
  let snap_pages : Map[Int32, FixedArray[Byte]] = Map([])
  match self.backend {
    Paged(pm) => {
      let mut moved = 0
      pm.pages.each(fn(vpn, slot) {
        if !slot.shared {
          slot.shared = true
          moved = moved + 1
        }
        snap_pages[vpn] = slot.data
      })
      if moved > 0 {
        pm.shared_pages = pm.shared_pages + moved
        pm.private_pages = pm.private_pages - moved
      }
      pm.dirty_pages = 0
      pm.tlb_gen = pm.tlb_gen + 1
    }
    Flat(buf) => {
      let num_pages = (self.len + PAGE_MASK) >> PAGE_SHIFT
      for vpn = 0; vpn < num_pages; vpn = vpn + 1 {
        let base = vpn << PAGE_SHIFT
        let mut nonzero = false
        for i = 0; i < PAGE_SIZE; i = i + 1 {
          if buf[base + i] != b'\x00' {
            nonzero = true
            break
          }
        }
        if nonzero {
          let page = FixedArray::make(PAGE_SIZE, b'\x00')
          @abi.blit_bytes(page, 0, buf, base, PAGE_SIZE)
          snap_pages[vpn] = page
        }
      }
    }
  }
  { len: self.len, max_len: self.max_len, pages: snap_pages, }
}

///|
/// Instantiate a new sparse CoW `GuestMem` from a `MemSnapshot` in O(snapshot_pages).
pub fn GuestMem::from_snapshot(snap : MemSnapshot) -> GuestMem {
  let pm = PagedMem::new()
  snap.pages.each(fn(vpn, page) {
    pm.pages[vpn] = { data: page, shared: true, }
    pm.committed_pages = pm.committed_pages + 1
    pm.shared_pages = pm.shared_pages + 1
  })
  { backend: Paged(pm), len: snap.len, max_len: snap.max_len, }
}

///|
/// Restore this `GuestMem` in place from a `MemSnapshot`.
pub fn GuestMem::restore(self : GuestMem, snap : MemSnapshot) -> Unit {
  let restored = GuestMem::from_snapshot(snap)
  self.backend = restored.backend
  self.len = restored.len
}

///|
/// Return a direct read-only `(buffer, offset)` slice if `[addr, addr + count)`
/// lies within a single contiguous page (or always in `Flat` mode).
pub fn GuestMem::try_read_slice(
  self : GuestMem,
  addr : Int32,
  count : Int32,
) -> (FixedArray[Byte], Int32)? {
  if !self.in_bounds(addr, count) {
    return None
  }
  match self.backend {
    Flat(buf) => Some((buf, addr))
    Paged(_) => {
      if count == 0 {
        return Some((shared_zero_page, 0))
      }
      let off = addr & PAGE_MASK
      if off + count <= PAGE_SIZE {
        Some((self.page_for_read(addr >> PAGE_SHIFT), off))
      } else {
        None
      }
    }
  }
}

///|
/// Return a direct writable `(buffer, offset)` slice if `[addr, addr + count)`
/// lies within a single contiguous page (materializing CoW if needed).
pub fn GuestMem::try_write_slice(
  self : GuestMem,
  addr : Int32,
  count : Int32,
) -> (FixedArray[Byte], Int32)? {
  if !self.in_bounds(addr, count) {
    return None
  }
  match self.backend {
    Flat(buf) => Some((buf, addr))
    Paged(_) => {
      if count == 0 {
        return Some((shared_zero_page, 0))
      }
      let off = addr & PAGE_MASK
      if off + count <= PAGE_SIZE {
        Some((self.page_for_write(addr >> PAGE_SHIFT), off))
      } else {
        None
      }
    }
  }
}

///|
/// Visit `[addr, addr + count)` in contiguous read-only page slices.
/// Callback `f(buf, off, len)` returns `Ok(n)` bytes consumed (stops early if `n < len`)
/// or `Err(errno)`. Returns total bytes processed or `Err(errno)`.
pub fn GuestMem::with_read_page_slices(
  self : GuestMem,
  addr : Int32,
  count : Int32,
  f : (FixedArray[Byte], Int32, Int32) -> Result[Int32, Int32],
) -> Result[Int32, Int32] {
  if !self.in_bounds(addr, count) {
    return Err(@abi.EFAULT)
  }
  if count == 0 {
    return Ok(0)
  }
  match self.backend {
    Flat(buf) => f(buf, addr, count)
    Paged(_) => {
      let mut total = 0
      let mut cur = addr
      let mut rem = count
      while rem > 0 {
        let off = cur & PAGE_MASK
        let space = PAGE_SIZE - off
        let chunk = if rem < space { rem } else { space }
        let page = self.page_for_read(cur >> PAGE_SHIFT)
        match f(page, off, chunk) {
          Ok(n) => {
            total = total + n
            if n < chunk {
              return Ok(total)
            }
            cur = cur + chunk
            rem = rem - chunk
          }
          Err(e) => return if total > 0 { Ok(total) } else { Err(e) }
        }
      }
      Ok(total)
    }
  }
}

///|
/// Visit `[addr, addr + count)` in contiguous writable page slices (CoW on demand).
pub fn GuestMem::with_write_page_slices(
  self : GuestMem,
  addr : Int32,
  count : Int32,
  f : (FixedArray[Byte], Int32, Int32) -> Result[Int32, Int32],
) -> Result[Int32, Int32] {
  if !self.in_bounds(addr, count) {
    return Err(@abi.EFAULT)
  }
  if count == 0 {
    return Ok(0)
  }
  match self.backend {
    Flat(buf) => f(buf, addr, count)
    Paged(_) => {
      let mut total = 0
      let mut cur = addr
      let mut rem = count
      while rem > 0 {
        let off = cur & PAGE_MASK
        let space = PAGE_SIZE - off
        let chunk = if rem < space { rem } else { space }
        let page = self.page_for_write(cur >> PAGE_SHIFT)
        match f(page, off, chunk) {
          Ok(n) => {
            total = total + n
            if n < chunk {
              return Ok(total)
            }
            cur = cur + chunk
            rem = rem - chunk
          }
          Err(e) => return if total > 0 { Ok(total) } else { Err(e) }
        }
      }
      Ok(total)
    }
  }
}

///|
pub fn GuestMem::read_u8(self : GuestMem, addr : Int32) -> Int32? {
  if !self.in_bounds(addr, 1) {
    return None
  }
  match self.backend {
    Flat(buf) => Some(buf[addr].to_int())
    Paged(_) =>
      Some(self.page_for_read(addr >> PAGE_SHIFT)[addr & PAGE_MASK].to_int())
  }
}

///|
pub fn GuestMem::write_u8(self : GuestMem, addr : Int32, v : Int32) -> Bool {
  if !self.in_bounds(addr, 1) {
    return false
  }
  match self.backend {
    Flat(buf) => buf[addr] = (v & 0xff).to_byte()
    Paged(_) =>
      self.page_for_write(addr >> PAGE_SHIFT)[addr & PAGE_MASK] = (v & 0xff).to_byte()
  }
  true
}

///|
pub fn GuestMem::read_u16(self : GuestMem, addr : Int32) -> Int32? {
  if !self.in_bounds(addr, 2) {
    return None
  }
  match self.backend {
    Flat(buf) => Some(@abi.read_u16_le(buf, addr))
    Paged(_) => {
      let off = addr & PAGE_MASK
      if off <= PAGE_SIZE - 2 {
        Some(@abi.read_u16_le(self.page_for_read(addr >> PAGE_SHIFT), off))
      } else {
        let b0 = self.page_for_read(addr >> PAGE_SHIFT)[off].to_int()
        let b1 = self.page_for_read((addr + 1) >> PAGE_SHIFT)[0].to_int()
        Some(b0 | (b1 << 8))
      }
    }
  }
}

///|
pub fn GuestMem::write_u16(self : GuestMem, addr : Int32, v : Int32) -> Bool {
  if !self.in_bounds(addr, 2) {
    return false
  }
  match self.backend {
    Flat(buf) => @abi.write_u16_le(buf, addr, v)
    Paged(_) => {
      let off = addr & PAGE_MASK
      if off <= PAGE_SIZE - 2 {
        @abi.write_u16_le(self.page_for_write(addr >> PAGE_SHIFT), off, v)
      } else {
        self.page_for_write(addr >> PAGE_SHIFT)[off] = (v & 0xff).to_byte()
        self.page_for_write((addr + 1) >> PAGE_SHIFT)[0] = ((v >> 8) & 0xff).to_byte()
      }
    }
  }
  true
}

///|
pub fn GuestMem::read_u32(self : GuestMem, addr : Int32) -> Int32? {
  if !self.in_bounds(addr, 4) {
    return None
  }
  match self.backend {
    Flat(buf) => Some(@abi.read_u32_le(buf, addr))
    Paged(_) => {
      let off = addr & PAGE_MASK
      if off <= PAGE_SIZE - 4 {
        Some(@abi.read_u32_le(self.page_for_read(addr >> PAGE_SHIFT), off))
      } else {
        let mut v = 0
        for i = 0; i < 4; i = i + 1 {
          let a = addr + i
          let b = self.page_for_read(a >> PAGE_SHIFT)[a & PAGE_MASK].to_int()
          v = v | (b << (i * 8))
        }
        Some(v)
      }
    }
  }
}

///|
pub fn GuestMem::write_u32(self : GuestMem, addr : Int32, v : Int32) -> Bool {
  if !self.in_bounds(addr, 4) {
    return false
  }
  match self.backend {
    Flat(buf) => @abi.write_u32_le(buf, addr, v)
    Paged(_) => {
      let off = addr & PAGE_MASK
      if off <= PAGE_SIZE - 4 {
        @abi.write_u32_le(self.page_for_write(addr >> PAGE_SHIFT), off, v)
      } else {
        for i = 0; i < 4; i = i + 1 {
          let a = addr + i
          self.page_for_write(a >> PAGE_SHIFT)[a & PAGE_MASK] = ((v >> (i * 8)) &
          0xff).to_byte()
        }
      }
    }
  }
  true
}

///|
pub fn GuestMem::read_u64(self : GuestMem, addr : Int32) -> Int64? {
  if !self.in_bounds(addr, 8) {
    return None
  }
  match self.backend {
    Flat(buf) => Some(@abi.read_u64_le(buf, addr))
    Paged(_) => {
      let off = addr & PAGE_MASK
      if off <= PAGE_SIZE - 8 {
        Some(@abi.read_u64_le(self.page_for_read(addr >> PAGE_SHIFT), off))
      } else {
        let lo = self.read_u32(addr).unwrap().to_int64() & 0xffff_ffffL
        let hi = self.read_u32(addr + 4).unwrap().to_int64() & 0xffff_ffffL
        Some(lo | (hi << 32))
      }
    }
  }
}

///|
pub fn GuestMem::write_u64(self : GuestMem, addr : Int32, v : Int64) -> Bool {
  if !self.in_bounds(addr, 8) {
    return false
  }
  match self.backend {
    Flat(buf) => @abi.write_u64_le(buf, addr, v)
    Paged(_) => {
      let off = addr & PAGE_MASK
      if off <= PAGE_SIZE - 8 {
        @abi.write_u64_le(self.page_for_write(addr >> PAGE_SHIFT), off, v)
      } else {
        let _ = self.write_u32(addr, (v & 0xffff_ffffL).to_int())
        let _ = self.write_u32(addr + 4, ((v >> 32) & 0xffff_ffffL).to_int())
      }
    }
  }
  true
}

///|
/// Zero `[addr, addr + count)` in guest memory.
/// In `Sparse`/`CoW` mode, drops full aligned pages back to demand-zero state.
pub fn GuestMem::zero_range(
  self : GuestMem,
  addr : Int32,
  count : Int32,
) -> Bool {
  if !self.in_bounds(addr, count) {
    return false
  }
  if count == 0 {
    return true
  }
  match self.backend {
    Flat(buf) => {
      @abi.zero_bytes(buf, addr, count)
      true
    }
    Paged(pm) => {
      let mut cur = addr
      let mut rem = count
      while rem > 0 {
        let vpn = cur >> PAGE_SHIFT
        let off = cur & PAGE_MASK
        let space = PAGE_SIZE - off
        let chunk = if rem < space { rem } else { space }
        if off == 0 && chunk == PAGE_SIZE {
          match pm.pages.get(vpn) {
            Some(slot) => {
              pm.pages.remove(vpn)
              pm.committed_pages = pm.committed_pages - 1
              if slot.shared {
                pm.shared_pages = pm.shared_pages - 1
              } else {
                pm.private_pages = pm.private_pages - 1
                if pm.dirty_pages > 0 {
                  pm.dirty_pages = pm.dirty_pages - 1
                }
              }
              pm.tlb_gen = pm.tlb_gen + 1
            }
            None => ()
          }
        } else if pm.pages.contains(vpn) {
          let page = self.page_for_write(vpn)
          @abi.zero_bytes(page, off, chunk)
        }
        cur = cur + chunk
        rem = rem - chunk
      }
      true
    }
  }
}

///|
/// Discard pages in `[addr, addr + count)` back to demand-zero (e.g. on `munmap`).
pub fn GuestMem::discard_range(
  self : GuestMem,
  addr : Int32,
  count : Int32,
) -> Bool {
  self.zero_range(addr, count)
}

///|
/// Copy `count` bytes from `src_addr` to `dst_addr` within guest memory (overlap-safe).
pub fn GuestMem::copy_within(
  self : GuestMem,
  dst_addr : Int32,
  src_addr : Int32,
  count : Int32,
) -> Bool {
  if !self.in_bounds(dst_addr, count) || !self.in_bounds(src_addr, count) {
    return false
  }
  if count == 0 || dst_addr == src_addr {
    return true
  }
  match self.backend {
    Flat(buf) => {
      if dst_addr > src_addr && dst_addr < src_addr + count {
        for i = count - 1; i >= 0; i = i - 1 {
          buf[dst_addr + i] = buf[src_addr + i]
        }
      } else {
        @abi.blit_bytes(buf, dst_addr, buf, src_addr, count)
      }
      true
    }
    Paged(_) => {
      let tmp = FixedArray::make(count, b'\x00')
      let _ = self.read_into(src_addr, tmp, 0, count)
      self.write_from(dst_addr, tmp, 0, count)
    }
  }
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
  if count == 0 {
    return true
  }
  match self.backend {
    Flat(buf) => {
      @abi.blit_bytes(dst, dst_off, buf, addr, count)
      true
    }
    Paged(_) => {
      let mut cur = addr
      let mut out_off = dst_off
      let mut rem = count
      while rem > 0 {
        let off = cur & PAGE_MASK
        let space = PAGE_SIZE - off
        let chunk = if rem < space { rem } else { space }
        let page = self.page_for_read(cur >> PAGE_SHIFT)
        @abi.blit_bytes(dst, out_off, page, off, chunk)
        cur = cur + chunk
        out_off = out_off + chunk
        rem = rem - chunk
      }
      true
    }
  }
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
  if count == 0 {
    return true
  }
  match self.backend {
    Flat(buf) => {
      @abi.blit_bytes(buf, addr, src, src_off, count)
      true
    }
    Paged(_) => {
      let mut cur = addr
      let mut in_off = src_off
      let mut rem = count
      while rem > 0 {
        let off = cur & PAGE_MASK
        let space = PAGE_SIZE - off
        let chunk = if rem < space { rem } else { space }
        let page = self.page_for_write(cur >> PAGE_SHIFT)
        @abi.blit_bytes(page, off, src, in_off, chunk)
        cur = cur + chunk
        in_off = in_off + chunk
        rem = rem - chunk
      }
      true
    }
  }
}

///|
/// Copy `count` bytes from `Bytes` at `src_off` into guest memory at `addr`.
pub fn GuestMem::write_from_bytes(
  self : GuestMem,
  addr : Int32,
  src : Bytes,
  src_off : Int32,
  count : Int32,
) -> Bool {
  if !self.in_bounds(addr, count) ||
    src_off < 0 ||
    src_off > src.length() - count {
    return false
  }
  if count == 0 {
    return true
  }
  match self.backend {
    Flat(buf) => {
      @abi.blit_from_bytes(buf, addr, src, src_off, count)
      true
    }
    Paged(_) => {
      let mut cur = addr
      let mut in_off = src_off
      let mut rem = count
      while rem > 0 {
        let off = cur & PAGE_MASK
        let space = PAGE_SIZE - off
        let chunk = if rem < space { rem } else { space }
        let page = self.page_for_write(cur >> PAGE_SHIFT)
        @abi.blit_from_bytes(page, off, src, in_off, chunk)
        cur = cur + chunk
        in_off = in_off + chunk
        rem = rem - chunk
      }
      true
    }
  }
}

///|
/// Copy a `Bytes` slice into guest memory at `addr`.
pub fn GuestMem::write_bytes(
  self : GuestMem,
  addr : Int32,
  src : Bytes,
) -> Bool {
  self.write_from_bytes(addr, src, 0, src.length())
}

///|
/// Read a NUL-terminated UTF-8/ASCII path string from guest memory (max `max_len` bytes).
pub fn GuestMem::read_cstr(
  self : GuestMem,
  addr : Int32,
  max_len~ : Int32 = 4096,
) -> String? {
  if addr < 0 || addr >= self.len || max_len <= 0 {
    return None
  }
  let avail = self.len - addr
  let span = if max_len < avail { max_len } else { avail }
  let buf = StringBuilder()
  match self.backend {
    Flat(raw) => {
      for i = 0; i < span; i = i + 1 {
        let b = raw[addr + i].to_int()
        if b == 0 {
          return Some(buf.to_string())
        }
        buf.write_char(b.unsafe_to_char())
      }
      None
    }
    Paged(_) => {
      let mut cur = addr
      let mut rem = span
      while rem > 0 {
        let off = cur & PAGE_MASK
        let space = PAGE_SIZE - off
        let chunk = if rem < space { rem } else { space }
        let page = self.page_for_read(cur >> PAGE_SHIFT)
        for i = 0; i < chunk; i = i + 1 {
          let b = page[off + i].to_int()
          if b == 0 {
            return Some(buf.to_string())
          }
          buf.write_char(b.unsafe_to_char())
        }
        cur = cur + chunk
        rem = rem - chunk
      }
      None
    }
  }
}

///|
/// Write a NUL-terminated ASCII/UTF-8 string into guest memory.
pub fn GuestMem::write_cstr(self : GuestMem, addr : Int32, s : String) -> Bool {
  let n = s.length()
  if n < 0 || !self.in_bounds(addr, n + 1) {
    return false
  }
  match self.backend {
    Flat(raw) => {
      for i = 0; i < n; i = i + 1 {
        raw[addr + i] = (s[i].to_int() & 0xff).to_byte()
      }
      raw[addr + n] = b'\x00'
      true
    }
    Paged(_) => {
      for i = 0; i < n; i = i + 1 {
        let a = addr + i
        self.page_for_write(a >> PAGE_SHIFT)[a & PAGE_MASK] = (s[i].to_int() &
        0xff).to_byte()
      }
      let z = addr + n
      self.page_for_write(z >> PAGE_SHIFT)[z & PAGE_MASK] = b'\x00'
      true
    }
  }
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
    let _ = self.read_into(addr, out, 0, count)
  }
  Some(Bytes::from_array(out))
}
