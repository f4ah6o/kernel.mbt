///|
/// Sparse GuestMem, Copy-on-Write, Snapshot/Restore, and Flat-vs-Sparse
/// differential tests.

///|
test "sparse guest_mem: lazy zero pages and single-page commit" {
  let g = @mem.GuestMem::new_sparse(64 * 1024 * 1024)
  assert_true(g.is_sparse())
  assert_false(g.is_flat())
  let st0 = g.stats()
  assert_eq(st0.committed_pages, 0)
  assert_eq(st0.private_pages, 0)
  assert_eq(st0.shared_pages, 0)
  // Reading from uncommitted pages returns 0 without allocating.
  assert_eq(g.read_u8(0), Some(0))
  assert_eq(g.read_u32(0x10000), Some(0))
  assert_eq(g.read_u64(0x3eff00), Some(0L))
  assert_eq(g.stats().committed_pages, 0)
  // Writing 1 byte commits exactly 1 private page.
  assert_true(g.write_u8(0x12345, 0xab))
  assert_eq(g.read_u8(0x12345), Some(0xab))
  let st1 = g.stats()
  assert_eq(st1.committed_pages, 1)
  assert_eq(st1.private_pages, 1)
  assert_eq(st1.shared_pages, 0)
  // Zeroing the whole page releases it back to the implicit zero page.
  assert_true(g.zero_range(0x12000, 4096))
  assert_eq(g.read_u8(0x12345), Some(0))
  assert_eq(g.stats().committed_pages, 0)
}

///|
test "sparse guest_mem: cross-page unaligned reads, writes, copy_within, cstr" {
  let g = @mem.GuestMem::new_sparse(1024 * 1024)
  // Cross-page u16 at 0xfff
  assert_true(g.write_u16(0xfff, 0xbeef))
  assert_eq(g.read_u16(0xfff), Some(0xbeef))
  // Cross-page u32 at 0xffe
  assert_true(g.write_u32(0xffe, 0x12345678))
  assert_eq(g.read_u32(0xffe), Some(0x12345678))
  // Cross-page u64 at 0x1ffd
  assert_true(g.write_u64(0x1ffd, 0x0102030405060708L))
  assert_eq(g.read_u64(0x1ffd), Some(0x0102030405060708L))
  // Cross-page C-string
  assert_true(g.write_cstr(0x2ffa, "hello-across-page"))
  assert_eq(g.read_cstr(0x2ffa, max_len=64), Some("hello-across-page"))
  // Overlapping copy_within across page boundary
  assert_true(g.copy_within(0x2ffd, 0x2ffa, 18))
  assert_eq(g.read_cstr(0x2ffd, max_len=64), Some("hello-across-page"))
}

///|
test "cow fork: isolation, multi-gen chains, parent mutation, snapshot restore" {
  let tpl = @mem.GuestMem::new_sparse(4 * 1024 * 1024)
  assert_true(tpl.write_u32(0x1000, 0x11111111))
  assert_true(tpl.write_u32(0x2000, 0x22222222))
  assert_true(tpl.write_u32(0x3000, 0x33333333))
  assert_eq(tpl.stats().committed_pages, 3)

  // Fork two children A and B from template
  let child_a = tpl.fork_cow()
  let child_b = tpl.fork_cow()
  assert_eq(child_a.stats().shared_pages, 3)
  assert_eq(child_a.stats().private_pages, 0)
  assert_eq(child_b.stats().shared_pages, 3)
  assert_eq(child_b.stats().private_pages, 0)
  assert_eq(tpl.stats().shared_pages, 3)

  // Write to page 0x2000 in child_a triggers CoW only on that page
  assert_true(child_a.write_u32(0x2000, 0xaaaaaaaa))
  assert_eq(child_a.stats().cow_faults, 1L)
  assert_eq(child_a.stats().private_pages, 1)
  assert_eq(child_a.stats().shared_pages, 2)
  assert_eq(child_a.read_u32(0x2000), Some(0xaaaaaaaa))
  // Template and sibling B are unaffected
  assert_eq(tpl.read_u32(0x2000), Some(0x22222222))
  assert_eq(child_b.read_u32(0x2000), Some(0x22222222))

  // Multi-generation fork: T -> A -> C
  let child_c = child_a.fork_cow()
  assert_eq(child_c.read_u32(0x2000), Some(0xaaaaaaaa))
  assert_eq(child_c.stats().shared_pages, 3)
  assert_eq(child_c.stats().private_pages, 0)
  // Mutating A after forking C must not corrupt C
  assert_true(child_a.write_u32(0x2000, 0xbbbbbbbb))
  assert_eq(child_a.read_u32(0x2000), Some(0xbbbbbbbb))
  assert_eq(child_c.read_u32(0x2000), Some(0xaaaaaaaa))
  // Mutating template after forks must not corrupt B or C
  assert_true(tpl.write_u32(0x1000, 0xdeadbeef))
  assert_eq(child_b.read_u32(0x1000), Some(0x11111111))
  assert_eq(child_c.read_u32(0x1000), Some(0x11111111))

  // Partial zero_range on a shared page triggers CoW without zeroing siblings
  assert_true(child_b.zero_range(0x3000, 2))
  assert_eq(child_b.read_u32(0x3000), Some(0x33330000))
  assert_eq(child_c.read_u32(0x3000), Some(0x33333333))

  // Snapshot and restore
  let snap = child_c.snapshot()
  assert_true(child_c.write_u32(0x1000, 0x99999999))
  assert_true(child_c.write_u32(0x5000, 0x77777777))
  assert_eq(child_c.read_u32(0x1000), Some(0x99999999))
  assert_eq(child_c.read_u32(0x5000), Some(0x77777777))
  child_c.restore(snap)
  assert_eq(child_c.read_u32(0x1000), Some(0x11111111))
  assert_eq(child_c.read_u32(0x2000), Some(0xaaaaaaaa))
  assert_eq(child_c.read_u32(0x5000), Some(0))
  // Re-mutating after restore does not corrupt snapshot
  assert_true(child_c.write_u32(0x1000, 0x12340000))
  let restored2 = @mem.GuestMem::from_snapshot(snap)
  assert_eq(restored2.read_u32(0x1000), Some(0x11111111))
}

///|
test "differential: flat vs sparse guest_mem produce identical bytes" {
  let flat = @mem.GuestMem::new(65536, max_size=65536)
  let sparse = @mem.GuestMem::new_sparse(65536, max_size=65536)
  let payload = Bytes::from_array([
    b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H', b'I', b'J',
  ])
  for g in [flat, sparse] {
    assert_true(g.write_u8(0x0fff, 0x5a))
    assert_true(g.write_u16(0x1fff, 0xcafe))
    assert_true(g.write_u32(0x2ffe, 0x89abcdef))
    assert_true(g.write_u64(0x3ffc, 0x1122334455667788L))
    assert_true(g.write_from_bytes(0x4ff8, payload, 0, payload.length()))
    assert_true(g.copy_within(0x5ff6, 0x4ff8, payload.length()))
    assert_true(g.write_cstr(0x6ffe, "moonbit-cow"))
    assert_true(g.zero_range(0x2fff, 2))
  }
  let fb = flat.read_bytes(0, 0x8000).unwrap()
  let sb = sparse.read_bytes(0, 0x8000).unwrap()
  assert_eq(fb, sb)
}
