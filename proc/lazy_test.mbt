///|
/// Tests for lazy RingPipe growth/wrap-around and lazy SignalState allocation.

///|
test "lazy ring_pipe: 0B initially, grows on demand, preserves wrap-around & backpressure" {
  let p = @proc.RingPipe::new(capacity=1024)
  assert_eq(p.allocated_bytes(), 0)
  assert_eq(p.readable_bytes(), 0)
  assert_eq(p.writable_bytes(), 1024)
  // Write 10 bytes -> allocates 256 bytes, not 1024
  let src = FixedArray::make(600, b'A')
  for i = 0; i < 600; i = i + 1 {
    src[i] = (i & 0xff).to_byte()
  }
  assert_eq(p.write_from(src, 0, 10), Ok(10))
  assert_eq(p.allocated_bytes(), 256)
  assert_eq(p.readable_bytes(), 10)
  assert_eq(p.writable_bytes(), 1014)
  // Read 6 bytes, then write 300 bytes (forces growth across wrap-around!)
  let dst = FixedArray::make(600, b'\x00')
  assert_eq(p.read_into(dst, 0, 6), Ok(6))
  for i = 0; i < 6; i = i + 1 {
    assert_eq(dst[i], (i & 0xff).to_byte())
  }
  assert_eq(p.write_from(src, 10, 300), Ok(300))
  assert_eq(p.allocated_bytes(), 512)
  assert_eq(p.readable_bytes(), 304)
  assert_eq(p.read_into(dst, 6, 304), Ok(304))
  for i = 0; i < 310; i = i + 1 {
    assert_eq(dst[i], (i & 0xff).to_byte())
  }
  // Fill to full capacity (1024) and verify EAGAIN
  assert_eq(p.write_from(src, 0, 600), Ok(600))
  assert_eq(p.write_from(src, 0, 600), Ok(424))
  assert_eq(p.allocated_bytes(), 1024)
  assert_eq(p.write_from(src, 0, 1), Err(@abi.EAGAIN))
}

///|
test "lazy signal_state: defers SigAction array until first set_action" {
  let s = @proc.SignalState::new()
  assert_true(s.actions is None)
  assert_eq(s.get_action(@abi.SIGINT), @proc.SigAction::default())
  assert_true(s.actions is None)
  let c = s.clone()
  assert_true(c.actions is None)
  assert_true(
    s.set_action(@abi.SIGINT, {
      handler: 0x1000,
      flags: 0,
      restorer: 0,
      mask: 0L,
    })
    is Ok(_),
  )
  assert_true(s.actions is Some(_))
  assert_eq(s.get_action(@abi.SIGINT).handler, 0x1000)
  // Clone after mutation copies handler without sharing array
  let c2 = s.clone()
  assert_eq(c2.get_action(@abi.SIGINT).handler, 0x1000)
  s.reset_for_exec()
  assert_eq(s.get_action(@abi.SIGINT).handler, @abi.SIG_DFL)
  assert_eq(c2.get_action(@abi.SIGINT).handler, 0x1000)
}
