///|
/// M6.4 Regression tests: PTY lossless canonical flush/backpressure (P1-6),
/// `master_read` returning `EIO` after slave close, and `VEOF` (Ctrl-D) semantics (P2-1).

///|
test "m6.4: P2-1 VEOF on empty line returns EOF, mid-line flushes without newline" {
  let k = @kernel.Kernel::new()
  let pid = k.spawn()
  let mem = @mem.GuestMem::new(65536)
  let pty_id = k.create_pty()
  match k.attach_pty_stdio(pid, pty_id) {
    Ok(_) => ()
    Err(_) => fail("attach_pty_stdio failed")
  }
  // Empty-line Ctrl-D -> slave_read returns 0 (EOF)
  assert_eq(k.pty_master_input(pty_id, b"\x04"), 1)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_READ, 0, 0x200, 16, 0, 0, 0), Done(0))
  // Mid-line Ctrl-D -> flushes "abc" without trailing newline and without EOF
  assert_eq(k.pty_master_input(pty_id, b"abc\x04"), 4)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_READ, 0, 0x200, 16, 0, 0, 0), Done(3))
  assert_eq(mem.read_bytes(0x200, 3), Some(b"abc"))
  // Subsequent input continues to work normally
  assert_eq(k.pty_master_input(pty_id, b"hi\n"), 3)
  assert_eq(k.dispatch(pid, mem, @abi.SYS_READ, 0, 0x210, 16, 0, 0, 0), Done(3))
  assert_eq(mem.read_bytes(0x210, 3), Some(b"hi\n"))
}

///|
test "m6.4: P1-6 lossless PTY backpressure beyond 64 KiB and EIO after slave close" {
  let pty = @proc.Pty::new(0)
  // Fill beyond DEFAULT_PIPE_CAP (65536) without losing a single byte
  let chunk_len : Int32 = 10000
  let src = FixedArray::make(chunk_len, b'A')
  for i = 0; i < 6; i = i + 1 {
    let _ = pty.master_write(src, 0, chunk_len)
  }
  let nl : FixedArray[Byte] = [b'B', b'C', b'\n']
  // Total 60,003 bytes into canon_buf; flush another 10,000 bytes (total 70,003 > 65,536!)
  let extra = FixedArray::make(10000, b'D')
  let _ = pty.master_write(extra, 0, 10000)
  let _ = pty.master_write(nl, 0, 3)
  // Drain all bytes from slave_read and count them
  let dst = FixedArray::make(8192, b'\x00')
  let mut total = 0
  while true {
    match pty.slave_read(dst, 0, 8192) {
      Ok(n) => {
        if n == 0 {
          break
        }
        total = total + n
      }
      Err(_) => break
    }
  }
  assert_eq(total, 70003)
  // Closing slave_refs makes master_read return Err(EIO) once s2m is drained
  let s2m_dst = FixedArray::make(65536, b'\x00')
  while true {
    match pty.master_read(s2m_dst, 0, 65536) {
      Ok(n) => if n == 0 { break }
      Err(_) => break
    }
  }
  pty.slave_refs = 0
  assert_eq(pty.master_read(s2m_dst, 0, 16), Err(@abi.EIO))
}
