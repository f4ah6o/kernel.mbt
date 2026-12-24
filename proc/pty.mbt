///|
/// Pseudo-terminal (PTY) with zero-shift `RingPipe` channels, lossless pending
/// flush queues, backpressure, `VEOF` (Ctrl-D) semantics, and Linux line
/// discipline (`ICANON`, `ECHO`, `ONLCR`, `ICRNL`, `ISIG` Ctrl-C `SIGINT`).

///|
pub(all) struct Pty {
  id : Int32
  m2s : RingPipe
  s2m : RingPipe
  canon_buf : Array[Byte]
  pending_m2s : Array[Byte]
  mut pending_m2s_off : Int32
  pending_s2m : Array[Byte]
  mut pending_s2m_off : Int32
  mut pending_eof : Bool
  mut iflag : Int32
  mut oflag : Int32
  mut cflag : Int32
  mut lflag : Int32
  cc : FixedArray[Byte]
  mut rows : Int32
  mut cols : Int32
  mut pgid : Int32
  mut locked : Bool
  mut master_refs : Int32
  mut slave_refs : Int32
}

///|
pub fn Pty::new(id : Int32, rows~ : Int32 = 24, cols~ : Int32 = 80) -> Pty {
  let cc = FixedArray::make(@abi.NCCS, b'\x00')
  cc[@abi.VINTR] = b'\x03' // Ctrl-C
  cc[@abi.VERASE] = b'\x7f' // DEL / Backspace
  cc[@abi.VEOF] = b'\x04' // Ctrl-D
  cc[@abi.VMIN] = b'\x01'
  {
    id,
    m2s: RingPipe::new(),
    s2m: RingPipe::new(),
    canon_buf: [],
    pending_m2s: [],
    pending_m2s_off: 0,
    pending_s2m: [],
    pending_s2m_off: 0,
    pending_eof: false,
    iflag: @abi.ICRNL,
    oflag: @abi.OPOST | @abi.ONLCR,
    cflag: 0o000277,
    lflag: @abi.ISIG | @abi.ICANON | @abi.ECHO | @abi.ECHOE | @abi.ECHOK,
    cc,
    rows,
    cols,
    pgid: 1,
    locked: false,
    master_refs: 1,
    slave_refs: 0,
  } // CS8 | CREAD | B38400
}

///|
pub fn Pty::is_closed(self : Pty) -> Bool {
  self.master_refs <= 0 && self.slave_refs <= 0
}

///|
pub fn Pty::pending_m2s_bytes(self : Pty) -> Int32 {
  self.pending_m2s.length() - self.pending_m2s_off
}

///|
pub fn Pty::pending_s2m_bytes(self : Pty) -> Int32 {
  self.pending_s2m.length() - self.pending_s2m_off
}

///|
fn Pty::enqueue_m2s(self : Pty, b : Byte) -> Unit {
  self.pending_m2s.push(b)
  self.flush_pending_m2s()
}

///|
fn Pty::enqueue_s2m(self : Pty, b : Byte) -> Unit {
  self.pending_s2m.push(b)
  self.flush_pending_s2m()
}

///|
fn Pty::flush_pending_m2s(self : Pty) -> Unit {
  let avail = self.pending_m2s.length() - self.pending_m2s_off
  if avail <= 0 {
    return
  }
  let space = self.m2s.writable_bytes()
  if space <= 0 {
    return
  }
  let n = if avail < space { avail } else { space }
  let tmp = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    tmp[i] = self.pending_m2s[self.pending_m2s_off + i]
  }
  match self.m2s.write_from(tmp, 0, n) {
    Ok(w) => {
      self.pending_m2s_off = self.pending_m2s_off + w
      if self.pending_m2s_off >= self.pending_m2s.length() {
        self.pending_m2s.clear()
        self.pending_m2s_off = 0
      }
    }
    Err(_) => ()
  }
}

///|
fn Pty::flush_pending_s2m(self : Pty) -> Unit {
  let avail = self.pending_s2m.length() - self.pending_s2m_off
  if avail <= 0 {
    return
  }
  let space = self.s2m.writable_bytes()
  if space <= 0 {
    return
  }
  let n = if avail < space { avail } else { space }
  let tmp = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    tmp[i] = self.pending_s2m[self.pending_s2m_off + i]
  }
  match self.s2m.write_from(tmp, 0, n) {
    Ok(w) => {
      self.pending_s2m_off = self.pending_s2m_off + w
      if self.pending_s2m_off >= self.pending_s2m.length() {
        self.pending_s2m.clear()
        self.pending_s2m_off = 0
      }
    }
    Err(_) => ()
  }
}

///|
fn Pty::flush_canon_buf(self : Pty) -> Unit {
  for j = 0; j < self.canon_buf.length(); j = j + 1 {
    self.pending_m2s.push(self.canon_buf[j])
  }
  self.canon_buf.clear()
  self.flush_pending_m2s()
}

///|
/// Push a single byte directly into `s2m` (via lossless pending queue), applying `ONLCR` if enabled.
fn Pty::emit_output_byte(self : Pty, b : Byte) -> Unit {
  if b == b'\n' &&
    (self.oflag & @abi.OPOST) != 0 &&
    (self.oflag & @abi.ONLCR) != 0 {
    self.pending_s2m.push(b'\r')
    self.pending_s2m.push(b'\n')
    self.flush_pending_s2m()
  } else {
    self.enqueue_s2m(b)
  }
}

///|
/// Write bytes from master (terminal emulator) into the PTY line discipline.
/// Returns `(bytes_consumed, signal_to_send)` where `signal_to_send` is `SIGINT` if Ctrl-C was pressed under `ISIG`, else `0`.
pub fn Pty::master_write(
  self : Pty,
  src : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> (Int32, Int32) {
  let mut sig : Int32 = 0
  let icrnl = (self.iflag & @abi.ICRNL) != 0
  let icanon = (self.lflag & @abi.ICANON) != 0
  let echo = (self.lflag & @abi.ECHO) != 0
  let isig = (self.lflag & @abi.ISIG) != 0
  let vintr = self.cc[@abi.VINTR]
  let verase = self.cc[@abi.VERASE]
  let veof = self.cc[@abi.VEOF]
  for i = 0; i < count; i = i + 1 {
    let mut b = src[off + i]
    if icrnl && b == b'\r' {
      b = b'\n'
    }
    if isig && vintr != b'\x00' && b == vintr {
      self.canon_buf.clear()
      self.pending_eof = false
      if echo {
        self.pending_s2m.push(b'^')
        self.pending_s2m.push(b'C')
        self.emit_output_byte(b'\n')
      }
      sig = @abi.SIGINT
      continue
    }
    if !icanon {
      self.enqueue_m2s(b)
      if echo {
        self.emit_output_byte(b)
      }
      continue
    }
    // Canonical mode
    if b == verase || b == b'\x08' {
      if self.canon_buf.length() > 0 {
        let _ = self.canon_buf.pop()
        if echo {
          self.pending_s2m.push(b'\x08')
          self.pending_s2m.push(b' ')
          self.pending_s2m.push(b'\x08')
          self.flush_pending_s2m()
        }
      }
    } else if veof != b'\x00' && b == veof {
      if self.canon_buf.length() > 0 {
        // Mid-line VEOF: flush accumulated bytes without newline or EOF
        self.flush_canon_buf()
      } else {
        // Empty-line VEOF: signal EOF to next slave_read
        self.pending_eof = true
      }
    } else {
      self.canon_buf.push(b)
      if echo {
        self.emit_output_byte(b)
      }
      if b == b'\n' {
        self.flush_canon_buf()
      }
    }
  }
  (count, sig)
}

///|
/// Write bytes from slave (guest process stdout/stderr) to master (`s2m`), applying `OPOST | ONLCR`.
pub fn Pty::slave_write(
  self : Pty,
  src : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  if self.master_refs <= 0 {
    return Err(@abi.EIO)
  }
  self.flush_pending_s2m()
  if self.pending_s2m_bytes() > 0 {
    return Err(@abi.EAGAIN)
  }
  if (self.oflag & @abi.OPOST) == 0 || (self.oflag & @abi.ONLCR) == 0 {
    return self.s2m.write_from(src, off, count)
  }
  let mut written = 0
  for i = 0; i < count; i = i + 1 {
    let b = src[off + i]
    if b == b'\n' {
      if self.s2m.writable_bytes() < 2 {
        return if written > 0 { Ok(written) } else { Err(@abi.EAGAIN) }
      }
      let crlf : FixedArray[Byte] = [b'\r', b'\n']
      let _ = self.s2m.write_from(crlf, 0, 2)
    } else {
      if self.s2m.writable_bytes() < 1 {
        return if written > 0 { Ok(written) } else { Err(@abi.EAGAIN) }
      }
      let one : FixedArray[Byte] = [b]
      let _ = self.s2m.write_from(one, 0, 1)
    }
    written = written + 1
  }
  Ok(written)
}

///|
/// Read available bytes from slave (`m2s`), draining pending canonical lines
/// and honoring `VEOF` (empty-line Ctrl-D returns `Ok(0)`).
pub fn Pty::slave_read(
  self : Pty,
  dst : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  self.flush_pending_m2s()
  if self.m2s.readable_bytes() == 0 {
    if self.pending_eof {
      self.pending_eof = false
      return Ok(0)
    }
    if self.master_refs <= 0 {
      return Ok(0)
    }
  }
  let res = self.m2s.read_into(dst, off, count)
  self.flush_pending_m2s()
  res
}

///|
/// Read available bytes from master (`s2m`). Returns `Err(EIO)` when no slave
/// references remain and all buffered output has been drained (Linux semantics).
pub fn Pty::master_read(
  self : Pty,
  dst : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  self.flush_pending_s2m()
  if self.s2m.readable_bytes() == 0 && self.slave_refs <= 0 {
    return Err(@abi.EIO)
  }
  let res = self.s2m.read_into(dst, off, count)
  self.flush_pending_s2m()
  res
}
