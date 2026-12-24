///|
/// Pseudo-terminal (PTY) with zero-shift `RingPipe` channels and Linux line discipline
/// (`ICANON`, `ECHO`, `ONLCR`, `ICRNL`, `ISIG` Ctrl-C `SIGINT`).

///|
pub(all) struct Pty {
  id : Int32
  m2s : RingPipe
  s2m : RingPipe
  canon_buf : Array[Byte]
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
/// Push a single byte directly into `s2m` (slave -> master output ring), applying `ONLCR` if enabled.
fn Pty::emit_output_byte(self : Pty, b : Byte) -> Unit {
  if b == b'\n' &&
    (self.oflag & @abi.OPOST) != 0 &&
    (self.oflag & @abi.ONLCR) != 0 {
    let crlf : FixedArray[Byte] = [b'\r', b'\n']
    let _ = self.s2m.write_from(crlf, 0, 2)
  } else {
    let one : FixedArray[Byte] = [b]
    let _ = self.s2m.write_from(one, 0, 1)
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
      if echo {
        let caret : FixedArray[Byte] = [b'^', b'C']
        let _ = self.s2m.write_from(caret, 0, 2)
        self.emit_output_byte(b'\n')
      }
      sig = @abi.SIGINT
      continue
    }
    if !icanon {
      let one : FixedArray[Byte] = [b]
      let _ = self.m2s.write_from(one, 0, 1)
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
          let bs : FixedArray[Byte] = [b'\x08', b' ', b'\x08']
          let _ = self.s2m.write_from(bs, 0, 3)
        }
      }
    } else if veof != b'\x00' && b == veof {
      if self.canon_buf.length() > 0 {
        let flush = FixedArray::make(self.canon_buf.length(), b'\x00')
        for j = 0; j < self.canon_buf.length(); j = j + 1 {
          flush[j] = self.canon_buf[j]
        }
        let _ = self.m2s.write_from(flush, 0, flush.length())
        self.canon_buf.clear()
      }
    } else {
      self.canon_buf.push(b)
      if echo {
        self.emit_output_byte(b)
      }
      if b == b'\n' {
        let flush = FixedArray::make(self.canon_buf.length(), b'\x00')
        for j = 0; j < self.canon_buf.length(); j = j + 1 {
          flush[j] = self.canon_buf[j]
        }
        let _ = self.m2s.write_from(flush, 0, flush.length())
        self.canon_buf.clear()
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
/// Read available bytes from slave (`m2s`).
pub fn Pty::slave_read(
  self : Pty,
  dst : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  if self.m2s.readable_bytes() == 0 && self.master_refs <= 0 {
    return Ok(0)
  }
  self.m2s.read_into(dst, off, count)
}

///|
/// Read available bytes from master (`s2m`).
pub fn Pty::master_read(
  self : Pty,
  dst : FixedArray[Byte],
  off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  if self.s2m.readable_bytes() == 0 && self.slave_refs <= 0 {
    return Ok(0)
  }
  self.s2m.read_into(dst, off, count)
}
