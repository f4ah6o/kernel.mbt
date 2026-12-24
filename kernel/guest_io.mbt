///|
/// Page-aware guest memory I/O helpers so syscalls work seamlessly on both
/// flat (`Flat`) and sparse Copy-on-Write (`Paged`) `GuestMem` without
/// breaking the zero-copy fast path for flat or single-page buffers.

///|
fn guest_write_struct(
  guest : @mem.GuestMem,
  addr : Int32,
  size : Int32,
  encode : (FixedArray[Byte], Int32) -> Unit,
) -> Unit {
  match guest.try_write_slice(addr, size) {
    Some((buf, off)) => encode(buf, off)
    None => {
      let tmp = FixedArray::make(size, b'\x00')
      encode(tmp, 0)
      let _ = guest.write_from(addr, tmp, 0, size)
    }
  }
}

///|
fn[T] guest_read_struct(
  guest : @mem.GuestMem,
  addr : Int32,
  size : Int32,
  decode : (FixedArray[Byte], Int32) -> T,
) -> T {
  match guest.try_read_slice(addr, size) {
    Some((buf, off)) => decode(buf, off)
    None => {
      let tmp = FixedArray::make(size, b'\x00')
      let _ = guest.read_into(addr, tmp, 0, size)
      decode(tmp, 0)
    }
  }
}

///|
fn guest_stream_read(
  guest : @mem.GuestMem,
  buf_addr : Int32,
  count : Int32,
  read_fn : (FixedArray[Byte], Int32, Int32) -> Result[Int32, Int32],
) -> Result[Int32, Int32] {
  guest.with_write_page_slices(buf_addr, count, read_fn)
}

///|
fn guest_stream_write(
  guest : @mem.GuestMem,
  buf_addr : Int32,
  count : Int32,
  write_fn : (FixedArray[Byte], Int32, Int32) -> Result[Int32, Int32],
) -> Result[Int32, Int32] {
  guest.with_read_page_slices(buf_addr, count, write_fn)
}
