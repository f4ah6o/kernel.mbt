///|
let zero_page : FixedArray[Byte] = FixedArray::make(4096, b'\x00')

///|
/// High-throughput byte block copy using `FixedArray::unsafe_blit` on native/wasm targets.
pub fn blit_bytes(
  dst : FixedArray[Byte],
  dst_off : Int32,
  src : FixedArray[Byte],
  src_off : Int32,
  len : Int32,
) -> Unit {
  if len > 0 {
    FixedArray::unsafe_blit(dst, dst_off, src, src_off, len)
  }
}

///|
/// High-throughput copy from immutable `Bytes` into `FixedArray[Byte]` on native/wasm targets.
pub fn blit_from_bytes(
  dst : FixedArray[Byte],
  dst_off : Int32,
  src : Bytes,
  src_off : Int32,
  len : Int32,
) -> Unit {
  if len > 0 {
    dst.blit_from_bytes(dst_off, src, src_off, len)
  }
}

///|
/// High-throughput zero-fill using 4 KiB `unsafe_blit` chunks on native/wasm targets.
pub fn zero_bytes(dst : FixedArray[Byte], dst_off : Int32, len : Int32) -> Unit {
  let mut rem = len
  let mut off = dst_off
  while rem > 0 {
    let chunk = if rem < 4096 { rem } else { 4096 }
    FixedArray::unsafe_blit(dst, off, zero_page, 0, chunk)
    off = off + chunk
    rem = rem - chunk
  }
}
