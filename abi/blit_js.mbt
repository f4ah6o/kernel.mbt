///|
extern "js" fn js_blit_bytes(
  dst : FixedArray[Byte],
  dst_off : Int32,
  src : FixedArray[Byte],
  src_off : Int32,
  len : Int32,
) -> Unit =
  #| (dst, dst_off, src, src_off, len) => {
  #|   if (len > 0) dst.set(src.subarray(src_off, src_off + len), dst_off);
  #| }

///|
extern "js" fn js_blit_from_bytes(
  dst : FixedArray[Byte],
  dst_off : Int32,
  src : Bytes,
  src_off : Int32,
  len : Int32,
) -> Unit =
  #| (dst, dst_off, src, src_off, len) => {
  #|   if (len > 0) dst.set(src.subarray(src_off, src_off + len), dst_off);
  #| }

///|
extern "js" fn js_zero_bytes(
  dst : FixedArray[Byte],
  dst_off : Int32,
  len : Int32,
) -> Unit =
  #| (dst, dst_off, len) => {
  #|   if (len > 0) dst.fill(0, dst_off, dst_off + len);
  #| }

///|
/// High-throughput byte block copy using `Uint8Array.prototype.set` on JS.
pub fn blit_bytes(
  dst : FixedArray[Byte],
  dst_off : Int32,
  src : FixedArray[Byte],
  src_off : Int32,
  len : Int32,
) -> Unit {
  if len > 0 {
    js_blit_bytes(dst, dst_off, src, src_off, len)
  }
}

///|
/// High-throughput copy from immutable `Bytes` into `FixedArray[Byte]` on JS.
pub fn blit_from_bytes(
  dst : FixedArray[Byte],
  dst_off : Int32,
  src : Bytes,
  src_off : Int32,
  len : Int32,
) -> Unit {
  if len > 0 {
    js_blit_from_bytes(dst, dst_off, src, src_off, len)
  }
}

///|
/// High-throughput zero-fill using `Uint8Array.prototype.fill` on JS.
pub fn zero_bytes(dst : FixedArray[Byte], dst_off : Int32, len : Int32) -> Unit {
  if len > 0 {
    js_zero_bytes(dst, dst_off, len)
  }
}
