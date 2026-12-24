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
