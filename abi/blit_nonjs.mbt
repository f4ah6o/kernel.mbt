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
