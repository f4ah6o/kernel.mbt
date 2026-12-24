///|
/// JavaScript target SharedArrayBuffer & `Atomics.notify` host bridge helpers.

///|
extern "js" fn js_sab_available() -> Bool =
  #| () => typeof SharedArrayBuffer !== "undefined" && typeof Atomics !== "undefined"

///|
extern "js" fn js_atomics_notify(
  buf : FixedArray[Byte],
  byte_offset : Int32,
  count : Int32,
) -> Int32 =
  #| (buf, byte_offset, count) => {
  #|   if (
  #|     typeof SharedArrayBuffer !== "undefined" &&
  #|     typeof Atomics !== "undefined" &&
  #|     buf &&
  #|     buf.buffer instanceof SharedArrayBuffer &&
  #|     (byte_offset & 3) === 0
  #|   ) {
  #|     return Atomics.notify(new Int32Array(buf.buffer, byte_offset, 1), 0, count);
  #|   }
  #|   return 0;
  #| }

///|
pub fn sab_is_supported() -> Bool {
  js_sab_available()
}

///|
pub fn sab_notify_slot(
  guest : @mem.GuestMem,
  slot_addr : Int32,
  count : Int32,
) -> Int32 {
  if !guest.is_flat() || !guest.in_bounds(slot_addr, @abi.BRIDGE_SLOT_SIZE) {
    return 0
  }
  js_atomics_notify(guest.raw(), slot_addr, count)
}
