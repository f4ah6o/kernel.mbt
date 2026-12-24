///|
/// Non-JS target fallback for SharedArrayBuffer bridge helpers.

///|
pub fn sab_is_supported() -> Bool {
  false
}

///|
pub fn sab_notify_slot(
  _guest : @mem.GuestMem,
  _slot_addr : Int32,
  _count : Int32,
) -> Int32 {
  0
}
