///|
/// Unified executable binary format detector and loader (ELF32 & WebAssembly).

///|
#derive(Debug, Eq)
pub(all) enum BinaryFormat {
  Elf32(LoadedElf)
  Wasm(LoadedWasm)
}

///|
/// Detect format by magic bytes and load into `guest` (mapping PT_LOAD + stack for ELF32,
/// or growing linear memory pages + validating sections for Wasm).
pub fn load_image(
  img : Bytes,
  guest : @mem.GuestMem,
  argv : Array[String],
  envp : Array[String],
  stack_top~ : Int32 = 0x3f0000,
) -> Result[BinaryFormat, Int32] {
  if is_elf(img) {
    match load_elf32(img, guest, argv, envp, stack_top~) {
      Ok(elf) => Ok(Elf32(elf))
      Err(e) => Err(e)
    }
  } else if is_wasm(img) {
    match load_wasm(img) {
      Ok(wasm) => {
        if wasm.initial_mem_pages > 0 {
          let bytes_needed = wasm.initial_mem_pages * 65536
          if bytes_needed > 0 && !guest.grow_to(bytes_needed) {
            return Err(@abi.ENOMEM)
          }
        }
        Ok(Wasm(wasm))
      }
      Err(e) => Err(e)
    }
  } else {
    Err(@abi.ENOEXEC)
  }
}
