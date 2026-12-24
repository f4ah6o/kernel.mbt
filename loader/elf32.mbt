///|
/// Pure MoonBit ELF32 (little-endian) loader and Linux ABI initial stack builder.

///|
pub const ELF_CLASS32 : Int32 = 1

///|
pub const ELF_DATA2LSB : Int32 = 1

///|
pub const ET_EXEC : Int32 = 2

///|
pub const ET_DYN : Int32 = 3

///|
pub const EM_386 : Int32 = 3

///|
pub const EM_ARM : Int32 = 40

///|
pub const EM_RISCV : Int32 = 243

///|
pub const PT_LOAD : Int32 = 1

///|
#derive(Debug, Eq)
pub(all) struct LoadedElf {
  entry : Int32
  brk_base : Int32
  phdr_vaddr : Int32
  phent : Int32
  phnum : Int32
  stack_sp : Int32
  machine : Int32
}

///|
fn read_u16_bytes(img : Bytes, off : Int32) -> Int32 {
  img[off].to_int() | (img[off + 1].to_int() << 8)
}

///|
fn read_u32_bytes(img : Bytes, off : Int32) -> Int32 {
  img[off].to_int() |
  (img[off + 1].to_int() << 8) |
  (img[off + 2].to_int() << 16) |
  (img[off + 3].to_int() << 24)
}

///|
/// Check whether `img` starts with the 4-byte ELF magic `\x7fELF`.
pub fn is_elf(img : Bytes) -> Bool {
  img.length() >= 4 &&
  img[0] == b'\x7f' &&
  img[1] == b'E' &&
  img[2] == b'L' &&
  img[3] == b'F'
}

///|
/// Build a Linux 32-bit initial user stack (`argc`, `argv[]`, `envp[]`, `auxv[]`)
/// growing downward from `stack_top` (16-byte aligned).
pub fn setup_initial_stack(
  guest : @mem.GuestMem,
  stack_top : Int32,
  argv : Array[String],
  envp : Array[String],
  entry : Int32,
  phdr_vaddr : Int32,
  phent : Int32,
  phnum : Int32,
  random_lo~ : Int64 = 0x1122_3344_5566_7788L,
  random_hi~ : Int64 = 0x99aa_bbcc_ddee_ff00L,
) -> Result[Int32, Int32] {
  if stack_top <= 0 || !guest.grow_to(stack_top) {
    return Err(@abi.ENOMEM)
  }
  let mut sp = stack_top & -16
  // 1. Place 16 random bytes for AT_RANDOM.
  sp = sp - 16
  let random_addr = sp
  if !guest.in_bounds(random_addr, 16) {
    return Err(@abi.ENOMEM)
  }
  let _ = guest.write_u64(random_addr, random_lo)
  let _ = guest.write_u64(random_addr + 8, random_hi)

  // 2. Push envp strings and record their guest addresses.
  let env_ptrs : Array[Int32] = []
  for i = envp.length() - 1; i >= 0; i = i - 1 {
    let s = envp[i]
    let n = s.length() + 1
    sp = sp - n
    if sp < 0 || !guest.write_cstr(sp, s) {
      return Err(@abi.ENOMEM)
    }
    env_ptrs.push(sp)
  }
  let env_ordered : Array[Int32] = []
  for i = env_ptrs.length() - 1; i >= 0; i = i - 1 {
    env_ordered.push(env_ptrs[i])
  }

  // 3. Push argv strings and record their guest addresses.
  let arg_ptrs : Array[Int32] = []
  for i = argv.length() - 1; i >= 0; i = i - 1 {
    let s = argv[i]
    let n = s.length() + 1
    sp = sp - n
    if sp < 0 || !guest.write_cstr(sp, s) {
      return Err(@abi.ENOMEM)
    }
    arg_ptrs.push(sp)
  }
  let arg_ordered : Array[Int32] = []
  for i = arg_ptrs.length() - 1; i >= 0; i = i - 1 {
    arg_ordered.push(arg_ptrs[i])
  }

  // 4. Build auxiliary vector pairs (key, val).
  let auxv : Array[(Int32, Int32)] = [
    (@abi.AT_PAGESZ, @abi.PAGE_SIZE),
    (@abi.AT_PHDR, phdr_vaddr),
    (@abi.AT_PHENT, phent),
    (@abi.AT_PHNUM, phnum),
    (@abi.AT_ENTRY, entry),
    (@abi.AT_RANDOM, random_addr),
    (@abi.AT_NULL, 0),
  ]

  // 5. Compute total pointer-table words and align final SP to 16 bytes.
  let total_words = 1 +
    arg_ordered.length() +
    1 +
    env_ordered.length() +
    1 +
    auxv.length() * 2
  let table_bytes = total_words * 4
  sp = (sp - table_bytes) & -16
  if sp < 0 || !guest.in_bounds(sp, table_bytes) {
    return Err(@abi.ENOMEM)
  }
  let mut cur = sp
  let _ = guest.write_u32(cur, arg_ordered.length())
  cur = cur + 4
  for p in arg_ordered {
    let _ = guest.write_u32(cur, p)
    cur = cur + 4
  }
  let _ = guest.write_u32(cur, 0)
  cur = cur + 4
  for p in env_ordered {
    let _ = guest.write_u32(cur, p)
    cur = cur + 4
  }
  let _ = guest.write_u32(cur, 0)
  cur = cur + 4
  for pair in auxv {
    let (k, v) = pair
    let _ = guest.write_u32(cur, k)
    let _ = guest.write_u32(cur + 4, v)
    cur = cur + 8
  }
  Ok(sp)
}

///|
/// Parse an ELF32 little-endian executable, map all `PT_LOAD` segments into `guest`,
/// zero-fill `.bss`, and construct the initial Linux user stack.
pub fn load_elf32(
  img : Bytes,
  guest : @mem.GuestMem,
  argv : Array[String],
  envp : Array[String],
  stack_top~ : Int32 = 0x3f0000,
  pie_base~ : Int32 = 0x10000,
) -> Result[LoadedElf, Int32] {
  if img.length() < 52 || !is_elf(img) {
    return Err(@abi.ENOEXEC)
  }
  let ei_class = img[4].to_int()
  let ei_data = img[5].to_int()
  let ei_version = img[6].to_int()
  if ei_class != ELF_CLASS32 || ei_data != ELF_DATA2LSB || ei_version != 1 {
    return Err(@abi.ENOEXEC)
  }
  let e_type = read_u16_bytes(img, 16)
  if e_type != ET_EXEC && e_type != ET_DYN {
    return Err(@abi.ENOEXEC)
  }
  let e_machine = read_u16_bytes(img, 18)
  let raw_entry = read_u32_bytes(img, 24)
  let e_phoff = read_u32_bytes(img, 28)
  let e_phentsize = read_u16_bytes(img, 42)
  let e_phnum = read_u16_bytes(img, 44)
  if e_phoff < 0 || e_phentsize < 32 || e_phnum <= 0 {
    return Err(@abi.ENOEXEC)
  }
  let ph_end = e_phoff + e_phentsize * e_phnum
  if ph_end < e_phoff || ph_end > img.length() {
    return Err(@abi.ENOEXEC)
  }

  let load_bias = if e_type == ET_DYN {
    @mem.align_up_page(pie_base)
  } else {
    0
  }
  let mut max_end = @abi.PAGE_SIZE
  let mut phdr_vaddr = 0
  let mut loaded_segments = 0

  for i = 0; i < e_phnum; i = i + 1 {
    let off = e_phoff + i * e_phentsize
    let p_type = read_u32_bytes(img, off)
    if p_type != PT_LOAD {
      continue
    }
    let p_offset = read_u32_bytes(img, off + 4)
    let p_vaddr = read_u32_bytes(img, off + 8) + load_bias
    let p_filesz = read_u32_bytes(img, off + 16)
    let p_memsz = read_u32_bytes(img, off + 20)
    if p_offset < 0 ||
      p_filesz < 0 ||
      p_memsz < p_filesz ||
      p_vaddr < 0 ||
      p_offset + p_filesz > img.length() {
      return Err(@abi.ENOEXEC)
    }
    let seg_end = p_vaddr + p_memsz
    if seg_end < p_vaddr || !guest.grow_to(seg_end) {
      return Err(@abi.ENOMEM)
    }
    let raw = guest.raw()
    @abi.blit_from_bytes(raw, p_vaddr, img, p_offset, p_filesz)
    if p_memsz > p_filesz {
      @abi.zero_bytes(raw, p_vaddr + p_filesz, p_memsz - p_filesz)
    }
    if p_offset <= e_phoff && e_phoff < p_offset + p_filesz {
      phdr_vaddr = p_vaddr + (e_phoff - p_offset)
    }
    if seg_end > max_end {
      max_end = seg_end
    }
    loaded_segments = loaded_segments + 1
  }

  if loaded_segments == 0 {
    return Err(@abi.ENOEXEC)
  }

  let entry = raw_entry + load_bias
  let brk_base = @mem.align_up_page(max_end)
  let effective_stack_top = if stack_top > brk_base + @abi.PAGE_SIZE * 4 {
    stack_top
  } else {
    brk_base + @abi.PAGE_SIZE * 16
  }
  let stack_sp = match
    setup_initial_stack(
      guest, effective_stack_top, argv, envp, entry, phdr_vaddr, e_phentsize, e_phnum,
    ) {
    Ok(sp) => sp
    Err(e) => return Err(e)
  }
  Ok({
    entry,
    brk_base,
    phdr_vaddr,
    phent: e_phentsize,
    phnum: e_phnum,
    stack_sp,
    machine: e_machine,
  })
}
