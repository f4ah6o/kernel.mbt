///|
/// Little-endian binary encoding helpers for Linux ABI structures.

///|
pub const STATX_SIZE : Int32 = 256

///|
pub const STAT64_SIZE : Int32 = 128

///|
pub const TIMESPEC64_SIZE : Int32 = 16

///|
pub const UTSNAME_SIZE : Int32 = 390

///|
pub const WINSIZE_SIZE : Int32 = 8

///|
pub const VDSO_PAGE_SIZE : Int32 = 64

///|
/// File metadata used to serialize `struct statx` and `struct stat64`.
#derive(Debug, Eq)
pub(all) struct FileStat {
  ino : Int32
  mode : Int32
  nlink : Int32
  size : Int32
  blksize : Int32
  blocks : Int32
  atime_sec : Int64
  mtime_sec : Int64
  ctime_sec : Int64
}

///|
pub fn write_u16_le(buf : FixedArray[Byte], off : Int32, v : Int32) -> Unit {
  buf[off] = (v & 0xff).to_byte()
  buf[off + 1] = ((v >> 8) & 0xff).to_byte()
}

///|
pub fn write_u32_le(buf : FixedArray[Byte], off : Int32, v : Int32) -> Unit {
  buf[off] = (v & 0xff).to_byte()
  buf[off + 1] = ((v >> 8) & 0xff).to_byte()
  buf[off + 2] = ((v >> 16) & 0xff).to_byte()
  buf[off + 3] = ((v >> 24) & 0xff).to_byte()
}

///|
pub fn write_u64_le(buf : FixedArray[Byte], off : Int32, v : Int64) -> Unit {
  let lo = v.to_int()
  let hi = (v >> 32).to_int()
  write_u32_le(buf, off, lo)
  write_u32_le(buf, off + 4, hi)
}

///|
pub fn read_u16_le(buf : FixedArray[Byte], off : Int32) -> Int32 {
  buf[off].to_int() | (buf[off + 1].to_int() << 8)
}

///|
pub fn read_u32_le(buf : FixedArray[Byte], off : Int32) -> Int32 {
  buf[off].to_int() |
  (buf[off + 1].to_int() << 8) |
  (buf[off + 2].to_int() << 16) |
  (buf[off + 3].to_int() << 24)
}

///|
pub fn read_u64_le(buf : FixedArray[Byte], off : Int32) -> Int64 {
  let lo = read_u32_le(buf, off).to_int64() & 0xffff_ffffL
  let hi = read_u32_le(buf, off + 4).to_int64()
  lo | (hi << 32)
}

///|
/// Encode Linux `struct statx` (256 bytes) into `buf` at `off`.
pub fn encode_statx(buf : FixedArray[Byte], off : Int32, st : FileStat) -> Unit {
  for i = 0; i < STATX_SIZE; i = i + 1 {
    buf[off + i] = b'\x00'
  }
  // stx_mask (0), stx_blksize (4)
  write_u32_le(buf, off + 0, STATX_BASIC_STATS)
  write_u32_le(buf, off + 4, st.blksize)
  // stx_nlink (16), stx_uid (20), stx_gid (24), stx_mode (28)
  write_u32_le(buf, off + 16, st.nlink)
  write_u16_le(buf, off + 28, st.mode)
  // stx_ino (32), stx_size (40), stx_blocks (48)
  write_u64_le(buf, off + 32, st.ino.to_int64())
  write_u64_le(buf, off + 40, st.size.to_int64())
  write_u64_le(buf, off + 48, st.blocks.to_int64())
  // stx_atime (64), stx_btime (80), stx_ctime (96), stx_mtime (112)
  write_u64_le(buf, off + 64, st.atime_sec)
  write_u64_le(buf, off + 80, st.ctime_sec)
  write_u64_le(buf, off + 96, st.ctime_sec)
  write_u64_le(buf, off + 112, st.mtime_sec)
}

///|
/// Encode Linux asm-generic `struct stat` (128 bytes) into `buf` at `off`.
pub fn encode_stat64(
  buf : FixedArray[Byte],
  off : Int32,
  st : FileStat,
) -> Unit {
  for i = 0; i < STAT64_SIZE; i = i + 1 {
    buf[off + i] = b'\x00'
  }
  // st_dev (0), st_ino (8), st_mode (16), st_nlink (20), st_uid (24), st_gid (28)
  write_u64_le(buf, off + 8, st.ino.to_int64())
  write_u32_le(buf, off + 16, st.mode)
  write_u32_le(buf, off + 20, st.nlink)
  // st_size (48), st_blksize (56), st_blocks (64)
  write_u64_le(buf, off + 48, st.size.to_int64())
  write_u32_le(buf, off + 56, st.blksize)
  write_u64_le(buf, off + 64, st.blocks.to_int64())
  // st_atime (72), st_mtime (88), st_ctime (104)
  write_u64_le(buf, off + 72, st.atime_sec)
  write_u64_le(buf, off + 88, st.mtime_sec)
  write_u64_le(buf, off + 104, st.ctime_sec)
}

///|
/// Encode Linux `struct __kernel_timespec` (16 bytes: sec i64 + nsec i64).
pub fn encode_timespec64(
  buf : FixedArray[Byte],
  off : Int32,
  ns : Int64,
) -> Unit {
  let sec = ns / 1_000_000_000L
  let nsec = ns % 1_000_000_000L
  write_u64_le(buf, off, sec)
  write_u64_le(buf, off + 8, nsec)
}

///|
/// Encode a single `struct linux_dirent64` entry, returning total padded record length.
/// Returns 0 if `max_len` is insufficient.
pub fn encode_dirent64(
  buf : FixedArray[Byte],
  off : Int32,
  max_len : Int32,
  ino : Int32,
  d_off : Int32,
  d_type : Byte,
  name : Bytes,
) -> Int32 {
  let name_len = name.length()
  let raw_len = 19 + name_len + 1
  let rec_len = (raw_len + 7) & -8
  if rec_len > max_len {
    return 0
  }
  write_u64_le(buf, off, ino.to_int64())
  write_u64_le(buf, off + 8, d_off.to_int64())
  write_u16_le(buf, off + 16, rec_len)
  buf[off + 18] = d_type
  for i = 0; i < name_len; i = i + 1 {
    buf[off + 19 + i] = name[i]
  }
  for i = 19 + name_len; i < rec_len; i = i + 1 {
    buf[off + i] = b'\x00'
  }
  rec_len
}

///|
/// Encode `struct new_utsname` (6 fields x 65 bytes = 390 bytes).
pub fn encode_utsname(buf : FixedArray[Byte], off : Int32) -> Unit {
  for i = 0; i < UTSNAME_SIZE; i = i + 1 {
    buf[off + i] = b'\x00'
  }
  let write_field = fn(slot : Int32, s : Bytes) {
    let base = off + slot * 65
    let n = if s.length() < 64 { s.length() } else { 64 }
    for i = 0; i < n; i = i + 1 {
      buf[base + i] = s[i]
    }
  }
  write_field(0, b"Linux")
  write_field(1, b"kernel-mbt")
  write_field(2, b"6.12.0-kernel.mbt")
  write_field(3, b"#1 Pure MoonBit Microkernel")
  write_field(4, b"riscv32")
  write_field(5, b"(none)")
}

///|
/// Encode `struct winsize` (8 bytes: ws_row, ws_col, ws_xpixel, ws_ypixel).
pub fn encode_winsize(
  buf : FixedArray[Byte],
  off : Int32,
  rows : Int32,
  cols : Int32,
) -> Unit {
  write_u16_le(buf, off, rows)
  write_u16_le(buf, off + 2, cols)
  write_u16_le(buf, off + 4, 0)
  write_u16_le(buf, off + 6, 0)
}

///|
/// Size of Linux asm-generic / riscv32 `struct epoll_event` (4B events + 4B pad + 8B data).
pub const EPOLL_EVENT_SIZE : Int32 = 16

///|
/// Encode Linux asm-generic `struct epoll_event` (16 bytes) at `off`.
pub fn encode_epoll_event(
  buf : FixedArray[Byte],
  off : Int32,
  events : Int32,
  data : Int64,
) -> Unit {
  write_u32_le(buf, off, events)
  write_u32_le(buf, off + 4, 0)
  write_u64_le(buf, off + 8, data)
}

///|
/// Decode Linux asm-generic `struct epoll_event` (16 bytes) at `off` into `(events, data)`.
pub fn decode_epoll_event(
  buf : FixedArray[Byte],
  off : Int32,
) -> (Int32, Int64) {
  let events = read_u32_le(buf, off)
  let data = read_u64_le(buf, off + 8)
  (events, data)
}

///|
/// Decode `struct winsize` (8 bytes) into `(rows, cols)`.
pub fn decode_winsize(buf : FixedArray[Byte], off : Int32) -> (Int32, Int32) {
  let rows = read_u16_le(buf, off)
  let cols = read_u16_le(buf, off + 2)
  (rows, cols)
}

///|
/// Encode Linux asm-generic `struct termios` (36 bytes) at `off`.
pub fn encode_termios(
  buf : FixedArray[Byte],
  off : Int32,
  iflag : Int32,
  oflag : Int32,
  cflag : Int32,
  lflag : Int32,
  cc : FixedArray[Byte],
) -> Unit {
  write_u32_le(buf, off + 0, iflag)
  write_u32_le(buf, off + 4, oflag)
  write_u32_le(buf, off + 8, cflag)
  write_u32_le(buf, off + 12, lflag)
  buf[off + 16] = b'\x00' // c_line
  for i = 0; i < NCCS; i = i + 1 {
    buf[off + 17 + i] = if i < cc.length() { cc[i] } else { b'\x00' }
  }
}

///|
/// Decode Linux asm-generic `struct termios` (36 bytes) at `off` into `(iflag, oflag, cflag, lflag)` and copies `c_cc`.
pub fn decode_termios(
  buf : FixedArray[Byte],
  off : Int32,
  cc_out : FixedArray[Byte],
) -> (Int32, Int32, Int32, Int32) {
  let iflag = read_u32_le(buf, off + 0)
  let oflag = read_u32_le(buf, off + 4)
  let cflag = read_u32_le(buf, off + 8)
  let lflag = read_u32_le(buf, off + 12)
  for i = 0; i < NCCS && i < cc_out.length(); i = i + 1 {
    cc_out[i] = buf[off + 17 + i]
  }
  (iflag, oflag, cflag, lflag)
}
