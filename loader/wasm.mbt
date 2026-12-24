///|
/// Pure MoonBit WebAssembly binary (`.wasm`) validator and metadata loader.
/// Parses section headers, memory limits, start function, exports, and data/code stats.

///|
#derive(Debug, Eq)
pub(all) struct WasmExport {
  name : String
  kind : Int32
  index : Int32
}

///|
#derive(Debug, Eq)
pub(all) struct LoadedWasm {
  version : Int32
  initial_mem_pages : Int32
  max_mem_pages : Int32?
  start_fn : Int32?
  exports : Array[WasmExport]
  data_segment_count : Int32
  code_bytes : Int32
}

///|
/// Check whether `img` begins with the 4-byte Wasm magic `\x00asm`.
pub fn is_wasm(img : Bytes) -> Bool {
  img.length() >= 8 &&
  img[0] == b'\x00' &&
  img[1] == b'a' &&
  img[2] == b's' &&
  img[3] == b'm'
}

///|
fn decode_u32_leb128(
  img : Bytes,
  pos : Int32,
  limit : Int32,
) -> (Int32, Int32)? {
  let mut result = 0
  let mut shift = 0
  let mut cur = pos
  while cur < limit && shift < 35 {
    let b = img[cur].to_int()
    cur = cur + 1
    result = result | ((b & 0x7f) << shift)
    if (b & 0x80) == 0 {
      return Some((result, cur))
    }
    shift = shift + 7
  }
  None
}

///|
fn read_wasm_name(img : Bytes, pos : Int32, limit : Int32) -> (String, Int32)? {
  let (len, next) = match decode_u32_leb128(img, pos, limit) {
    Some(v) => v
    None => return None
  }
  if len < 0 || next + len > limit {
    return None
  }
  let buf = StringBuilder()
  for i = 0; i < len; i = i + 1 {
    buf.write_char(img[next + i].to_int().unsafe_to_char())
  }
  Some((buf.to_string(), next + len))
}

///|
/// Parse and validate a WebAssembly binary module, returning metadata for kernel exec.
pub fn load_wasm(img : Bytes) -> Result[LoadedWasm, Int32] {
  if !is_wasm(img) {
    return Err(@abi.ENOEXEC)
  }
  let version = img[4].to_int() |
    (img[5].to_int() << 8) |
    (img[6].to_int() << 16) |
    (img[7].to_int() << 24)
  if version != 1 {
    return Err(@abi.ENOEXEC)
  }
  let total = img.length()
  let mut pos = 8
  let mut initial_mem_pages = 0
  let mut max_mem_pages : Int32? = None
  let mut start_fn : Int32? = None
  let exports : Array[WasmExport] = []
  let mut data_segment_count = 0
  let mut code_bytes = 0

  while pos < total {
    let sec_id = img[pos].to_int()
    pos = pos + 1
    let (sec_len, sec_start) = match decode_u32_leb128(img, pos, total) {
      Some(v) => v
      None => return Err(@abi.ENOEXEC)
    }
    let sec_end = sec_start + sec_len
    if sec_len < 0 || sec_end < sec_start || sec_end > total {
      return Err(@abi.ENOEXEC)
    }
    match sec_id {
      // Section 5: Memory
      5 => {
        let (count, p0) = match decode_u32_leb128(img, sec_start, sec_end) {
          Some(v) => v
          None => return Err(@abi.ENOEXEC)
        }
        let mut p = p0
        if count > 0 && p < sec_end {
          let flags = img[p].to_int()
          p = p + 1
          let (init_pages, p2) = match decode_u32_leb128(img, p, sec_end) {
            Some(v) => v
            None => return Err(@abi.ENOEXEC)
          }
          initial_mem_pages = init_pages
          p = p2
          if (flags & 1) != 0 {
            let (max_p, _) = match decode_u32_leb128(img, p, sec_end) {
              Some(v) => v
              None => return Err(@abi.ENOEXEC)
            }
            max_mem_pages = Some(max_p)
          }
        }
      }
      // Section 7: Export
      7 => {
        let (count, p0) = match decode_u32_leb128(img, sec_start, sec_end) {
          Some(v) => v
          None => return Err(@abi.ENOEXEC)
        }
        let mut p = p0
        for _i = 0; _i < count; _i = _i + 1 {
          let (name, p1) = match read_wasm_name(img, p, sec_end) {
            Some(v) => v
            None => return Err(@abi.ENOEXEC)
          }
          if p1 >= sec_end {
            return Err(@abi.ENOEXEC)
          }
          let kind = img[p1].to_int()
          let (idx, p2) = match decode_u32_leb128(img, p1 + 1, sec_end) {
            Some(v) => v
            None => return Err(@abi.ENOEXEC)
          }
          exports.push({ name, kind, index: idx, })
          p = p2
        }
      }
      // Section 8: Start
      8 => {
        let (fn_idx, _) = match decode_u32_leb128(img, sec_start, sec_end) {
          Some(v) => v
          None => return Err(@abi.ENOEXEC)
        }
        start_fn = Some(fn_idx)
      }
      // Section 10: Code
      10 => code_bytes = sec_len
      // Section 11: Data
      11 => {
        let (count, _) = match decode_u32_leb128(img, sec_start, sec_end) {
          Some(v) => v
          None => return Err(@abi.ENOEXEC)
        }
        data_segment_count = count
      }
      _ => ()
    }
    pos = sec_end
  }

  Ok({
    version,
    initial_mem_pages,
    max_mem_pages,
    start_fn,
    exports,
    data_segment_count,
    code_bytes,
  })
}
