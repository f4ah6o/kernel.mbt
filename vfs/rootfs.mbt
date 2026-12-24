///|
/// Shared immutable base root filesystem (`ImmutableRootFs`) that can be
/// mounted read-only underneath arbitrarily many per-machine `MemFs` overlays
/// with zero byte copying of binaries (e.g. `/bin/msh`) and zero per-machine
/// inode allocation while the overlay remains clean.

///|
pub(all) struct RootFsNode {
  ino : Int32
  kind : NodeKind
  mode : Int32
  nlink : Int32
  bytes : Bytes
  entries : Array[DirEntry]
  parent_ino : Int32
  mtime_sec : Int64
}

///|
pub struct ImmutableRootFs {
  nodes : Array[RootFsNode]
  path_index : Map[String, Int32]
}

///|
pub fn ImmutableRootFs::node_count(self : ImmutableRootFs) -> Int32 {
  self.nodes.length()
}

///|
pub fn ImmutableRootFs::resolve(
  self : ImmutableRootFs,
  abs_path : String,
) -> Result[Int32, Int32] {
  let norm = normalize_path("/", abs_path)
  match self.path_index.get(norm) {
    Some(ino) => Ok(ino)
    None => Err(@abi.ENOENT)
  }
}

///|
pub fn ImmutableRootFs::resolve_from_ino(
  self : ImmutableRootFs,
  base_ino : Int32,
  path : String,
) -> Result[Int32, Int32] {
  if path.length() == 0 {
    return Err(@abi.ENOENT)
  }
  if path[0] == '/' {
    return self.resolve(path)
  }
  if base_ino < 0 || base_ino >= self.nodes.length() {
    return Err(@abi.EBADF)
  }
  let mut cur = base_ino
  let mut i = 0
  let n = path.length()
  while i < n {
    while i < n && path[i] == '/' {
      i = i + 1
    }
    if i >= n {
      break
    }
    let start = i
    while i < n && path[i] != '/' {
      i = i + 1
    }
    let seg = path[start:i].to_owned()
    if seg == "." {
      continue
    }
    let node = self.nodes[cur]
    if node.kind != Dir {
      return Err(@abi.ENOTDIR)
    }
    if seg == ".." {
      cur = node.parent_ino
      continue
    }
    let mut found : Int32 = -1
    for e in node.entries {
      if e.name == seg {
        found = e.ino
        break
      }
    }
    if found < 0 {
      return Err(@abi.ENOENT)
    }
    cur = found
  }
  Ok(cur)
}

///|
pub fn ImmutableRootFs::path_for_ino(
  self : ImmutableRootFs,
  ino : Int32,
) -> Result[String, Int32] {
  if ino < 0 || ino >= self.nodes.length() {
    return Err(@abi.ENOENT)
  }
  if ino == ROOT_INO {
    return Ok("/")
  }
  let parts : Array[String] = []
  let mut cur = ino
  let mut guard_steps = 0
  while cur != ROOT_INO && guard_steps < 256 {
    let parent_ino = self.nodes[cur].parent_ino
    let parent = self.nodes[parent_ino]
    let mut name : String? = None
    for e in parent.entries {
      if e.ino == cur {
        name = Some(e.name)
        break
      }
    }
    match name {
      Some(s) => parts.push(s)
      None => return Err(@abi.ENOENT)
    }
    cur = parent_ino
    guard_steps = guard_steps + 1
  }
  let buf = StringBuilder()
  for i = parts.length() - 1; i >= 0; i = i - 1 {
    buf.write_char('/')
    buf.write_string(parts[i])
  }
  Ok(buf.to_string())
}

///|
pub fn ImmutableRootFs::read_at(
  self : ImmutableRootFs,
  ino : Int32,
  offset : Int32,
  dst : FixedArray[Byte],
  dst_off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  if ino < 0 || ino >= self.nodes.length() {
    return Err(@abi.EBADF)
  }
  let node = self.nodes[ino]
  if node.kind == Dir {
    return Err(@abi.EISDIR)
  }
  if offset < 0 || count < 0 {
    return Err(@abi.EINVAL)
  }
  let sz = node.bytes.length()
  if offset >= sz || count == 0 {
    return Ok(0)
  }
  let avail = sz - offset
  let n = if count < avail { count } else { avail }
  @abi.blit_from_bytes(dst, dst_off, node.bytes, offset, n)
  Ok(n)
}

///|
pub fn ImmutableRootFs::read_bytes_ref(
  self : ImmutableRootFs,
  ino : Int32,
) -> Result[Bytes, Int32] {
  if ino < 0 || ino >= self.nodes.length() {
    return Err(@abi.EBADF)
  }
  let node = self.nodes[ino]
  if node.kind == Dir {
    return Err(@abi.EISDIR)
  }
  Ok(node.bytes)
}

///|
pub fn ImmutableRootFs::stat_inode(
  self : ImmutableRootFs,
  ino : Int32,
) -> Result[@abi.FileStat, Int32] {
  if ino < 0 || ino >= self.nodes.length() {
    return Err(@abi.ENOENT)
  }
  let node = self.nodes[ino]
  let sz = node.bytes.length()
  let blocks = (sz + 511) / 512
  Ok({
    ino: node.ino + 1,
    mode: node.mode,
    nlink: node.nlink,
    size: sz,
    blksize: @abi.PAGE_SIZE,
    blocks,
    atime_sec: node.mtime_sec,
    mtime_sec: node.mtime_sec,
    ctime_sec: node.mtime_sec,
  })
}

///|
pub fn ImmutableRootFs::readdir(
  self : ImmutableRootFs,
  ino : Int32,
) -> Result[Array[(Int32, Byte, String)], Int32] {
  if ino < 0 || ino >= self.nodes.length() {
    return Err(@abi.EBADF)
  }
  let node = self.nodes[ino]
  if node.kind != Dir {
    return Err(@abi.ENOTDIR)
  }
  let out : Array[(Int32, Byte, String)] = [
    (node.ino + 1, @abi.DT_DIR, "."),
    (node.parent_ino + 1, @abi.DT_DIR, ".."),
  ]
  for entry in node.entries {
    let child = self.nodes[entry.ino]
    let dt = match child.kind {
      Dir => @abi.DT_DIR
      File => @abi.DT_REG
    }
    out.push((child.ino + 1, dt, entry.name))
  }
  Ok(out)
}

///|
/// Builder for constructing an `ImmutableRootFs` once at startup or template freeze.
pub struct RootFsBuilder {
  fs : MemFs
  ro_files : Map[Int32, Bytes]
}

///|
pub fn RootFsBuilder::new() -> RootFsBuilder {
  { fs: MemFs::new(), ro_files: Map([]), }
}

///|
pub fn RootFsBuilder::mkdir_p(
  self : RootFsBuilder,
  abs_path : String,
  mode~ : Int32 = 0o755,
) -> Unit {
  let norm = normalize_path("/", abs_path)
  if norm == "/" {
    return
  }
  let mut i = 1
  let n = norm.length()
  while i <= n {
    if i == n || norm[i] == '/' {
      let prefix = norm[0:i].to_owned()
      let _ = self.fs.mkdir(prefix, mode)
    }
    i = i + 1
  }
}

///|
/// Add a file backed directly by immutable `Bytes` (zero-copy).
pub fn RootFsBuilder::add_file(
  self : RootFsBuilder,
  abs_path : String,
  content : Bytes,
  mode~ : Int32 = 0o644,
) -> Result[Int32, Int32] {
  let norm = normalize_path("/", abs_path)
  match split_parent(norm) {
    Some((parent, _)) => self.mkdir_p(parent)
    None => ()
  }
  match self.fs.open(norm, @abi.O_WRONLY | @abi.O_CREAT | @abi.O_TRUNC, mode) {
    Ok((ino, _)) => {
      self.ro_files[ino] = content
      Ok(ino)
    }
    Err(e) => Err(e)
  }
}

///|
/// Freeze the builder into an `ImmutableRootFs` that can be shared across machines.
pub fn RootFsBuilder::build(self : RootFsBuilder) -> ImmutableRootFs {
  self.fs.freeze_with_overrides(self.ro_files)
}
