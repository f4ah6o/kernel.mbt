///|
/// Generational Arena-based In-Memory Filesystem (MemFS).
/// Optimized for low allocation overhead, O(1) inode indexing, and fast dentry lookups.

///|
#derive(Debug, Eq)
pub(all) enum NodeKind {
  File
  Dir
}

///|
#derive(Debug, Eq)
pub(all) struct DirEntry {
  name : String
  ino : Int32
}

///|
let empty_inode_buf : FixedArray[Byte] = FixedArray::make(0, b'\x00')

///|
struct Inode {
  ino : Int32
  kind : NodeKind
  mode : Int32
  mut nlink : Int32
  mut ro_data : Bytes?
  mut data : FixedArray[Byte]
  mut size : Int32
  entries : Array[DirEntry]
  mut parent_ino : Int32
  mut mtime_sec : Int64
  mut alive : Bool
  mut open_refs : Int32
}

///|
pub struct MemFs {
  priv mut base : ImmutableRootFs?
  priv mut materialized : Bool
  inodes : Array[Inode]
  free_slots : Array[Int32]
  /// Fast path cache mapping canonical absolute path -> inode index.
  dentry_cache : Map[String, Int32]
  mut clock_sec : Int64
}

///|
pub const ROOT_INO : Int32 = 0

///|
pub fn MemFs::new() -> MemFs {
  let root : Inode = {
    ino: ROOT_INO,
    kind: Dir,
    mode: @abi.S_IFDIR | 0o755,
    nlink: 2,
    ro_data: None,
    data: empty_inode_buf,
    size: 0,
    entries: [],
    parent_ino: ROOT_INO,
    mtime_sec: 0L,
    alive: true,
    open_refs: 0,
  }
  let cache : Map[String, Int32] = Map([])
  cache["/"] = ROOT_INO
  {
    base: None,
    materialized: true,
    inodes: [root],
    free_slots: [],
    dentry_cache: cache,
    clock_sec: 1700000000L,
  }
}

///|
/// Create a lightweight CoW overlay `MemFs` backed by a shared `ImmutableRootFs`.
/// Allocates zero inodes and copies zero file bytes until the first mutation.
pub fn MemFs::from_rootfs(rootfs : ImmutableRootFs) -> MemFs {
  {
    base: Some(rootfs),
    materialized: false,
    inodes: [],
    free_slots: [],
    dentry_cache: Map([]),
    clock_sec: 1700000000L,
  }
}

///|
/// Whether this `MemFs` is still a clean unmutated overlay over its `ImmutableRootFs`.
pub fn MemFs::is_overlay_clean(self : MemFs) -> Bool {
  !self.materialized && self.base is Some(_)
}

///|
fn MemFs::ensure_materialized(self : MemFs) -> Unit {
  if self.materialized {
    return
  }
  match self.base {
    None => self.materialized = true
    Some(rootfs) => {
      for rnode in rootfs.nodes {
        let entries_copy : Array[DirEntry] = Array(
          capacity=rnode.entries.length(),
        )
        for e in rnode.entries {
          entries_copy.push({ name: e.name, ino: e.ino, })
        }
        self.inodes.push({
          ino: rnode.ino,
          kind: rnode.kind,
          mode: rnode.mode,
          nlink: rnode.nlink,
          ro_data: if rnode.kind == File {
            Some(rnode.bytes)
          } else {
            None
          },
          data: empty_inode_buf,
          size: rnode.bytes.length(),
          entries: entries_copy,
          parent_ino: rnode.parent_ino,
          mtime_sec: rnode.mtime_sec,
          alive: true,
          open_refs: 0,
        })
      }
      self.dentry_cache["/"] = ROOT_INO
      self.materialized = true
    }
  }
}

///|
fn Inode::ensure_writable_data(self : Inode) -> Unit {
  match self.ro_data {
    None => ()
    Some(bytes) => {
      let n = self.size
      if n > 0 {
        let copy = FixedArray::make(n, b'\x00')
        @abi.blit_from_bytes(copy, 0, bytes, 0, n)
        self.data = copy
      } else {
        self.data = empty_inode_buf
      }
      self.ro_data = None
    }
  }
}

///|
fn MemFs::freeze_with_overrides(
  self : MemFs,
  ro_overrides : Map[Int32, Bytes],
) -> ImmutableRootFs {
  if !self.materialized {
    match self.base {
      Some(b) => return b
      None => ()
    }
  }
  let nodes : Array[RootFsNode] = Array(capacity=self.inodes.length())
  for node in self.inodes {
    let entries_copy : Array[DirEntry] = Array(capacity=node.entries.length())
    if node.alive {
      for e in node.entries {
        entries_copy.push({ name: e.name, ino: e.ino, })
      }
    }
    let bytes = if !node.alive || node.kind == Dir {
      b""
    } else {
      match ro_overrides.get(node.ino) {
        Some(ov) => ov
        None =>
          match node.ro_data {
            Some(b) => b
            None =>
              if node.size == 0 {
                b""
              } else {
                let copy = FixedArray::make(node.size, b'\x00')
                @abi.blit_bytes(copy, 0, node.data, 0, node.size)
                Bytes::from_array(copy)
              }
          }
      }
    }
    nodes.push({
      ino: node.ino,
      kind: node.kind,
      mode: node.mode,
      nlink: node.nlink,
      bytes,
      entries: entries_copy,
      parent_ino: node.parent_ino,
      mtime_sec: node.mtime_sec,
    })
  }
  let path_index : Map[String, Int32] = Map([])
  fn index_dir(ino : Int32, prefix : String) -> Unit {
    path_index[prefix] = ino
    for e in nodes[ino].entries {
      let child_path = if prefix == "/" {
        "/" + e.name
      } else {
        prefix + "/" + e.name
      }
      if nodes[e.ino].kind == Dir {
        index_dir(e.ino, child_path)
      } else {
        path_index[child_path] = e.ino
      }
    }
  }
  if nodes.length() > 0 {
    index_dir(ROOT_INO, "/")
  }
  { nodes, path_index, }
}

///|
/// Freeze this `MemFs` into an `ImmutableRootFs` for sharing across forked machines.
pub fn MemFs::freeze_to_rootfs(self : MemFs) -> ImmutableRootFs {
  self.freeze_with_overrides(Map([]))
}

///|
/// Create a Copy-on-Write fork of this `MemFs`.
/// Clean overlays fork in O(1) (~64 B); mutated filesystems freeze into a shared base.
pub fn MemFs::fork_cow(self : MemFs) -> MemFs {
  if !self.materialized {
    match self.base {
      Some(b) => {
        let child = MemFs::from_rootfs(b)
        child.clock_sec = self.clock_sec
        return child
      }
      None => ()
    }
  }
  let frozen = self.freeze_to_rootfs()
  // Reset self to clean overlay over frozen too so future forks are O(1)
  self.base = Some(frozen)
  self.materialized = false
  self.inodes.clear()
  self.free_slots.clear()
  self.dentry_cache.clear()
  let child = MemFs::from_rootfs(frozen)
  child.clock_sec = self.clock_sec
  child
}

///|
pub fn MemFs::set_clock_sec(self : MemFs, sec : Int64) -> Unit {
  self.clock_sec = sec
}

///|
fn MemFs::alloc_inode(
  self : MemFs,
  kind : NodeKind,
  mode : Int32,
  parent_ino : Int32,
) -> Int32 {
  let full_mode = match kind {
    File => @abi.S_IFREG | (mode & 0o7777)
    Dir => @abi.S_IFDIR | (mode & 0o7777)
  }
  let nlink = match kind {
    File => 1
    Dir => 2
  }
  match self.free_slots.pop() {
    Some(idx) => {
      self.inodes[idx] = {
        ino: idx,
        kind,
        mode: full_mode,
        nlink,
        ro_data: None,
        data: empty_inode_buf,
        size: 0,
        entries: [],
        parent_ino,
        mtime_sec: self.clock_sec,
        alive: true,
        open_refs: 0,
      }
      idx
    }
    None => {
      let idx = self.inodes.length()
      self.inodes.push({
        ino: idx,
        kind,
        mode: full_mode,
        nlink,
        ro_data: None,
        data: empty_inode_buf,
        size: 0,
        entries: [],
        parent_ino,
        mtime_sec: self.clock_sec,
        alive: true,
        open_refs: 0,
      })
      idx
    }
  }
}

///|
/// Normalize a path relative to `cwd` (must start with `/`), resolving `.` and `..`.
pub fn normalize_path(cwd : String, path : String) -> String {
  let raw = if path.length() > 0 && path[0] == '/' {
    path
  } else if cwd == "/" {
    "/" + path
  } else {
    cwd + "/" + path
  }
  let parts : Array[String] = []
  let mut start = 0
  let n = raw.length()
  for i = 0; i <= n; i = i + 1 {
    if i == n || raw[i] == '/' {
      if i > start {
        let seg = raw[start:i].to_owned()
        if seg == "." {
          ()
        } else if seg == ".." {
          let _ = parts.pop()
        } else {
          parts.push(seg)
        }
      }
      start = i + 1
    }
  }
  if parts.is_empty() {
    return "/"
  }
  let sb = StringBuilder()
  for p in parts {
    sb.write_char('/')
    sb.write_string(p)
  }
  sb.to_string()
}

///|
/// Split a canonical absolute path into `(parent_path, base_name)`.
/// Returns `None` for `"/"`.
pub fn split_parent(abs_path : String) -> (String, String)? {
  if abs_path == "/" || abs_path.length() == 0 {
    return None
  }
  let mut last_slash = 0
  for i = 0; i < abs_path.length(); i = i + 1 {
    if abs_path[i] == '/' {
      last_slash = i
    }
  }
  let parent = if last_slash == 0 {
    "/"
  } else {
    abs_path[0:last_slash].to_owned()
  }
  let name = abs_path[last_slash + 1:abs_path.length()].to_owned()
  Some((parent, name))
}

///|
fn find_child(dir : Inode, name : String) -> Int32? {
  for i = 0; i < dir.entries.length(); i = i + 1 {
    if dir.entries[i].name == name {
      return Some(dir.entries[i].ino)
    }
  }
  None
}

///|
fn remove_child(dir : Inode, name : String) -> Int32? {
  for i = 0; i < dir.entries.length(); i = i + 1 {
    if dir.entries[i].name == name {
      let ino = dir.entries[i].ino
      let last = dir.entries.length() - 1
      if i != last {
        dir.entries[i] = dir.entries[last]
      }
      let _ = dir.entries.pop()
      return Some(ino)
    }
  }
  None
}

///|
/// Resolve a canonical absolute path to an inode index.
pub fn MemFs::resolve(self : MemFs, abs_path : String) -> Result[Int32, Int32] {
  if !self.materialized {
    match self.base {
      Some(b) => return b.resolve(abs_path)
      None => ()
    }
  }
  match self.dentry_cache.get(abs_path) {
    Some(ino) =>
      if ino >= 0 && ino < self.inodes.length() && self.inodes[ino].alive {
        return Ok(ino)
      }
    None => ()
  }
  if abs_path == "/" {
    return Ok(ROOT_INO)
  }
  let mut cur = ROOT_INO
  let n = abs_path.length()
  let mut start = 1
  for i = 1; i <= n; i = i + 1 {
    if i == n || abs_path[i] == '/' {
      if i > start {
        let seg = abs_path[start:i].to_owned()
        let node = self.inodes[cur]
        if node.kind != Dir {
          return Err(@abi.ENOTDIR)
        }
        match find_child(node, seg) {
          Some(next_ino) => cur = next_ino
          None => return Err(@abi.ENOENT)
        }
      }
      start = i + 1
    }
  }
  self.dentry_cache[abs_path] = cur
  Ok(cur)
}

///|
/// Check whether an inode exists and is alive.
pub fn MemFs::is_dir(self : MemFs, ino : Int32) -> Bool {
  if !self.materialized {
    match self.base {
      Some(b) =>
        return ino >= 0 && ino < b.nodes.length() && b.nodes[ino].kind == Dir
      None => return false
    }
  }
  ino >= 0 &&
  ino < self.inodes.length() &&
  self.inodes[ino].alive &&
  self.inodes[ino].kind == Dir
}

///|
pub fn MemFs::file_size(self : MemFs, ino : Int32) -> Int32 {
  if !self.materialized {
    match self.base {
      Some(b) =>
        return if ino >= 0 && ino < b.nodes.length() {
          b.nodes[ino].bytes.length()
        } else {
          0
        }
      None => return 0
    }
  }
  if ino >= 0 && ino < self.inodes.length() && self.inodes[ino].alive {
    self.inodes[ino].size
  } else {
    0
  }
}

///|
/// Increment open-object reference count for an alive inode.
pub fn MemFs::retain_inode(self : MemFs, ino : Int32) -> Unit {
  if !self.materialized {
    return
  }
  if ino >= 0 && ino < self.inodes.length() && self.inodes[ino].alive {
    self.inodes[ino].open_refs = self.inodes[ino].open_refs + 1
  }
}

///|
/// Decrement open-object reference count and reclaim inode if `nlink == 0 && open_refs == 0`.
pub fn MemFs::release_inode(self : MemFs, ino : Int32) -> Unit {
  if !self.materialized {
    return
  }
  if ino >= 0 && ino < self.inodes.length() && self.inodes[ino].alive {
    let node = self.inodes[ino]
    if node.open_refs > 0 {
      node.open_refs = node.open_refs - 1
    }
    self.maybe_reclaim_inode(ino)
  }
}

///|
fn MemFs::maybe_reclaim_inode(self : MemFs, ino : Int32) -> Unit {
  if ino <= ROOT_INO || ino >= self.inodes.length() {
    return
  }
  let node = self.inodes[ino]
  if !node.alive {
    return
  }
  if node.nlink <= 0 && node.open_refs <= 0 {
    node.alive = false
    node.size = 0
    node.ro_data = None
    node.data = empty_inode_buf
    node.entries.clear()
    self.free_slots.push(ino)
  }
}

///|
/// Check whether `ancestor_ino` is equal to or an ancestor of `ino`.
fn MemFs::is_ancestor(self : MemFs, ancestor_ino : Int32, ino : Int32) -> Bool {
  let mut cur = ino
  let mut steps = 0
  let limit = self.inodes.length() + 1
  while steps < limit {
    if cur == ancestor_ino {
      return true
    }
    if cur == ROOT_INO {
      return false
    }
    let next = self.inodes[cur].parent_ino
    if next == cur {
      return false
    }
    cur = next
    steps = steps + 1
  }
  false
}

///|
/// Resolve a path relative to an open directory inode (`dirfd`) so lookups
/// continue to track the directory even after it is renamed or moved.
pub fn MemFs::resolve_from_ino(
  self : MemFs,
  base_ino : Int32,
  path : String,
) -> Result[Int32, Int32] {
  if !self.materialized {
    match self.base {
      Some(b) => return b.resolve_from_ino(base_ino, path)
      None => ()
    }
  }
  if path.length() == 0 {
    return Err(@abi.ENOENT)
  }
  let mut cur = if path[0] == '/' { ROOT_INO } else { base_ino }
  if cur < 0 || cur >= self.inodes.length() || !self.inodes[cur].alive {
    return Err(@abi.ENOENT)
  }
  if self.inodes[cur].kind != Dir {
    return Err(@abi.ENOTDIR)
  }
  let n = path.length()
  let mut start = if path[0] == '/' { 1 } else { 0 }
  for i = start; i <= n; i = i + 1 {
    if i == n || path[i] == '/' {
      if i > start {
        let seg = path[start:i].to_owned()
        let node = self.inodes[cur]
        if node.kind != Dir {
          return Err(@abi.ENOTDIR)
        }
        if seg == "." {
          ()
        } else if seg == ".." {
          cur = node.parent_ino
        } else {
          match find_child(node, seg) {
            Some(next_ino) => cur = next_ino
            None => return Err(@abi.ENOENT)
          }
        }
      }
      start = i + 1
    }
  }
  Ok(cur)
}

///|
/// Split `path` relative to `base_ino` into `(parent_ino, base_name)`.
pub fn MemFs::resolve_parent_from_ino(
  self : MemFs,
  base_ino : Int32,
  path : String,
) -> Result[(Int32, String), Int32] {
  if path.length() == 0 {
    return Err(@abi.ENOENT)
  }
  // Strip trailing slashes (unless path is all slashes)
  let mut end = path.length()
  while end > 1 && path[end - 1] == '/' {
    end = end - 1
  }
  if end == 1 && path[0] == '/' {
    return Err(@abi.EBUSY)
  }
  let mut last_slash = -1
  for i = 0; i < end; i = i + 1 {
    if path[i] == '/' {
      last_slash = i
    }
  }
  let name = path[last_slash + 1:end].to_owned()
  if name == "." || name == ".." || name.length() == 0 {
    return Err(@abi.EINVAL)
  }
  let parent_path = if last_slash == -1 {
    "."
  } else if last_slash == 0 {
    "/"
  } else {
    path[0:last_slash].to_owned()
  }
  match self.resolve_from_ino(base_ino, parent_path) {
    Ok(pino) => Ok((pino, name))
    Err(e) => Err(e)
  }
}

///|
/// Reconstruct the canonical absolute pathname of a live directory inode.
pub fn MemFs::path_for_ino(self : MemFs, ino : Int32) -> Result[String, Int32] {
  if !self.materialized {
    match self.base {
      Some(b) => return b.path_for_ino(ino)
      None => return Err(@abi.ENOENT)
    }
  }
  if ino < 0 || ino >= self.inodes.length() || !self.inodes[ino].alive {
    return Err(@abi.ENOENT)
  }
  if ino == ROOT_INO {
    return Ok("/")
  }
  let parts : Array[String] = []
  let mut cur = ino
  let mut steps = 0
  let limit = self.inodes.length() + 1
  while cur != ROOT_INO && steps < limit {
    let node = self.inodes[cur]
    if !node.alive || node.nlink <= 0 {
      return Err(@abi.ENOENT)
    }
    let parent = self.inodes[node.parent_ino]
    let mut found_name : String? = None
    for entry in parent.entries {
      if entry.ino == cur {
        found_name = Some(entry.name)
        break
      }
    }
    match found_name {
      Some(nm) => parts.push(nm)
      None => return Err(@abi.ENOENT)
    }
    cur = node.parent_ino
    steps = steps + 1
  }
  if cur != ROOT_INO {
    return Err(@abi.ENOENT)
  }
  let sb = StringBuilder()
  for i = parts.length() - 1; i >= 0; i = i - 1 {
    sb.write_char('/')
    sb.write_string(parts[i])
  }
  Ok(sb.to_string())
}

///|

///|
/// Create a directory at canonical `abs_path`.
pub fn MemFs::mkdir(
  self : MemFs,
  abs_path : String,
  mode : Int32,
) -> Result[Int32, Int32] {
  self.ensure_materialized()
  let (parent_path, name) = match split_parent(abs_path) {
    Some(p) => p
    None => return Err(@abi.EEXIST)
  }
  let parent_ino = match self.resolve(parent_path) {
    Ok(ino) => ino
    Err(e) => return Err(e)
  }
  let parent = self.inodes[parent_ino]
  if parent.kind != Dir {
    return Err(@abi.ENOTDIR)
  }
  if parent.nlink <= 0 {
    return Err(@abi.ENOENT)
  }
  match find_child(parent, name) {
    Some(_) => return Err(@abi.EEXIST)
    None => ()
  }
  let ino = self.alloc_inode(Dir, mode, parent_ino)
  parent.entries.push({ name, ino, })
  parent.nlink = parent.nlink + 1
  parent.mtime_sec = self.clock_sec
  self.dentry_cache[abs_path] = ino
  Ok(ino)
}

///|
/// Open or create a regular file or directory at canonical `abs_path`.
pub fn MemFs::open(
  self : MemFs,
  abs_path : String,
  flags : Int32,
  mode : Int32,
) -> Result[(Int32, NodeKind), Int32] {
  let is_creat = (flags & @abi.O_CREAT) != 0
  let is_excl = (flags & @abi.O_EXCL) != 0
  let is_trunc = (flags & @abi.O_TRUNC) != 0
  let want_dir = (flags & @abi.O_DIRECTORY) != 0
  let acc = flags & @abi.O_ACCMODE
  if !self.materialized && !is_trunc && acc == @abi.O_RDONLY {
    match self.base {
      Some(b) =>
        match b.resolve(abs_path) {
          Ok(ino) => {
            if is_creat && is_excl {
              return Err(@abi.EEXIST)
            }
            let kind = b.nodes[ino].kind
            if want_dir && kind != Dir {
              return Err(@abi.ENOTDIR)
            }
            return Ok((ino, kind))
          }
          Err(e) => if e != @abi.ENOENT || !is_creat { return Err(e) }
        }
      None => ()
    }
  }
  self.ensure_materialized()
  match self.resolve(abs_path) {
    Ok(ino) => {
      if is_creat && is_excl {
        return Err(@abi.EEXIST)
      }
      let node = self.inodes[ino]
      if want_dir && node.kind != Dir {
        return Err(@abi.ENOTDIR)
      }
      if node.kind == Dir && (acc == @abi.O_WRONLY || acc == @abi.O_RDWR) {
        return Err(@abi.EISDIR)
      }
      if is_trunc && node.kind == File {
        node.ro_data = None
        node.data = empty_inode_buf
        node.size = 0
        node.mtime_sec = self.clock_sec
      }
      Ok((ino, node.kind))
    }
    Err(e) => {
      if e != @abi.ENOENT || !is_creat {
        return Err(e)
      }
      let (parent_path, name) = match split_parent(abs_path) {
        Some(p) => p
        None => return Err(@abi.EISDIR)
      }
      let parent_ino = match self.resolve(parent_path) {
        Ok(ino) => ino
        Err(pe) => return Err(pe)
      }
      let parent = self.inodes[parent_ino]
      if parent.kind != Dir {
        return Err(@abi.ENOTDIR)
      }
      if parent.nlink <= 0 {
        return Err(@abi.ENOENT)
      }
      let ino = self.alloc_inode(File, mode, parent_ino)
      parent.entries.push({ name, ino, })
      parent.mtime_sec = self.clock_sec
      self.dentry_cache[abs_path] = ino
      Ok((ino, File))
    }
  }
}

///|
/// Remove a file (`remove_dir = false`) or empty directory (`remove_dir = true`).
pub fn MemFs::unlink(
  self : MemFs,
  abs_path : String,
  remove_dir : Bool,
) -> Result[Unit, Int32] {
  self.ensure_materialized()
  let (parent_path, name) = match split_parent(abs_path) {
    Some(p) => p
    None => return Err(@abi.EBUSY)
  }
  let parent_ino = match self.resolve(parent_path) {
    Ok(ino) => ino
    Err(e) => return Err(e)
  }
  let parent = self.inodes[parent_ino]
  if parent.kind != Dir {
    return Err(@abi.ENOTDIR)
  }
  let target_ino = match find_child(parent, name) {
    Some(ino) => ino
    None => return Err(@abi.ENOENT)
  }
  let target = self.inodes[target_ino]
  if remove_dir {
    if target.kind != Dir {
      return Err(@abi.ENOTDIR)
    }
    if !target.entries.is_empty() {
      return Err(@abi.ENOTEMPTY)
    }
    parent.nlink = parent.nlink - 1
  } else if target.kind == Dir {
    return Err(@abi.EISDIR)
  }
  let _ = remove_child(parent, name)
  self.dentry_cache.remove(abs_path)
  target.nlink = if remove_dir { 0 } else { target.nlink - 1 }
  self.maybe_reclaim_inode(target_ino)
  Ok(())
}

///|
/// Rename a file or directory from `old_abs` to `new_abs`.
pub fn MemFs::rename(
  self : MemFs,
  old_abs : String,
  new_abs : String,
) -> Result[Unit, Int32] {
  self.rename_flags(old_abs, new_abs, 0)
}

///|
/// Rename with Linux `renameat2(2)` flags (`0`, `RENAME_NOREPLACE`,
/// `RENAME_EXCHANGE`, `RENAME_WHITEOUT`). Enforces cycle detection,
/// file/dir type compatibility, non-empty dir checks, parent `nlink`
/// updates, root protection, and deferred reclamation for open targets.
pub fn MemFs::rename_flags(
  self : MemFs,
  old_abs : String,
  new_abs : String,
  flags : Int32,
) -> Result[Unit, Int32] {
  self.ensure_materialized()
  let valid_mask = @abi.RENAME_NOREPLACE |
    @abi.RENAME_EXCHANGE |
    @abi.RENAME_WHITEOUT
  if (flags & valid_mask.lnot()) != 0 {
    return Err(@abi.EINVAL)
  }
  let noreplace = (flags & @abi.RENAME_NOREPLACE) != 0
  let exchange = (flags & @abi.RENAME_EXCHANGE) != 0
  let whiteout = (flags & @abi.RENAME_WHITEOUT) != 0
  if (noreplace && exchange) || (whiteout && exchange) {
    return Err(@abi.EINVAL)
  }
  if whiteout {
    return Err(@abi.EPERM)
  }
  let (old_parent_path, old_name) = match split_parent(old_abs) {
    Some(p) => p
    None => return Err(@abi.EBUSY)
  }
  let (new_parent_path, new_name) = match split_parent(new_abs) {
    Some(p) => p
    None => return Err(@abi.EBUSY)
  }
  let old_parent_ino = match self.resolve(old_parent_path) {
    Ok(ino) => ino
    Err(e) => return Err(e)
  }
  let new_parent_ino = match self.resolve(new_parent_path) {
    Ok(ino) => ino
    Err(e) => return Err(e)
  }
  let old_parent = self.inodes[old_parent_ino]
  let new_parent = self.inodes[new_parent_ino]
  if old_parent.kind != Dir || new_parent.kind != Dir {
    return Err(@abi.ENOTDIR)
  }
  let target_ino = match find_child(old_parent, old_name) {
    Some(ino) => ino
    None => return Err(@abi.ENOENT)
  }
  let target = self.inodes[target_ino]
  let existing_opt = find_child(new_parent, new_name)
  if exchange {
    let existing_ino = match existing_opt {
      Some(i) => i
      None => return Err(@abi.ENOENT)
    }
    if target_ino == existing_ino {
      return Ok(())
    }
    let existing = self.inodes[existing_ino]
    if target.kind == Dir && self.is_ancestor(target_ino, new_parent_ino) {
      return Err(@abi.EINVAL)
    }
    if existing.kind == Dir && self.is_ancestor(existing_ino, old_parent_ino) {
      return Err(@abi.EINVAL)
    }
    let _ = remove_child(old_parent, old_name)
    let _ = remove_child(new_parent, new_name)
    old_parent.entries.push({ name: old_name, ino: existing_ino, })
    new_parent.entries.push({ name: new_name, ino: target_ino, })
    target.parent_ino = new_parent_ino
    existing.parent_ino = old_parent_ino
    if old_parent_ino != new_parent_ino {
      if target.kind == Dir && existing.kind != Dir {
        old_parent.nlink = old_parent.nlink - 1
        new_parent.nlink = new_parent.nlink + 1
      } else if target.kind != Dir && existing.kind == Dir {
        old_parent.nlink = old_parent.nlink + 1
        new_parent.nlink = new_parent.nlink - 1
      }
    }
    old_parent.mtime_sec = self.clock_sec
    new_parent.mtime_sec = self.clock_sec
    self.dentry_cache.clear()
    self.dentry_cache["/"] = ROOT_INO
    return Ok(())
  }
  if old_abs == new_abs {
    return if noreplace { Err(@abi.EEXIST) } else { Ok(()) }
  }
  // Cycle check: cannot move a directory into itself or any descendant
  if target.kind == Dir && self.is_ancestor(target_ino, new_parent_ino) {
    return Err(@abi.EINVAL)
  }
  match existing_opt {
    Some(existing_ino) => {
      if noreplace {
        return Err(@abi.EEXIST)
      }
      if existing_ino == target_ino {
        return Ok(())
      }
      let existing = self.inodes[existing_ino]
      if target.kind == Dir && existing.kind != Dir {
        return Err(@abi.ENOTDIR)
      }
      if target.kind != Dir && existing.kind == Dir {
        return Err(@abi.EISDIR)
      }
      if existing.kind == Dir && !existing.entries.is_empty() {
        return Err(@abi.ENOTEMPTY)
      }
      let _ = remove_child(new_parent, new_name)
      if existing.kind == Dir {
        new_parent.nlink = new_parent.nlink - 1
        existing.nlink = 0
      } else {
        existing.nlink = existing.nlink - 1
      }
      self.maybe_reclaim_inode(existing_ino)
    }
    None => ()
  }
  let _ = remove_child(old_parent, old_name)
  new_parent.entries.push({ name: new_name, ino: target_ino, })
  target.parent_ino = new_parent_ino
  if target.kind == Dir && old_parent_ino != new_parent_ino {
    old_parent.nlink = old_parent.nlink - 1
    new_parent.nlink = new_parent.nlink + 1
  }
  old_parent.mtime_sec = self.clock_sec
  new_parent.mtime_sec = self.clock_sec
  self.dentry_cache.clear()
  self.dentry_cache["/"] = ROOT_INO
  Ok(())
}

///|
/// Zero-copy read from file inode at `offset` directly into `dst[dst_off .. dst_off + count]`.
pub fn MemFs::read_at(
  self : MemFs,
  ino : Int32,
  offset : Int32,
  dst : FixedArray[Byte],
  dst_off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  if offset < 0 || count < 0 {
    return Err(@abi.EINVAL)
  }
  if !self.materialized {
    match self.base {
      Some(b) => {
        if ino < 0 || ino >= b.nodes.length() {
          return Err(@abi.EBADF)
        }
        let rn = b.nodes[ino]
        if rn.kind == Dir {
          return Err(@abi.EISDIR)
        }
        let sz = rn.bytes.length()
        if offset >= sz || count == 0 {
          return Ok(0)
        }
        let avail = sz - offset
        let n = if count < avail { count } else { avail }
        for i = 0; i < n; i = i + 1 {
          dst[dst_off + i] = rn.bytes[offset + i]
        }
        return Ok(n)
      }
      None => return Err(@abi.EBADF)
    }
  }
  if ino < 0 || ino >= self.inodes.length() || !self.inodes[ino].alive {
    return Err(@abi.EBADF)
  }
  let node = self.inodes[ino]
  if node.kind == Dir {
    return Err(@abi.EISDIR)
  }
  if offset >= node.size || count == 0 {
    return Ok(0)
  }
  let avail = node.size - offset
  let n = if count < avail { count } else { avail }
  match node.ro_data {
    Some(ro) =>
      for i = 0; i < n; i = i + 1 {
        dst[dst_off + i] = ro[offset + i]
      }
    None => @abi.blit_bytes(dst, dst_off, node.data, offset, n)
  }
  Ok(n)
}

///|
/// Return a zero-copy `Bytes` reference for an immutable/unmodified file inode,
/// falling back to a single copy only for modified writable files.
pub fn MemFs::read_bytes_ref(self : MemFs, ino : Int32) -> Result[Bytes, Int32] {
  if !self.materialized {
    match self.base {
      Some(b) => {
        if ino < 0 || ino >= b.nodes.length() {
          return Err(@abi.EBADF)
        }
        let rn = b.nodes[ino]
        if rn.kind == Dir {
          return Err(@abi.EISDIR)
        }
        return Ok(rn.bytes)
      }
      None => return Err(@abi.EBADF)
    }
  }
  if ino < 0 || ino >= self.inodes.length() || !self.inodes[ino].alive {
    return Err(@abi.EBADF)
  }
  let node = self.inodes[ino]
  if node.kind == Dir {
    return Err(@abi.EISDIR)
  }
  match node.ro_data {
    Some(ro) => if node.size == ro.length() { return Ok(ro) }
    None => ()
  }
  let sz = node.size
  let buf = FixedArray::make(sz, b'\x00')
  @abi.blit_bytes(buf, 0, node.data, 0, sz)
  Ok(Bytes::from_array(buf))
}

///|
/// Zero-copy write into file inode at `offset` directly from `src[src_off .. src_off + count]`.
pub fn MemFs::write_at(
  self : MemFs,
  ino : Int32,
  offset : Int32,
  src : FixedArray[Byte],
  src_off : Int32,
  count : Int32,
) -> Result[Int32, Int32] {
  self.ensure_materialized()
  if ino < 0 || ino >= self.inodes.length() || !self.inodes[ino].alive {
    return Err(@abi.EBADF)
  }
  let node = self.inodes[ino]
  if node.kind == Dir {
    return Err(@abi.EISDIR)
  }
  if offset < 0 || count < 0 {
    return Err(@abi.EINVAL)
  }
  if count == 0 {
    return Ok(0)
  }
  node.ensure_writable_data()
  let end = offset + count
  if end > node.data.length() {
    let mut new_cap = if node.data.length() < 64 {
      64
    } else {
      node.data.length()
    }
    while new_cap < end {
      new_cap = new_cap * 2
    }
    let next = FixedArray::make(new_cap, b'\x00')
    if node.size > 0 {
      @abi.blit_bytes(next, 0, node.data, 0, node.size)
    }
    node.data = next
  }
  @abi.blit_bytes(node.data, offset, src, src_off, count)
  if end > node.size {
    node.size = end
  }
  node.mtime_sec = self.clock_sec
  Ok(count)
}

///|
/// Truncate or zero-extend a regular file to `new_size`.
pub fn MemFs::truncate(
  self : MemFs,
  ino : Int32,
  new_size : Int32,
) -> Result[Unit, Int32] {
  self.ensure_materialized()
  if ino < 0 || ino >= self.inodes.length() || !self.inodes[ino].alive {
    return Err(@abi.EBADF)
  }
  let node = self.inodes[ino]
  if node.kind == Dir {
    return Err(@abi.EISDIR)
  }
  if new_size < 0 {
    return Err(@abi.EINVAL)
  }
  node.ensure_writable_data()
  if new_size > node.data.length() {
    let next = FixedArray::make(new_size, b'\x00')
    if node.size > 0 {
      @abi.blit_bytes(next, 0, node.data, 0, node.size)
    }
    node.data = next
  } else if new_size > node.size {
    for i = node.size; i < new_size; i = i + 1 {
      node.data[i] = b'\x00'
    }
  }
  node.size = new_size
  node.mtime_sec = self.clock_sec
  Ok(())
}

///|
/// Return Linux `FileStat` metadata for an inode.
pub fn MemFs::stat_inode(
  self : MemFs,
  ino : Int32,
) -> Result[@abi.FileStat, Int32] {
  if !self.materialized {
    match self.base {
      Some(b) => {
        if ino < 0 || ino >= b.nodes.length() {
          return Err(@abi.ENOENT)
        }
        let rn = b.nodes[ino]
        let sz = rn.bytes.length()
        let blocks = (sz + 511) / 512
        return Ok({
          ino: rn.ino + 1,
          mode: rn.mode,
          nlink: rn.nlink,
          size: sz,
          blksize: @abi.PAGE_SIZE,
          blocks,
          atime_sec: rn.mtime_sec,
          mtime_sec: rn.mtime_sec,
          ctime_sec: rn.mtime_sec,
        })
      }
      None => return Err(@abi.ENOENT)
    }
  }
  if ino < 0 || ino >= self.inodes.length() || !self.inodes[ino].alive {
    return Err(@abi.ENOENT)
  }
  let node = self.inodes[ino]
  let blocks = (node.size + 511) / 512
  Ok({
    ino: node.ino + 1,
    mode: node.mode,
    nlink: node.nlink,
    size: node.size,
    blksize: @abi.PAGE_SIZE,
    blocks,
    atime_sec: node.mtime_sec,
    mtime_sec: node.mtime_sec,
    ctime_sec: node.mtime_sec,
  })
}

///|
/// Return directory entries including `.` and `..` along with their `d_type`.
pub fn MemFs::readdir(
  self : MemFs,
  ino : Int32,
) -> Result[Array[(Int32, Byte, String)], Int32] {
  if !self.materialized {
    match self.base {
      Some(b) => {
        if ino < 0 || ino >= b.nodes.length() {
          return Err(@abi.EBADF)
        }
        let rn = b.nodes[ino]
        if rn.kind != Dir {
          return Err(@abi.ENOTDIR)
        }
        let out : Array[(Int32, Byte, String)] = [
          (rn.ino + 1, @abi.DT_DIR, "."),
          (rn.parent_ino + 1, @abi.DT_DIR, ".."),
        ]
        for entry in rn.entries {
          let child = b.nodes[entry.ino]
          let dt = match child.kind {
            Dir => @abi.DT_DIR
            File => @abi.DT_REG
          }
          out.push((child.ino + 1, dt, entry.name))
        }
        return Ok(out)
      }
      None => return Err(@abi.EBADF)
    }
  }
  if ino < 0 || ino >= self.inodes.length() || !self.inodes[ino].alive {
    return Err(@abi.EBADF)
  }
  let node = self.inodes[ino]
  if node.kind != Dir {
    return Err(@abi.ENOTDIR)
  }
  let out : Array[(Int32, Byte, String)] = [
    (node.ino + 1, @abi.DT_DIR, "."),
    (node.parent_ino + 1, @abi.DT_DIR, ".."),
  ]
  for entry in node.entries {
    let child = self.inodes[entry.ino]
    let dt = match child.kind {
      Dir => @abi.DT_DIR
      File => @abi.DT_REG
    }
    out.push((child.ino + 1, dt, entry.name))
  }
  Ok(out)
}

///|
/// Helper to pre-populate a file with bytes (useful for fixtures and host mounting).
pub fn MemFs::write_file_bytes(
  self : MemFs,
  abs_path : String,
  content : Bytes,
) -> Result[Int32, Int32] {
  let (ino, _) = match
    self.open(abs_path, @abi.O_WRONLY | @abi.O_CREAT | @abi.O_TRUNC, 0o644) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let n = content.length()
  let tmp = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    tmp[i] = content[i]
  }
  self.write_at(ino, 0, tmp, 0, n)
}

///|
/// Current filesystem clock in seconds.
pub fn MemFs::clock_sec(self : MemFs) -> Int64 {
  self.clock_sec
}

///|
/// Read-only deterministic 64-bit FNV-1a digest of filesystem state (base rootfs
/// or materialized inodes + `clock_sec`) without mutating `self`.
/// Both unmaterialized and materialized representations produce identical digests
/// for equivalent filesystem contents.
pub fn MemFs::state_digest(self : MemFs) -> Int64 {
  let mut h : Int64 = -3750763034362895579L
  let prime : Int64 = 1099511628211L
  h = (h ^ self.clock_sec) * prime
  let mut count = 0
  if !self.materialized {
    match self.base {
      Some(base) => {
        for node in base.nodes {
          count = count + 1
          h = (h ^ node.ino.to_int64()) * prime
          h = (h ^ node.mode.to_int64()) * prime
          h = (h ^ node.nlink.to_int64()) * prime
          h = (h ^ node.bytes.length().to_int64()) * prime
          for i = 0; i < node.bytes.length(); i = i + 1 {
            h = (h ^ node.bytes[i].to_int().to_int64()) * prime
          }
          h = (h ^ node.entries.length().to_int64()) * prime
        }
        return (h ^ count.to_int64()) * prime
      }
      None => ()
    }
  }
  for i = 0; i < self.inodes.length(); i = i + 1 {
    let inode = self.inodes[i]
    if inode.alive {
      count = count + 1
      h = (h ^ inode.ino.to_int64()) * prime
      h = (h ^ inode.mode.to_int64()) * prime
      h = (h ^ inode.nlink.to_int64()) * prime
      h = (h ^ inode.size.to_int64()) * prime
      match inode.ro_data {
        Some(ro) =>
          for j = 0; j < ro.length(); j = j + 1 {
            h = (h ^ ro[j].to_int().to_int64()) * prime
          }
        None =>
          for j = 0; j < inode.size; j = j + 1 {
            h = (h ^ inode.data[j].to_int().to_int64()) * prime
          }
      }
      h = (h ^ inode.entries.length().to_int64()) * prime
    }
  }
  (h ^ count.to_int64()) * prime
}
