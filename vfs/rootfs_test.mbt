///|
/// Tests for ImmutableRootFs, zero-copy overlays, copy-up on write,
/// unlink isolation, and MemFs::fork_cow().

///|
test "immutable rootfs: clean overlay stays zero-copy, copy-up isolates writes" {
  let builder = @vfs.RootFsBuilder::new()
  builder.mkdir_p("/tmp")
  let bin_payload = b"\x7fELF-shared-binary-payload"
  assert_true(builder.add_file("/bin/msh", bin_payload, mode=0o755) is Ok(_))
  assert_true(
    builder.add_file("/etc/hostname", b"kernel-mbt\n", mode=0o644) is Ok(_),
  )
  let rootfs = builder.build()

  let fs_a = @vfs.MemFs::from_rootfs(rootfs)
  let fs_b = @vfs.MemFs::from_rootfs(rootfs)
  assert_true(fs_a.is_overlay_clean())
  assert_true(fs_b.is_overlay_clean())

  // Read-only operations keep overlay clean and return zero-copy Bytes
  let ino = fs_a.resolve("/bin/msh").unwrap()
  assert_eq(fs_a.read_bytes_ref(ino), Ok(bin_payload))
  assert_true(fs_a.is_overlay_clean())

  // Mutating /etc/hostname in fs_a triggers copy-up only in fs_a
  let host_ino = fs_a.resolve("/etc/hostname").unwrap()
  let patch = FixedArray::make(6, b'\x00')
  @abi.blit_from_bytes(patch, 0, b"node-1", 0, 6)
  assert_true(fs_a.write_at(host_ino, 0, patch, 0, 6) is Ok(6))
  assert_false(fs_a.is_overlay_clean())
  assert_true(fs_b.is_overlay_clean())

  // fs_a sees updated content; fs_b still sees original
  assert_eq(fs_a.read_bytes_ref(host_ino), Ok(b"node-1-mbt\n"))
  let host_ino_b = fs_b.resolve("/etc/hostname").unwrap()
  assert_eq(fs_b.read_bytes_ref(host_ino_b), Ok(b"kernel-mbt\n"))

  // Unlinking /etc/hostname in fs_a does not affect fs_b or rootfs
  assert_true(fs_a.unlink("/etc/hostname", false) is Ok(_))
  assert_eq(fs_a.resolve("/etc/hostname"), Err(@abi.ENOENT))
  assert_true(fs_b.resolve("/etc/hostname") is Ok(_))

  // Writing a private file in fs_a and forking via fork_cow isolates children
  assert_true(fs_a.write_file_bytes("/tmp/state", b"v1") is Ok(_))
  let fs_c = fs_a.fork_cow()
  assert_true(fs_c.is_overlay_clean())
  assert_true(fs_a.is_overlay_clean())
  let st_ino_c = fs_c.resolve("/tmp/state").unwrap()
  assert_eq(fs_c.read_bytes_ref(st_ino_c), Ok(b"v1"))
  // Modify fs_c without affecting fs_a
  assert_true(fs_c.write_file_bytes("/tmp/state", b"v2") is Ok(_))
  assert_eq(fs_c.read_bytes_ref(fs_c.resolve("/tmp/state").unwrap()), Ok(b"v2"))
  assert_eq(fs_a.read_bytes_ref(fs_a.resolve("/tmp/state").unwrap()), Ok(b"v1"))
}
