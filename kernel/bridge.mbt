///|
/// Zero-copy 64-byte SharedArrayBuffer / Worker Bridge control slot protocol.
/// Allows browser Web Workers or host threads to submit Linux syscalls and
/// observe `Atomics.wait`/`Atomics.notify` wake signals without heap allocation.
///
/// Control slot layout (64 bytes, little-endian `Int32` words):
/// - `[0..4)`:   state (`BRIDGE_IDLE` / `BRIDGE_SUBMITTED` / `BRIDGE_DONE` / `BRIDGE_BLOCKED` / `BRIDGE_EXITED`)
/// - `[4..8)`:   pid
/// - `[8..12)`:  syscall nr
/// - `[12..36)`: args `a0..a5` (6 × 4 bytes)
/// - `[36..40)`: return value (on DONE/EXITED) or block reason code (on BLOCKED)
/// - `[40..44)`: block detail (`pipe_id` / `target_pid` / `epfd` / `uaddr` / `sock_id`)
/// - `[44..48)`: number of futex waiters woken by this call (hint for `Atomics.notify`)

///|
/// Encode a syscall submission into the 64-byte bridge slot in `guest`.
pub fn encode_bridge_submit(
  guest : @mem.GuestMem,
  slot_addr : Int32,
  pid : Int32,
  req : SyscallReq,
) -> Bool {
  if !guest.in_bounds(slot_addr, @abi.BRIDGE_SLOT_SIZE) {
    return false
  }
  let _ = guest.write_u32(slot_addr + 4, pid)
  let _ = guest.write_u32(slot_addr + 8, req.nr)
  let _ = guest.write_u32(slot_addr + 12, req.a0)
  let _ = guest.write_u32(slot_addr + 16, req.a1)
  let _ = guest.write_u32(slot_addr + 20, req.a2)
  let _ = guest.write_u32(slot_addr + 24, req.a3)
  let _ = guest.write_u32(slot_addr + 28, req.a4)
  let _ = guest.write_u32(slot_addr + 32, req.a5)
  let _ = guest.write_u32(slot_addr + 44, 0)
  let _ = guest.write_u32(slot_addr + 0, @abi.BRIDGE_SUBMITTED)
  true
}

///|
/// Decode `(state, ret_or_reason, detail)` from the 64-byte bridge slot.
pub fn decode_bridge_response(
  guest : @mem.GuestMem,
  slot_addr : Int32,
) -> (Int32, Int32, Int32) {
  if !guest.in_bounds(slot_addr, @abi.BRIDGE_SLOT_SIZE) {
    return (@abi.BRIDGE_IDLE, @abi.neg_errno(@abi.EFAULT), 0)
  }
  (
    guest.read_u32(slot_addr + 0).unwrap_or(0),
    guest.read_u32(slot_addr + 36).unwrap_or(0),
    guest.read_u32(slot_addr + 40).unwrap_or(0),
  )
}

///|
fn encode_wait_reason(reason : @proc.WaitReason) -> (Int32, Int32) {
  match reason {
    PipeRead(id) => (@abi.BRIDGE_REASON_PIPE_READ, id)
    PipeWrite(id) => (@abi.BRIDGE_REASON_PIPE_WRITE, id)
    WaitChild(pid) => (@abi.BRIDGE_REASON_WAIT_CHILD, pid)
    Poll(nfds) => (@abi.BRIDGE_REASON_POLL, nfds)
    EpollWait(epfd) => (@abi.BRIDGE_REASON_EPOLL, epfd)
    Futex(uaddr) => (@abi.BRIDGE_REASON_FUTEX, uaddr)
    SocketRead(id) => (@abi.BRIDGE_REASON_SOCK_READ, id)
    SocketWrite(id) => (@abi.BRIDGE_REASON_SOCK_WRITE, id)
    SocketAccept(id) => (@abi.BRIDGE_REASON_SOCK_ACCEPT, id)
    PtyRead(id) => (@abi.BRIDGE_REASON_PTY_READ, id)
    PtyWrite(id) => (@abi.BRIDGE_REASON_PTY_WRITE, id)
  }
}

///|
/// Poll a 64-byte bridge slot in `guest`. If `BRIDGE_SUBMITTED`, dispatches the
/// syscall and writes back `BRIDGE_DONE` / `BRIDGE_BLOCKED` / `BRIDGE_EXITED`
/// along with woken futex count. Returns `true` if a request was processed.
pub fn Kernel::poll_bridge_slot(
  self : Kernel,
  guest : @mem.GuestMem,
  slot_addr : Int32,
) -> Bool {
  if !guest.in_bounds(slot_addr, @abi.BRIDGE_SLOT_SIZE) {
    return false
  }
  if guest.read_u32(slot_addr + 0).unwrap_or(0) != @abi.BRIDGE_SUBMITTED {
    return false
  }
  let pid = guest.read_u32(slot_addr + 4).unwrap_or(0)
  let nr = guest.read_u32(slot_addr + 8).unwrap_or(0)
  let a0 = guest.read_u32(slot_addr + 12).unwrap_or(0)
  let a1 = guest.read_u32(slot_addr + 16).unwrap_or(0)
  let a2 = guest.read_u32(slot_addr + 20).unwrap_or(0)
  let a3 = guest.read_u32(slot_addr + 24).unwrap_or(0)
  let a4 = guest.read_u32(slot_addr + 28).unwrap_or(0)
  let a5 = guest.read_u32(slot_addr + 32).unwrap_or(0)
  let woken_before = self.procs.futexes.woken.length()
  let res = self.dispatch(pid, guest, nr, a0, a1, a2, a3, a4, a5)
  let woken_delta = self.procs.futexes.woken.length() - woken_before
  let _ = guest.write_u32(
    slot_addr + 44,
    if woken_delta > 0 {
      woken_delta
    } else {
      0
    },
  )
  match res {
    Done(v) => {
      let _ = guest.write_u32(slot_addr + 36, v)
      let _ = guest.write_u32(slot_addr + 40, 0)
      let _ = guest.write_u32(slot_addr + 0, @abi.BRIDGE_DONE)
    }
    Blocked(reason) => {
      let (code, detail) = encode_wait_reason(reason)
      let _ = guest.write_u32(slot_addr + 36, code)
      let _ = guest.write_u32(slot_addr + 40, detail)
      let _ = guest.write_u32(slot_addr + 0, @abi.BRIDGE_BLOCKED)
    }
    Exited(code) => {
      let _ = guest.write_u32(slot_addr + 36, code)
      let _ = guest.write_u32(slot_addr + 40, 0)
      let _ = guest.write_u32(slot_addr + 0, @abi.BRIDGE_EXITED)
    }
  }
  true
}
