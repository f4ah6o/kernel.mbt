///|
/// POSIX signal dispositions, blocked mask, and pending signal bitset.
/// Supports `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`, and `rt_sigreturn`.
/// Signal action table is lazily allocated on first `set_action` so idle
/// processes pay ~32 bytes instead of ~1.5 KiB.

///|
pub const MAX_SIGNALS : Int32 = 64

///|
#derive(Debug, Eq)
pub(all) struct SigAction {
  handler : Int32
  flags : Int32
  restorer : Int32
  mask : Int64
}

///|
pub fn SigAction::default() -> SigAction {
  { handler: @abi.SIG_DFL, flags: 0, restorer: 0, mask: 0L, }
}

///|
pub(all) struct SignalState {
  mut actions : FixedArray[SigAction]?
  mut blocked : Int64
  mut pending : Int64
}

///|
pub fn SignalState::new() -> SignalState {
  { actions: None, blocked: 0L, pending: 0L, }
}

///|
pub fn SignalState::clone(self : SignalState) -> SignalState {
  let cloned_actions = match self.actions {
    None => None
    Some(src) => {
      let dst = FixedArray::make(MAX_SIGNALS, SigAction::default())
      for i = 0; i < MAX_SIGNALS; i = i + 1 {
        dst[i] = src[i]
      }
      Some(dst)
    }
  }
  { actions: cloned_actions, blocked: self.blocked, pending: 0L, }
}

///|
/// Reset caught handlers to `SIG_DFL` on `execve` while preserving `SIG_IGN`.
pub fn SignalState::reset_for_exec(self : SignalState) -> Unit {
  match self.actions {
    None => ()
    Some(acts) =>
      for i = 0; i < MAX_SIGNALS; i = i + 1 {
        let h = acts[i].handler
        if h != @abi.SIG_DFL && h != @abi.SIG_IGN {
          acts[i] = SigAction::default()
        }
      }
  }
}

///|
fn sig_bit(signo : Int32) -> Int64 {
  1L << (signo - 1)
}

///|
/// Mask of signals that can never be blocked (`SIGKILL` and `SIGSTOP`).
fn unblockable_mask() -> Int64 {
  sig_bit(@abi.SIGKILL) | sig_bit(@abi.SIGSTOP)
}

///|
/// Queue a pending signal. Returns `false` if `signo` is out of range `[1, 64]`.
pub fn SignalState::queue_signal(self : SignalState, signo : Int32) -> Bool {
  if signo < 1 || signo > MAX_SIGNALS {
    return false
  }
  self.pending = self.pending | sig_bit(signo)
  true
}

///|
/// Return the lowest-numbered pending signal not currently blocked, or `0` if none.
pub fn SignalState::next_deliverable(self : SignalState) -> Int32 {
  let deliverable = self.pending & self.blocked.lnot()
  if deliverable == 0L {
    return 0
  }
  for sig = 1; sig <= MAX_SIGNALS; sig = sig + 1 {
    if (deliverable & sig_bit(sig)) != 0L {
      return sig
    }
  }
  0
}

///|
pub fn SignalState::clear_pending(self : SignalState, signo : Int32) -> Unit {
  if signo >= 1 && signo <= MAX_SIGNALS {
    self.pending = self.pending & sig_bit(signo).lnot()
  }
}

///|
pub fn SignalState::get_action(self : SignalState, signo : Int32) -> SigAction {
  if signo < 1 || signo > MAX_SIGNALS {
    return SigAction::default()
  }
  match self.actions {
    None => SigAction::default()
    Some(acts) => acts[signo - 1]
  }
}

///|
pub fn SignalState::set_action(
  self : SignalState,
  signo : Int32,
  action : SigAction,
) -> Result[SigAction, Int32] {
  if signo < 1 ||
    signo > MAX_SIGNALS ||
    signo == @abi.SIGKILL ||
    signo == @abi.SIGSTOP {
    return Err(@abi.EINVAL)
  }
  let acts = match self.actions {
    Some(a) => a
    None => {
      let fresh = FixedArray::make(MAX_SIGNALS, SigAction::default())
      self.actions = Some(fresh)
      fresh
    }
  }
  let old = acts[signo - 1]
  acts[signo - 1] = {
    handler: action.handler,
    flags: action.flags,
    restorer: action.restorer,
    mask: action.mask & unblockable_mask().lnot(),
  }
  Ok(old)
}

///|
/// Apply `SIG_BLOCK`, `SIG_UNBLOCK`, or `SIG_SETMASK` and return the previous mask.
pub fn SignalState::update_mask(
  self : SignalState,
  how : Int32,
  set : Int64,
) -> Result[Int64, Int32] {
  let old = self.blocked
  let next = match how {
    @abi.SIG_BLOCK => old | set
    @abi.SIG_UNBLOCK => old & set.lnot()
    @abi.SIG_SETMASK => set
    _ => return Err(@abi.EINVAL)
  }
  self.blocked = next & unblockable_mask().lnot()
  Ok(old)
}

///|
/// Whether default disposition (`SIG_DFL`) ignores this signal instead of terminating.
pub fn is_default_ignore(signo : Int32) -> Bool {
  signo == @abi.SIGCHLD || signo == 23 || signo == 28
}

///|
/// Immutable owned snapshot of `SignalState` (preserves `None` when unused).
pub(all) struct SignalSnapshot {
  actions : FixedArray[SigAction]?
  blocked : Int64
  pending : Int64
}

///|
pub fn SignalState::to_snapshot(self : SignalState) -> SignalSnapshot {
  let actions = match self.actions {
    None => None
    Some(src) => {
      let dst = FixedArray::make(MAX_SIGNALS, SigAction::default())
      for i = 0; i < MAX_SIGNALS; i = i + 1 {
        dst[i] = src[i]
      }
      Some(dst)
    }
  }
  { actions, blocked: self.blocked, pending: self.pending, }
}

///|
pub fn SignalState::from_snapshot(snap : SignalSnapshot) -> SignalState {
  let actions = match snap.actions {
    None => None
    Some(src) => {
      let dst = FixedArray::make(MAX_SIGNALS, SigAction::default())
      for i = 0; i < MAX_SIGNALS; i = i + 1 {
        dst[i] = src[i]
      }
      Some(dst)
    }
  }
  { actions, blocked: snap.blocked, pending: snap.pending, }
}
