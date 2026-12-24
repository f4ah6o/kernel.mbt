///|
/// POSIX signal syscalls (`rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`)
/// and signal queueing for `kill`/`tkill`/`tgkill`.
///
/// Linux riscv32 `struct kernel_sigaction` layout (20 bytes):
/// - `[0..4)`:   `sa_handler` (u32)
/// - `[4..8)`:   `sa_flags` (u32)
/// - `[8..12)`:  `sa_restorer` (u32)
/// - `[12..20)`: `sa_mask` (u64)

///|
const SIGACTION_SIZE : Int32 = 20

///|
fn Kernel::sys_rt_sigaction(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  signo : Int32,
  act_addr : Int32,
  oldact_addr : Int32,
  sigsetsize : Int32,
) -> StepResult {
  ignore(self)
  if sigsetsize != 8 {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if signo < 1 || signo > @proc.MAX_SIGNALS {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if oldact_addr != 0 {
    if !guest.in_bounds(oldact_addr, SIGACTION_SIZE) {
      return Done(@abi.neg_errno(@abi.EFAULT))
    }
    let old = proc.signals.get_action(signo)
    let _ = guest.write_u32(oldact_addr + 0, old.handler)
    let _ = guest.write_u32(oldact_addr + 4, old.flags)
    let _ = guest.write_u32(oldact_addr + 8, old.restorer)
    let _ = guest.write_u64(oldact_addr + 12, old.mask)
  }
  if act_addr != 0 {
    if !guest.in_bounds(act_addr, SIGACTION_SIZE) {
      return Done(@abi.neg_errno(@abi.EFAULT))
    }
    let action : @proc.SigAction = {
      handler: guest.read_u32(act_addr + 0).unwrap_or(0),
      flags: guest.read_u32(act_addr + 4).unwrap_or(0),
      restorer: guest.read_u32(act_addr + 8).unwrap_or(0),
      mask: guest.read_u64(act_addr + 12).unwrap_or(0L),
    }
    match proc.signals.set_action(signo, action) {
      Ok(_) => ()
      Err(e) => return Done(@abi.neg_errno(e))
    }
  }
  Done(0)
}

///|
fn Kernel::sys_rt_sigprocmask(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  how : Int32,
  set_addr : Int32,
  oldset_addr : Int32,
  sigsetsize : Int32,
) -> StepResult {
  ignore(self)
  if sigsetsize != 8 {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if oldset_addr != 0 {
    if !guest.in_bounds(oldset_addr, 8) {
      return Done(@abi.neg_errno(@abi.EFAULT))
    }
    let _ = guest.write_u64(oldset_addr, proc.signals.blocked)
  }
  if set_addr != 0 {
    let set = match guest.read_u64(set_addr) {
      Some(v) => v
      None => return Done(@abi.neg_errno(@abi.EFAULT))
    }
    match proc.signals.update_mask(how, set) {
      Ok(_) => ()
      Err(e) => return Done(@abi.neg_errno(e))
    }
  }
  Done(0)
}

///|
fn Kernel::sys_rt_sigpending(
  self : Kernel,
  proc : @proc.Process,
  guest : @mem.GuestMem,
  set_addr : Int32,
  sigsetsize : Int32,
) -> StepResult {
  ignore(self)
  if sigsetsize != 8 {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if !guest.in_bounds(set_addr, 8) {
    return Done(@abi.neg_errno(@abi.EFAULT))
  }
  let _ = guest.write_u64(set_addr, proc.signals.pending)
  Done(0)
}

///|
/// Deliver or queue `sig` for `target_pid` (called by `kill`/`tkill`/`tgkill`).
fn Kernel::send_signal(
  self : Kernel,
  target_pid : Int32,
  sig : Int32,
) -> StepResult {
  let target = match self.procs.get(target_pid) {
    Some(p) => p
    None => return Done(@abi.neg_errno(@abi.ESRCH))
  }
  if sig == 0 {
    return Done(0)
  }
  if sig < 1 || sig > @proc.MAX_SIGNALS {
    return Done(@abi.neg_errno(@abi.EINVAL))
  }
  if sig == @abi.SIGKILL {
    self.procs.exit_proc(target_pid, 128 + sig)
    return Done(0)
  }
  let action = target.signals.get_action(sig)
  if action.handler == @abi.SIG_IGN {
    return Done(0)
  }
  let is_blocked = (target.signals.blocked & (1L << (sig - 1))) != 0L
  if action.handler == @abi.SIG_DFL &&
    !is_blocked &&
    (
      sig == @abi.SIGTERM ||
      sig == @abi.SIGINT ||
      sig == @abi.SIGQUIT ||
      sig == @abi.SIGABRT
    ) {
    self.procs.exit_proc(target_pid, 128 + sig)
    return Done(0)
  }
  let _ = target.signals.queue_signal(sig)
  Done(0)
}
