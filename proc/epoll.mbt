///|
/// Epoll interest list and instance management for readiness multiplexing,
/// supporting level-triggered, edge-triggered (`EPOLLET`) with generation
/// counters, `EPOLLONESHOT`, OFD-identity watch lifetime (weak reference to
/// `OpenFileDescription` keyed by `(fd, ofd_id)`), and round-robin fairness.

///|
pub(all) struct EpollInterest {
  fd : Int32
  ofd_id : Int32
  /// Non-owning reference to the registered `OpenFileDescription`.
  /// Epoll MUST NOT increment `ofd.refs`; when `ofd.refs <= 0`, the watch is stale.
  ofd : OpenFileDescription
  mut events : Int32
  mut data : Int64
  mut last_ready : Int32
  mut last_read_gen : Int32
  mut last_write_gen : Int32
  mut armed : Bool
}

///|
/// Evaluate whether `current_rev` should be delivered under LT, `EPOLLET`,
/// and `EPOLLONESHOT` semantics without generation counters.
pub fn EpollInterest::poll_event(
  self : EpollInterest,
  current_rev : Int32,
) -> Int32 {
  self.poll_event_gen(current_rev, self.last_read_gen, self.last_write_gen)
}

///|
/// Evaluate whether `current_rev` should be delivered under LT, `EPOLLET`
/// (with readiness generation counters to catch `empty -> write -> drain -> write`
/// transitions between `epoll_wait` calls), and `EPOLLONESHOT`.
/// `EPOLLHUP` and `EPOLLERR` are always delivered when present.
pub fn EpollInterest::poll_event_gen(
  self : EpollInterest,
  current_rev : Int32,
  read_gen : Int32,
  write_gen : Int32,
) -> Int32 {
  if !self.armed {
    return 0
  }
  let effective_rev = current_rev &
    (self.events | @abi.EPOLLHUP | @abi.EPOLLERR)
  let is_et = (self.events & @abi.EPOLLET) != 0
  let is_oneshot = (self.events & @abi.EPOLLONESHOT) != 0
  let delivered = if is_et {
    let mut risen = effective_rev & self.last_ready.lnot()
    if (effective_rev & @abi.EPOLLIN) != 0 && read_gen != self.last_read_gen {
      risen = risen | @abi.EPOLLIN
    }
    if (effective_rev & @abi.EPOLLOUT) != 0 && write_gen != self.last_write_gen {
      risen = risen | @abi.EPOLLOUT
    }
    self.last_ready = effective_rev
    self.last_read_gen = read_gen
    self.last_write_gen = write_gen
    risen
  } else {
    self.last_ready = effective_rev
    self.last_read_gen = read_gen
    self.last_write_gen = write_gen
    effective_rev
  }
  if delivered != 0 && is_oneshot {
    self.armed = false
  }
  delivered
}

///|
pub(all) struct EpollInstance {
  interests : Array[EpollInterest]
  mut poll_cursor : Int32
  mut refs : Int32
}

///|
pub fn EpollInstance::new() -> EpollInstance {
  { interests: [], poll_cursor: 0, refs: 1, }
}

///|
/// Register `(fd, ofd)` in the interest list.
/// Returns `EEXIST` if the exact `(fd, ofd.id)` pair is already registered.
/// Automatically allows reusing a numeric `fd` when it now refers to a different OFD.
pub fn EpollInstance::add(
  self : EpollInstance,
  fd : Int32,
  ofd : OpenFileDescription,
  events : Int32,
  data : Int64,
  read_gen~ : Int32 = 0,
  write_gen~ : Int32 = 0,
) -> Result[Unit, Int32] {
  for item in self.interests {
    if item.fd == fd && item.ofd_id == ofd.id {
      if item.ofd.refs > 0 {
        return Err(@abi.EEXIST)
      }
    }
  }
  self.interests.push({
    fd,
    ofd_id: ofd.id,
    ofd,
    events,
    data,
    last_ready: 0,
    last_read_gen: read_gen - 1,
    last_write_gen: write_gen - 1,
    armed: true,
  })
  Ok(())
}

///|
/// Modify an existing `(fd, ofd_id)` registration.
pub fn EpollInstance::modify(
  self : EpollInstance,
  fd : Int32,
  ofd_id : Int32,
  events : Int32,
  data : Int64,
) -> Result[Unit, Int32] {
  for item in self.interests {
    if item.fd == fd && item.ofd_id == ofd_id && item.ofd.refs > 0 {
      item.events = events
      item.data = data
      item.last_ready = 0
      item.last_read_gen = item.last_read_gen - 1
      item.last_write_gen = item.last_write_gen - 1
      item.armed = true
      return Ok(())
    }
  }
  Err(@abi.ENOENT)
}

///|
/// Remove an existing `(fd, ofd_id)` registration.
/// Deleting a duplicated descriptor whose `fd` differs from the registered `fd`
/// returns `ENOENT`, matching Linux `epoll_ctl(EPOLL_CTL_DEL)` semantics.
pub fn EpollInstance::remove(
  self : EpollInstance,
  fd : Int32,
  ofd_id : Int32,
) -> Result[Unit, Int32] {
  for i = 0; i < self.interests.length(); i = i + 1 {
    let item = self.interests[i]
    if item.fd == fd && item.ofd_id == ofd_id && item.ofd.refs > 0 {
      let _ = self.interests.remove(i)
      if self.poll_cursor > i {
        self.poll_cursor = self.poll_cursor - 1
      }
      if self.interests.is_empty() {
        self.poll_cursor = 0
      } else if self.poll_cursor >= self.interests.length() {
        self.poll_cursor = 0
      }
      return Ok(())
    }
  }
  Err(@abi.ENOENT)
}

///|
/// Drop all watches whose underlying `OpenFileDescription` has been closed (`refs <= 0`).
pub fn EpollInstance::prune_closed(self : EpollInstance) -> Unit {
  let mut i = 0
  while i < self.interests.length() {
    if self.interests[i].ofd.refs <= 0 {
      let _ = self.interests.remove(i)
      if self.poll_cursor > i {
        self.poll_cursor = self.poll_cursor - 1
      }
    } else {
      i = i + 1
    }
  }
  if self.interests.is_empty() || self.poll_cursor >= self.interests.length() {
    self.poll_cursor = 0
  }
}
