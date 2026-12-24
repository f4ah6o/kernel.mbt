///|
/// Epoll interest list and instance management for readiness multiplexing,
/// supporting level-triggered, edge-triggered (`EPOLLET`) with generation
/// counters, `EPOLLONESHOT`, and OFD-identity watch lifetime.

///|
#derive(Debug, Eq)
pub(all) struct EpollInterest {
  fd : Int32
  ofd_id : Int32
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
pub struct EpollInstance {
  interests : Map[Int32, EpollInterest]
  mut refs : Int32
}

///|
pub fn EpollInstance::new() -> EpollInstance {
  { interests: Map([]), refs: 1, }
}

///|
pub fn EpollInstance::add(
  self : EpollInstance,
  fd : Int32,
  events : Int32,
  data : Int64,
  ofd_id~ : Int32 = 0,
  read_gen~ : Int32 = 0,
  write_gen~ : Int32 = 0,
) -> Result[Unit, Int32] {
  if self.interests.contains(fd) {
    return Err(@abi.EEXIST)
  }
  self.interests[fd] = {
    fd,
    ofd_id,
    events,
    data,
    last_ready: 0,
    last_read_gen: read_gen - 1,
    last_write_gen: write_gen - 1,
    armed: true,
  }
  Ok(())
}

///|
pub fn EpollInstance::modify(
  self : EpollInstance,
  fd : Int32,
  events : Int32,
  data : Int64,
) -> Result[Unit, Int32] {
  match self.interests.get(fd) {
    Some(item) => {
      item.events = events
      item.data = data
      item.last_ready = 0
      item.last_read_gen = item.last_read_gen - 1
      item.last_write_gen = item.last_write_gen - 1
      item.armed = true
      Ok(())
    }
    None => Err(@abi.ENOENT)
  }
}

///|
pub fn EpollInstance::remove(
  self : EpollInstance,
  fd : Int32,
) -> Result[Unit, Int32] {
  if !self.interests.contains(fd) {
    return Err(@abi.ENOENT)
  }
  self.interests.remove(fd)
  Ok(())
}
