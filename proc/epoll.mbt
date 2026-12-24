///|
/// Epoll interest list and instance management for readiness multiplexing,
/// supporting level-triggered, edge-triggered (`EPOLLET`), and `EPOLLONESHOT`.

///|
#derive(Debug, Eq)
pub(all) struct EpollInterest {
  fd : Int32
  mut events : Int32
  mut data : Int64
  mut last_ready : Int32
  mut armed : Bool
}

///|
/// Evaluate whether `current_rev` should be delivered under LT, `EPOLLET`,
/// and `EPOLLONESHOT` semantics, updating edge-tracking and armed state.
pub fn EpollInterest::poll_event(
  self : EpollInterest,
  current_rev : Int32,
) -> Int32 {
  if !self.armed {
    return 0
  }
  let is_et = (self.events & @abi.EPOLLET) != 0
  let is_oneshot = (self.events & @abi.EPOLLONESHOT) != 0
  let delivered = if is_et {
    let risen = current_rev & self.last_ready.lnot()
    self.last_ready = current_rev
    risen
  } else {
    self.last_ready = current_rev
    current_rev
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
) -> Result[Unit, Int32] {
  if self.interests.contains(fd) {
    return Err(@abi.EEXIST)
  }
  self.interests[fd] = { fd, events, data, last_ready: 0, armed: true, }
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
