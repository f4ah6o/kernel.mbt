///|
/// Epoll interest list and instance management for readiness multiplexing.

///|
#derive(Debug, Eq)
pub(all) struct EpollInterest {
  fd : Int32
  mut events : Int32
  mut data : Int64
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
  self.interests[fd] = { fd, events, data, }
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
