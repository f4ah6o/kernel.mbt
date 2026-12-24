///|
/// Zero-copy Loopback `AF_UNIX` and `AF_INET` Socket implementation backed by `RingPipe`.
/// Supports stream `socket`, `socketpair`, `bind`, `listen`, `accept`/`accept4`,
/// `connect`, `sendto`/`recvfrom`, `shutdown`, `getsockname`/`getpeername`, and `epoll`/`ppoll`.

///|
#derive(Debug, Eq)
pub(all) enum SocketAddr {
  Unix(String)
  Inet(Int32, Int32) // (ipv4_be, port)
}

///|
#derive(Debug, Eq)
pub(all) enum SocketState {
  Unbound
  Bound(SocketAddr)
  Listening(SocketAddr, Array[Int32]) // (addr, pending accepted server-side socket ids)
  Connected(Int32) // peer socket id
  Closed
}

///|
pub(all) struct Socket {
  domain : Int32
  sock_type : Int32
  mut state : SocketState
  mut local_addr : SocketAddr?
  mut peer_addr : SocketAddr?
  rx : RingPipe
  mut shut_rd : Bool
  mut shut_wr : Bool
  mut refs : Int32
  mut reuse_addr : Bool
}

///|
pub fn Socket::new(domain : Int32, sock_type : Int32) -> Socket {
  {
    domain,
    sock_type,
    state: Unbound,
    local_addr: None,
    peer_addr: None,
    rx: RingPipe::new(),
    shut_rd: false,
    shut_wr: false,
    refs: 1,
    reuse_addr: false,
  }
}

///|
pub fn Socket::pending_accepts(self : Socket) -> Int32 {
  match self.state {
    Listening(_, queue) => queue.length()
    _ => 0
  }
}

///|
pub fn Socket::close_rx_writer(self : Socket) -> Unit {
  self.rx.writers = 0
}
