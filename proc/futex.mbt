///|
/// Pure MoonBit Futex wait-queue table for thread synchronization and
/// SharedArrayBuffer `Atomics.wait`/`Atomics.notify` Worker bridges.

///|
#derive(Debug, Eq)
pub(all) struct FutexWaiter {
  pid : Int32
  bitset : Int32
}

///|
pub struct FutexTable {
  queues : Map[Int32, Array[FutexWaiter]]
  woken : Array[Int32]
}

///|
pub fn FutexTable::new() -> FutexTable {
  { queues: Map([]), woken: [], }
}

///|
/// Enqueue `pid` waiting on guest address `uaddr` with `bitset`.
pub fn FutexTable::enqueue(
  self : FutexTable,
  uaddr : Int32,
  pid : Int32,
  bitset : Int32,
) -> Unit {
  match self.queues.get(uaddr) {
    Some(q) => {
      for w in q {
        if w.pid == pid {
          return
        }
      }
      q.push({ pid, bitset, })
    }
    None => self.queues[uaddr] = [{ pid, bitset, }]
  }
}

///|
/// Wake up to `max_wake` waiters on `uaddr` whose bitset intersects `bitset`.
/// Woken PIDs are appended to `self.woken` for host notification.
pub fn FutexTable::wake(
  self : FutexTable,
  uaddr : Int32,
  max_wake : Int32,
  bitset : Int32,
) -> Int32 {
  if max_wake <= 0 || bitset == 0 {
    return 0
  }
  let q = match self.queues.get(uaddr) {
    Some(arr) => arr
    None => return 0
  }
  let mut woke = 0
  let remaining : Array[FutexWaiter] = []
  for w in q {
    if woke < max_wake && (w.bitset & bitset) != 0 {
      self.woken.push(w.pid)
      woke = woke + 1
    } else {
      remaining.push(w)
    }
  }
  if remaining.length() == 0 {
    self.queues.remove(uaddr)
  } else {
    self.queues[uaddr] = remaining
  }
  woke
}

///|
/// Wake up to `max_wake` waiters on `uaddr` and requeue up to `max_requeue`
/// remaining waiters onto `dst_uaddr`. Returns total woken + requeued count.
pub fn FutexTable::requeue(
  self : FutexTable,
  uaddr : Int32,
  dst_uaddr : Int32,
  max_wake : Int32,
  max_requeue : Int32,
) -> Int32 {
  let q = match self.queues.get(uaddr) {
    Some(arr) => arr
    None => return 0
  }
  let mut woke = 0
  let mut moved = 0
  let remaining : Array[FutexWaiter] = []
  let to_move : Array[FutexWaiter] = []
  for w in q {
    if woke < max_wake {
      self.woken.push(w.pid)
      woke = woke + 1
    } else if moved < max_requeue {
      to_move.push(w)
      moved = moved + 1
    } else {
      remaining.push(w)
    }
  }
  if remaining.length() == 0 {
    self.queues.remove(uaddr)
  } else {
    self.queues[uaddr] = remaining
  }
  if to_move.length() > 0 {
    match self.queues.get(dst_uaddr) {
      Some(dst) =>
        for w in to_move {
          dst.push(w)
        }
      None => self.queues[dst_uaddr] = to_move
    }
  }
  woke + moved
}

///|
/// Remove `pid` from all futex wait queues (called on process/thread exit).
pub fn FutexTable::remove_pid(self : FutexTable, pid : Int32) -> Unit {
  let empty_keys : Array[Int32] = []
  self.queues.each(fn(uaddr, q) {
    let mut found = false
    for w in q {
      if w.pid == pid {
        found = true
        break
      }
    }
    if found {
      let kept : Array[FutexWaiter] = []
      for w in q {
        if w.pid != pid {
          kept.push(w)
        }
      }
      if kept.length() == 0 {
        empty_keys.push(uaddr)
      } else {
        self.queues[uaddr] = kept
      }
    }
  })
  for k in empty_keys {
    self.queues.remove(k)
  }
}

///|
/// Number of currently queued waiters on `uaddr`.
pub fn FutexTable::waiter_count(self : FutexTable, uaddr : Int32) -> Int32 {
  match self.queues.get(uaddr) {
    Some(q) => q.length()
    None => 0
  }
}

///|
/// Drain all pending woken PIDs into `out` and return how many were drained.
pub fn FutexTable::drain_woken(self : FutexTable, out : Array[Int32]) -> Int32 {
  let n = self.woken.length()
  for pid in self.woken {
    out.push(pid)
  }
  self.woken.clear()
  n
}

///|
/// Total number of processes currently blocked in futex wait queues.
pub fn FutexTable::total_waiters(self : FutexTable) -> Int32 {
  let mut total = 0
  self.queues.each(fn(_addr, q) { total = total + q.length() })
  total
}
