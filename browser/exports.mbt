///|
/// Flat JS/ESM-friendly facade over a singleton `BrowserRuntime` session
/// for Web Worker + SharedArrayBuffer browser demos.

///|
priv struct DemoSession {
  mut rt : BrowserRuntime?
  mut msh_pid : Int32
  mut pty_id : Int32
}

///|
let session : DemoSession = { rt: None, msh_pid: -1, pty_id: -1, }

///|
fn ensure_rt() -> BrowserRuntime {
  match session.rt {
    Some(r) => r
    None => {
      let r = BrowserRuntime::new()
      session.rt = Some(r)
      r
    }
  }
}

///|
/// Boot a fresh `BrowserRuntime` + PTY + `rv32imac` `/bin/msh` ELF32 shell and return initial banner/prompt.
#export_name("demo_boot")
pub fn demo_boot(rows : Int32, cols : Int32) -> String {
  let rt = BrowserRuntime::new()
  session.rt = Some(rt)
  match rt.boot_msh(rows~, cols~) {
    Ok((pid, pty_id)) => {
      session.msh_pid = pid
      session.pty_id = pty_id
      rt.pty_drain_text(pty_id)
    }
    Err(e) => "boot error: errno=" + e.to_string() + "\n"
  }
}

///|
/// Send terminal keystrokes / command line into the active PTY and return resulting output.
#export_name("demo_pty_send")
pub fn demo_pty_send(input : String) -> String {
  let rt = ensure_rt()
  if session.msh_pid < 0 || session.pty_id < 0 {
    return ""
  }
  rt.pty_interact(session.msh_pid, session.pty_id, input, budget=500000)
}

///|
/// Resize the active PTY window.
#export_name("demo_pty_resize")
pub fn demo_pty_resize(rows : Int32, cols : Int32) -> Bool {
  let rt = ensure_rt()
  if session.pty_id < 0 {
    return false
  }
  rt.kernel.pty_resize(session.pty_id, rows, cols)
}

///|
/// Write a UTF-8 file into `MemFs`. Returns `0` on success or negative errno.
#export_name("demo_mount_file")
pub fn demo_mount_file(path : String, content : String) -> Int32 {
  let rt = ensure_rt()
  match rt.write_file_text(path, content) {
    Ok(_) => 0
    Err(e) => -e
  }
}

///|
/// Read a file from `MemFs` as text (returns empty string if not found).
#export_name("demo_read_file")
pub fn demo_read_file(path : String) -> String {
  let rt = ensure_rt()
  match rt.read_file_text(path) {
    Ok(s) => s
    Err(_) => ""
  }
}

///|
/// List directory entries joined by `\n`.
#export_name("demo_list_dir")
pub fn demo_list_dir(path : String) -> String {
  let rt = ensure_rt()
  match rt.list_dir(path) {
    Ok(xs) => {
      let sb = StringBuilder()
      for i = 0; i < xs.length(); i = i + 1 {
        if i > 0 {
          sb.write_char('\n')
        }
        sb.write_string(xs[i])
      }
      sb.to_string()
    }
    Err(_) => ""
  }
}

///|
/// Whether `SharedArrayBuffer` and `Atomics` are available in this runtime.
#export_name("demo_sab_supported")
pub fn demo_sab_supported() -> Bool {
  sab_is_supported()
}

///|
/// Execute a 64-byte SharedArrayBuffer Worker Bridge `SYS_GETPID` roundtrip and return `"state=<S> pid=<P>"`.
#export_name("demo_bridge_ping")
pub fn demo_bridge_ping() -> String {
  let rt = ensure_rt()
  let pid = if session.msh_pid > 0 {
    session.msh_pid
  } else {
    rt.kernel.spawn()
  }
  let (st, ret, detail) = rt.submit_bridge_syscall(pid, {
    nr: @abi.SYS_GETPID,
    a0: 0,
    a1: 0,
    a2: 0,
    a3: 0,
    a4: 0,
    a5: 0,
  })
  "state=" +
  st.to_string() +
  " pid=" +
  ret.to_string() +
  " woken=" +
  detail.to_string()
}

///|
/// Run a single micro-workload `iters` times inside the kernel for browser timing:
/// `kind`: 0=`getpid`, 1=`dispatch_batch(64)`, 2=`pipe 64KiB`, 3=`socketpair 64KiB`, 4=`mmap2+munmap 64KiB`, 5=`bridge 64B slot`.
/// Returns a checksum so dead-code elimination cannot remove the loop.
#export_name("demo_bench_op")
pub fn demo_bench_op(kind : Int32, iters : Int32) -> Int32 {
  let rt = BrowserRuntime::new()
  let pid = rt.kernel.spawn()
  let mut acc : Int32 = 0
  match kind {
    0 =>
      for _i = 0; _i < iters; _i = _i + 1 {
        match
          rt.kernel.dispatch(pid, rt.guest, @abi.SYS_GETPID, 0, 0, 0, 0, 0, 0) {
          Done(v) => acc = acc + v
          _ => ()
        }
      }
    1 => {
      let reqs : Array[@core.SyscallReq] = []
      for _j = 0; _j < 64; _j = _j + 1 {
        reqs.push({
          nr: @abi.SYS_GETPID,
          a0: 0,
          a1: 0,
          a2: 0,
          a3: 0,
          a4: 0,
          a5: 0,
        })
      }
      let res : Array[Int32] = []
      for _i = 0; _i < iters; _i = _i + 1 {
        match rt.kernel.dispatch_batch(pid, rt.guest, reqs, res) {
          Done(n) => acc = acc + n
          _ => ()
        }
      }
    }
    2 => {
      let _ = rt.kernel.dispatch(
        pid,
        rt.guest,
        @abi.SYS_PIPE2,
        0x2000,
        0,
        0,
        0,
        0,
        0,
      )
      let rfd = rt.guest.read_u32(0x2000).unwrap_or(3)
      let wfd = rt.guest.read_u32(0x2004).unwrap_or(4)
      for _i = 0; _i < iters; _i = _i + 1 {
        let _ = rt.kernel.dispatch(
          pid,
          rt.guest,
          @abi.SYS_WRITE,
          wfd,
          0x10000,
          65536,
          0,
          0,
          0,
        )
        match
          rt.kernel.dispatch(
            pid,
            rt.guest,
            @abi.SYS_READ,
            rfd,
            0x20000,
            65536,
            0,
            0,
            0,
          ) {
          Done(n) => acc = acc + n
          _ => ()
        }
      }
    }
    3 => {
      let _ = rt.kernel.dispatch(
        pid,
        rt.guest,
        @abi.SYS_SOCKETPAIR,
        @abi.AF_UNIX,
        @abi.SOCK_STREAM,
        0,
        0x2000,
        0,
        0,
      )
      let s0 = rt.guest.read_u32(0x2000).unwrap_or(3)
      let s1 = rt.guest.read_u32(0x2004).unwrap_or(4)
      for _i = 0; _i < iters; _i = _i + 1 {
        let _ = rt.kernel.dispatch(
          pid,
          rt.guest,
          @abi.SYS_SENDTO,
          s0,
          0x10000,
          65536,
          0,
          0,
          0,
        )
        match
          rt.kernel.dispatch(
            pid,
            rt.guest,
            @abi.SYS_RECVFROM,
            s1,
            0x20000,
            65536,
            0,
            0,
            0,
          ) {
          Done(n) => acc = acc + n
          _ => ()
        }
      }
    }
    4 =>
      for _i = 0; _i < iters; _i = _i + 1 {
        match
          rt.kernel.dispatch(
            pid,
            rt.guest,
            @abi.SYS_MMAP2,
            0,
            65536,
            @abi.PROT_READ | @abi.PROT_WRITE,
            @abi.MAP_PRIVATE | @abi.MAP_ANONYMOUS,
            -1,
            0,
          ) {
          Done(addr) => {
            acc = acc + addr
            let _ = rt.kernel.dispatch(
              pid,
              rt.guest,
              @abi.SYS_MUNMAP,
              addr,
              65536,
              0,
              0,
              0,
              0,
            )
          }
          _ => ()
        }
      }
    5 => {
      let req : @core.SyscallReq = {
        nr: @abi.SYS_GETPID,
        a0: 0,
        a1: 0,
        a2: 0,
        a3: 0,
        a4: 0,
        a5: 0,
      }
      for _i = 0; _i < iters; _i = _i + 1 {
        let (_, r, _) = rt.submit_bridge_syscall(pid, req)
        acc = acc + r
      }
    }
    _ => ()
  }
  acc
}
