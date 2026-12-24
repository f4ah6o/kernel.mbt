# Linux ABI Compatibility Matrix (M6 Round 2)

| Area | Feature | Status | Verified Against |
| --- | --- | --- | --- |
| FD / OFD | Shared offset & flags across `dup`/`dup3`/`F_DUPFD*` | Verified | `m6_fd_test.mbt`, `linux_runner.py`, `run_linux.py` |
| FD / OFD | `O_RDONLY` / `O_WRONLY` / `O_RDWR` enforcement (`EBADF`) | Verified | `m6_fd_test.mbt`, `run_linux.py` |
| Process | `CLONE_FILES` shared `FdTable` owner accounting & `execve` unshare | Verified | `m6r2_fdtable_test.mbt` (PR #10) |
| Process | `CLONE_FS` shared `FsContext` & `cwd_ino` inheritance on `clone` | Verified | `m6r2_fscontext_test.mbt` (PR #11) |
| VFS | Deleted `cwd` inode retention & `ENOENT` on `getcwd` / `O_CREAT` | Verified | `m6r2_fscontext_test.mbt`, `run_linux.py` |
| VFS | Ancestor rename reflected in `getcwd` | Verified | `m6_vfs_test.mbt`, `run_linux.py` |
| VFS | `renameat2(..., RENAME_WHITEOUT)` error code | Partial | Host Linux `/tmp` returned `EINVAL`; `kernel.mbt` returns `EPERM` |
| Epoll | Dup + `close(orig)` keeps watch alive; `DEL(dup)` returns `ENOENT` | Verified | `m6r2_epoll_test.mbt` (PR #12), `run_linux.py` |
| Epoll | Reused numeric `fd` accepts `EPOLL_CTL_ADD` for distinct OFD | Verified | `m6r2_epoll_test.mbt` (PR #12) |
| Epoll | Round-robin fairness under `maxevents` truncation | Verified | `m6r2_epoll_test.mbt` (PR #12) |
| PTY | Canonical mode, `VEOF`, backpressure | Verified | `m6_pty_test.mbt`, `linux_runner.py` |
