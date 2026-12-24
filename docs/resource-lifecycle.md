# Resource Lifecycle & Ownership Model

M6 Round 2 separates descriptor-table ownership, filesystem-context ownership,
open-file-description lifetime, and epoll watch identity:

| Resource | Owner Type | Counter | Shared By | Reclaimed When |
| --- | --- | --- | --- | --- |
| Descriptor table | `FdTable` | `owners : Int32` | `CLONE_FILES` | `exit_proc` decrements `owners` to `<= 0` |
| Filesystem context | `FsContext` | `owners : Int32` | `CLONE_FS` | `exit_proc` decrements `owners` to `<= 0` |
| Open file description | `OpenFileDescription` | `refs : Int32` | `dup`, `dup3`, `F_DUPFD*`, non-`CLONE_FILES` `clone` | Last FD slot referencing the OFD closes |
| Inode | `Inode` | `nlink` + `open_refs` | Directory entries, open OFDs, `FsContext.cwd_ino` | `nlink <= 0 && open_refs <= 0` |
| Epoll watch | `EpollInterest` | Non-owning weak ref to `ofd` | Registered `(fd, ofd_id)` only | `ofd.refs <= 0` or `EPOLL_CTL_DEL(fd, ofd_id)` |

## Key Invariants

- **`CLONE_FILES`**: shares `FdTable` without inflating `OpenFileDescription.refs`.
  Exiting one process decrements `FdTable.owners`; remaining FDs are released only
  when the final owner exits. `execve` unshares before `close_cloexec` when `owners > 1`.
- **`CLONE_FS`**: shares `FsContext` (`cwd`, `cwd_ino`, `root_ino`, `umask`) while
  holding a single inode retention on `cwd_ino`. Non-`CLONE_FS` `clone` clones
  `FsContext` and retains `cwd_ino` independently.
- **Deleted `cwd`**: `rmdir(cwd)` leaves `nlink == 0` while `open_refs > 0`,
  preventing inode slot reuse. `getcwd` and `openat(O_CREAT)` / `mkdirat` inside
  the unlinked directory return `ENOENT`.
- **Epoll identity**: watches are keyed by `(fd, ofd_id)` and hold a non-owning
  reference to `OpenFileDescription`. Closing the originally registered descriptor
  does not drop the watch while a duplicated descriptor keeps `ofd.refs > 0`.
  `EPOLL_CTL_DEL(dup)` returns `ENOENT`, matching Linux.
