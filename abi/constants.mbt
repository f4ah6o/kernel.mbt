///|
/// Linux riscv32 / asm-generic syscall numbers (32-bit `long` ABI for wasm32/musl compatibility).

///|
pub const SYS_GETCWD : Int32 = 17

///|
pub const SYS_DUP : Int32 = 23

///|
pub const SYS_DUP3 : Int32 = 24

///|
pub const SYS_FCNTL64 : Int32 = 25

///|
pub const SYS_IOCTL : Int32 = 29

///|
pub const SYS_MKDIRAT : Int32 = 34

///|
pub const SYS_UNLINKAT : Int32 = 35

///|
pub const SYS_FTRUNCATE64 : Int32 = 46

///|
pub const SYS_FACCESSAT : Int32 = 48

///|
pub const SYS_CHDIR : Int32 = 49

///|
pub const SYS_OPENAT : Int32 = 56

///|
pub const SYS_CLOSE : Int32 = 57

///|
pub const SYS_PIPE2 : Int32 = 59

///|
pub const SYS_GETDENTS64 : Int32 = 61

///|
pub const SYS_LSEEK : Int32 = 62

///|
pub const SYS_READ : Int32 = 63

///|
pub const SYS_WRITE : Int32 = 64

///|
pub const SYS_READV : Int32 = 65

///|
pub const SYS_WRITEV : Int32 = 66

///|
pub const SYS_PREAD64 : Int32 = 67

///|
pub const SYS_PWRITE64 : Int32 = 68

///|
pub const SYS_PPOLL : Int32 = 73

///|
pub const SYS_NEWFSTATAT : Int32 = 79

///|
pub const SYS_FSTAT64 : Int32 = 80

///|
pub const SYS_EXIT : Int32 = 93

///|
pub const SYS_EXIT_GROUP : Int32 = 94

///|
pub const SYS_SET_TID_ADDRESS : Int32 = 96

///|
pub const SYS_KILL : Int32 = 129

///|
pub const SYS_UNAME : Int32 = 160

///|
pub const SYS_GETPID : Int32 = 172

///|
pub const SYS_GETPPID : Int32 = 173

///|
pub const SYS_GETUID : Int32 = 174

///|
pub const SYS_GETEUID : Int32 = 175

///|
pub const SYS_GETGID : Int32 = 176

///|
pub const SYS_GETEGID : Int32 = 177

///|
pub const SYS_GETTID : Int32 = 178

///|
pub const SYS_BRK : Int32 = 214

///|
pub const SYS_MUNMAP : Int32 = 215

///|
pub const SYS_MREMAP : Int32 = 216

///|
pub const SYS_MMAP2 : Int32 = 222

///|
pub const SYS_WAIT4 : Int32 = 260

///|
pub const SYS_RENAMEAT2 : Int32 = 276

///|
pub const SYS_GETRANDOM : Int32 = 278

///|
pub const SYS_STATX : Int32 = 291

///|
pub const SYS_CLOCK_GETTIME64 : Int32 = 403

///|
/// Linux errno values (returned negated as `-ERRNO` by syscalls).

///|
pub const EPERM : Int32 = 1

///|
pub const ENOENT : Int32 = 2

///|
pub const ESRCH : Int32 = 3

///|
pub const EINTR : Int32 = 4

///|
pub const EIO : Int32 = 5

///|
pub const EBADF : Int32 = 9

///|
pub const ECHILD : Int32 = 10

///|
pub const EAGAIN : Int32 = 11

///|
pub const ENOMEM : Int32 = 12

///|
pub const EACCES : Int32 = 13

///|
pub const EFAULT : Int32 = 14

///|
pub const EBUSY : Int32 = 16

///|
pub const EEXIST : Int32 = 17

///|
pub const ENOTDIR : Int32 = 20

///|
pub const EISDIR : Int32 = 21

///|
pub const EINVAL : Int32 = 22

///|
pub const EMFILE : Int32 = 24

///|
pub const ENOTTY : Int32 = 25

///|
pub const ENOSPC : Int32 = 28

///|
pub const ESPIPE : Int32 = 29

///|
pub const EPIPE : Int32 = 32

///|
pub const ERANGE : Int32 = 34

///|
pub const ENAMETOOLONG : Int32 = 36

///|
pub const ENOSYS : Int32 = 38

///|
pub const ENOTEMPTY : Int32 = 39

///|
/// Open flags (Linux asm-generic / riscv32).

///|
pub const O_ACCMODE : Int32 = 3

///|
pub const O_RDONLY : Int32 = 0

///|
pub const O_WRONLY : Int32 = 1

///|
pub const O_RDWR : Int32 = 2

///|
pub const O_CREAT : Int32 = 0o100

///|
pub const O_EXCL : Int32 = 0o200

///|
pub const O_TRUNC : Int32 = 0o1000

///|
pub const O_APPEND : Int32 = 0o2000

///|
pub const O_NONBLOCK : Int32 = 0o4000

///|
pub const O_DIRECTORY : Int32 = 0o200000

///|
pub const O_CLOEXEC : Int32 = 0o2000000

///|
pub const O_ASYNC : Int32 = 0o20000

///|
pub const O_DIRECT : Int32 = 0o40000

///|
pub const O_NOATIME : Int32 = 0o1000000

///|
/// File status flags preserved on Open File Description (`F_GETFL`).
pub const O_STATUS_MASK : Int32 = O_ACCMODE |
  O_APPEND |
  O_NONBLOCK |
  O_ASYNC |
  O_DIRECT |
  O_NOATIME

///|
/// Flags modifiable via `fcntl(F_SETFL)` (access mode and creation flags ignored).
pub const F_SETFL_MASK : Int32 = O_APPEND |
  O_NONBLOCK |
  O_ASYNC |
  O_DIRECT |
  O_NOATIME

///|
/// `renameat2(2)` flags.
pub const RENAME_NOREPLACE : Int32 = 1

///|
pub const RENAME_EXCHANGE : Int32 = 2

///|
pub const RENAME_WHITEOUT : Int32 = 4

///|
/// `openat` / `*at` special directory descriptor.
pub const AT_FDCWD : Int32 = -100

///|
pub const AT_REMOVEDIR : Int32 = 0x200

///|
/// `lseek` whence constants.

///|
pub const SEEK_SET : Int32 = 0

///|
pub const SEEK_CUR : Int32 = 1

///|
pub const SEEK_END : Int32 = 2

///|
/// File mode / type bits (`st_mode`).

///|
pub const S_IFMT : Int32 = 0o170000

///|
pub const S_IFIFO : Int32 = 0o010000

///|
pub const S_IFCHR : Int32 = 0o020000

///|
pub const S_IFDIR : Int32 = 0o040000

///|
pub const S_IFREG : Int32 = 0o100000

///|
/// `dirent64` d_type constants.

///|
pub const DT_UNKNOWN : Byte = b'\x00'

///|
pub const DT_FIFO : Byte = b'\x01'

///|
pub const DT_CHR : Byte = b'\x02'

///|
pub const DT_DIR : Byte = b'\x04'

///|
pub const DT_REG : Byte = b'\x08'

///|
/// `fcntl` commands.

///|
pub const F_DUPFD : Int32 = 0

///|
pub const F_GETFD : Int32 = 1

///|
pub const F_SETFD : Int32 = 2

///|
pub const F_GETFL : Int32 = 3

///|
pub const F_SETFL : Int32 = 4

///|
pub const F_DUPFD_CLOEXEC : Int32 = 1030

///|
pub const FD_CLOEXEC : Int32 = 1

///|
/// `ioctl` minimal TTY constants.

///|
pub const TCGETS : Int32 = 0x5401

///|
pub const TIOCGWINSZ : Int32 = 0x5413

///|
/// `poll` event flags.

///|
pub const POLLIN : Int32 = 0x0001

///|
pub const POLLOUT : Int32 = 0x0004

///|
pub const POLLERR : Int32 = 0x0008

///|
pub const POLLHUP : Int32 = 0x0010

///|
pub const POLLNVAL : Int32 = 0x0020

///|
/// `wait4` options.
pub const WNOHANG : Int32 = 1

///|
/// `clock_gettime64` clock IDs.

///|
pub const CLOCK_REALTIME : Int32 = 0

///|
pub const CLOCK_MONOTONIC : Int32 = 1

///|
/// `statx` mask bits.
pub const STATX_BASIC_STATS : Int32 = 0x07ff

///|
/// Standard file descriptors.

///|
pub const STDIN_FD : Int32 = 0

///|
pub const STDOUT_FD : Int32 = 1

///|
pub const STDERR_FD : Int32 = 2

///|
/// Page size (4 KiB).
pub const PAGE_SIZE : Int32 = 4096

///|
/// Negate an errno value into a Linux syscall error return.
pub fn neg_errno(err : Int32) -> Int32 {
  -err
}

///|
/// Milestone 2 Linux riscv32 / asm-generic syscall numbers.

///|
pub const SYS_EPOLL_CREATE1 : Int32 = 20

///|
pub const SYS_EPOLL_CTL : Int32 = 21

///|
pub const SYS_EPOLL_PWAIT : Int32 = 22

///|
pub const SYS_FCHDIR : Int32 = 50

///|
pub const SYS_EXECVE : Int32 = 221

///|
pub const SYS_MPROTECT : Int32 = 226

///|
/// Additional errno & `*at` flags.

///|
pub const ENOEXEC : Int32 = 8

///|
pub const AT_EMPTY_PATH : Int32 = 0x1000

///|
/// `epoll` constants (Linux asm-generic / riscv32).

///|
pub const EPOLL_CLOEXEC : Int32 = 0o2000000

///|
pub const EPOLL_CTL_ADD : Int32 = 1

///|
pub const EPOLL_CTL_DEL : Int32 = 2

///|
pub const EPOLL_CTL_MOD : Int32 = 3

///|
pub const EPOLLIN : Int32 = 0x0001

///|
pub const EPOLLOUT : Int32 = 0x0004

///|
pub const EPOLLERR : Int32 = 0x0008

///|
pub const EPOLLHUP : Int32 = 0x0010

///|
pub const EPOLLRDHUP : Int32 = 0x2000

///|
pub const EPOLLET : Int32 = -2147483648

///|
/// `mmap` / `mprotect` protection & mapping flags.

///|
pub const PROT_NONE : Int32 = 0

///|
pub const PROT_READ : Int32 = 1

///|
pub const PROT_WRITE : Int32 = 2

///|
pub const PROT_EXEC : Int32 = 4

///|
pub const MAP_SHARED : Int32 = 0x01

///|
pub const MAP_PRIVATE : Int32 = 0x02

///|
pub const MAP_FIXED : Int32 = 0x10

///|
pub const MAP_ANONYMOUS : Int32 = 0x20

///|
/// ELF auxiliary vector (`auxv`) keys.

///|
pub const AT_NULL : Int32 = 0

///|
pub const AT_PHDR : Int32 = 3

///|
pub const AT_PHENT : Int32 = 4

///|
pub const AT_PHNUM : Int32 = 5

///|
pub const AT_PAGESZ : Int32 = 6

///|
pub const AT_ENTRY : Int32 = 9

///|
pub const AT_RANDOM : Int32 = 25

///|
/// Milestone 3 Linux riscv32 / asm-generic syscall numbers.

///|
pub const SYS_FUTEX : Int32 = 98

///|
pub const SYS_SET_ROBUST_LIST : Int32 = 99

///|
pub const SYS_SCHED_YIELD : Int32 = 124

///|
pub const SYS_TKILL : Int32 = 130

///|
pub const SYS_TGKILL : Int32 = 131

///|
pub const SYS_CLONE : Int32 = 220

///|
/// Additional `epoll` flags.
pub const EPOLLONESHOT : Int32 = 0x40000000

///|
/// `futex` operations and flags.

///|
pub const FUTEX_WAIT : Int32 = 0

///|
pub const FUTEX_WAKE : Int32 = 1

///|
pub const FUTEX_REQUEUE : Int32 = 3

///|
pub const FUTEX_CMP_REQUEUE : Int32 = 4

///|
pub const FUTEX_WAIT_BITSET : Int32 = 9

///|
pub const FUTEX_WAKE_BITSET : Int32 = 10

///|
pub const FUTEX_PRIVATE_FLAG : Int32 = 128

///|
pub const FUTEX_CLOCK_REALTIME : Int32 = 256

///|
pub const FUTEX_CMD_MASK : Int32 = 127

///|
pub const FUTEX_BITSET_MATCH_ANY : Int32 = -1

///|
/// `clone` flags.

///|
pub const CLONE_VM : Int32 = 0x00000100

///|
pub const CLONE_FS : Int32 = 0x00000200

///|
pub const CLONE_FILES : Int32 = 0x00000400

///|
pub const CLONE_THREAD : Int32 = 0x00010000

///|
pub const CLONE_SETTLS : Int32 = 0x00080000

///|
pub const CLONE_PARENT_SETTID : Int32 = 0x00100000

///|
pub const CLONE_CHILD_CLEARTID : Int32 = 0x00200000

///|
pub const CLONE_CHILD_SETTID : Int32 = 0x01000000

///|
/// Zero-copy SharedArrayBuffer / Worker Bridge 64-byte control slot constants.

///|
pub const BRIDGE_SLOT_SIZE : Int32 = 64

///|
pub const BRIDGE_IDLE : Int32 = 0

///|
pub const BRIDGE_SUBMITTED : Int32 = 1

///|
pub const BRIDGE_DONE : Int32 = 2

///|
pub const BRIDGE_BLOCKED : Int32 = 3

///|
pub const BRIDGE_EXITED : Int32 = 4

///|
pub const BRIDGE_REASON_NONE : Int32 = 0

///|
pub const BRIDGE_REASON_PIPE_READ : Int32 = 1

///|
pub const BRIDGE_REASON_PIPE_WRITE : Int32 = 2

///|
pub const BRIDGE_REASON_WAIT_CHILD : Int32 = 3

///|
pub const BRIDGE_REASON_POLL : Int32 = 4

///|
pub const BRIDGE_REASON_EPOLL : Int32 = 5

///|
pub const BRIDGE_REASON_FUTEX : Int32 = 6

///|
/// Milestone 4 Linux riscv32 / asm-generic syscall numbers (sockets & signals).

///|
pub const SYS_RT_SIGACTION : Int32 = 134

///|
pub const SYS_RT_SIGPROCMASK : Int32 = 135

///|
pub const SYS_RT_SIGPENDING : Int32 = 136

///|
pub const SYS_RT_SIGRETURN : Int32 = 139

///|
pub const SYS_SOCKET : Int32 = 198

///|
pub const SYS_SOCKETPAIR : Int32 = 199

///|
pub const SYS_BIND : Int32 = 200

///|
pub const SYS_LISTEN : Int32 = 201

///|
pub const SYS_ACCEPT : Int32 = 202

///|
pub const SYS_CONNECT : Int32 = 203

///|
pub const SYS_GETSOCKNAME : Int32 = 204

///|
pub const SYS_GETPEERNAME : Int32 = 205

///|
pub const SYS_SENDTO : Int32 = 206

///|
pub const SYS_RECVFROM : Int32 = 207

///|
pub const SYS_SETSOCKOPT : Int32 = 208

///|
pub const SYS_GETSOCKOPT : Int32 = 209

///|
pub const SYS_SHUTDOWN : Int32 = 210

///|
pub const SYS_ACCEPT4 : Int32 = 242

///|
/// Additional socket errno values.

///|
pub const ENOTSOCK : Int32 = 88

///|
pub const EDESTADDRREQ : Int32 = 89

///|
pub const EMSGSIZE : Int32 = 90

///|
pub const EOPNOTSUPP : Int32 = 95

///|
pub const EAFNOSUPPORT : Int32 = 97

///|
pub const EADDRINUSE : Int32 = 98

///|
pub const EADDRNOTAVAIL : Int32 = 99

///|
pub const ECONNRESET : Int32 = 104

///|
pub const EISCONN : Int32 = 106

///|
pub const ENOTCONN : Int32 = 107

///|
pub const ECONNREFUSED : Int32 = 111

///|
/// Socket domains, types, flags, and options.

///|
pub const AF_UNIX : Int32 = 1

///|
pub const AF_INET : Int32 = 2

///|
pub const SOCK_STREAM : Int32 = 1

///|
pub const SOCK_DGRAM : Int32 = 2

///|
pub const SOCK_TYPE_MASK : Int32 = 0xf

///|
pub const SOCK_NONBLOCK : Int32 = 0o4000

///|
pub const SOCK_CLOEXEC : Int32 = 0o2000000

///|
pub const SHUT_RD : Int32 = 0

///|
pub const SHUT_WR : Int32 = 1

///|
pub const SHUT_RDWR : Int32 = 2

///|
pub const SOL_SOCKET : Int32 = 1

///|
pub const SO_REUSEADDR : Int32 = 2

///|
pub const SO_ERROR : Int32 = 4

///|
pub const S_IFSOCK : Int32 = 0o140000

///|
/// POSIX signal numbers and flags.

///|
pub const SIGHUP : Int32 = 1

///|
pub const SIGINT : Int32 = 2

///|
pub const SIGQUIT : Int32 = 3

///|
pub const SIGILL : Int32 = 4

///|
pub const SIGABRT : Int32 = 6

///|
pub const SIGKILL : Int32 = 9

///|
pub const SIGUSR1 : Int32 = 10

///|
pub const SIGSEGV : Int32 = 11

///|
pub const SIGUSR2 : Int32 = 12

///|
pub const SIGPIPE : Int32 = 13

///|
pub const SIGALRM : Int32 = 14

///|
pub const SIGTERM : Int32 = 15

///|
pub const SIGCHLD : Int32 = 17

///|
pub const SIGCONT : Int32 = 18

///|
pub const SIGSTOP : Int32 = 19

///|
pub const SIG_DFL : Int32 = 0

///|
pub const SIG_IGN : Int32 = 1

///|
pub const SIG_BLOCK : Int32 = 0

///|
pub const SIG_UNBLOCK : Int32 = 1

///|
pub const SIG_SETMASK : Int32 = 2

///|
pub const SA_RESTORER : Int32 = 0x04000000

///|
/// Additional Worker Bridge wait reason codes for sockets.

///|
pub const BRIDGE_REASON_SOCK_READ : Int32 = 7

///|
pub const BRIDGE_REASON_SOCK_WRITE : Int32 = 8

///|
pub const BRIDGE_REASON_SOCK_ACCEPT : Int32 = 9

///|
/// Milestone 5 PTY / TTY ioctl & termios constants (Linux asm-generic / riscv32).

///|
pub const TCSETS : Int32 = 0x5402

///|
pub const TCSETSW : Int32 = 0x5403

///|
pub const TCSETSF : Int32 = 0x5404

///|
pub const TIOCGPGRP : Int32 = 0x540F

///|
pub const TIOCSPGRP : Int32 = 0x5410

///|
pub const TIOCSWINSZ : Int32 = 0x5414

///|
pub const FIONREAD : Int32 = 0x541B

///|
pub const TIOCGPTN : Int32 = -2147200208 // 0x80045430

///|
pub const TIOCSPTLCK : Int32 = 0x40045431

///|
/// `termios` flags (`c_iflag`, `c_oflag`, `c_lflag`, `c_cc` indices).

///|
pub const ICRNL : Int32 = 0o000400

///|
pub const OPOST : Int32 = 0o000001

///|
pub const ONLCR : Int32 = 0o000004

///|
pub const ISIG : Int32 = 0o000001

///|
pub const ICANON : Int32 = 0o000002

///|
pub const ECHO : Int32 = 0o000010

///|
pub const ECHOE : Int32 = 0o000020

///|
pub const ECHOK : Int32 = 0o000040

///|
pub const VINTR : Int32 = 0

///|
pub const VERASE : Int32 = 2

///|
pub const VEOF : Int32 = 4

///|
pub const VMIN : Int32 = 6

///|
pub const NCCS : Int32 = 19

///|
/// Size of Linux asm-generic `struct termios` (4*4 + 1 + 19 = 36 bytes).
pub const TERMIOS_SIZE : Int32 = 36

///|
pub const BRIDGE_REASON_PTY_READ : Int32 = 10

///|
pub const BRIDGE_REASON_PTY_WRITE : Int32 = 11
