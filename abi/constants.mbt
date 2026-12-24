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
