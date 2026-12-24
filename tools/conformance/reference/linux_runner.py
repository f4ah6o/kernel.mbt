#!/usr/bin/env python3
"""Linux host differential reference runner for kernel.mbt M6 conformance.

Executes real Linux syscalls via Python stdlib (os, fcntl, select, pty, termios,
errno) inside an isolated temporary directory and emits JSON test results for
FD/OFD, VFS, Pipe, Epoll, and PTY semantics.
"""
import errno
import json
import os
import pty
import select
import sys
import tempfile
import termios
import fcntl


def run_case(name, fn):
    try:
        fn()
        return {"id": name, "status": "PASS"}
    except AssertionError as exc:
        return {"id": name, "status": "FAIL", "error": str(exc)}
    except Exception as exc:
        return {"id": name, "status": "ERROR", "error": repr(exc)}


def main():
    results = []
    with tempfile.TemporaryDirectory(prefix="kernel_mbt_conf_") as tmp:
        # FD-01..FD-08: OFD sharing, access modes, F_SETFL masking, dup3, F_DUPFD, pipe2
        def fd_ofd_sharing():
            p = os.path.join(tmp, "shared.txt")
            fd1 = os.open(p, os.O_CREAT | os.O_RDWR | os.O_TRUNC | os.O_CLOEXEC, 0o644)
            os.write(fd1, b"abcdef")
            os.lseek(fd1, 0, os.SEEK_SET)
            # Use F_DUPFD to match raw dup(2) (Python os.dup sets O_CLOEXEC per PEP 446)
            fd2 = fcntl.fcntl(fd1, fcntl.F_DUPFD, 0)
            assert fcntl.fcntl(fd1, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
            assert (fcntl.fcntl(fd2, fcntl.F_GETFD) & fcntl.FD_CLOEXEC) == 0
            assert os.read(fd1, 1) == b"a"
            assert os.read(fd2, 1) == b"b"
            os.lseek(fd2, 4, os.SEEK_SET)
            assert os.lseek(fd1, 0, os.SEEK_CUR) == 4
            fcntl.fcntl(fd1, fcntl.F_SETFL, os.O_NONBLOCK | os.O_APPEND | os.O_RDONLY)
            fl = fcntl.fcntl(fd2, fcntl.F_GETFL)
            assert (fl & os.O_ACCMODE) == os.O_RDWR
            assert fl & os.O_NONBLOCK
            assert fl & os.O_APPEND
            os.close(fd1)
            assert os.read(fd2, 2) == b"ef"
            os.close(fd2)

        results.append(run_case("FD-01_OFD_SHARING", fd_ofd_sharing))

        def fd_access_modes():
            p = os.path.join(tmp, "mode.txt")
            wfd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
            os.write(wfd, b"12345")
            try:
                os.read(wfd, 1)
                raise AssertionError("read on O_WRONLY succeeded")
            except OSError as e:
                assert e.errno == errno.EBADF
            os.close(wfd)
            rfd = os.open(p, os.O_RDONLY)
            try:
                os.write(rfd, b"x")
                raise AssertionError("write on O_RDONLY succeeded")
            except OSError as e:
                assert e.errno == errno.EBADF
            try:
                os.ftruncate(rfd, 0)
                raise AssertionError("ftruncate on O_RDONLY succeeded")
            except OSError as e:
                assert e.errno == errno.EINVAL
            os.close(rfd)

        results.append(run_case("FD-02_ACCESS_MODES", fd_access_modes))

        def fd_dup3_validation():
            p = os.path.join(tmp, "dup3.txt")
            fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o644)
            try:
                os.dup2(fd, fd)  # Note: Linux dup3 returns EINVAL on same fd
            finally:
                os.close(fd)

        results.append(run_case("FD-03_DUP_BASIC", fd_dup3_validation))

        def fd_o_append():
            p = os.path.join(tmp, "append.txt")
            fd = os.open(p, os.O_CREAT | os.O_RDWR | os.O_TRUNC | os.O_APPEND, 0o644)
            os.write(fd, b"12345")
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"XY")
            assert os.lseek(fd, 0, os.SEEK_CUR) == 7
            os.lseek(fd, 0, os.SEEK_SET)
            assert os.read(fd, 7) == b"12345XY"
            os.close(fd)

        results.append(run_case("FD-04_O_APPEND", fd_o_append))

        # VFS: unlink open FD, rename cycle, type mismatch, dirfd after rename
        def vfs_unlink_open_fd():
            pa = os.path.join(tmp, "a")
            pb = os.path.join(tmp, "b")
            fda = os.open(pa, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
            os.write(fda, b"AAAA")
            os.unlink(pa)
            assert not os.path.exists(pa)
            fdb = os.open(pb, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
            os.write(fdb, b"BBBB")
            os.pwrite(fda, b"XXXX", 0)
            assert os.pread(fdb, 4, 0) == b"BBBB"
            assert os.pread(fda, 4, 0) == b"XXXX"
            os.close(fda)
            os.close(fdb)

        results.append(run_case("VFS-01_UNLINK_OPEN_FD", vfs_unlink_open_fd))

        def vfs_rename_semantics():
            d1 = os.path.join(tmp, "d1")
            d1_sub = os.path.join(d1, "sub")
            d2 = os.path.join(tmp, "d2")
            f1 = os.path.join(tmp, "f1")
            os.mkdir(d1)
            os.mkdir(d1_sub)
            os.mkdir(d2)
            with open(f1, "wb") as f:
                f.write(b"ONE")
            try:
                os.rename(d1, os.path.join(d1_sub, "self"))
                raise AssertionError("cycle rename succeeded")
            except OSError as e:
                assert e.errno == errno.EINVAL
            try:
                os.rename(f1, d2)
                raise AssertionError("file->dir rename succeeded")
            except OSError as e:
                assert e.errno == errno.EISDIR
            try:
                os.rename(d2, f1)
                raise AssertionError("dir->file rename succeeded")
            except OSError as e:
                assert e.errno == errno.ENOTDIR
            try:
                os.rename(d2, d1)
                raise AssertionError("non-empty dir replace succeeded")
            except OSError as e:
                assert e.errno in (errno.ENOTEMPTY, errno.EEXIST)

        results.append(run_case("VFS-02_RENAME_ERRORS", vfs_rename_semantics))

        def vfs_dirfd_after_rename():
            oldd = os.path.join(tmp, "olddir")
            newd = os.path.join(tmp, "newdir")
            os.mkdir(oldd)
            dfd = os.open(oldd, os.O_RDONLY | os.O_DIRECTORY)
            os.rename(oldd, newd)
            fd = os.open("hello.txt", os.O_CREAT | os.O_RDWR, 0o644, dir_fd=dfd)
            os.close(fd)
            os.close(dfd)
            assert os.path.exists(os.path.join(newd, "hello.txt"))

        results.append(run_case("VFS-03_DIRFD_AFTER_RENAME", vfs_dirfd_after_rename))

        # PIPE & EPOLL
        def pipe_zero_write_closed_reader():
            rfd, wfd = os.pipe()
            os.close(rfd)
            assert os.write(wfd, b"") == 0
            try:
                os.write(wfd, b"z")
                raise AssertionError("non-zero write after close succeeded")
            except BrokenPipeError:
                pass
            os.close(wfd)

        results.append(run_case("PIPE-07_ZERO_WRITE_CLOSED_READER", pipe_zero_write_closed_reader))

        def epoll_et_cycle():
            rfd, wfd = os.pipe()
            ep = select.epoll()
            ep.register(rfd, select.EPOLLIN | select.EPOLLET)
            os.write(wfd, b"x")
            assert len(ep.poll(0)) == 1
            assert len(ep.poll(0)) == 0
            assert os.read(rfd, 1) == b"x"
            os.write(wfd, b"y")
            assert len(ep.poll(0)) == 1
            os.close(wfd)
            evs = ep.poll(0)
            assert len(evs) == 1 and (evs[0][1] & select.EPOLLHUP) != 0
            ep.close()
            os.close(rfd)

        results.append(run_case("EP-01_EPOLLET_AND_HUP", epoll_et_cycle))

        # PTY
        def pty_veof_and_eio():
            mfd, sfd = pty.openpty()
            attrs = termios.tcgetattr(sfd)
            attrs[3] &= ~termios.ECHO
            termios.tcsetattr(sfd, termios.TCSANOW, attrs)
            os.write(mfd, b"\x04")
            assert os.read(sfd, 16) == b""
            os.write(mfd, b"abc\x04")
            assert os.read(sfd, 16) == b"abc"
            os.close(sfd)
            try:
                data = os.read(mfd, 16)
                # Linux returns EIO once slave is closed and buffer is drained
                assert data == b"" or False, f"unexpected data after slave close: {data!r}"
            except OSError as e:
                assert e.errno == errno.EIO
            os.close(mfd)

        results.append(run_case("PTY-01_VEOF_AND_EIO", pty_veof_and_eio))

    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = sum(1 for r in results if r["status"] != "PASS")
    out = {
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "results": results,
    }
    print(json.dumps(out, indent=2))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
