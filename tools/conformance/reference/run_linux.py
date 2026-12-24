#!/usr/bin/env python3
"""Real Linux reference trace runner for kernel.mbt M6 Round 2 differential scenarios."""
import errno as errno_mod
import fcntl
import json
import os
import platform
import select
import shutil
import sys
import tempfile
from pathlib import Path


def err_name(e: int) -> str:
    return errno_mod.errorcode.get(e, f"ERRNO_{e}")


def run_scenario(sc: dict) -> dict:
    tmp = tempfile.mkdtemp(prefix="kmbt_ref_")
    orig_cwd = os.getcwd()
    os.chdir(tmp)
    env_fds: dict[str, int] = {}
    env_eps: dict[str, select.epoll] = {}
    trace_steps = []

    def norm_path(p: str) -> str:
        if p.startswith("/"):
            return os.path.join(tmp, p.lstrip("/"))
        return p

    try:
        for st in sc["steps"]:
            op = st["op"]
            try:
                if op == "mkdir":
                    os.mkdir(norm_path(st["path"]), st.get("mode", 0o755))
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "chdir":
                    os.chdir(norm_path(st["path"]))
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "rmdir":
                    os.rmdir(norm_path(st["path"]))
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "getcwd":
                    cur = os.getcwd()
                    rel = "/" + os.path.relpath(cur, tmp)
                    if rel == "/.":
                        rel = "/"
                    trace_steps.append({"op": op, "status": "ok", "path": rel})
                elif op == "open":
                    flags = 0
                    for f in st.get("flags", []):
                        flags |= getattr(os, f)
                    fd = os.open(norm_path(st["path"]), flags, st.get("mode", 0o644))
                    if "as" in st:
                        env_fds[st["as"]] = fd
                    trace_steps.append({"op": op, "status": "ok", "ret": 1})
                elif op == "dup":
                    fd = os.dup(env_fds[st["fd"]])
                    if "as" in st:
                        env_fds[st["as"]] = fd
                    trace_steps.append({"op": op, "status": "ok", "ret": 1})
                elif op == "pipe":
                    r, w = os.pipe()
                    env_fds[st["read_as"]] = r
                    env_fds[st["write_as"]] = w
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "write":
                    data = st["data"].encode("utf-8")
                    n = os.write(env_fds[st["fd"]], data)
                    trace_steps.append({"op": op, "status": "ok", "ret": n})
                elif op == "read":
                    data = os.read(env_fds[st["fd"]], st["count"])
                    trace_steps.append({"op": op, "status": "ok", "ret": len(data), "data_hex": data.hex()})
                elif op == "lseek":
                    whence = getattr(os, st.get("whence", "SEEK_SET"))
                    pos = os.lseek(env_fds[st["fd"]], st["offset"], whence)
                    trace_steps.append({"op": op, "status": "ok", "ret": pos})
                elif op == "fcntl_getfl":
                    fl = fcntl.fcntl(env_fds[st["fd"]], fcntl.F_GETFL)
                    trace_steps.append({"op": op, "status": "ok", "ret": fl & os.O_ACCMODE})
                elif op == "close":
                    os.close(env_fds[st["fd"]])
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "unlink":
                    os.unlink(norm_path(st["path"]))
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "rename":
                    os.rename(norm_path(st["old"]), norm_path(st["new"]))
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "epoll_create":
                    ep = select.epoll()
                    env_eps[st["as"]] = ep
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "epoll_add":
                    mask = 0
                    for m in st.get("events", []):
                        mask |= getattr(select, m)
                    env_eps[st["ep"]].register(env_fds[st["fd"]], mask)
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "epoll_del":
                    env_eps[st["ep"]].unregister(env_fds[st["fd"]])
                    trace_steps.append({"op": op, "status": "ok", "ret": 0})
                elif op == "epoll_wait":
                    ev = env_eps[st["ep"]].poll(0, st.get("maxevents", 4))
                    norm_ev = []
                    for _fd, mask in ev:
                        flags = []
                        if mask & select.EPOLLIN:
                            flags.append("EPOLLIN")
                        if mask & select.EPOLLOUT:
                            flags.append("EPOLLOUT")
                        if mask & select.EPOLLHUP:
                            flags.append("EPOLLHUP")
                        if mask & select.EPOLLERR:
                            flags.append("EPOLLERR")
                        norm_ev.append({"mask": flags})
                    trace_steps.append({"op": op, "status": "ok", "ret": len(norm_ev), "events": norm_ev})
                else:
                    raise ValueError(f"unsupported op: {op}")
            except OSError as e:
                trace_steps.append({"op": op, "status": "err", "errno": err_name(e.errno)})
    finally:
        for ep in env_eps.values():
            try:
                ep.close()
            except OSError:
                pass
        for fd in env_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        os.chdir(orig_cwd)
        shutil.rmtree(tmp, ignore_errors=True)

    return {"id": sc["id"], "domain": sc["domain"], "steps": trace_steps}


def main() -> int:
    sc_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("tools/conformance/scenarios/core_m6r2.json")
    data = json.loads(sc_path.read_text())
    out = {
        "runner": "run_linux.py",
        "platform": platform.platform(),
        "scenarios": [run_scenario(s) for s in data["scenarios"]],
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
