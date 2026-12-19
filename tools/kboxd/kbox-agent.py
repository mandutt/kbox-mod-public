#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""kbox guest agent: PID 1 resident command runner inside a kbox guest.

Uses os.fork()+os.execve() directly (Python subprocess/posix_spawn is not
vpid-safe in kbox).  Each job carries KBOX_AGENT_JOB=<id> in its environment;
cleanup scans guest /proc for that marker instead of relying on killpg(),
which is not translated for vpids.
"""
import base64
import ctypes
import json
import os
import selectors
import signal
import struct
import sys
import time

STDIN_FD = 0
STDOUT_FD = 1
MAX_FRAME = 16 * 1024 * 1024
CHUNK = 65536
JOB_MARKER = "KBOX_AGENT_JOB"


def write_all(fd, data):
    view = memoryview(data)
    while view:
        try:
            n = os.write(fd, view)
        except InterruptedError:
            continue
        if n <= 0:
            raise OSError("short write")
        view = view[n:]


def send_frame(obj):
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    write_all(STDOUT_FD, struct.pack(">I", len(data)) + data)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def resolve_prog(prog, env):
    if "/" in prog:
        return prog
    path = env.get("PATH", "/usr/bin:/bin")
    for d in path.split(":"):
        cand = os.path.join(d or ".", prog)
        try:
            if os.access(cand, os.X_OK) and not os.path.isdir(cand):
                return cand
        except OSError:
            pass
    return prog


def read_proc_entries():
    """Return {pid: (ppid, marker)} for guest processes."""
    out = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return out
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        ppid = None
        try:
            with open("/proc/%d/stat" % pid, "rb") as f:
                data = f.read()
            # comm may contain spaces/parens; use last ')'.
            rp = data.rfind(b")")
            rest = data[rp + 2:].split() if rp >= 0 else []
            if len(rest) >= 2:
                ppid = int(rest[1])
        except Exception:
            pass
        marker = ""
        try:
            with open("/proc/%d/environ" % pid, "rb") as f:
                env = f.read().split(b"\0")
            prefix = (JOB_MARKER + "=").encode()
            for item in env:
                if item.startswith(prefix):
                    marker = item[len(prefix):].decode("utf-8", "replace")
                    break
        except Exception:
            pass
        out[pid] = (ppid, marker)
    return out


class Agent:
    def __init__(self):
        self.sel = selectors.DefaultSelector()
        self.inbuf = bytearray()
        self.jobs = {}          # id -> job dict
        self.jobs_by_pid = {}   # root pid -> job dict
        self.stop = False

    def handle_signal(self, signo, _frame):
        self.stop = True

    def job_pids(self, job):
        entries = read_proc_entries()
        pids = set()
        jid = job["id"]
        root = job.get("pid")
        if root in entries:
            pids.add(root)
        for pid, (_ppid, marker) in entries.items():
            if marker == jid:
                pids.add(pid)
        # Expand descendants as well (e.g. env scrubbed by a child).
        changed = True
        while changed:
            changed = False
            for pid, (ppid, _marker) in entries.items():
                if ppid in pids and pid not in pids:
                    pids.add(pid)
                    changed = True
        pids.discard(1)  # never kill the agent itself
        pids.discard(os.getpid())
        return pids

    def signal_job(self, job, sig):
        for pid in self.job_pids(job):
            if pid == job.get("pid") and job.get("reaped"):
                continue
            try:
                os.kill(pid, sig)
            except OSError:
                pass

    def begin_kill(self, job, timed_out=False, cancelled=False):
        if timed_out:
            job["timed_out"] = True
        if cancelled:
            job["cancelled"] = True
        if not job["term_sent"]:
            job["term_sent"] = True
            self.signal_job(job, signal.SIGTERM)
            job["kill_at"] = time.monotonic() + 0.5

    def reap_all(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid <= 0:
                break
            job = self.jobs_by_pid.pop(pid, None)
            if job is not None:
                job["status"] = status
                job["reaped"] = True

    def finish_job(self, jid):
        job = self.jobs.pop(jid, None)
        if not job:
            return
        status = job.get("status")
        if status is None:
            # Should not happen, but do not leave a child untracked.
            try:
                pid, status = os.waitpid(job["pid"], 0)
                job["status"] = status
            except ChildProcessError:
                status = 0
        code = None
        sig = 0
        if os.WIFEXITED(status):
            code = os.WEXITSTATUS(status)
        elif os.WIFSIGNALED(status):
            sig = os.WTERMSIG(status)
        send_frame({
            "t": "exit", "id": jid, "code": code, "signal": sig,
            "timed_out": bool(job["timed_out"]),
            "cancelled": bool(job["cancelled"]),
        })
        for fd in job.get("fds", []):
            try:
                self.sel.unregister(fd)
            except Exception:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        if job.get("stdin_fd") is not None:
            try:
                self.sel.unregister(job["stdin_fd"])
            except Exception:
                pass
            try:
                os.close(job["stdin_fd"])
            except OSError:
                pass
            job["stdin_fd"] = None

    def start_job(self, req):
        jid = str(req.get("id", ""))
        argv = req.get("argv")
        if not isinstance(argv, list) or not argv:
            send_frame({"t": "error", "id": jid, "error": "empty argv"})
            return
        argv = [str(a) for a in argv]
        env = os.environ.copy()
        extra = req.get("env") or {}
        if isinstance(extra, dict):
            for k, v in extra.items():
                env[str(k)] = str(v)
        env[JOB_MARKER] = jid
        cwd = req.get("cwd") or "/"
        stdin_b64 = req.get("stdin_b64")
        stdin_data = None
        if stdin_b64 is not None:
            try:
                stdin_data = base64.b64decode(stdin_b64)
            except Exception as exc:
                send_frame({"t": "error", "id": jid, "error": "bad stdin: %s" % exc})
                return
        timeout_ms = req.get("timeout_ms")
        deadline = None
        if isinstance(timeout_ms, (int, float)) and timeout_ms > 0:
            deadline = time.monotonic() + timeout_ms / 1000.0
        prog = resolve_prog(argv[0], env)
        # Build pipes before fork.
        stdin_r = stdin_w = None
        if stdin_data is not None:
            stdin_r, stdin_w = os.pipe()
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        try:
            pid = os.fork()
        except OSError as exc:
            send_frame({"t": "error", "id": jid, "error": "fork: %s" % exc})
            for fd in (stdin_r, stdin_w, out_r, out_w, err_r, err_w):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            return
        if pid == 0:
            # ----- child -----
            try:
                if stdin_r is not None:
                    os.dup2(stdin_r, 0)
                else:
                    dn = os.open("/dev/null", os.O_RDONLY)
                    os.dup2(dn, 0)
                os.dup2(out_w, 1)
                os.dup2(err_w, 2)
                os.closerange(3, 1024)
                os.chdir(cwd)
                os.execve(prog, argv, env)
            except BaseException as exc:
                try:
                    os.write(2, ("kbox-agent: %s\n" % exc).encode("utf-8", "replace"))
                except Exception:
                    pass
                os._exit(127)
        # ----- parent -----
        if stdin_r is not None:
            try:
                os.close(stdin_r)
            except OSError:
                pass
        os.close(out_w)
        os.close(err_w)
        job = {
            "id": jid, "pid": pid, "deadline": deadline, "kill_at": None,
            "term_sent": False, "timed_out": False, "cancelled": False,
            "stdout_eof": False, "stderr_eof": False, "status": None,
            "reaped": False, "stdin_data": stdin_data, "stdin_fd": None,
            "fds": [out_r, err_r],
        }
        self.jobs[jid] = job
        self.jobs_by_pid[pid] = job
        send_frame({"t": "started", "id": jid, "pid": pid})
        os.set_blocking(out_r, False)
        os.set_blocking(err_r, False)
        self.sel.register(out_r, selectors.EVENT_READ, ("pipe", jid, "stdout", out_r))
        self.sel.register(err_r, selectors.EVENT_READ, ("pipe", jid, "stderr", err_r))
        if stdin_data is not None:
            if not stdin_data:
                try:
                    os.close(stdin_w)
                except OSError:
                    pass
            else:
                os.set_blocking(stdin_w, False)
                job["stdin_fd"] = stdin_w
                self.sel.register(stdin_w, selectors.EVENT_WRITE, ("stdin_job", jid, stdin_w))

    def handle_frame(self, req):
        t = req.get("t")
        if t == "exec":
            self.start_job(req)
        elif t == "cancel":
            jid = str(req.get("id", ""))
            job = self.jobs.get(jid)
            if job:
                self.begin_kill(job, cancelled=True)
        elif t == "ping":
            send_frame({"t": "pong", "id": str(req.get("id", "")), "pid": os.getpid()})
        elif t == "shutdown":
            self.stop = True
        else:
            send_frame({"t": "error", "id": str(req.get("id", "")), "error": "unknown op"})

    def drain_stdin(self):
        try:
            data = os.read(STDIN_FD, 65536)
        except BlockingIOError:
            return
        except OSError:
            self.stop = True
            return
        if not data:
            self.stop = True
            return
        self.inbuf.extend(data)
        while len(self.inbuf) >= 4:
            n = struct.unpack(">I", bytes(self.inbuf[:4]))[0]
            if n > MAX_FRAME:
                self.stop = True
                return
            if len(self.inbuf) < 4 + n:
                return
            payload = bytes(self.inbuf[4:4 + n])
            del self.inbuf[:4 + n]
            try:
                req = json.loads(payload.decode("utf-8"))
            except Exception as exc:
                send_frame({"t": "error", "id": "", "error": "bad json: %s" % exc})
                continue
            self.handle_frame(req)

    def handle_pipe(self, jid, key, fd):
        job = self.jobs.get(jid)
        if not job:
            try:
                self.sel.unregister(fd)
            except Exception:
                pass
            return
        try:
            data = os.read(fd, CHUNK)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if data:
            send_frame({"t": key, "id": jid, "data": b64(data)})
            return
        job[key + "_eof"] = True
        try:
            self.sel.unregister(fd)
        except Exception:
            pass

    def handle_stdin_job(self, jid, fd):
        job = self.jobs.get(jid)
        if not job or job.get("stdin_fd") is None:
            return
        data = job.get("stdin_data") or b""
        if data:
            try:
                n = os.write(fd, data)
            except BlockingIOError:
                return
            except OSError:
                n = len(data)
            data = data[n:]
            job["stdin_data"] = data
        if not data:
            try:
                self.sel.unregister(fd)
            except Exception:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
            job["stdin_fd"] = None

    def run(self):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
        except Exception:
            pass
        signal.signal(signal.SIGTERM, self.handle_signal)
        signal.signal(signal.SIGINT, self.handle_signal)
        os.set_blocking(STDIN_FD, False)
        self.sel.register(STDIN_FD, selectors.EVENT_READ, ("stdin",))
        send_frame({"t": "ready", "pid": os.getpid(), "uname": os.uname().release})
        while not self.stop:
            self.reap_all()
            now = time.monotonic()
            for job in list(self.jobs.values()):
                if job["deadline"] is not None and not job["term_sent"] and now >= job["deadline"]:
                    self.begin_kill(job, timed_out=True)
                if job["kill_at"] is not None and now >= job["kill_at"]:
                    self.signal_job(job, signal.SIGKILL)
                    job["kill_at"] = None
                if job["status"] is not None:
                    # Leader exited: clean up background descendants.
                    if not job.get("post_kill"):
                        job["post_kill"] = True
                        self.signal_job(job, signal.SIGKILL)
                    if job["stdout_eof"] and job["stderr_eof"]:
                        self.finish_job(job["id"])
            try:
                events = self.sel.select(0.05)
            except InterruptedError:
                continue
            for key, _mask in events:
                kind = key.data[0]
                if kind == "stdin":
                    self.drain_stdin()
                elif kind == "pipe":
                    self.handle_pipe(key.data[1], key.data[2], key.data[3])
                elif kind == "stdin_job":
                    self.handle_stdin_job(key.data[1], key.data[2])
            self.reap_all()
            for jid, job in list(self.jobs.items()):
                if job["status"] is not None:
                    if not job.get("post_kill"):
                        job["post_kill"] = True
                        self.signal_job(job, signal.SIGKILL)
                    if job["stdout_eof"] and job["stderr_eof"]:
                        self.finish_job(jid)
        for job in list(self.jobs.values()):
            self.signal_job(job, signal.SIGKILL)
        for job in list(self.jobs.values()):
            try:
                os.waitpid(job["pid"], 0)
            except Exception:
                pass
        self.jobs.clear()
        return 0


if __name__ == "__main__":
    try:
        sys.exit(Agent().run())
    except KeyboardInterrupt:
        sys.exit(0)
