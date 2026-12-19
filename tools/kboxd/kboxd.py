#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""kboxd — resident host daemon for a single persistent kbox guest.

The daemon starts kbox once (through untraced-exec on proot sandbox), keeps a guest
Python agent alive as PID 1, and exposes a small Unix-socket JSON protocol for
running commands in the guest.
"""
import base64
import ctypes
import errno
import fcntl
import json
import os
import select
import selectors
import signal
import socket
import struct
import subprocess
import sys
import time
import uuid

MAX_FRAME = 16 * 1024 * 1024
PR_SET_CHILD_SUBREAPER = 36


def log(msg):
    sys.stderr.write("[kboxd %s] %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), msg))
    sys.stderr.flush()


def pack_frame(obj):
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(data)) + data


def write_all_fd(fd, data):
    view = memoryview(data)
    while view:
        try:
            n = os.write(fd, view)
        except InterruptedError:
            continue
        if n <= 0:
            raise OSError("short write")
        view = view[n:]


def send_all_sock(sock, data):
    view = memoryview(data)
    while view:
        try:
            n = sock.send(view)
        except InterruptedError:
            continue
        except BlockingIOError:
            select.select([], [sock], [], 1.0)
            continue
        if n <= 0:
            raise OSError("socket closed")
        view = view[n:]


def parse_frames(buf):
    frames = []
    while len(buf) >= 4:
        n = struct.unpack(">I", bytes(buf[:4]))[0]
        if n > MAX_FRAME:
            raise ValueError("frame too large")
        if len(buf) < 4 + n:
            break
        payload = bytes(buf[4:4 + n])
        del buf[:4 + n]
        frames.append(json.loads(payload.decode("utf-8")))
    return frames


BIN_EXEC = 1
BIN_CANCEL = 2
BIN_PING = 3
BIN_SHUTDOWN = 4
BIN_READY = 10
BIN_STARTED = 11
BIN_STDOUT = 12
BIN_STDERR = 13
BIN_EXIT = 14
BIN_ERROR = 15
BIN_PONG = 16
MAX_AGENT_FRAME = 64 * 1024 * 1024

# Binary client protocol (kboxctl <-> kboxd); JSON remains supported for
# status/ping/stop/cancel and for the Python test clients.
CLI_EXEC = 1
CLI_CANCEL = 2
CLI_STARTED = 11
CLI_STDOUT = 12
CLI_STDERR = 13
CLI_EXIT = 14
CLI_ERROR = 15


def _bput_u32(buf, v):
    buf += struct.pack(">I", int(v) & 0xffffffff)


def _bput_str(buf, s):
    b = str(s).encode("utf-8")
    _bput_u32(buf, len(b))
    buf += b


def _bget_u32(payload, off):
    if off + 4 > len(payload):
        raise ValueError("truncated u32")
    return struct.unpack_from(">I", payload, off)[0], off + 4


def _bget_str(payload, off):
    n, off = _bget_u32(payload, off)
    if off + n > len(payload):
        raise ValueError("truncated str")
    return payload[off:off + n].decode("utf-8", "replace"), off + n


def pack_bin_request(obj):
    t = obj.get("t")
    payload = bytearray()
    if t == "exec":
        mtype = BIN_EXEC
        _bput_str(payload, obj.get("id", ""))
        _bput_str(payload, obj.get("cwd") or "/")
        timeout = obj.get("timeout_ms")
        _bput_u32(payload, int(timeout) if timeout else 0)
        sb = obj.get("stdin_b64")
        if sb is None:
            _bput_u32(payload, 0xffffffff)
        else:
            data = base64.b64decode(sb) if isinstance(sb, str) else bytes(sb)
            _bput_u32(payload, len(data))
            payload += data
        argv = [str(a) for a in (obj.get("argv") or [])]
        _bput_u32(payload, len(argv))
        for a in argv:
            _bput_str(payload, a)
        env = obj.get("env") or {}
        items = list(env.items())
        _bput_u32(payload, len(items))
        for k, v in items:
            _bput_str(payload, str(k))
            _bput_str(payload, str(v))
    elif t == "cancel":
        mtype = BIN_CANCEL
        _bput_str(payload, obj.get("id", ""))
    elif t == "ping":
        mtype = BIN_PING
        _bput_str(payload, obj.get("id", ""))
    elif t == "shutdown":
        mtype = BIN_SHUTDOWN
    else:
        raise ValueError("unknown agent request %r" % (t,))
    return struct.pack(">I", len(payload)) + bytes([mtype]) + bytes(payload)


def decode_bin_frame(mtype, payload):
    off = 0
    if mtype == BIN_READY:
        uname, off = _bget_str(payload, off)
        pid, off = _bget_u32(payload, off)
        return {"t": "ready", "pid": pid, "uname": uname}
    if mtype == BIN_STARTED:
        jid, off = _bget_str(payload, off)
        pid, off = _bget_u32(payload, off)
        return {"t": "started", "id": jid, "pid": pid}
    if mtype in (BIN_STDOUT, BIN_STDERR):
        jid, off = _bget_str(payload, off)
        data = payload[off:]
        return {"t": "stdout" if mtype == BIN_STDOUT else "stderr",
                "id": jid, "data": data}
    if mtype == BIN_EXIT:
        jid, off = _bget_str(payload, off)
        code_raw, off = _bget_u32(payload, off)
        sig, off = _bget_u32(payload, off)
        if off >= len(payload):
            raise ValueError("truncated exit flags")
        flags = payload[off]
        code = None if code_raw == 0xffffffff else code_raw
        return {"t": "exit", "id": jid, "code": code, "signal": sig,
                "timed_out": bool(flags & 1), "cancelled": bool(flags & 2)}
    if mtype == BIN_ERROR:
        jid, off = _bget_str(payload, off)
        msg, off = _bget_str(payload, off)
        return {"t": "error", "id": jid, "error": msg}
    if mtype == BIN_PONG:
        jid, off = _bget_str(payload, off)
        pid, off = _bget_u32(payload, off)
        return {"t": "pong", "id": jid, "pid": pid}
    return {"t": "unknown", "mtype": mtype}


class Kboxd:
    def __init__(self):
        self.base = os.environ.get("KBOX_D_BASE", "/var/lib/kbox")
        self.root = os.environ.get("KBOX_D_ROOT", "/var/lib/kbox/root")
        self.sock_path = os.environ.get("KBOX_D_SOCK", os.path.join(self.base, "kboxd.sock"))
        self.lock_path = self.sock_path + ".lock"
        self.no_untraced = os.environ.get("KBOX_D_NO_UNTRACED", "") == "1"
        self.untraced = os.environ.get("KBOX_D_UNTRACED", os.path.join(self.base, "untraced-exec"))
        self.kbox_bin = os.environ.get("KBOX_D_KBOX_BIN", os.path.join(self.root, "kbox"))
        self.image = os.environ.get("KBOX_D_IMAGE", os.path.join(self.root, "alpine.ext4"))
        self.sweep = os.environ.get("KBOX_D_SWEEP", os.path.join(self.root, "orphan-sweep.sh"))
        self.log_dir = os.environ.get("KBOX_D_LOGDIR", os.path.join(self.base, "logs"))
        self.agent_proto = os.environ.get("KBOX_D_AGENT_PROTO", "binary").lower()
        default_agent = ("/usr/libexec/kbox-agent" if self.agent_proto == "binary"
                         else "/usr/bin/python3 /usr/libexec/kbox-agent.py")
        self.agent_cmd = os.environ.get("KBOX_D_AGENT_CMD", default_agent).split()
        self.env_bias = {
            "KBOX_EXEC_MAIN_LOAD_BIAS": "0x620000000000",
            "KBOX_EXEC_INTERP_LOAD_BIAS": "0x630000000000",
            "KBOX_EXEC_REEXEC_STACK_TOP": "0x6E0000010000",
        }
        self.lock_fd = None
        self.sock = None
        self.proc = None
        self.kbox_fd = None
        self.kbuf = bytearray()
        self.ready = False
        self.kernel = None
        self.agent_pid = None
        self.sel = selectors.DefaultSelector()
        self.clients = {}       # client socket -> {"buf": bytearray, "id": job_id|None}
        self.jobs = {}          # job id -> client socket
        self.stop = False
        self.start_time = time.time()
        self.stopping = False
        self.hb_interval = float(os.environ.get("KBOX_D_HEARTBEAT_INTERVAL", "5"))
        self.hb_timeout = float(os.environ.get("KBOX_D_HEARTBEAT_TIMEOUT", "15"))
        self.last_pong = 0.0
        self.last_ping = 0.0

    # ---------- setup / lock ----------
    def acquire_lock(self):
        os.makedirs(os.path.dirname(self.lock_path) or ".", exist_ok=True)
        self.lock_fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("already running (lock held): %s" % self.lock_path)
            return False
        os.ftruncate(self.lock_fd, 0)
        os.write(self.lock_fd, str(os.getpid()).encode())
        return True

    def set_subreaper(self):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            r = libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
            if r != 0:
                log("PR_SET_CHILD_SUBREAPER failed errno=%d" % ctypes.get_errno())
        except Exception as exc:
            log("subreaper unavailable: %s" % exc)

    def run_sweep_once(self):
        if self.no_untraced or not os.path.exists(self.sweep):
            return
        try:
            subprocess.run(
                [self.untraced, "/bin/sh", self.sweep],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10, check=False,
                env=dict(os.environ, **self.env_bias),
            )
        except Exception as exc:
            log("startup sweep failed: %s" % exc)

    # ---------- kbox lifecycle ----------
    def start_kbox(self):
        os.makedirs(self.log_dir, exist_ok=True)
        logf = open(os.path.join(self.log_dir, "kboxd-kbox.log"), "ab", buffering=0)
        env = os.environ.copy()
        env.update(self.env_bias)
        if self.no_untraced:
            cmd = [self.kbox_bin, "--net", "-S", self.image, "--"] + self.agent_cmd
        else:
            cmd = [self.untraced, self.kbox_bin, "--net", "-S", self.image, "--"] + self.agent_cmd
        parent_pid = os.getpid()

        def _pdeathsig_child():
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.prctl(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG
            except Exception:
                pass
            if os.getppid() != parent_pid:
                os._exit(1)

        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=logf,
            bufsize=0, env=env, close_fds=True, preexec_fn=_pdeathsig_child,
        )
        logf.close()
        self.kbox_fd = self.proc.stdout.fileno()
        os.set_blocking(self.kbox_fd, False)
        self.kbuf = bytearray()
        self.ready = False
        self.agent_pid = None
        self.kernel = None
        # Wait for the guest agent ready frame.
        deadline = time.monotonic() + 30.0
        while not self.ready and time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                r, _, _ = select.select([self.kbox_fd], [], [], 0.2)
            except InterruptedError:
                continue
            if not r:
                continue
            try:
                data = os.read(self.kbox_fd, 65536)
            except BlockingIOError:
                continue
            if not data:
                break
            self.kbuf.extend(data)
            for fr in self.parse_agent_frames(self.kbuf):
                self.handle_agent_frame(fr, startup=True)
        if not self.ready:
            log("kbox agent did not become ready")
            self.terminate_kbox()
            return False
        self.last_pong = time.monotonic()
        self.last_ping = 0.0
        log("kbox ready pid=%s agent_pid=%s kernel=%s proto=%s" %
            (self.proc.pid, self.agent_pid, self.kernel, self.agent_proto))
        self.sel.register(self.kbox_fd, selectors.EVENT_READ, ("kbox",))
        return True

    def terminate_kbox(self):
        proc = self.proc
        self.proc = None
        if self.kbox_fd is not None:
            try:
                self.sel.unregister(self.kbox_fd)
            except Exception:
                pass
            self.kbox_fd = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
        except Exception:
            pass
        for pipe in (proc.stdin, proc.stdout):
            try:
                if pipe is not None:
                    pipe.close()
            except Exception:
                pass
        self.kill_children()
        self.ready = False

    def children_pids(self):
        pids = set()
        me = os.getpid()
        path = "/proc/%d/task/%d/children" % (me, me)
        try:
            with open(path, "r") as f:
                for tok in f.read().split():
                    if tok.isdigit():
                        pids.add(int(tok))
        except OSError:
            pass
        return pids

    def kill_children(self):
        # After the kbox launcher exits, any guest shadows adopted via
        # subreaper must not be left behind.
        for _ in range(3):
            pids = self.children_pids()
            if not pids:
                break
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            time.sleep(0.05)
            while True:
                try:
                    w, _ = os.waitpid(-1, os.WNOHANG)
                    if w <= 0:
                        break
                except ChildProcessError:
                    break
        while True:
            try:
                w, _ = os.waitpid(-1, os.WNOHANG)
                if w <= 0:
                    break
            except ChildProcessError:
                break

    def handle_kbox_exit(self):
        rc = self.proc.poll() if self.proc else None
        self.restart_kbox("kbox exited rc=%s" % rc)

    def restart_kbox(self, reason):
        log("%s; cleaning up and restarting" % reason)
        self.fail_all_jobs(reason)
        self.terminate_kbox()
        self.ready = False
        if self.stop:
            return
        backoff = 0.5
        while not self.stop:
            time.sleep(backoff)
            if self.start_kbox():
                return
            backoff = min(backoff * 2, 5.0)
            log("kbox restart failed; retrying in %.1fs" % backoff)

    # ---------- frames ----------
    def parse_agent_frames(self, buf):
        if self.agent_proto != "binary":
            return parse_frames(buf)
        frames = []
        while len(buf) >= 5:
            plen = struct.unpack(">I", bytes(buf[0:4]))[0]
            if plen > MAX_AGENT_FRAME:
                raise ValueError("agent frame too large")
            if len(buf) < 5 + plen:
                break
            mtype = buf[4]
            payload = bytes(buf[5:5 + plen])
            del buf[:5 + plen]
            frames.append(decode_bin_frame(mtype, payload))
        return frames

    def parse_client_frames(self, buf, proto):
        if proto == "json":
            return parse_frames(buf)
        frames = []
        while len(buf) >= 5:
            plen = struct.unpack(">I", bytes(buf[0:4]))[0]
            if plen > MAX_FRAME:
                raise ValueError("client frame too large")
            if len(buf) < 5 + plen:
                break
            mtype = buf[4]
            payload = bytes(buf[5:5 + plen])
            del buf[:5 + plen]
            frames.append(self.decode_client_bin_frame(mtype, payload))
        return frames

    def send_agent(self, obj):
        if not self.proc or not self.proc.stdin:
            raise OSError("kbox is not running")
        if self.agent_proto == "binary":
            data = pack_bin_request(obj)
        else:
            data = pack_frame(obj)
        write_all_fd(self.proc.stdin.fileno(), data)

    def send_client(self, sock, obj):
        try:
            send_all_sock(sock, pack_frame(obj))
            return True
        except OSError:
            return False

    def close_client(self, sock):
        try:
            self.sel.unregister(sock)
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass
        info = self.clients.pop(sock, None)
        if info and info.get("id"):
            self.jobs.pop(info["id"], None)

    def fail_all_jobs(self, error):
        for jid, sock in list(self.jobs.items()):
            self.send_client(sock, {"t": "error", "id": jid, "error": error})
            self.close_client(sock)
        self.jobs.clear()

    def handle_agent_frame(self, fr, startup=False):
        t = fr.get("t")
        if t == "ready":
            self.ready = True
            self.agent_pid = fr.get("pid")
            self.kernel = fr.get("uname")
            return
        if t == "pong" and fr.get("id") == "__heartbeat__":
            self.last_pong = time.monotonic()
            return
        jid = fr.get("id")
        sock = self.jobs.get(jid)
        if sock is None:
            return
        info = self.clients.get(sock)
        if t in ("started", "stdout", "stderr", "exit", "error"):
            if info and info.get("proto") == "binary":
                self.send_client_binary(sock, fr)
            else:
                if t in ("stdout", "stderr") and isinstance(fr.get("data"), (bytes, bytearray)):
                    fr = dict(fr)
                    fr["data"] = base64.b64encode(fr["data"]).decode("ascii")
                self.send_client(sock, fr)
            if t in ("exit", "error"):
                self.jobs.pop(jid, None)
                if info and info.get("keep"):
                    info["id"] = None
                else:
                    self.close_client(sock)
        elif t == "pong":
            self.send_client(sock, fr)

    def send_client_binary(self, sock, fr):
        t = fr.get("t")
        jid = str(fr.get("id", ""))
        payload = bytearray()
        if t == "started":
            mtype = CLI_STARTED
            _bput_str(payload, jid)
            _bput_u32(payload, fr.get("pid") or 0)
        elif t in ("stdout", "stderr"):
            mtype = CLI_STDOUT if t == "stdout" else CLI_STDERR
            _bput_str(payload, jid)
            data = fr.get("data", b"")
            if isinstance(data, str):
                data = data.encode("utf-8")
            payload += data
        elif t == "exit":
            mtype = CLI_EXIT
            _bput_str(payload, jid)
            code = fr.get("code")
            _bput_u32(payload, 0xffffffff if code is None else int(code))
            _bput_u32(payload, int(fr.get("signal") or 0))
            flags = (1 if fr.get("timed_out") else 0) | (2 if fr.get("cancelled") else 0)
            payload.append(flags)
        elif t == "error":
            mtype = CLI_ERROR
            _bput_str(payload, jid)
            _bput_str(payload, str(fr.get("error", "error")))
        else:
            return
        frame = struct.pack(">I", len(payload)) + bytes([mtype]) + bytes(payload)
        try:
            send_all_sock(sock, frame)
        except OSError:
            pass

    def decode_client_bin_frame(self, mtype, payload):
        off = 0
        if mtype == CLI_EXEC:
            jid, off = _bget_str(payload, off)
            cwd, off = _bget_str(payload, off)
            timeout, off = _bget_u32(payload, off)
            stdin_len, off = _bget_u32(payload, off)
            stdin_data = None
            if stdin_len != 0xffffffff:
                if off + stdin_len > len(payload):
                    raise ValueError("truncated stdin")
                stdin_data = payload[off:off + stdin_len]
                off += stdin_len
            argc, off = _bget_u32(payload, off)
            argv = []
            for _ in range(argc):
                a, off = _bget_str(payload, off)
                argv.append(a)
            envc, off = _bget_u32(payload, off)
            env = {}
            for _ in range(envc):
                k, off = _bget_str(payload, off)
                v, off = _bget_str(payload, off)
                env[k] = v
            flags = payload[off] if off < len(payload) else 0
            req = {"op": "exec", "id": jid or None, "argv": argv, "cwd": cwd,
                   "env": env, "timeout_ms": timeout or None,
                   "keep": bool(flags & 1)}
            if stdin_data is not None:
                req["stdin_b64"] = base64.b64encode(stdin_data).decode("ascii")
            return req
        if mtype == CLI_CANCEL:
            jid, off = _bget_str(payload, off)
            return {"op": "cancel", "id": jid}
        return {"op": "unknown"}

    def handle_kbox_read(self):
        while True:
            try:
                data = os.read(self.kbox_fd, 65536)
            except BlockingIOError:
                break
            except OSError:
                data = b""
            if not data:
                self.handle_kbox_exit()
                return
            self.kbuf.extend(data)
            try:
                frames = self.parse_agent_frames(self.kbuf)
            except Exception as exc:
                log("bad agent frame: %s" % exc)
                self.handle_kbox_exit()
                return
            for fr in frames:
                self.handle_agent_frame(fr)

    # ---------- client requests ----------
    def handle_client_frame(self, sock, info, req):
        op = req.get("op") or req.get("t")
        if op == "ping":
            self.send_client(sock, {"t": "pong", "daemon_pid": os.getpid(),
                                    "ready": self.ready, "kernel": self.kernel})
            self.close_client(sock)
            return
        if op == "status":
            self.send_client(sock, {
                "t": "status", "ok": True, "daemon_pid": os.getpid(),
                "kbox_pid": self.proc.pid if self.proc else None,
                "agent_pid": self.agent_pid, "kernel": self.kernel,
                "ready": self.ready, "jobs": len(self.jobs),
                "uptime_s": round(time.time() - self.start_time, 1),
            })
            self.close_client(sock)
            return
        if op == "stop":
            self.send_client(sock, {"t": "stopping", "daemon_pid": os.getpid()})
            self.close_client(sock)
            self.stop = True
            return
        if op == "cancel":
            target = str(req.get("id", ""))
            try:
                self.send_agent({"t": "cancel", "id": target})
            except OSError:
                pass
            self.send_client(sock, {"t": "cancelled", "id": target})
            self.close_client(sock)
            return
        if op != "exec":
            self.send_client(sock, {"t": "error", "id": str(req.get("id", "")),
                                    "error": "unknown op"})
            self.close_client(sock)
            return
        jid = str(req.get("id") or uuid.uuid4().hex)
        info["id"] = jid
        info["keep"] = bool(req.get("keep"))
        self.jobs[jid] = sock
        forward = {
            "t": "exec", "id": jid,
            "argv": req.get("argv") or [],
            "cwd": req.get("cwd") or "/",
            "env": req.get("env") or {},
            "timeout_ms": req.get("timeout_ms"),
        }
        if req.get("stdin_b64") is not None:
            forward["stdin_b64"] = req.get("stdin_b64")
        try:
            self.send_agent(forward)
        except OSError as exc:
            self.jobs.pop(jid, None)
            self.send_client(sock, {"t": "error", "id": jid, "error": str(exc)})
            self.close_client(sock)

    def handle_client_read(self, sock):
        info = self.clients.get(sock)
        if not info:
            return
        try:
            data = sock.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            self.close_client(sock)
            return
        if not data:
            # Owner disconnected: cancel its active job if any.
            jid = info.get("id")
            if jid and jid in self.jobs:
                try:
                    self.send_agent({"t": "cancel", "id": jid})
                except OSError:
                    pass
                self.jobs.pop(jid, None)
            self.close_client(sock)
            return
        info["buf"].extend(data)
        if info.get("proto") is None:
            if len(info["buf"]) < 5:
                return
            info["proto"] = "json" if info["buf"][4] == 0x7b else "binary"
        try:
            frames = self.parse_client_frames(info["buf"], info["proto"])
        except Exception as exc:
            self.send_client(sock, {"t": "error", "id": "", "error": str(exc)})
            self.close_client(sock)
            return
        for req in frames:
            self.handle_client_frame(sock, info, req)
            if sock not in self.clients:
                break

    def accept_clients(self):
        while True:
            try:
                cs, _ = self.sock.accept()
            except BlockingIOError:
                return
            cs.setblocking(False)
            info = {"buf": bytearray(), "id": None, "keep": False, "proto": None}
            self.clients[cs] = info
            self.sel.register(cs, selectors.EVENT_READ, ("client",))

    # ---------- main loop ----------
    def serve(self):
        os.makedirs(os.path.dirname(self.sock_path) or ".", exist_ok=True)
        try:
            if os.path.exists(self.sock_path):
                os.unlink(self.sock_path)
        except OSError:
            pass
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        self.sock.listen(64)
        self.sock.setblocking(False)
        self.sel.register(self.sock, selectors.EVENT_READ, ("listen",))
        while not self.stop:
            try:
                events = self.sel.select(0.2)
            except InterruptedError:
                continue
            for key, _mask in events:
                kind = key.data[0]
                if kind == "listen":
                    self.accept_clients()
                elif kind == "client":
                    self.handle_client_read(key.fileobj)
                elif kind == "kbox":
                    self.handle_kbox_read()
            if self.proc is not None and self.proc.poll() is not None and self.kbox_fd is not None:
                self.handle_kbox_exit()
                continue
            if self.ready and self.proc is not None and self.proc.poll() is None:
                now = time.monotonic()
                if self.hb_interval > 0 and now - self.last_ping >= self.hb_interval:
                    try:
                        self.send_agent({"t": "ping", "id": "__heartbeat__"})
                    except OSError:
                        pass
                    self.last_ping = now
                if self.hb_timeout > 0 and now - self.last_pong > self.hb_timeout:
                    self.restart_kbox("agent heartbeat timeout %.1fs" % (now - self.last_pong))
        self.shutdown()

    def shutdown(self):
        if self.stopping:
            return
        self.stopping = True
        log("shutting down")
        try:
            if self.ready and self.proc and self.proc.stdin:
                self.send_agent({"t": "shutdown"})
        except Exception:
            pass
        self.fail_all_jobs("daemon stopping")
        self.terminate_kbox()
        for sock in list(self.clients.keys()):
            self.close_client(sock)
        if self.sock is not None:
            try:
                self.sel.unregister(self.sock)
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
        try:
            if os.path.exists(self.sock_path):
                os.unlink(self.sock_path)
        except OSError:
            pass

    def run(self):
        signal.signal(signal.SIGTERM, lambda s, f: setattr(self, "stop", True))
        signal.signal(signal.SIGINT, lambda s, f: setattr(self, "stop", True))
        if not self.acquire_lock():
            return 1
        self.set_subreaper()
        self.run_sweep_once()
        if not self.start_kbox():
            return 1
        self.serve()
        return 0


if __name__ == "__main__":
    try:
        sys.exit(Kboxd().run())
    except Exception as exc:
        log("fatal: %s" % exc)
        sys.exit(1)
