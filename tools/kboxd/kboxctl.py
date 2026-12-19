#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""kboxctl — client for the resident kboxd daemon."""
import argparse
import base64
import json
import os
import socket
import struct
import sys

DEFAULT_SOCK = os.environ.get("KBOX_D_SOCK", "/var/lib/kbox/kboxd.sock")


def pack(obj):
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(data)) + data


def connect(sock_path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(sock_path)
    return sock


def read_frames(sock, buf):
    out = []
    while True:
        while len(buf) >= 4:
            n = struct.unpack(">I", bytes(buf[:4]))[0]
            if len(buf) < 4 + n:
                break
            payload = bytes(buf[4:4 + n])
            del buf[:4 + n]
            out.append(json.loads(payload.decode("utf-8")))
        if out:
            return out
        chunk = sock.recv(65536)
        if not chunk:
            return out
        buf.extend(chunk)


def cmd_exec(args):
    env = {}
    for item in args.env or []:
        if "=" not in item:
            sys.stderr.write("kboxctl: bad env %r\n" % item)
            return 2
        k, v = item.split("=", 1)
        env[k] = v
    req = {
        "op": "exec",
        "argv": args.argv,
        "cwd": args.cwd or "/",
        "env": env,
        "timeout_ms": int(args.timeout * 1000) if args.timeout else None,
    }
    if args.stdin:
        req["stdin_b64"] = base64.b64encode(sys.stdin.buffer.read()).decode("ascii")
    sock = connect(args.socket)
    sock.sendall(pack(req))
    buf = bytearray()
    code = 1
    while True:
        frames = read_frames(sock, buf)
        if not frames:
            sys.stderr.write("kboxctl: daemon closed connection\n")
            code = 1
            break
        done = False
        for fr in frames:
            t = fr.get("t")
            if t == "stdout":
                sys.stdout.buffer.write(base64.b64decode(fr.get("data", "")))
                sys.stdout.buffer.flush()
            elif t == "stderr":
                sys.stderr.buffer.write(base64.b64decode(fr.get("data", "")))
                sys.stderr.buffer.flush()
            elif t == "started":
                pass
            elif t == "exit":
                if fr.get("code") is not None:
                    code = int(fr["code"])
                elif fr.get("signal"):
                    code = 128 + int(fr["signal"])
                else:
                    code = 1
                done = True
            elif t == "error":
                sys.stderr.write("kboxctl: %s\n" % fr.get("error", "error"))
                code = 1
                done = True
        if done:
            break
    sock.close()
    return code


def simple_request(args, req):
    sock = connect(args.socket)
    sock.sendall(pack(req))
    buf = bytearray()
    frames = read_frames(sock, buf)
    sock.close()
    if not frames:
        sys.stderr.write("kboxctl: no response\n")
        return 1
    fr = frames[0]
    if fr.get("t") in ("status", "pong", "stopping"):
        print(json.dumps(fr, ensure_ascii=False, indent=2))
        return 0
    sys.stderr.write("kboxctl: %s\n" % json.dumps(fr, ensure_ascii=False))
    return 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="kboxctl")
    p.add_argument("--socket", default=DEFAULT_SOCK)
    sub = p.add_subparsers(dest="cmd", required=True)

    pe = sub.add_parser("exec")
    pe.add_argument("-C", "--cwd", default="/")
    pe.add_argument("-e", "--env", action="append", default=[])
    pe.add_argument("-t", "--timeout", type=float, default=None,
                    help="timeout seconds")
    pe.add_argument("--stdin", action="store_true", help="read stdin and pass it")
    pe.add_argument("argv", nargs=argparse.REMAINDER)
    pe.add_argument("--socket", default=argparse.SUPPRESS)

    for name in ("status", "ping", "stop"):
        ps = sub.add_parser(name)
        ps.add_argument("--socket", default=argparse.SUPPRESS)

    pc = sub.add_parser("cancel")
    pc.add_argument("id")
    pc.add_argument("--socket", default=argparse.SUPPRESS)

    args = p.parse_args(argv)
    if args.cmd == "exec":
        if args.argv and args.argv[0] == "--":
            args.argv = args.argv[1:]
        if not args.argv:
            sys.stderr.write("kboxctl exec: missing command\n")
            return 2
        try:
            return cmd_exec(args)
        except OSError as exc:
            sys.stderr.write("kboxctl: %s\n" % exc)
            return 1
    if args.cmd == "cancel":
        return simple_request(args, {"op": "cancel", "id": args.id})
    return simple_request(args, {"op": args.cmd})


if __name__ == "__main__":
    sys.exit(main())
