#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""kboxd-watch — thin supervisor for the resident kboxd daemon.

- single instance via flock
- starts kboxd.py as a child and waits for exit
- clean daemon exit 0 (kboxctl stop) -> watchdog exits 0 without restart
- abnormal exit/signal -> backoff restart
- missing/unready kboxctl ping for N checks -> SIGTERM/SIGKILL and restart
"""
import fcntl
import json
import os
import signal
import subprocess
import sys
import time

BASE = os.environ.get("KBOX_D_BASE", "/var/lib/kbox")
KCTL = os.environ.get("KBOX_WATCH_KCTL", os.path.join(BASE, "kboxd", "kboxctl"))
DAEMON = os.environ.get("KBOX_WATCH_DAEMON", os.path.join(BASE, "kboxd", "kboxd"))
LOCK = os.environ.get("KBOX_WATCH_LOCK", os.path.join(BASE, "kboxd-watch.lock"))
LOG_DIR = os.environ.get("KBOX_D_LOGDIR", os.path.join(BASE, "logs"))
SWEEP = os.environ.get("KBOX_WATCH_SWEEP", os.path.join(BASE, "orphan-sweep.sh"))
SWEEP_INTERVAL = float(os.environ.get("KBOX_WATCH_SWEEP_INTERVAL", "30"))
INTERVAL = float(os.environ.get("KBOX_WATCH_INTERVAL", "5"))
PING_TIMEOUT = float(os.environ.get("KBOX_WATCH_PING_TIMEOUT", "3"))
FAILURES = int(os.environ.get("KBOX_WATCH_FAILURES", "3"))
START_GRACE = float(os.environ.get("KBOX_WATCH_START_GRACE", "30"))
MAX_BACKOFF = float(os.environ.get("KBOX_WATCH_BACKOFF_MAX", "30"))


def log(msg):
    sys.stderr.write("[kboxd-watch %s] %s\n" %
                     (time.strftime("%Y-%m-%dT%H:%M:%S"), msg))
    sys.stderr.flush()


class Watch:
    def __init__(self):
        self.stop = False
        self.child = None
        self.lock_fd = None
        self.next_sweep = 0.0

    def run_sweep(self):
        if not SWEEP or not os.access(SWEEP, os.X_OK):
            return
        try:
            subprocess.run(["/bin/sh", SWEEP], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10)
        except Exception:
            pass

    def acquire_lock(self):
        os.makedirs(os.path.dirname(LOCK) or ".", exist_ok=True)
        self.lock_fd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("already running (lock held): %s" % LOCK)
            return False
        os.ftruncate(self.lock_fd, 0)
        os.write(self.lock_fd, str(os.getpid()).encode())
        return True

    def on_signal(self, signo, _frame):
        self.stop = True

    def ping_ready(self):
        try:
            r = subprocess.run([KCTL, "ping"], capture_output=True, text=True,
                               timeout=PING_TIMEOUT)
        except Exception:
            return False
        if r.returncode != 0:
            return False
        out = r.stdout or ""
        if not out:
            return False
        try:
            fr = json.loads(out.strip().splitlines()[-1])
            return bool(fr.get("ready"))
        except Exception:
            return '"ready":true' in out.replace(" ", "")

    def stop_child(self):
        child = self.child
        if child is None:
            return
        if child.poll() is None:
            try:
                child.terminate()
            except Exception:
                pass
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    child.kill()
                except Exception:
                    pass
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        self.child = None

    def spawn(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        logf = open(os.path.join(LOG_DIR, "kboxd.log"), "ab", buffering=0)
        try:
            self.child = subprocess.Popen(
                [DAEMON], stdin=subprocess.DEVNULL,
                stdout=logf, stderr=logf, close_fds=True,
            )
        finally:
            logf.close()
        log("started kboxd pid=%s" % self.child.pid)

    def run(self):
        signal.signal(signal.SIGTERM, self.on_signal)
        signal.signal(signal.SIGINT, self.on_signal)
        if not self.acquire_lock():
            return 0
        backoff = 1.0
        while not self.stop:
            self.spawn()
            started = time.monotonic()
            failures = 0
            forced_restart = False
            while True:
                if self.stop:
                    self.stop_child()
                    return 0
                now_sweep = time.monotonic()
                if self.next_sweep == 0.0:
                    self.next_sweep = now_sweep + SWEEP_INTERVAL
                if SWEEP_INTERVAL > 0 and now_sweep >= self.next_sweep:
                    self.run_sweep()
                    self.next_sweep = time.monotonic() + SWEEP_INTERVAL
                try:
                    rc = self.child.wait(timeout=INTERVAL)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if time.monotonic() - started < START_GRACE:
                    continue
                if self.ping_ready():
                    failures = 0
                    continue
                failures += 1
                log("health check failed (%d/%d)" % (failures, FAILURES))
                if failures >= FAILURES:
                    forced_restart = True
                    log("kboxd unhealthy; terminating pid=%s" % self.child.pid)
                    if self.child.poll() is None:
                        try:
                            self.child.terminate()
                        except Exception:
                            pass
                        try:
                            self.child.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            try:
                                self.child.kill()
                            except Exception:
                                pass
                            try:
                                self.child.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                pass
                    break
            rc = self.child.returncode
            self.child = None
            if self.stop:
                return 0
            if rc == 0 and not forced_restart:
                log("kboxd exited cleanly (stop); watchdog exiting")
                return 0
            lived = time.monotonic() - started
            if lived > 60.0:
                backoff = 1.0
            log("kboxd exited rc=%s after %.1fs (forced=%s); restarting in %.1fs" %
                (rc, lived, forced_restart, backoff))
            end = time.monotonic() + backoff
            while not self.stop and time.monotonic() < end:
                time.sleep(min(0.2, max(0.0, end - time.monotonic())))
            backoff = min(backoff * 2.0, MAX_BACKOFF)
        return 0


if __name__ == "__main__":
    try:
        sys.exit(Watch().run())
    except KeyboardInterrupt:
        sys.exit(0)
