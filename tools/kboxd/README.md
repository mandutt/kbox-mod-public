# kboxd — resident kbox daemon

`kboxd` keeps one kbox guest (LKL booted once) alive and runs commands in it
over a host Unix socket. One-shot `kbin`/`krun` remains the fallback.

## Files

- `kbox-agent.c` — default guest PID 1 agent (static musl, injected at
  `/usr/libexec/kbox-agent`). Speaks binary protocol with kboxd, uses
  `fork()`/`execve()` directly, `PR_SET_CHILD_SUBREAPER`, and
  `KBOX_AGENT_JOB=<id>` marker cleanup. Finishes normal jobs on pipe EOF without
  `/proc` scanning; scans only if pipes stay open >50ms (background children).
- `kbox-agent.py` — JSON protocol fallback agent at `/usr/libexec/kbox-agent.py`
  (`KBOX_D_AGENT_PROTO=json`; default is `binary`).
- `kboxd.c` — host daemon (default; glibc dynamic build on proot sandbox:
  `gcc -O2 -o kboxd kboxd.c`). Starts kbox via `untraced-exec`, sets
  `PR_SET_CHILD_SUBREAPER`, runs one startup orphan sweep, exposes
  `/var/lib/kbox/kboxd.sock` (0600), restarts kbox on crash, heartbeat,
  PDEATHSIG, and a binary-only Unix socket protocol (all operations).
  Static musl host builds segfault on fork/exec under proot sandbox proot; use glibc.
- `kboxd.py` — previous Python daemon (legacy reference; not started by
  watchdog/boot after the C rewrite).
- `kboxd-watch.c` — C watchdog (glibc dynamic): flock, direct binary PING
  health check, startup grace, SIGTERM→SIGKILL, backoff restart, clean stop
  propagation, and 5MB×3 log rotation for `kboxd.log`/`kboxd-watch.log`.
- `kboxd-watch.sh` — execs `kboxd/kboxd-watch` if present, Python fallback
  otherwise.
- `krun` — production symlink `krun -> kboxd/krun-tiny`, a freestanding
  raw-syscall client (~10 KiB, no libc startup) that skips musl startup
  syscalls under proot. It implements only the no-option/non-TTY daemon fast
  path (`exec --inherit-env [--stdin] -- argv...`) and falls back by exec'ing
  `krun.sh` for options, TTY stdin, or socket-unavailable. Build:
  `gcc -O2 -nostdlib -static -no-pie -fno-stack-protector -fno-builtin -ffreestanding -Wl,-e,_start -o krun-tiny krun-tiny.c`.
  `kboxctl.c` also retains an in-process `krun_rewrite_args()` path when a
  `kboxctl` binary is invoked through a `krun` symlink; the production
  symlink points at `krun-tiny` instead.
- `kboxctl.c` / `kboxctl` — static musl client. All operations use binary
  framing to the daemon; status/ping/stop/cancel print JSON lines for
  watchdog/restore compatibility. `exec --print-id` writes `job_id=<id>` to
  stderr for use with `kboxctl cancel <id>`. `exec --inherit-env` passes the
  client's environment (krun fast path). `batch` sends one guest-side
  batch frame; the agent executes commands sequentially and stops on first
  nonzero. Build: `musl-gcc -static -O2 -o kboxctl kboxctl.c`.
  Python CLI startup is ~100ms under proot; static C client is ~4ms for ping /
  ~13-16ms for `exec /bin/true` (load-dependent).
- `kboxctl.py` — legacy JSON reference client (not used by production).
- `kboxd-watch.py` / `kboxd-watch.sh` — thin watchdog for kboxd; single instance
  via flock, forced restart on hang, backoff, and clean exit 0 (stop) propagates.
- `kboxd-boot.sh` — idempotent start of the watchdog (or daemon directly if no
  watchdog) + readiness wait.
- `kbox-boot.sh` — boot check; starts kboxd via watchdog, falls back to one-shot
  krun if the daemon cannot start.

## Usage

```sh
kboxctl ping
kboxctl status
kboxctl exec -C /tmp -e FOO=bar -t 5 -- /bin/sh -c 'echo hi'
printf data | kboxctl exec --stdin -- /bin/sh -c 'cat'
kboxctl batch -C /tmp -- /bin/sh -c 'echo one' -- /bin/true
kboxctl cancel <id>   # raw protocol id; protocol clients see started.id
kboxctl stop
```

`batch` runs commands sequentially over one socket connection (`keep:true`
between jobs), stops at the first non-zero exit, and returns that code.

Host socket protocol (C `kboxd`): binary frames, 4-byte big-endian payload
length + 1-byte type + payload; string fields are big-endian u32 length + bytes.
`CLI_EXEC`/`CLI_BATCH`/`CLI_CANCEL`/`CLI_PING`/`CLI_STATUS`/`CLI_STOP` requests;
`CLI_STARTED`/`CLI_STDOUT`/`CLI_STDERR`/`CLI_EXIT`/`CLI_ERROR`/`CLI_PONG`/
`CLI_STATUS_RESP` responses. `kboxctl` prints status/ping/stop results as JSON
for watchdog/restore compatibility. Legacy `kboxd.py`/`kboxctl.py`/`kbox-agent.py`/
`kboxd-watch.py` JSON implementations are not started by production boot/watchdog
scripts (except explicit `KBOX_D_AGENT_PROTO=json` fallback).

## Measured (proot sandbox 2026-12-16)

- LKL boot once; subsequent jobs go through guest agent.
- raw round-trip `/bin/true`: Python agent 10.8~12.2ms -> C agent 8.6~10.1ms
  median under proot sandbox load 25+ (best 6.8ms); 100 sequential jobs 2.35s -> 1.40s.
- `kboxctl exec /bin/true`: Python agent 15.2ms -> C agent 13.4ms median.
- 20 jobs separately 476ms vs one `kboxctl batch` 320ms (load-dependent).
- paired client A/B (same daemon): JSON client 16.85ms vs binary client 15.94ms
  median (load 25+, high jitter; min ~11.3ms both).
- 100 sequential jobs: 100/100; 8 concurrent jobs: OK; 1 kbox process only.
- timeout (`-t 0.3`): exit 124; cancel: `cancelled=true`, no lingering guest pids.
- background `sleep 30 &` after job exit: reaped/killed via subreaper + marker.
- daemon SIGKILL: kbox child exits (PDEATHSIG/untraced-exec); watchdog restarts
  daemon (observed ~1.2s); duplicate daemon/watchdog rejected by flock.
- C daemon measured (proot sandbox, load 25+): CLI `/bin/true` median 13.49ms
  (Python daemon 15.94ms), 100 seq ~2.0s, 8 concurrent OK, kbox restart 0.68s,
  clean stop + restart ~0.3-0.5s.
- C watchdog: daemon SIGKILL restart ~1.16s, duplicate lock exit 0, clean stop
  exits 0, 6MB log rotation verified (`.1` + fresh log).
- Guest-side batch: 20×`/bin/true` median 288.0ms (per-exec client) → 251.4ms
  (single batch frame), ~13%; nonzero stops remaining; timeout 124.
- Agent protocol FD isolation: kbox's global FD table means a job child doing
  `dup2(file, 0/1)` overwrites the agent's low-FD mapping; the agent moves its
  protocol channel to mid FDs 20000/20001 (FD_CLOEXEC) at startup. Verified
  `dd of=/root/t.bin` and `exec >/root/t2` no longer cause heartbeat timeout.
- Single-shot wakeup fixes (2026-12-22):
  - guest agent installs a SIGCHLD self-pipe (high FDs 20002/20003, included
    in its poll only while jobs exist) with `SA_RESTART`, so job exits wake
    immediately without interrupting `pipe()`/`fork()` under concurrency.
  - seccomp `forward_poll_mixed` now blocks on host poll fds with a 1ms slice
    and polls LKL fds nonblocking, instead of blocking in LKL ppoll for 10ms
    and delaying host protocol/shadow-fd wakeups.
  - `krun` replaced by `krun-tiny` (`krun -> kboxd/krun-tiny`, freestanding
    raw-syscall client) with `krun.sh` fallback; the legacy `kboxctl` krun
    symlink mode remains in `kboxctl.c` for reference only.
  - agent child no longer runs `close(3..1023)` per job (was ~1000 guest
    syscalls per command); job pipes are FD_CLOEXEC and `/dev/null` fd is
    closed after dup2. kboxd coalesces agent frames into a single pipe write.
  - proot sandbox `/bin/true` (same-host windows): kboxctl exec true job portion
    dropped from ~8.8ms to ~3.6ms in the favorable window; krun median
    ~20.7ms → ~8.7–13.0ms (host-load dependent; ping floor 4.2–6.2ms).
- Real workload profile (proot sandbox kboxd, 3 reps): `gcc -O2` hello 106.8ms,
  `find /usr -name '*.py'` 163.9ms, `tar /etc` 26.3ms, Python 3M loop 202.5ms,
  16MB ext4 write+read 84.0ms, 200 O_TRUNC rewrites 62.5ms, 200 create/write/rm
  690.5ms, 200 external `/bin/true` spawns 619.9ms (~3.1ms/spawn).
- Fast-allow additions (BPF direct ALLOW, matching local fast-path CONTINUE):
  `setpgid/getpgid/getsid/setsid/statfs/sysinfo`; unit 291/291, integration
  60/0/0 incl. extended `fastallow-test` PASS. (`nanosleep` stays LKL for
  timer semantics; `mremap` needs path-cache invalidation.)
- watchdog hang detection: missing/unready `kboxctl ping` N checks (default 3 ×
  5s, startup grace 30s) -> SIGTERM/SIGKILL + forced restart with backoff.
- agent heartbeat: kboxd sends `ping` every 5s; 15s without pong triggers kbox
  restart (tested with guest kbox SIGSTOP: timeout 3s, new kbox ready, exec OK).
- `kboxctl stop` -> kboxd exit 0 -> watchdog exits without restarting.
- `kboxd-stop.sh` stops the whole resident stack by exact process `comm`
  (`kboxd-watch`, `kboxd`, `untraced-exec`, `kbox`) instead of trusting
  `kboxd-watch.lock`; the lock file PID can be stale or differ from the caller
  PID view. Shipped at `kbox8/kboxd-stop.sh` (z4).
