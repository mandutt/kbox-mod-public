/* SPDX-License-Identifier: MIT */

/* Miscellaneous syscall handlers for the seccomp dispatch engine.
 *
 * Time queries, pipe creation, uname, getrandom, prctl, extended I/O
 * (pwrite, writev, readv), truncation, sync, links, and ioctl.
 */

#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "dispatch-internal.h"
#include "kbox/lkl-netns-ioctl.h"
#include "kbox/path.h"

struct kbox_dispatch forward_clock_gettime(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    int clockid = (int) to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t remote_ts = kbox_syscall_request_arg(req, 1);

    if (remote_ts == 0)
        return kbox_dispatch_errno(EFAULT);

    struct timespec ts;
    if (clock_gettime(clockid, &ts) < 0)
        return kbox_dispatch_errno(errno);

    int wrc = guest_mem_write(ctx, pid, remote_ts, &ts, sizeof(ts));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_clock_getres(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    int clockid = (int) to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t remote_ts = kbox_syscall_request_arg(req, 1);

    struct timespec ts;
    if (clock_getres(clockid, remote_ts ? &ts : NULL) < 0)
        return kbox_dispatch_errno(errno);

    if (remote_ts != 0) {
        int wrc = guest_mem_write(ctx, pid, remote_ts, &ts, sizeof(ts));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }

    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_gettimeofday(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_tv = kbox_syscall_request_arg(req, 0);
    uint64_t remote_tz = kbox_syscall_request_arg(req, 1);

    /* Use clock_gettime(CLOCK_REALTIME) as the underlying source, which works
     * on both x86_64 and aarch64.
     */
    if (remote_tv != 0) {
        struct timespec ts;
        if (clock_gettime(CLOCK_REALTIME, &ts) < 0)
            return kbox_dispatch_errno(errno);

        struct {
            long tv_sec;
            long tv_usec;
        } tv;
        tv.tv_sec = ts.tv_sec;
        tv.tv_usec = ts.tv_nsec / 1000;

        int wrc = guest_mem_write(ctx, pid, remote_tv, &tv, sizeof(tv));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }

    if (remote_tz != 0) {
        /* Return zeroed timezone (UTC). */
        struct {
            int tz_minuteswest;
            int tz_dsttime;
        } tz = {0, 0};

        int wrc = guest_mem_write(ctx, pid, remote_tz, &tz, sizeof(tz));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }

    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_readlinkat(const struct kbox_syscall_request *req,
                                        struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                       sizeof(translated), &lkl_dirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    uint64_t remote_buf = kbox_syscall_request_arg(req, 2);
    int64_t bufsiz_raw = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    if (bufsiz_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t bufsiz = (size_t) bufsiz_raw;

    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);

    if (bufsiz > KBOX_MAX_PATH)
        bufsiz = KBOX_MAX_PATH;

    /* Host dirfd: call host readlinkat with a supervisor-owned copy. */
    if (should_continue_for_dirfd(lkl_dirfd)) {
        long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
        int sv_dirfd = dup_tracee_fd(pid, (int) raw_dirfd);
        if (sv_dirfd < 0)
            return kbox_dispatch_errno(-sv_dirfd);
        char linkbuf[KBOX_MAX_PATH];
        ssize_t n = readlinkat(sv_dirfd, translated, linkbuf, bufsiz);
        int saved = errno;
        close(sv_dirfd);
        if (n < 0)
            return kbox_dispatch_errno(saved);
        int wrc = guest_mem_write(ctx, pid, remote_buf, linkbuf, (size_t) n);
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
        return kbox_dispatch_value((int64_t) n);
    }

    char linkbuf[KBOX_MAX_PATH];
    long ret = kbox_lkl_readlinkat(ctx->sysnrs, lkl_dirfd, translated, linkbuf,
                                   (long) bufsiz);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    size_t n = (size_t) ret;
    int wrc = guest_mem_write(ctx, pid, remote_buf, linkbuf, n);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value((int64_t) n);
}

struct kbox_dispatch forward_pipe2(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_pipefd = kbox_syscall_request_arg(req, 0);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 1));

    if (remote_pipefd == 0)
        return kbox_dispatch_errno(EFAULT);

    /* Create a real host pipe and inject both ends into the tracee via
     * SECCOMP_IOCTL_NOTIF_ADDFD.  This makes pipes fully native:
     *   - dup2/close/read/write on pipe FDs -> CONTINUE (host kernel)
     *   - Proper fork semantics: both parent and child share the real
     *     pipe, no virtual FD table conflicts.
     *   - No LKL overhead for IPC data transfer.
     */
    int host_pipefd[2];
    if (pipe2(host_pipefd, (int) flags) < 0)
        return kbox_dispatch_errno(errno);

    uint32_t cloexec_flag = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;

    int tracee_fd0 = request_addfd(ctx, req, host_pipefd[0], cloexec_flag);
    if (tracee_fd0 < 0) {
        close(host_pipefd[0]);
        close(host_pipefd[1]);
        return kbox_dispatch_errno(-tracee_fd0);
    }

    int tracee_fd1 = request_addfd(ctx, req, host_pipefd[1], cloexec_flag);
    if (tracee_fd1 < 0) {
        close(host_pipefd[0]);
        close(host_pipefd[1]);
        return kbox_dispatch_errno(-tracee_fd1);
    }

    close(host_pipefd[0]);
    close(host_pipefd[1]);
    track_host_passthrough_fd(ctx->fd_table, tracee_fd0);
    track_host_passthrough_fd(ctx->fd_table, tracee_fd1);

    int guest_fds[2] = {tracee_fd0, tracee_fd1};
    int wrc =
        guest_mem_write(ctx, pid, remote_pipefd, guest_fds, sizeof(guest_fds));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_uname(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_buf = kbox_syscall_request_arg(req, 0);

    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    snprintf(uts.sysname, sizeof(uts.sysname), "Linux");
    snprintf(uts.nodename, sizeof(uts.nodename), "kbox");
    snprintf(uts.release, sizeof(uts.release), "6.8.0-kbox");
    snprintf(uts.version, sizeof(uts.version), "#1 SMP");
#if defined(__x86_64__)
    snprintf(uts.machine, sizeof(uts.machine), "x86_64");
#elif defined(__aarch64__)
    snprintf(uts.machine, sizeof(uts.machine), "aarch64");
#elif (defined(__riscv) && __riscv_xlen == 64)
    snprintf(uts.machine, sizeof(uts.machine), "riscv64");
#else
    snprintf(uts.machine, sizeof(uts.machine), "unknown");
#endif

    int wrc = guest_mem_write(ctx, pid, remote_buf, &uts, sizeof(uts));

    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG uname pid=%d buf=%llx wrc=%d self=%d\n",
                (int) pid, (unsigned long long) remote_buf, wrc, (int) getpid());
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_getrandom(const struct kbox_syscall_request *req,
                                       struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_buf = kbox_syscall_request_arg(req, 0);
    int64_t buflen_raw = to_c_long_arg(kbox_syscall_request_arg(req, 1));

    if (buflen_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t buflen = (size_t) buflen_raw;

    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);
    if (buflen == 0)
        return kbox_dispatch_value(0);

    /* Prefer the host getrandom: the LKL /dev/urandom read can wait for the
     * guest CRNG to initialize, which never completes promptly while the
     * shared-LKL keeper is parked on its lifetime pipe. */
    size_t max_chunk = 256;
    if (buflen > max_chunk)
        buflen = max_chunk;

    uint8_t scratch[256];
    unsigned int flags = (unsigned int) kbox_syscall_request_arg(req, 2);
    long hret = syscall(SYS_getrandom, scratch, buflen, flags);
    if (hret >= 0) {
        size_t n = (size_t) hret;
        int wrc = guest_mem_write(ctx, pid, remote_buf, scratch, n);
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
        return kbox_dispatch_value((int64_t) n);
    }
    if (errno != ENOSYS)
        return kbox_dispatch_errno(errno);

    /* Fallback for hosts without getrandom: read /dev/urandom via LKL. */
    long fd = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, "/dev/urandom",
                              O_RDONLY, 0);
    if (fd < 0) {
        /* Fallback: let host kernel handle it. */
        return kbox_dispatch_continue();
    }

    long ret = kbox_lkl_read(ctx->sysnrs, fd, scratch, (long) buflen);
    lkl_close_and_invalidate(ctx, fd);

    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    size_t n = (size_t) ret;
    int wrc = guest_mem_write(ctx, pid, remote_buf, scratch, n);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value((int64_t) n);
}

/* syslog(type, buf, len): forward to LKL so dmesg shows the LKL kernel's ring
 * buffer, not the host's.
 *
 * Types that read into buf (2=READ, 3=READ_ALL, 4=READ_CLEAR): call LKL with
 * a scratch buffer, then copy to tracee.
 * Types that just return a value (0,1,5-10): forward type+len, return the
 * result directly.
 */
#define SYSLOG_ACTION_READ 2
#define SYSLOG_ACTION_READ_ALL 3
#define SYSLOG_ACTION_READ_CLEAR 4
#define SYSLOG_ACTION_SIZE_BUFFER 10

struct kbox_dispatch forward_syslog(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    long type = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t remote_buf = kbox_syscall_request_arg(req, 1);
    long len = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    int needs_buf =
        (type == SYSLOG_ACTION_READ || type == SYSLOG_ACTION_READ_ALL ||
         type == SYSLOG_ACTION_READ_CLEAR);

    if (!needs_buf) {
        /* No buffer transfer: SIZE_BUFFER, CONSOLE_ON/OFF, etc. */
        long ret = lkl_syscall6(ctx->sysnrs->syslog, type, 0, len, 0, 0, 0);
        return kbox_dispatch_from_lkl(ret);
    }

    if (len <= 0)
        return kbox_dispatch_errno(EINVAL);
    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);

    /* Static buffer; safe because the supervisor is single-threaded.
     * Clamp to the actual LKL ring buffer size so READ_CLEAR never discards
     * data beyond what we can copy out. The ring buffer size is fixed at boot,
     * so cache it after the first query. Hard-cap at 1MB (the static buffer
     * size) as a safety ceiling.
     */
    static uint8_t scratch[1024 * 1024];
    static long cached_ring_sz;
    if (!cached_ring_sz) {
        long sz = lkl_syscall6(ctx->sysnrs->syslog, SYSLOG_ACTION_SIZE_BUFFER,
                               0, 0, 0, 0, 0);
        cached_ring_sz = (sz > 0) ? sz : -1;
    }
    if (cached_ring_sz > 0 && len > cached_ring_sz)
        len = cached_ring_sz;
    if (len > (long) sizeof(scratch))
        len = (long) sizeof(scratch);

    long ret =
        lkl_syscall6(ctx->sysnrs->syslog, type, (long) scratch, len, 0, 0, 0);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    size_t n = (size_t) ret;
    int wrc = guest_mem_write(ctx, pid, remote_buf, scratch, n);

    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value((int64_t) n);
}

#ifndef PR_SET_NAME
#define PR_SET_NAME 15
#endif
#ifndef PR_GET_NAME
#define PR_GET_NAME 16
#endif
#ifndef PR_SET_DUMPABLE
#define PR_SET_DUMPABLE 4
#endif
#ifndef PR_GET_DUMPABLE
#define PR_GET_DUMPABLE 3
#endif

static int kbox_vpid_is_prctl_option(long option)
{
    return option >= KBOX_PRCTL_VPID_ALLOC &&
           option <= KBOX_PRCTL_VPID_REAP;
}

/* Test-only fault injection hooks.  They are dormant unless the matching
 * environment variable is set and are used to exercise EINTR retry and
 * legacy fallback paths in the vpid interpreter/wrappers. */
static int kbox_vpid_test_take(const char *name, int *budget)
{
    if (*budget < 0) {
        const char *e = getenv(name);
        *budget = (e && *e) ? atoi(e) : 0;
    }
    if (*budget > 0) {
        (*budget)--;
        return 1;
    }
    return 0;
}

static struct kbox_dispatch kbox_vpid_prctl(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    long option)
{
    pid_t req_pid;
    pid_t a1;
    pid_t a2;
    pid_t vpid;
    pid_t real;
    pid_t caller_tgid;
    pid_t parent_vpid;

    if (!ctx || ctx->listener_fd < 0)
        return kbox_dispatch_errno(ENOSYS);
    {
        const char *vpid_env = getenv("KBOX_VPID");
        if (vpid_env && strcmp(vpid_env, "0") == 0)
            return kbox_dispatch_errno(ENOSYS);
    }
    req_pid = kbox_syscall_request_pid(req);
    a1 = (pid_t) kbox_syscall_request_arg(req, 1);
    a2 = (pid_t) kbox_syscall_request_arg(req, 2);
    caller_tgid = req_pid;

    {
        static int test_eintr = -1;
        static int test_fail_reverse = -1;
        static int test_fail_reap = -1;
        /* GET_SELF is issued by interp startup with raw6() (no retry loop),
         * so do not inject EINTR into it. */
        if (option != KBOX_PRCTL_VPID_GET_SELF &&
            kbox_vpid_test_take("KBOX_TEST_VPID_EINTR", &test_eintr))
            return kbox_dispatch_errno(EINTR);
        if (option == KBOX_PRCTL_VPID_REVERSE &&
            kbox_vpid_test_take("KBOX_TEST_VPID_FAIL_REVERSE",
                                &test_fail_reverse))
            return kbox_dispatch_errno(ENOSYS);
        if (option == KBOX_PRCTL_VPID_REAP &&
            kbox_vpid_test_take("KBOX_TEST_VPID_FAIL_REAP",
                                &test_fail_reap))
            return kbox_dispatch_errno(EINVAL);
    }

    switch (option) {
    case KBOX_PRCTL_VPID_ALLOC:
        vpid = kbox_vpid_alloc(KBOX_CTX_VPID(ctx));
        if (vpid <= 0)
            return kbox_dispatch_errno(ENOSPC);
        return kbox_dispatch_value(vpid);
    case KBOX_PRCTL_VPID_REGISTER: {
        pid_t host_pp = 0;
        int ret;
        if (a1 <= 0 || a2 <= 1)
            return kbox_dispatch_errno(EINVAL);
        /* The child may have already self-registered (SET_SELF) before the
         * parent resumes from fork/vfork.  Treat the same real<->vpid pair
         * as success so the parent wrapper returns the vpid, not the real
         * pid (otherwise ash keeps the real pid in its job table and spins
         * in waitpid(-1, WNOHANG) on ECHILD). */
        vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), a1);
        if (vpid == a2)
            return kbox_dispatch_value(0);
        if (vpid > 0 && vpid != a2)
            return kbox_dispatch_errno(EEXIST);
        parent_vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), req_pid);
        if (!parent_vpid && req_pid != ctx->child_pid) {
            /* Threaded callers have a TID distinct from the registered TGID;
             * only pay for /proc/<pid>/status when the TID is not mapped. */
            (void) kbox_vpid_host_tgid(req_pid, &caller_tgid);
            parent_vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), caller_tgid);
        }
        if (!parent_vpid && caller_tgid == ctx->child_pid)
            parent_vpid = 1;
        if (!parent_vpid)
            return kbox_dispatch_errno(EPERM);
        if (!kbox_vpid_host_ppid(a1, &host_pp) || host_pp != caller_tgid)
            return kbox_dispatch_errno(EPERM);
        ret = kbox_vpid_add(KBOX_CTX_VPID(ctx), a1, a2, parent_vpid);
        if (ret < 0)
            return kbox_dispatch_errno(-ret);
        return kbox_dispatch_value(0);
    }
    case KBOX_PRCTL_VPID_SET_SELF: {
        pid_t host_pp = 0;
        int ret;
        if (a1 <= 0)
            return kbox_dispatch_errno(EINVAL);
        if (req_pid == ctx->child_pid && a1 != 1)
            return kbox_dispatch_errno(EPERM);
        if (req_pid != ctx->child_pid && a1 == 1)
            return kbox_dispatch_errno(EPERM);
        vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), req_pid);
        if (vpid > 0 && vpid != a1)
            return kbox_dispatch_errno(EEXIST);
        real = kbox_vpid_real_for_vpid(KBOX_CTX_VPID(ctx), a1);
        if (real > 0 && real != req_pid)
            return kbox_dispatch_errno(EEXIST);
        parent_vpid = a2;
        if (parent_vpid <= 0) {
            if (kbox_vpid_host_ppid(req_pid, &host_pp) && host_pp > 0) {
                parent_vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), host_pp);
                if (!parent_vpid) {
                    pid_t host_tgid = host_pp;
                    (void) kbox_vpid_host_tgid(host_pp, &host_tgid);
                    parent_vpid =
                        kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), host_tgid);
                }
            }
            if (parent_vpid <= 0)
                parent_vpid = 1;
        }
        ret = kbox_vpid_add(KBOX_CTX_VPID(ctx), req_pid, a1, parent_vpid);
        if (ret < 0)
            return kbox_dispatch_errno(-ret);
        return kbox_dispatch_value(0);
    }
    case KBOX_PRCTL_VPID_GET_SELF:
        if (req_pid == ctx->child_pid)
            return kbox_dispatch_value(1);
        vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), req_pid);
        if (!vpid) {
            caller_tgid = req_pid;
            if (kbox_vpid_host_tgid(req_pid, &caller_tgid))
                vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), caller_tgid);
        }
        if (vpid > 0)
            return kbox_dispatch_value(vpid);
        return kbox_dispatch_value(req_pid);
    case KBOX_PRCTL_VPID_GET_PPID: {
        pid_t pp = 0;
        if (req_pid == ctx->child_pid)
            return kbox_dispatch_value(0);
        vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), req_pid);
        if (vpid > 0) {
            pp = kbox_vpid_ppid_for_vpid(KBOX_CTX_VPID(ctx), vpid);
            if (pp > 0)
                return kbox_dispatch_value(pp);
        }
        if (kbox_vpid_host_ppid(req_pid, &pp) && pp > 0) {
            pid_t host_tgid = pp;
            pid_t mapped;
            (void) kbox_vpid_host_tgid(pp, &host_tgid);
            mapped = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), pp);
            if (!mapped)
                mapped = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), host_tgid);
            if (mapped > 0)
                return kbox_dispatch_value(mapped);
            if (pp == ctx->child_pid || pp == getpid())
                return kbox_dispatch_value(1);
        }
        return kbox_dispatch_value(1);
    }
    case KBOX_PRCTL_VPID_TRANSLATE:
        if (a1 <= 0)
            return kbox_dispatch_errno(ESRCH);
        real = kbox_vpid_real_for_vpid(KBOX_CTX_VPID(ctx), a1);
        if (real <= 0 && a1 == 1)
            real = ctx->child_pid;
        if (real <= 0)
            return kbox_dispatch_errno(ESRCH);
        return kbox_dispatch_value(real);
    case KBOX_PRCTL_VPID_REVERSE:
        if (a1 <= 0)
            return kbox_dispatch_errno(ESRCH);
        vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), a1);
        if (vpid <= 0 && a1 == ctx->child_pid)
            vpid = 1;
        if (vpid <= 0)
            return kbox_dispatch_errno(ESRCH);
        return kbox_dispatch_value(vpid);
    case KBOX_PRCTL_VPID_UNREGISTER:
        if (a1 <= 1)
            return kbox_dispatch_errno(EPERM);
        if (kbox_vpid_remove_vpid(KBOX_CTX_VPID(ctx), a1) < 0)
            return kbox_dispatch_errno(ESRCH);
        return kbox_dispatch_value(0);
    case KBOX_PRCTL_VPID_REAP:
        if (a1 <= 0)
            return kbox_dispatch_errno(ESRCH);
        vpid = kbox_vpid_reap_real(KBOX_CTX_VPID(ctx), a1);
        if (vpid <= 0)
            return kbox_dispatch_errno(ESRCH);
        return kbox_dispatch_value(vpid);
    default:
        return kbox_dispatch_errno(EINVAL);
    }
}

struct kbox_dispatch forward_prctl(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    long option = to_c_long_arg(kbox_syscall_request_arg(req, 0));

    if (option == KBOX_PRCTL_PTRACE_FORK) {
        pid_t pid;
        if (!ctx || req->source != KBOX_SYSCALL_SOURCE_SECCOMP)
            return kbox_dispatch_errno(EINVAL);
        pid = kbox_syscall_request_pid(req);
        if (pid <= 0)
            return kbox_dispatch_errno(ESRCH);
        ctx->ptrace_fork_request_pid = pid;
        return kbox_dispatch_value(0);
    }

    if (option == KBOX_PRCTL_SCM_SEND) {
        /* Guest-side sendmsg hook (LD_PRELOAD shim / vpid interp SIGSYS
         * handler) hands off only messages carrying an LKL virtual fd in
         * SCM_RIGHTS; reuse the normal sendmsg dispatcher for placeholder
         * creation and translation. */
        struct kbox_syscall_request r = *req;
        r.args[0] = kbox_syscall_request_arg(req, 1);
        r.args[1] = kbox_syscall_request_arg(req, 2);
        r.args[2] = kbox_syscall_request_arg(req, 3);
        r.args[3] = 0;
        r.args[4] = 0;
        r.args[5] = 0;
        r.nr = ctx && ctx->host_nrs ? (int) ctx->host_nrs->sendmsg : -1;
        struct kbox_dispatch d = forward_sendmsg(&r, ctx);
        if (d.kind == KBOX_DISPATCH_CONTINUE)
            return kbox_dispatch_errno(EINVAL);
        return d;
    }

    if (kbox_vpid_is_prctl_option(option))
        return kbox_vpid_prctl(req, ctx, option);

    /* Block PR_SET_DUMPABLE(0): clearing dumpability makes process_vm_readv
     * fail, which would bypass clone3 namespace-flag sanitization (supervisor
     * can't read clone_args.flags from a non-dumpable process). Return success
     * without actually clearing; the tracee thinks it worked, but supervisor
     * retains read access.
     */
    if (option == PR_SET_DUMPABLE &&
        to_c_long_arg(kbox_syscall_request_arg(req, 1)) == 0)
        return kbox_dispatch_value(0);
    /* Match: report dumpable even if guest tried to clear it. */
    if (option == PR_GET_DUMPABLE)
        return kbox_dispatch_value(1);

    /* Only forward PR_SET_NAME and PR_GET_NAME to LKL. Everything else passes
     * through to the host kernel.
     *
     * PR_SET_NAME/PR_GET_NAME use a 16-byte name buffer. The tracee passes a
     * pointer in arg2 which is in the tracee's address space, not ours. We must
     * copy through kbox_vm_read/kbox_vm_write.
     */
    if (option != PR_SET_NAME && option != PR_GET_NAME)
        return kbox_dispatch_continue();

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_name = kbox_syscall_request_arg(req, 1);
    if (remote_name == 0)
        return kbox_dispatch_errno(EFAULT);

    /* PR_SET_NAME: read 16-byte name from tracee, pass local copy to LKL. */
    if (option == PR_SET_NAME) {
        char name[16];
        int rrc = guest_mem_read(ctx, pid, remote_name, name, sizeof(name));
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        name[15] = '\0'; /* ensure NUL termination */
        long ret =
            lkl_syscall6(ctx->sysnrs->prctl, option, (long) name, 0, 0, 0, 0);
        return kbox_dispatch_from_lkl(ret);
    }

    /* PR_GET_NAME: get name from LKL into local buffer, write to tracee. */
    char name[16] = {0};
    long ret =
        lkl_syscall6(ctx->sysnrs->prctl, option, (long) name, 0, 0, 0, 0);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    int wrc = guest_mem_write(ctx, pid, remote_name, name, sizeof(name));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_pwrite64(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        return kbox_dispatch_continue();

    invalidate_stat_cache_fd(ctx, lkl_fd);

    uint64_t remote_buf = kbox_syscall_request_arg(req, 1);
    int64_t count_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (count_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t count = (size_t) count_raw;
    long offset = to_c_long_arg(kbox_syscall_request_arg(req, 3));

    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);
    if (count == 0)
        return kbox_dispatch_value(0);

    pid_t pid = kbox_syscall_request_pid(req);
    size_t max_count = 1024 * 1024;
    if (count > max_count)
        count = max_count;

    size_t total = 0;
    uint8_t *scratch = dispatch_scratch;

    while (total < count) {
        size_t chunk_len = KBOX_IO_CHUNK_LEN;
        if (chunk_len > count - total)
            chunk_len = count - total;

        uint64_t remote;
        if (__builtin_add_overflow(remote_buf, (uint64_t) total, &remote)) {
            if (total == 0)
                return kbox_dispatch_errno(EFAULT);
            break;
        }
        int rrc = guest_mem_read(ctx, pid, remote, scratch, chunk_len);
        if (rrc < 0) {
            if (total == 0)
                return kbox_dispatch_errno(-rrc);
            break;
        }

        long pwrite_off;
        if (__builtin_add_overflow(offset, (long) total, &pwrite_off)) {
            if (total == 0)
                return kbox_dispatch_errno(EOVERFLOW);
            break;
        }
        long ret = kbox_lkl_pwrite64(ctx->sysnrs, lkl_fd, scratch,
                                     (long) chunk_len, pwrite_off);
        if (ret < 0) {
            if (total == 0)
                return kbox_dispatch_errno((int) (-ret));
            break;
        }

        size_t n = (size_t) ret;
        if (n > 0)
            kbox_shadow_mirror_lkl_write(ctx, lkl_fd, offset + (long) total,
                                         scratch, n);
        total += n;
        if (n < chunk_len)
            break;
    }

    if (total > 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_value((int64_t) total);
}

/* iovec layout matches the kernel's: { void *iov_base; size_t iov_len; }
 * On 64-bit: 16 bytes per entry.
 */
#define IOV_ENTRY_SIZE 16
/* Match the kernel's UIO_MAXIOV.  The iov_buf is static (not stack-allocated)
 * because in trap/rewrite mode dispatch runs in signal handler context where
 * 16 KB on the stack risks overflow on threads with small stacks. Dispatcher is
 * single-threaded (documented invariant), so a static buffer is safe.
 */
#define IOV_MAX_COUNT 1024
static uint8_t iov_scratch[IOV_MAX_COUNT * IOV_ENTRY_SIZE];

/* Shared iov scatter/gather dispatcher for writev and readv.
 *
 * is_write selects the direction: 1 = guest->LKL (writev), 0 = LKL->guest
 * (readv). The chunked loop, iov parsing, and error handling are identical in
 * both directions.
 */
static uint64_t iov_dispatch_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000u + (uint64_t) (ts.tv_nsec / 1000000);
}

static struct kbox_pending_request *iov_pending_slot(
    struct kbox_pending_request *arr)
{
    for (int i = 0; i < KBOX_PENDING_MAX; i++)
        if (!kbox_pending_is_active(&arr[i]))
            return &arr[i];
    return NULL;
}

static int iov_lkl_tty_ready(struct kbox_supervisor_ctx *ctx,
                             long lkl_fd,
                             int is_write)
{
    struct pollfd pfd;
    struct timespec ts = {0, 0};
    pfd.fd = (int) lkl_fd;
    pfd.events = is_write ? POLLOUT : POLLIN;
    pfd.revents = 0;
    long ret = lkl_syscall6(ctx->sysnrs->ppoll, (long) (uintptr_t) &pfd, 1,
                            (long) (uintptr_t) &ts, 0, 0, 0);
    if (ret < 0)
        return (int) (-ret);
    if (ret == 0)
        return 0;
    short want = is_write ? POLLOUT : POLLIN;
    return (pfd.revents & (want | POLLHUP | POLLERR)) ? 1 : 0;
}

#ifndef RWF_HIPRI
#define RWF_HIPRI 0x00000001U
#endif
#ifndef RWF_DSYNC
#define RWF_DSYNC 0x00000002U
#endif
#ifndef RWF_SYNC
#define RWF_SYNC 0x00000004U
#endif
#ifndef RWF_NOWAIT
#define RWF_NOWAIT 0x00000008U
#endif
#ifndef RWF_APPEND
#define RWF_APPEND 0x00000010U
#endif
#ifndef RWF_NOAPPEND
#define RWF_NOAPPEND 0x00000020U
#endif
#ifndef SPLICE_F_MOVE
#define SPLICE_F_MOVE 1
#endif
#ifndef SPLICE_F_NONBLOCK
#define SPLICE_F_NONBLOCK 2
#endif
#ifndef SPLICE_F_MORE
#define SPLICE_F_MORE 4
#endif
#ifndef SPLICE_F_GIFT
#define SPLICE_F_GIFT 8
#endif
#define KBOX_RWF_READ_MASK (RWF_HIPRI | RWF_NOWAIT)
#define KBOX_RWF_WRITE_MASK                                                   \
    (RWF_HIPRI | RWF_NOWAIT | RWF_DSYNC | RWF_SYNC | RWF_APPEND |            \
     RWF_NOAPPEND)

static struct kbox_dispatch dispatch_iov_transfer_ex(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int is_write,
    int allow_defer,
    int is_fixed,
    long long fixed_off,
    int rwf_flags)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);
    /* Shadow-bridged sockets hand the guest a real host FD tracked only by
     * host_fd; writev/readv must pass it through like forward_write does. */
    if (lkl_fd < 0 && kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0)
        return kbox_dispatch_continue();
    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (is_fixed && fixed_off < 0)
        return kbox_dispatch_errno(EINVAL);
    if (rwf_flags != 0) {
        unsigned int uflags = (unsigned int) rwf_flags;
        unsigned int mask = is_write ? KBOX_RWF_WRITE_MASK : KBOX_RWF_READ_MASK;
        if (uflags & ~mask)
            return kbox_dispatch_errno(EOPNOTSUPP);
        if ((uflags & RWF_APPEND) && (uflags & RWF_NOAPPEND))
            return kbox_dispatch_errno(EINVAL);
        if (is_write && (uflags & RWF_APPEND)) {
            struct kbox_lkl_stat aks;
            long afr = kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &aks);
            if (afr < 0)
                return kbox_dispatch_errno((int) (-afr));
            fixed_off = (long long) aks.st_size;
            is_fixed = 1;
        }
    }
    {
        struct kbox_fd_entry *entry0 = fd_table_entry(ctx->fd_table, fd);
        if (entry0 && entry0->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
            return kbox_dispatch_continue();
    }

    if (is_write)
        invalidate_stat_cache_fd(ctx, lkl_fd);

    if (!is_write)
        kbox_shadow_sync_lkl_file(ctx, lkl_fd);
    long shadow_wr_off = -1;
    if (is_write && ctx->active_writeback_shadows > 0)
        shadow_wr_off = (long) kbox_lkl_lseek(ctx->sysnrs, lkl_fd, 0, SEEK_CUR);

    pid_t pid = kbox_syscall_request_pid(req);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
    uint64_t remote_iov = kbox_syscall_request_arg(req, 1);
    int64_t iovcnt_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    if (iovcnt_raw < 0 || iovcnt_raw > IOV_MAX_COUNT)
        return kbox_dispatch_errno(EINVAL);
    if (iovcnt_raw == 0)
        return kbox_dispatch_value(0);
    if (remote_iov == 0)
        return kbox_dispatch_errno(EFAULT);

    int iovcnt = (int) iovcnt_raw;
    size_t iov_bytes = (size_t) iovcnt * IOV_ENTRY_SIZE;

    {
        struct kbox_fd_entry *tentry = fd_table_entry(ctx->fd_table, fd);
        if (!is_fixed && tentry && tentry->lkl_tty) {
            int ready = iov_lkl_tty_ready(ctx, lkl_fd, is_write);
            if (ready < 0)
                return kbox_dispatch_errno(ready);
            if (ready == 0) {
                long fl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
                if (fl >= 0 && (fl & O_NONBLOCK))
                    return kbox_dispatch_errno(EAGAIN);
                if (allow_defer) {
                    struct kbox_pending_request *pe =
                        iov_pending_slot(ctx->pending_iovs);
                    if (pe &&
                        kbox_pending_begin(pe, req, -1,
                                           iov_dispatch_now_ms()) == 0) {
                        ctx->pending_iovs_active++;
                        struct kbox_dispatch def = {
                            .kind = KBOX_DISPATCH_DEFER,
                            .val = 0,
                            .error = 0,
                        };
                        return def;
                    }
                }
                return kbox_dispatch_errno(EAGAIN);
            }
        }
    }

    int rrc = guest_mem_read(ctx, pid, remote_iov, iov_scratch, iov_bytes);
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    long append_saved_fl = -1;
    if (is_write && (rwf_flags & RWF_NOAPPEND)) {
        long sfl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
        if (sfl >= 0 && (sfl & O_APPEND)) {
            if (kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL,
                               sfl & ~O_APPEND) == 0)
                append_saved_fl = sfl;
        }
    }

    int mirror_host =
        is_write ? kbox_fd_table_mirror_tty(ctx->fd_table, fd) : 0;
    size_t total = 0;
    uint8_t *scratch = dispatch_scratch;
    int err = 0;

    int i;
    for (i = 0; i < iovcnt; i++) {
        uint64_t base;
        uint64_t len;
        memcpy(&base, &iov_scratch[i * IOV_ENTRY_SIZE], 8);
        memcpy(&len, &iov_scratch[i * IOV_ENTRY_SIZE + 8], 8);

        if (base == 0 || len == 0)
            continue;

        size_t seg_total = 0;
        while (seg_total < len) {
            size_t chunk = KBOX_IO_CHUNK_LEN;
            if (chunk > len - seg_total)
                chunk = len - seg_total;

            uint64_t remote;
            if (__builtin_add_overflow(base, seg_total, &remote)) {
                err = EFAULT;
                goto done;
            }

            if (is_write) {
                rrc = guest_mem_read(ctx, pid, remote, scratch, chunk);
                if (rrc < 0) {
                    err = -rrc;
                    goto done;
                }
            }

            int tty_fd = !is_fixed && entry && entry->lkl_tty;
            long tty_saved_fl = -1;
            if (tty_fd) {
                long fl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
                if (fl >= 0 && !(fl & O_NONBLOCK) &&
                    kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL,
                                   fl | O_NONBLOCK) == 0)
                    tty_saved_fl = fl;
            }
            long ret;
            if (is_fixed) {
                if (total > (size_t) (0x7fffffffffffffffLL - fixed_off)) {
                    err = EOVERFLOW;
                    goto done;
                }
                long long pos = fixed_off + (long long) total;
                ret = is_write
                          ? kbox_lkl_pwrite64(ctx->sysnrs, lkl_fd, scratch,
                                              (long) chunk, (long long) pos)
                          : kbox_lkl_pread64(ctx->sysnrs, lkl_fd, scratch,
                                             (long) chunk, (long long) pos);
            } else {
                ret = is_write
                          ? kbox_lkl_write(ctx->sysnrs, lkl_fd, scratch,
                                           (long) chunk)
                          : kbox_lkl_read(ctx->sysnrs, lkl_fd, scratch,
                                          (long) chunk);
            }
            if (tty_saved_fl >= 0)
                (void) kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL,
                                      tty_saved_fl);
            if (ret < 0) {
                if (total == 0 && ret == -EAGAIN && allow_defer && tty_fd) {
                    long fl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
                    if (!(fl >= 0 && (fl & O_NONBLOCK))) {
                        struct kbox_pending_request *pe =
                            iov_pending_slot(ctx->pending_iovs);
                        if (pe &&
                            kbox_pending_begin(pe, req, -1,
                                               iov_dispatch_now_ms()) == 0) {
                            ctx->pending_iovs_active++;
                            if (append_saved_fl >= 0) {
                                (void) kbox_lkl_fcntl(ctx->sysnrs, lkl_fd,
                                                      F_SETFL, append_saved_fl);
                                append_saved_fl = -1;
                            }
                            struct kbox_dispatch def = {
                                .kind = KBOX_DISPATCH_DEFER,
                                .val = 0,
                                .error = 0,
                            };
                            return def;
                        }
                    }
                }
                err = (int) (-ret);
                goto done;
            }

            size_t n = (size_t) ret;
            if (n == 0)
                goto done;

            if (is_write) {
                long mo = -1;
                if (is_fixed)
                    mo = (long) (fixed_off + (long long) total);
                else if (shadow_wr_off >= 0)
                    mo = shadow_wr_off + (long) total;
                if (mo >= 0)
                    kbox_shadow_mirror_lkl_write(ctx, lkl_fd, mo, scratch, n);
                if (mirror_host) {
                    ssize_t written = write(STDOUT_FILENO, scratch, n);
                    (void) written;
                }
            } else {
                int wrc = guest_mem_write(ctx, pid, remote, scratch, n);
                if (wrc < 0) {
                    err = -wrc;
                    goto done;
                }
            }

            seg_total += n;
            total += n;
            if (n < chunk)
                goto done;
        }
    }

done:
    if (append_saved_fl >= 0) {
        (void) kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL, append_saved_fl);
        append_saved_fl = -1;
    }
    if (is_write && total > 0) {
        if (rwf_flags & RWF_SYNC)
            (void) kbox_lkl_fsync(ctx->sysnrs, lkl_fd);
        else if (rwf_flags & RWF_DSYNC)
            (void) kbox_lkl_fdatasync(ctx->sysnrs, lkl_fd);
    }
    /* A readv() served from LKL must also move the shadow memfd's offset:
     * single read()/pread() calls on this fd are served from that memfd, so a
     * stale offset there would hand the guest wrong bytes. */
    if (!is_fixed && !is_write && total > 0 && entry && entry->shadow_sp >= 0) {
        long off = kbox_lkl_lseek(ctx->sysnrs, lkl_fd, 0, SEEK_CUR);

        if (off >= 0)
            (void) lseek(entry->shadow_sp, (off_t) off, SEEK_SET);
    }
    if (is_write && total > 0)
        invalidate_path_shadow_cache(ctx);
    if (total == 0 && err)
        return kbox_dispatch_errno(err);
    return kbox_dispatch_value((int64_t) total);
}

struct kbox_dispatch forward_writev(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    return dispatch_iov_transfer_ex(req, ctx, 1, 1, 0, 0, 0);
}

struct kbox_dispatch forward_readv(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    return dispatch_iov_transfer_ex(req, ctx, 0, 1, 0, 0, 0);
}

static struct kbox_dispatch forward_pio(const struct kbox_syscall_request *req,
                                        struct kbox_supervisor_ctx *ctx,
                                        int is_write,
                                        int has_flags)
{
    uint64_t lo = (uint64_t) to_c_long_arg(kbox_syscall_request_arg(req, 3));
    uint64_t hi = (uint64_t) to_c_long_arg(kbox_syscall_request_arg(req, 4));
    long long off = (long long) ((lo & 0xffffffffULL) | (hi << 32));
    int flags = has_flags
                    ? (int) to_c_long_arg(kbox_syscall_request_arg(req, 5))
                    : 0;
    if (has_flags && off == -1)
        return dispatch_iov_transfer_ex(req, ctx, is_write, 0, 0, 0, flags);
    return dispatch_iov_transfer_ex(req, ctx, is_write, 0, 1, off, flags);
}

struct kbox_dispatch forward_preadv(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    return forward_pio(req, ctx, 0, 0);
}

struct kbox_dispatch forward_pwritev(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx)
{
    return forward_pio(req, ctx, 1, 0);
}

struct kbox_dispatch forward_preadv2(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx)
{
    return forward_pio(req, ctx, 0, 1);
}

struct kbox_dispatch forward_pwritev2(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    return forward_pio(req, ctx, 1, 1);
}

struct kbox_dispatch forward_vmsplice(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);
    if (lkl_fd < 0 && kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0)
        return kbox_dispatch_continue();
    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    struct kbox_lkl_stat ks;
    long fr = kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &ks);
    if (fr < 0)
        return kbox_dispatch_errno((int) (-fr));
    if ((ks.st_mode & 0170000) != 0010000)
        return kbox_dispatch_errno(EBADF);
    int splice_flags =
        (int) to_c_long_arg(kbox_syscall_request_arg(req, 3));
    uint64_t remote_iov = kbox_syscall_request_arg(req, 1);
    int64_t nr_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (nr_raw < 0 || nr_raw > IOV_MAX_COUNT)
        return kbox_dispatch_errno(EINVAL);
    if (nr_raw == 0)
        return kbox_dispatch_value(0);
    if (remote_iov == 0)
        return kbox_dispatch_errno(EFAULT);
    pid_t pid = kbox_syscall_request_pid(req);
    size_t iov_bytes = (size_t) nr_raw * IOV_ENTRY_SIZE;
    int rrc = guest_mem_read(ctx, pid, remote_iov, iov_scratch, iov_bytes);
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    long saved_fl = -1;
    if (splice_flags & SPLICE_F_NONBLOCK) {
        long sfl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
        if (sfl >= 0 && !(sfl & O_NONBLOCK) &&
            kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL, sfl | O_NONBLOCK) == 0)
            saved_fl = sfl;
    }
    size_t total = 0;
    uint8_t *scratch = dispatch_scratch;
    int err = 0;
    for (int i = 0; i < (int) nr_raw; i++) {
        uint64_t base, len;
        memcpy(&base, &iov_scratch[i * IOV_ENTRY_SIZE], 8);
        memcpy(&len, &iov_scratch[i * IOV_ENTRY_SIZE + 8], 8);
        if (base == 0 || len == 0)
            continue;
        size_t seg = 0;
        while (seg < len) {
            size_t chunk = KBOX_IO_CHUNK_LEN;
            if (chunk > len - seg)
                chunk = len - seg;
            uint64_t remote;
            if (__builtin_add_overflow(base, seg, &remote)) {
                err = EFAULT;
                goto vmsplice_done;
            }
            rrc = guest_mem_read(ctx, pid, remote, scratch, chunk);
            if (rrc < 0) {
                err = -rrc;
                goto vmsplice_done;
            }
            long ret = kbox_lkl_write(ctx->sysnrs, lkl_fd, scratch,
                                      (long) chunk);
            if (ret < 0) {
                err = (int) (-ret);
                goto vmsplice_done;
            }
            size_t n = (size_t) ret;
            total += n;
            seg += n;
            if (n < chunk)
                goto vmsplice_done;
        }
    }
vmsplice_done:
    if (saved_fl >= 0)
        (void) kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL, saved_fl);
    if (total > 0)
        invalidate_path_shadow_cache(ctx);
    if (total == 0 && err)
        return kbox_dispatch_errno(err);
    return kbox_dispatch_value((int64_t) total);
}

struct kbox_dispatch kbox_dispatch_complete_pending_iov(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting)
{
    *still_waiting = 0;
    if (!kbox_pending_is_active(pe))
        return kbox_dispatch_errno(EINVAL);

    struct kbox_syscall_request r = pe->req;
    struct kbox_guest_mem_ctx_snapshot saved;
    if (kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx))) {
        struct kbox_fd_table *pt =
            kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), r.pid, ctx->sysnrs);
        if (!pt)
            return kbox_dispatch_errno(EBADF);
        ctx->fd_table = pt;
    }
    kbox_dispatch_save_guest_mem_ctx(ctx, &saved);
    kbox_dispatch_bind_guest_mem(ctx, &r.guest_mem, r.pid);

    int is_write = (r.nr == ctx->host_nrs->writev);
    long fd = to_c_long_arg(kbox_syscall_request_arg(&r, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
    struct kbox_dispatch d;
    if (lkl_fd < 0 || !entry || !entry->lkl_tty) {
        d = kbox_dispatch_errno(EBADF);
    } else {
        int ready = iov_lkl_tty_ready(ctx, lkl_fd, is_write);
        if (ready < 0) {
            d = kbox_dispatch_errno(ready);
        } else if (ready == 0) {
            *still_waiting = 1;
            d = kbox_dispatch_errno(EAGAIN);
        } else {
            d = dispatch_iov_transfer_ex(&r, ctx, is_write, 0, 0, 0, 0);
            if (d.kind == KBOX_DISPATCH_RETURN && d.error == EAGAIN)
                *still_waiting = 1;
        }
    }
    kbox_dispatch_restore_guest_mem_ctx(ctx, &saved);
    return d;
}

struct kbox_dispatch forward_ftruncate(const struct kbox_syscall_request *req,
                                       struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        return kbox_dispatch_continue();

    long length = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long ret = kbox_lkl_ftruncate(ctx->sysnrs, lkl_fd, length);
    if (ret >= 0) {
        invalidate_path_shadow_cache(ctx);
        invalidate_stat_cache_fd(ctx, lkl_fd);
    }
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_fallocate(const struct kbox_syscall_request *req,
                                       struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        return kbox_dispatch_continue();

    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long offset = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long len = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    long ret = kbox_lkl_fallocate(ctx->sysnrs, lkl_fd, mode, offset, len);
    if (ret == -ENOSYS)
        return kbox_dispatch_errno(ENOSYS);
    if (ret >= 0) {
        invalidate_path_shadow_cache(ctx);
        invalidate_stat_cache_fd(ctx, lkl_fd);
    }
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_flock(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);

    long operation = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long ret = kbox_lkl_flock(ctx->sysnrs, lkl_fd, operation);

    if (ret == -ENOSYS) {
        /* This LKL build has no file locking (CONFIG_FILE_LOCKING is off), so
         * every flock() in the guest failed with ENOSYS and apk could not lock
         * its database.  Emulate the advisory lock on the host shadow memfd:
         * the guest is single-process, so a per-shadow host lock has the same
         * observable behaviour for lock/serialise use.
         */
        struct kbox_fd_entry *entry;

        (void) ensure_same_fd_shadow(ctx, req, fd, lkl_fd);
        entry = fd_table_entry(ctx->fd_table, fd);
        if (entry && entry->shadow_sp >= 0) {
            int rc = flock(entry->shadow_sp, (int) operation);

            if (rc == 0)
                return kbox_dispatch_value(0);
            return kbox_dispatch_errno(errno);
        }
        /* No shadow (e.g. the lock file was opened O_RDWR).  The guest is a
         * single process, so an advisory lock cannot contend: report success
         * instead of failing every flock() with ENOSYS. */
        return kbox_dispatch_value(0);
    }

    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_fsync(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (entry && entry->shadow_writeback) {
        int rc = sync_shadow_writeback(ctx, entry);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        return kbox_dispatch_value(0);
    }

    long ret = kbox_lkl_fsync(ctx->sysnrs, lkl_fd);
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_fdatasync(const struct kbox_syscall_request *req,
                                       struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (entry && entry->shadow_writeback) {
        int rc = sync_shadow_writeback(ctx, entry);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        return kbox_dispatch_value(0);
    }

    long ret = kbox_lkl_fdatasync(ctx->sysnrs, lkl_fd);
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_sync(const struct kbox_syscall_request *req,
                                  struct kbox_supervisor_ctx *ctx)
{
    (void) req;
    long ret = kbox_lkl_sync(ctx->sysnrs);
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_symlinkat(const struct kbox_syscall_request *req,
                                       struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    char targetbuf[KBOX_MAX_PATH];
    int rc;

    rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 0),
                               targetbuf, sizeof(targetbuf));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    char linktrans[KBOX_MAX_PATH];
    long newdirfd;
    rc = translate_request_at_path(req, ctx, 1, 2, linktrans, sizeof(linktrans),
                                   &newdirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    /* Host dirfd: call host symlinkat with a supervisor-owned copy. */
    if (should_continue_for_dirfd(newdirfd)) {
        long raw = to_dirfd_arg(kbox_syscall_request_arg(req, 1));
        int sv_dirfd = dup_tracee_fd(pid, (int) raw);
        if (sv_dirfd < 0)
            return kbox_dispatch_errno(-sv_dirfd);
        int host_rc = symlinkat(targetbuf, sv_dirfd, linktrans);
        int saved = errno;
        close(sv_dirfd);
        if (host_rc < 0)
            return kbox_dispatch_errno(saved);
        invalidate_path_shadow_cache(ctx);
        return kbox_dispatch_value(0);
    }

    /* Target is stored as-is (not translated). */
    long ret = kbox_lkl_symlinkat(ctx->sysnrs, targetbuf, newdirfd, linktrans);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_symlink_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    char targetbuf[KBOX_MAX_PATH];
    int rc;

    rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 0),
                               targetbuf, sizeof(targetbuf));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    char linktrans[KBOX_MAX_PATH];

    rc = translate_request_path(req, ctx, 1, ctx->host_root, linktrans,
                                sizeof(linktrans));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long ret = kbox_lkl_symlinkat(ctx->sysnrs, targetbuf, AT_FDCWD_LINUX,
                                  linktrans);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_dispatch forward_linkat(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    int rc;
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 4));

    char oldtrans[KBOX_MAX_PATH];
    long olddirfd;
    rc = translate_request_at_path(req, ctx, 0, 1, oldtrans, sizeof(oldtrans),
                                   &olddirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    char newtrans[KBOX_MAX_PATH];
    long newdirfd;
    rc = translate_request_at_path(req, ctx, 2, 3, newtrans, sizeof(newtrans),
                                   &newdirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    /* Host dirfd on either side: call host linkat with supervisor copies. */
    if (should_continue_for_dirfd(olddirfd) ||
        should_continue_for_dirfd(newdirfd)) {
        int sv_old = AT_FDCWD;
        int sv_new = AT_FDCWD;
        if (should_continue_for_dirfd(olddirfd)) {
            long raw = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
            sv_old = dup_tracee_fd(pid, (int) raw);
            if (sv_old < 0)
                return kbox_dispatch_errno(-sv_old);
        } else {
            sv_old = (int) olddirfd;
        }
        if (should_continue_for_dirfd(newdirfd)) {
            long raw = to_dirfd_arg(kbox_syscall_request_arg(req, 2));
            sv_new = dup_tracee_fd(pid, (int) raw);
            if (sv_new < 0) {
                if (should_continue_for_dirfd(olddirfd))
                    close(sv_old);
                return kbox_dispatch_errno(-sv_new);
            }
        } else {
            sv_new = (int) newdirfd;
        }
        int host_rc = linkat(sv_old, oldtrans, sv_new, newtrans, (int) flags);
        int saved = errno;
        if (should_continue_for_dirfd(olddirfd))
            close(sv_old);
        if (should_continue_for_dirfd(newdirfd))
            close(sv_new);
        if (host_rc < 0)
            return kbox_dispatch_errno(saved);
        invalidate_path_shadow_cache(ctx);
        return kbox_dispatch_value(0);
    }

    long ret = kbox_lkl_linkat(ctx->sysnrs, olddirfd, oldtrans, newdirfd,
                               newtrans, flags);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

/* struct timespec is 16 bytes on 64-bit: tv_sec(8) + tv_nsec(8). */
#define TIMESPEC_SIZE 16

struct kbox_dispatch forward_utimensat(const struct kbox_syscall_request *req,
                                       struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    long dirfd_raw = to_dirfd_arg(kbox_syscall_request_arg(req, 0));

    /* pathname can be NULL for utimensat (operates on dirfd itself). In that
     * case args[1] == 0.
     */
    const char *translated_path = NULL;
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    int rc;
    int need_host_emulation = 0;

    if (kbox_syscall_request_arg(req, 1) != 0) {
        rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                       sizeof(translated), &lkl_dirfd);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        translated_path = translated;
        if (should_continue_for_dirfd(lkl_dirfd))
            need_host_emulation = 1;
    } else {
        translated_path = NULL;
        /* dirfd must be a virtual FD when path is NULL. */
        lkl_dirfd = kbox_fd_table_get_lkl(ctx->fd_table, dirfd_raw);
        if (lkl_dirfd < 0)
            need_host_emulation = 1;
    }

    /* Read the times array (2 x struct timespec) if provided. */
    uint8_t times_buf[TIMESPEC_SIZE * 2];
    const void *times = NULL;
    if (kbox_syscall_request_arg(req, 2) != 0) {
        rc = guest_mem_read(ctx, pid, kbox_syscall_request_arg(req, 2),
                            times_buf, sizeof(times_buf));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        times = times_buf;
    }

    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));

    /* Host dirfd (or host-passthrough FD with NULL path): call host utimensat
     * with a supervisor-owned copy of the tracee's dirfd.
     */
    if (need_host_emulation) {
        int sv_dirfd = dup_tracee_fd(pid, (int) dirfd_raw);
        if (sv_dirfd < 0)
            return kbox_dispatch_errno(-sv_dirfd);
        int host_rc = utimensat(sv_dirfd, translated_path,
                                (const struct timespec *) times, (int) flags);
        int saved = errno;
        close(sv_dirfd);
        if (host_rc < 0)
            return kbox_dispatch_errno(saved);
        invalidate_path_shadow_cache(ctx);
        return kbox_dispatch_value(0);
    }

    long ret = kbox_lkl_utimensat(ctx->sysnrs, lkl_dirfd, translated_path,
                                  times, flags);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

/* Terminal ioctl constants. */
#ifndef TCGETS
#define TCGETS 0x5401
#endif
#ifndef TCSETS
#define TCSETS 0x5402
#endif
#ifndef TCSETSW
#define TCSETSW 0x5403
#endif
#ifndef TCSETSF
#define TCSETSF 0x5404
#endif
#ifndef TCSBRK
#define TCSBRK 0x5409
#endif
#ifndef TCXONC
#define TCXONC 0x540A
#endif
#ifndef TCFLSH
#define TCFLSH 0x540B
#endif
#ifndef TIOCINQ
#define TIOCINQ 0x541B
#endif
#ifndef FIONREAD
#define FIONREAD TIOCINQ
#endif
#ifndef TIOCOUTQ
#define TIOCOUTQ 0x5411
#endif
#ifndef TIOCGPTN
#define TIOCGPTN 0x80045430
#endif
#ifndef TIOCSPTLCK
#define TIOCSPTLCK 0x40045431
#endif
#ifndef FIONBIO
#define FIONBIO 0x5421
#endif
#ifndef TIOCGSID
#define TIOCGSID 0x5429
#endif

struct kbox_kernel_termios {
    uint32_t c_iflag;
    uint32_t c_oflag;
    uint32_t c_cflag;
    uint32_t c_lflag;
    unsigned char c_line;
    unsigned char c_cc[19];
};

static struct kbox_dispatch lkl_ioctl_out(struct kbox_supervisor_ctx *ctx,
                                          const struct kbox_syscall_request *req,
                                          long lkl_fd,
                                          long cmd,
                                          uint64_t remote,
                                          void *buf,
                                          size_t len)
{
    long r = kbox_lkl_ioctl(ctx->sysnrs, lkl_fd, cmd, (long) buf);
    if (r < 0)
        return kbox_dispatch_errno((int) (-r));
    if (remote) {
        int wrc = guest_mem_write(ctx, kbox_syscall_request_pid(req),
                                  remote, buf, len);
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }
    return kbox_dispatch_value(r);
}

static struct kbox_dispatch lkl_ioctl_in(struct kbox_supervisor_ctx *ctx,
                                         const struct kbox_syscall_request *req,
                                         long lkl_fd,
                                         long cmd,
                                         uint64_t remote,
                                         void *buf,
                                         size_t len)
{
    if (!remote)
        return kbox_dispatch_errno(EFAULT);
    int rrc = guest_mem_read(ctx, kbox_syscall_request_pid(req), remote, buf,
                             len);
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    long r = kbox_lkl_ioctl(ctx->sysnrs, lkl_fd, cmd, (long) buf);
    if (r < 0)
        return kbox_dispatch_errno((int) (-r));
    return kbox_dispatch_value(r);
}
#ifndef TCSETS
#define TCSETS 0x5402
#endif
#ifndef TIOCGWINSZ
#define TIOCGWINSZ 0x5413
#endif
#ifndef TIOCSWINSZ
#define TIOCSWINSZ 0x5414
#endif
#ifndef TIOCGPGRP
#define TIOCGPGRP 0x540F
#endif
#ifndef TIOCSPGRP
#define TIOCSPGRP 0x5410
#endif
#ifndef TIOCSCTTY
#define TIOCSCTTY 0x540E
#endif

struct kbox_dispatch forward_ioctl(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);
    /* The guest libc passes req as a signed int; ioctl(2) takes unsigned int
     * and truncates it.  Sign-extended commands with the high bit set (e.g.
     * TIOCGPTN 0x80045430) must be normalized before switch/comparison. */
    long cmd = (long) (uint32_t) to_c_long_arg(kbox_syscall_request_arg(req, 1));

    /* Keeper-private LKL netns ioctls (SIOCDEVPRIVATE+13..15) are never a
     * guest ABI.  Reject them with EPERM for every tracked fd before fd
     * classification, instead of relying on host ENOTTY or LKL defaults. */
    if (cmd == KBOX_LKL_IOCTL_NETNS_RECLAIM ||
        cmd == KBOX_LKL_IOCTL_NETNS_RELEASE ||
        cmd == KBOX_LKL_IOCTL_NETNS_ATTACH)
        return kbox_dispatch_errno(EPERM);

    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY) {
        /* Host-passthrough FD (stdin/stdout/stderr, pipe, eventfd, etc.).
         * Most ioctls pass through to the host kernel.  Job-control ioctls
         * fail with EPERM under seccomp-unotify because the supervised child
         * is not the session leader.  Return ENOTTY so shells fall back to
         * non-job-control mode instead of aborting.
         */
        if (cmd == TIOCSPGRP || cmd == TIOCGPGRP || cmd == TIOCSCTTY)
            return kbox_dispatch_errno(ENOTTY);
        return kbox_dispatch_continue();
    }
    if (lkl_fd < 0) {
        /* Shadow-bridged sockets are real host FDs tracked only by host_fd;
         * ioctl(FIONBIO) on them must reach the host kernel (Python's
         * sock.settimeout() uses it and otherwise fails with EBADF). */
        if (kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0) {
            if (cmd == TIOCSPGRP || cmd == TIOCGPGRP || cmd == TIOCSCTTY)
                return kbox_dispatch_errno(ENOTTY);
            return kbox_dispatch_continue();
        }
        if (!fd_should_deny_io(fd, lkl_fd)) {
            if (cmd == TIOCSPGRP || cmd == TIOCGPGRP || cmd == TIOCSCTTY)
                return kbox_dispatch_errno(ENOTTY);
            return kbox_dispatch_continue();
        }
        return kbox_dispatch_errno(EBADF);
    }

    /* For virtual FDs backed by LKL, forward the terminal ioctls needed by
     * LKL-backed devpts PTYs.  Other ioctls stay -ENOTTY like regular files.
     */
    uint64_t remote = kbox_syscall_request_arg(req, 2);
    struct kbox_kernel_termios kt;
    struct winsize ws;
    uint32_t u32;
    switch (cmd) {
    case TCGETS:
        memset(&kt, 0, sizeof(kt));
        return lkl_ioctl_out(ctx, req, lkl_fd, cmd, remote, &kt,
                             sizeof(kt));
    case TCSETS:
    case TCSETSW:
    case TCSETSF:
        return lkl_ioctl_in(ctx, req, lkl_fd, cmd, remote, &kt, sizeof(kt));
    case TIOCGWINSZ:
        memset(&ws, 0, sizeof(ws));
        return lkl_ioctl_out(ctx, req, lkl_fd, cmd, remote, &ws, sizeof(ws));
    case TIOCSWINSZ:
        return lkl_ioctl_in(ctx, req, lkl_fd, cmd, remote, &ws, sizeof(ws));
    case TIOCGPTN:
    case TIOCGPGRP:
    case TIOCGSID:
    case TIOCINQ:
    case TIOCOUTQ:
        memset(&u32, 0, sizeof(u32));
        return lkl_ioctl_out(ctx, req, lkl_fd, cmd, remote, &u32,
                             sizeof(u32));
    case TIOCSPTLCK:
    case TIOCSPGRP:
        return lkl_ioctl_in(ctx, req, lkl_fd, cmd, remote, &u32, sizeof(u32));
    case FIONBIO:
        return lkl_ioctl_in(ctx, req, lkl_fd, cmd, remote, &u32, sizeof(u32));
    case TCFLSH:
    case TCSBRK:
    case TCXONC:
        {
            long r = kbox_lkl_ioctl(ctx->sysnrs, lkl_fd, cmd,
                                    to_c_long_arg(remote));
            if (r < 0)
                return kbox_dispatch_errno((int) (-r));
            return kbox_dispatch_value(r);
        }
    default:
        return kbox_dispatch_errno(ENOTTY);
    }
}

/* Intercepted FD-creating syscalls: eventfd, timerfd_create, epoll_create1.
 *
 * Previously these went through CONTINUE, leaving their FDs untracked. That
 * allowed read/write on leaked host FDs to also CONTINUE. Now we create the
 * FD in the supervisor, inject it via ADDFD, and track it as host-passthrough
 * so the EBADF policy for untracked FDs does not break legitimate I/O.
 */

struct kbox_dispatch forward_eventfd(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx)
{
    unsigned int initval = (unsigned int) kbox_syscall_request_arg(req, 0);
    int flags = (int) to_c_long_arg(kbox_syscall_request_arg(req, 1));

    int host_fd = eventfd(initval, flags & ~EFD_CLOEXEC);
    if (host_fd < 0)
        return kbox_dispatch_errno(errno);

    uint32_t addfd_flags = (flags & EFD_CLOEXEC) ? O_CLOEXEC : 0;
    int tracee_fd = request_addfd(ctx, req, host_fd, addfd_flags);
    if (tracee_fd < 0) {
        close(host_fd);
        return kbox_dispatch_errno(-tracee_fd);
    }

    track_host_passthrough_fd_sup(ctx->fd_table, tracee_fd, host_fd);
    if (flags & EFD_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tracee_fd, 1);

    return kbox_dispatch_value(tracee_fd);
}

struct kbox_dispatch forward_timerfd_create(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    int clockid = (int) to_c_long_arg(kbox_syscall_request_arg(req, 0));
    int flags = (int) to_c_long_arg(kbox_syscall_request_arg(req, 1));

    int host_fd = timerfd_create(clockid, flags & ~TFD_CLOEXEC);
    if (host_fd < 0)
        return kbox_dispatch_errno(errno);

    uint32_t addfd_flags = (flags & TFD_CLOEXEC) ? O_CLOEXEC : 0;
    int tracee_fd = request_addfd(ctx, req, host_fd, addfd_flags);
    if (tracee_fd < 0) {
        close(host_fd);
        return kbox_dispatch_errno(-tracee_fd);
    }

    track_host_passthrough_fd_sup(ctx->fd_table, tracee_fd, host_fd);
    if (flags & TFD_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tracee_fd, 1);

    return kbox_dispatch_value(tracee_fd);
}

struct kbox_dispatch forward_epoll_create1(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    int flags = (int) to_c_long_arg(kbox_syscall_request_arg(req, 0));

    int host_fd = epoll_create1(flags & ~EPOLL_CLOEXEC);
    if (host_fd < 0)
        return kbox_dispatch_errno(errno);

    uint32_t addfd_flags = (flags & EPOLL_CLOEXEC) ? O_CLOEXEC : 0;
    int tracee_fd = request_addfd(ctx, req, host_fd, addfd_flags);
    if (tracee_fd < 0) {
        close(host_fd);
        return kbox_dispatch_errno(-tracee_fd);
    }

    track_host_passthrough_fd_sup(ctx->fd_table, tracee_fd, host_fd);
    if (flags & EPOLL_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tracee_fd, 1);

    return kbox_dispatch_value(tracee_fd);
}
