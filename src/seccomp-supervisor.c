/* SPDX-License-Identifier: MIT */
/* seccomp-supervisor.c - Fork, install seccomp, exec, supervise.
 *
 * The supervisor creates a socketpair, forks a child process, installs
 * a seccomp-unotify BPF filter in the child, sends the listener FD
 * back over the socketpair, and then execs the target command.  The
 * parent sits in a poll loop receiving intercepted syscalls, forwarding
 * them to LKL, and sending responses back.
 *
 */

#include "vproc.h"
#include "mt-config.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
/* seccomp types via seccomp.h -> seccomp-defs.h */
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

#include "exec-env.h"
#include <unistd.h>

#include "fd-table.h"
#include <time.h>
#include "seccomp.h"
#include "lkl-wrap.h"
#include "syscall-nr.h"
#include "syscall-trap-signal.h"
#ifdef KBOX_HAS_WEB
#include "web.h"
#endif

/* Notification types (kbox_seccomp_notif etc.) are provided by
 * seccomp-defs.h via seccomp.h.
 */

/* Guest cleanup-on-supervisor-exit: the supervisor and the tracee share a
 * process group owned by the supervisor (setpgid(0,0) below).  We cannot
 * kill(-pgid) from the supervisor itself without killing ourselves, so scan
 * /proc for peers in our process group and SIGKILL them.
 */
static volatile sig_atomic_t supervisor_term_signal;

static void supervisor_term_handler(int signo)
{
    supervisor_term_signal = signo;
}

static void kill_group_peers(void)
{
    pid_t self = getpid();
    pid_t pgid = getpgrp();
    DIR *dir = opendir("/proc");
    struct dirent *de;

    if (!dir)
        return;
    while ((de = readdir(dir)) != NULL) {
        char *end = NULL;
        long p = strtol(de->d_name, &end, 10);
        if (de->d_name[0] == '\0' || !end || *end != '\0' || p <= 1 ||
            p == (long) self)
            continue;
        if (getpgid((pid_t) p) == pgid)
            kill((pid_t) p, SIGKILL);
    }
    closedir(dir);
}

/* SCM_RIGHTS helpers. */

/* Create a UNIX socketpair.
 * On success fds[0] and fds[1] are filled; returns 0.
 * On failure returns -1 with a message on stderr.
 */
static int socketpair_create(int fds[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0) {
        fprintf(stderr, "socketpair: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

/* Send a single file descriptor over a UNIX socket using SCM_RIGHTS.
 */
static int send_fd(int sock, int fd)
{
    char buf = 0;
    struct iovec iov = {
        .iov_base = &buf,
        .iov_len = 1,
    };

    /* Ancillary data buffer.  CMSG_SPACE gives the padded size
     * needed to carry one int.
     */
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;

    struct msghdr msg;
    struct cmsghdr *cmsg;

    memset(&cmsg_buf, 0, sizeof(cmsg_buf));
    memset(&msg, 0, sizeof(msg));

    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

    {
        /* Must run through the host-trampoline syscall: after the seccomp
         * listener filter is installed, ordinary sendmsg is trapped and the
         * supervisor cannot receive the listener FD yet. */
        long sret;
        do {
            sret = kbox_syscall_trap_host_syscall6(__NR_sendmsg, (long) sock,
                                                  (long) (uintptr_t) &msg, 0, 0,
                                                  0, 0);
        } while (sret == -EINTR);
        if (sret < 0) {
            errno = (int) (-sret);
            fprintf(stderr, "sendmsg(SCM_RIGHTS): %s\n", strerror(errno));
            return -1;
        }
    }
    return 0;
}

/* Receive a single file descriptor from a UNIX socket via SCM_RIGHTS.
 * Returns the received FD on success, -1 on error.
 */
static int recv_fd(int sock)
{
    char buf;
    struct iovec iov = {
        .iov_base = &buf,
        .iov_len = 1,
    };

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;

    struct msghdr msg;
    struct cmsghdr *cmsg;
    ssize_t n;
    int fd;

    memset(&cmsg_buf, 0, sizeof(cmsg_buf));
    memset(&msg, 0, sizeof(msg));

    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    do {
        n = recvmsg(sock, &msg, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        fprintf(stderr, "recvmsg(SCM_RIGHTS): %s\n", strerror(errno));
        return -1;
    }
    if (n == 0) {
        fprintf(stderr, "recvmsg: peer closed socket before sending fd\n");
        return -1;
    }

    cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg) {
        fprintf(stderr, "recvmsg: missing cmsg header\n");
        return -1;
    }
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
        fprintf(stderr, "recvmsg: unexpected cmsg type\n");
        return -1;
    }
    if (cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
        fprintf(stderr, "recvmsg: short cmsg payload\n");
        return -1;
    }

    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

/* Build a seccomp_notif_resp from a dispatch result. */

/* KBOX_NOTIF_FLAG_CONTINUE from seccomp-defs.h */

#ifndef ERESTARTSYS
#define ERESTARTSYS 512
#endif
#ifndef ERESTARTNOINTR
#define ERESTARTNOINTR 513
#endif
#ifndef ERESTARTNOHAND
#define ERESTARTNOHAND 514
#endif
#ifndef ERESTART_RESTARTBLOCK
#define ERESTART_RESTARTBLOCK 516
#endif

/* LKL uses the kernel-internal ERESTART* return codes.  They must never be
 * returned to the guest through a seccomp user-notification: the host kernel
 * treats -512..-516 as "restart this syscall" and re-enters the tracee via
 * restart_syscall (nr 219), which kbox does not forward.  The guest then sees
 * ENOSYS instead of the expected EINTR.  Convert them to EINTR because kbox's
 * LKL call is not a host-kernel restartable syscall. */
static int supervisor_response_error(int err)
{
    if (err == ERESTARTSYS || err == ERESTARTNOINTR ||
        err == ERESTARTNOHAND || err == ERESTART_RESTARTBLOCK)
        return EINTR;
    return err;
}

static void build_response(struct kbox_seccomp_notif_resp *resp,
                           uint64_t id,
                           const struct kbox_dispatch *d)
{
    memset(resp, 0, sizeof(*resp));
    resp->id = id;

    switch (d->kind) {
    case KBOX_DISPATCH_CONTINUE:
        resp->flags = KBOX_NOTIF_FLAG_CONTINUE;
        resp->val = 0;
        resp->error = 0;
        break;
    case KBOX_DISPATCH_DEFER:
    case KBOX_DISPATCH_RETURN:
        resp->flags = 0;
        resp->val = d->val;
        /* seccomp_notif_resp.error is a negative errno value.
         * The kernel negates it to produce the tracee's errno:
         *   error = -ENOENT (-2)  =>  tracee errno = 2 (ENOENT)
         * kbox_dispatch_errno stores positive values, so negate here.
         */
        resp->error = d->error ? -supervisor_response_error(d->error) : 0;
        break;
    }
}

/* Child wait helper. */

/* Check child status via non-blocking waitpid.
 * Returns:
 *   1  if child exited; *exit_code is filled with the exit status.
 *   0  if child is still running.
 *  -1  on waitpid failure.
 */
static int check_child(pid_t pid, int *exit_code)
{
    int status = 0;
    pid_t w;

    w = waitpid(pid, &status, WNOHANG);
    if (w < 0)
        return -1;
    if (w == 0)
        return 0;

    if (WIFEXITED(status)) {
        *exit_code = WEXITSTATUS(status);
        return 1;
    }
    if (WIFSIGNALED(status)) {
        *exit_code = 128 + WTERMSIG(status);
        return 1;
    }
    return 0;
}

static int ptrace_debug_enabled(void)
{
    static int cached = -1;
    if (cached < 0)
        cached = getenv("KBOX_PTRACE_DEBUG") != NULL;
    return cached;
}

static uint64_t ptrace_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000u +
           (uint64_t) (ts.tv_nsec / 1000000L);
}

static void ptrace_touch_keepalive(struct kbox_supervisor_ctx *ctx)
{
    if (ctx)
        ctx->ptrace_keepalive_until_ms = ptrace_now_ms() + 20;
}

static int ptrace_tid_index(const struct kbox_supervisor_ctx *ctx, pid_t tid)
{
    if (!ctx || tid <= 0)
        return -1;
    for (unsigned i = 0; i < ctx->ptrace_tid_count; i++) {
        if (ctx->ptrace_tids[i] == tid)
            return (int) i;
    }
    return -1;
}

static void ptrace_tid_add(struct kbox_supervisor_ctx *ctx, pid_t tid,
                           pid_t tgid)
{
    int idx;
    if (!ctx || tid <= 0)
        return;
    idx = ptrace_tid_index(ctx, tid);
    if (idx >= 0) {
        ctx->ptrace_tgids[idx] = tgid;
        return;
    }
    if (ctx->ptrace_tid_count >= KBOX_PTRACE_TID_MAX)
        return;
    ctx->ptrace_tids[ctx->ptrace_tid_count] = tid;
    ctx->ptrace_tgids[ctx->ptrace_tid_count] = tgid;
    ctx->ptrace_tid_count++;
}

static int ptrace_tid_tgid(const struct kbox_supervisor_ctx *ctx, pid_t tid)
{
    int idx = ptrace_tid_index(ctx, tid);
    return idx >= 0 ? (int) ctx->ptrace_tgids[idx] : 0;
}

static void ptrace_tid_remove(struct kbox_supervisor_ctx *ctx, pid_t tid)
{
    int idx = ptrace_tid_index(ctx, tid);
    if (idx < 0)
        return;
    ctx->ptrace_tids[idx] = ctx->ptrace_tids[ctx->ptrace_tid_count - 1];
    ctx->ptrace_tgids[idx] = ctx->ptrace_tgids[ctx->ptrace_tid_count - 1];
    ctx->ptrace_tid_count--;
    if (ctx->ptrace_tid_count == 0) {
        ctx->ptrace_active = 0;
        ctx->ptrace_keepalive_until_ms = 0;
        ctx->ptrace_pending_stop_count = 0;
        ctx->ptrace_pending_child_count = 0;
        kbox_proc_fd_set_preserve_dead(KBOX_CTX_PROC_FD(ctx), 0);
    }
}

static pid_t ptrace_tracer_pid(pid_t tid)
{
    char path[64], buf[4096];
    if (tid <= 0)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/status", (int) tid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    const char *p = strstr(buf, "\nTracerPid:");
    if (!p)
        return 0;
    p += 11;
    while (*p == ' ' || *p == '\t')
        p++;
    return (pid_t) atoi(p);
}

static int ptrace_seize_tid(pid_t tid)
{
    unsigned long opts = PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
                         PTRACE_O_TRACECLONE;
    if (ptrace_tracer_pid(tid) == getpid())
        return 0;
    if (ptrace(PTRACE_SEIZE, tid, 0, (void *) opts) < 0) {
        if (ptrace_debug_enabled())
            fprintf(stderr, "kbox: PTRACE_SEIZE(%d): %s\n", (int) tid,
                    strerror(errno));
        return -1;
    }
    return 0;
}

static int ptrace_attach_target(struct kbox_supervisor_ctx *ctx, pid_t pid)
{
    pid_t tgid;
    char taskdir[64];
    DIR *dir;
    struct dirent *de;
    int attached = 0;

    if (!ctx || pid <= 0)
        return -1;
    tgid = kbox_proc_fd_host_tgid(pid);
    if (tgid <= 0)
        tgid = pid;
    snprintf(taskdir, sizeof(taskdir), "/proc/%d/task", (int) tgid);
    dir = opendir(taskdir);
    if (dir) {
        while ((de = readdir(dir)) != NULL) {
            char *end = NULL;
            long tid = strtol(de->d_name, &end, 10);
            if (!end || *end != '\0' || tid <= 0)
                continue;
            if (ptrace_seize_tid((pid_t) tid) == 0) {
                ptrace_tid_add(ctx, (pid_t) tid, tgid);
                attached++;
            }
        }
        closedir(dir);
    } else if (ptrace_seize_tid(pid) == 0) {
        ptrace_tid_add(ctx, pid, tgid);
        attached++;
    }
    if (!attached)
        return -1;
    ctx->ptrace_active = 1;
    ptrace_touch_keepalive(ctx);
    kbox_proc_fd_set_preserve_dead(KBOX_CTX_PROC_FD(ctx), 1);
    if (ptrace_debug_enabled())
        fprintf(stderr, "kbox: ptrace fork tracking attached tgid=%d tids=%d\n",
                (int) tgid, attached);
    return 0;
}

static int ptrace_fork_mode_from_env(void)
{
    const char *v = getenv("KBOX_PTRACE_FORK");

    if (!v || !*v || strcmp(v, "auto") == 0)
        return 0;
    if (strcmp(v, "off") == 0)
        return 1;
    if (strcmp(v, "require") == 0)
        return 2;
    return 0;
}

static int supervise_pid_is_traced(const struct kbox_supervisor_ctx *ctx,
                                   pid_t pid)
{
    if (!ctx || !ctx->ptrace_active || pid <= 0)
        return 0;
    return ptrace_tid_index(ctx, pid) >= 0;
}

/* A fork-like CONTINUE creates the host child asynchronously after the
 * response is sent.  Once it shows up in /proc/<tgid>/children, assign its
 * virtual PID before the supervisor processes any queued notification from
 * the child or its parent.  The guest shim then only needs a read-only
 * REVERSE lookup after fork (and no ALLOC/REGISTER/SET_SELF round trips). */
static void supervise_vpid_note_new_child(pid_t child, void *opaque)
{
    struct kbox_supervisor_ctx *ctx = (struct kbox_supervisor_ctx *) opaque;
    const char *vpid_env;
    pid_t parent_tgid;
    pid_t parent_vpid;
    pid_t vpid;

    if (!ctx || child <= 0)
        return;
    vpid_env = getenv("KBOX_VPID");
    if (vpid_env && strcmp(vpid_env, "0") == 0)
        return;
    if (kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), child) > 0)
        return;
    parent_tgid = ctx->fd_table ? ctx->fd_table->tgid : 0;
    parent_vpid = parent_tgid > 0
                      ? kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), parent_tgid)
                      : 0;
    if (parent_vpid <= 0 && parent_tgid == ctx->child_pid)
        parent_vpid = 1;
    if (parent_vpid <= 0)
        parent_vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), ctx->child_pid);
    if (parent_vpid <= 0)
        return;
    vpid = kbox_vpid_alloc(KBOX_CTX_VPID(ctx));
    if (vpid <= 0)
        return;
    (void) kbox_vpid_add(KBOX_CTX_VPID(ctx), child, vpid, parent_vpid);
}

/* ---- SECCOMP_USER_NOTIF_FLAG_RESULT (RFC) support ---------------------
 * Future kernels return a one-way result record on fork-family CONTINUE
 * when the response carries CONTINUE|RESULT.  We probe once: unsupported
 * kernels reject the unknown flag with EINVAL before consuming the
 * notification, so the plain CONTINUE retry is safe.  When supported, the
 * successful fork record gives us child_pid + pidfs inode before the child
 * can send any notification, eliminating the fork-window FD-table race.
 */
static int supervise_result_pending_add(struct kbox_supervisor_ctx *ctx,
                                        uint64_t id,
                                        pid_t parent_tgid)
{
    if (!ctx || id == 0 || ctx->notif_result_pending_count >=
                              KBOX_NOTIF_RESULT_PENDING_MAX)
        return 0;
    unsigned slot = ctx->notif_result_pending_count++;
    ctx->notif_result_pending[slot].id = id;
    ctx->notif_result_pending[slot].parent_tgid = parent_tgid;
    return 1;
}

static int supervise_result_pending_take(struct kbox_supervisor_ctx *ctx,
                                         uint64_t id,
                                         pid_t *parent_tgid)
{
    if (!ctx)
        return 0;
    for (unsigned i = 0; i < ctx->notif_result_pending_count; i++) {
        if (ctx->notif_result_pending[i].id != id)
            continue;
        if (parent_tgid)
            *parent_tgid = ctx->notif_result_pending[i].parent_tgid;
        ctx->notif_result_pending[i] =
            ctx->notif_result_pending[--ctx->notif_result_pending_count];
        return 1;
    }
    return 0;
}

static int supervise_pidfd_for_ino(pid_t pid, uint64_t ino)
{
    if (pid <= 0 || ino == 0)
        return -1;
    int pfd = (int) syscall(SYS_pidfd_open, pid, 0);
    if (pfd < 0)
        return -1;
    struct stat st;
    if (fstat(pfd, &st) != 0 || (uint64_t) st.st_ino != ino) {
        close(pfd);
        return -1;
    }
    return pfd;
}

static void supervise_handle_result_record(struct kbox_supervisor_ctx *ctx,
                                           const struct kbox_seccomp_notif *notif)
{
    struct kbox_seccomp_notif_result res;
    pid_t parent_tgid = 0;
    int had_pending;

    memcpy(&res, &notif->data, sizeof(res));
    had_pending = supervise_result_pending_take(ctx, notif->id, &parent_tgid);
    if (ctx->verbose)
        fprintf(stderr,
                "kbox: seccomp result id=%llu pid=%u nr=%d val=%lld "
                "child=%u ino=%llu flags=0x%x\n",
                (unsigned long long) notif->id, (unsigned) notif->pid,
                (int) res.nr, (long long) res.val,
                (unsigned) res.child_pid,
                (unsigned long long) res.child_ino, (unsigned) notif->flags);

    if (notif->flags & KBOX_SECCOMP_NOTIF_FLAG_THREAD)
        return;
    if (res.val <= 0 || res.child_pid <= 0)
        return;
    int pfd = supervise_pidfd_for_ino((pid_t) res.child_pid, res.child_ino);
    if (pfd < 0) {
        /* Child already gone or pid reused before we processed the record;
         * pidfs inode is never reused, so a mismatch must not attach a
         * parent's FD table to an unrelated task. */
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: seccomp result child=%u ino=%llu no longer live\n",
                    (unsigned) res.child_pid,
                    (unsigned long long) res.child_ino);
        return;
    }
    if (parent_tgid <= 0 && !had_pending)
        parent_tgid = kbox_proc_fd_host_tgid((pid_t) notif->pid);
    if (parent_tgid <= 0 && ctx->fd_table)
        parent_tgid = ctx->fd_table->tgid;
    pid_t child = (pid_t) res.child_pid;
    supervise_vpid_note_new_child(child, ctx);
    if (parent_tgid > 0) {
        int created = kbox_proc_fd_clone_from(KBOX_CTX_PROC_FD(ctx), parent_tgid,
                                              child, ctx->sysnrs);
        if (!created && ctx->sysnrs)
            (void) kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), child, ctx->sysnrs);
    } else if (ctx->sysnrs) {
        (void) kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), child, ctx->sysnrs);
    }
    close(pfd);
}

static void ptrace_resume(pid_t pid, int sig)
{
    if (ptrace(PTRACE_CONT, pid, 0, (void *) (long) sig) < 0 &&
        errno != ESRCH && ptrace_debug_enabled())
        fprintf(stderr, "kbox: PTRACE_CONT(%d, %d): %s\n", (int) pid, sig,
                strerror(errno));
}

static int ptrace_pending_contains(const pid_t *arr, int count, pid_t pid)
{
    for (int i = 0; i < count; i++)
        if (arr[i] == pid)
            return 1;
    return 0;
}

static int ptrace_is_new_child_stop(struct kbox_supervisor_ctx *ctx, pid_t pid)
{
    if (!ctx || pid <= 0)
        return 0;
    if (ptrace_tid_index(ctx, pid) < 0)
        return 1;
    if (ptrace_pending_contains(ctx->ptrace_pending_children,
                                ctx->ptrace_pending_child_count, pid))
        return 1;
    if (ptrace_pending_contains(ctx->ptrace_pending_stops,
                                ctx->ptrace_pending_stop_count, pid))
        return 1;
    return 0;
}

static void ptrace_listen(pid_t pid)
{
#ifdef PTRACE_LISTEN
    if (ptrace(PTRACE_LISTEN, pid, 0, 0) < 0 && errno != ESRCH &&
        ptrace_debug_enabled())
        fprintf(stderr, "kbox: PTRACE_LISTEN(%d): %s\n", (int) pid,
                strerror(errno));
#else
    ptrace_resume(pid, 0);
#endif
}

static int ptrace_pending_find(const pid_t *arr, unsigned n, pid_t pid)
{
    for (unsigned i = 0; i < n; i++) {
        if (arr[i] == pid)
            return (int) i;
    }
    return -1;
}

static int ptrace_proc_stat_fields(pid_t pid, char *state_out, pid_t *ppid_out)
{
    char path[64], buf[512];
    char *rp, *p;
    int fd;
    ssize_t n;

    if (pid <= 0)
        return -1;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ' || rp[2] == '\0')
        return -1;
    if (state_out)
        *state_out = rp[2];
    p = rp + 3;
    if (ppid_out)
        *ppid_out = (pid_t) strtol(p, NULL, 10);
    return 0;
}

static int ptrace_pid_dead_or_zombie(pid_t pid)
{
    char state = 0;

    if (pid <= 0)
        return 1;
    if (ptrace_proc_stat_fields(pid, &state, NULL) < 0)
        return 1;
    return state == 'Z' || state == 'X' || state == 'x';
}

static void ptrace_pending_fork_add(struct kbox_supervisor_ctx *ctx,
                                    pid_t parent_tid, pid_t parent_tgid)
{
    unsigned i;

    if (!ctx || parent_tid <= 0 || parent_tgid <= 0)
        return;
    for (i = 0; i < ctx->ptrace_pending_fork_count; i++) {
        if (ctx->ptrace_pending_forks[i].parent_tgid == parent_tgid) {
            ctx->ptrace_pending_forks[i].parent_tid = parent_tid;
            return;
        }
    }
    if (ctx->ptrace_pending_fork_count >= KBOX_PTRACE_PENDING_FORK_MAX)
        return;
    i = ctx->ptrace_pending_fork_count++;
    ctx->ptrace_pending_forks[i].parent_tid = parent_tid;
    ctx->ptrace_pending_forks[i].parent_tgid = parent_tgid;
}

static int ptrace_pending_fork_take(struct kbox_supervisor_ctx *ctx,
                                    pid_t parent_tgid)
{
    unsigned i;

    if (!ctx || parent_tgid <= 0)
        return 0;
    for (i = 0; i < ctx->ptrace_pending_fork_count; i++) {
        if (ctx->ptrace_pending_forks[i].parent_tgid != parent_tgid)
            continue;
        ctx->ptrace_pending_forks[i] =
            ctx->ptrace_pending_forks[ctx->ptrace_pending_fork_count - 1];
        ctx->ptrace_pending_fork_count--;
        return 1;
    }
    return 0;
}

static void ptrace_pending_fork_forget(struct kbox_supervisor_ctx *ctx,
                                       pid_t parent_tid, pid_t parent_tgid)
{
    unsigned i = 0;

    if (!ctx)
        return;
    while (i < ctx->ptrace_pending_fork_count) {
        if ((parent_tgid > 0 &&
             ctx->ptrace_pending_forks[i].parent_tgid == parent_tgid) ||
            (parent_tid > 0 &&
             ctx->ptrace_pending_forks[i].parent_tid == parent_tid)) {
            ctx->ptrace_pending_forks[i] =
                ctx->ptrace_pending_forks[ctx->ptrace_pending_fork_count - 1];
            ctx->ptrace_pending_fork_count--;
            continue;
        }
        i++;
    }
}

static int ptrace_pending_add(pid_t *arr, unsigned *n, pid_t pid)
{
    if (!arr || !n || pid <= 0)
        return 0;
    if (ptrace_pending_find(arr, *n, pid) >= 0)
        return 1;
    if (*n >= KBOX_PTRACE_PENDING_MAX)
        return 0;
    arr[(*n)++] = pid;
    return 1;
}

static int ptrace_pending_remove(pid_t *arr, unsigned *n, pid_t pid)
{
    int idx;
    if (!arr || !n)
        return 0;
    idx = ptrace_pending_find(arr, *n, pid);
    if (idx < 0)
        return 0;
    arr[idx] = arr[*n - 1];
    (*n)--;
    return 1;
}

static pid_t ptrace_early_child_parent(struct kbox_supervisor_ctx *ctx,
                                       pid_t child)
{
    pid_t ppid = 0;
    pid_t only_dead = 0;
    int dead_count = 0;
    unsigned i;

    if (!ctx || child <= 0)
        return 0;
    (void) ptrace_proc_stat_fields(child, NULL, &ppid);
    for (i = 0; i < ctx->ptrace_pending_fork_count; i++) {
        pid_t ptgid = ctx->ptrace_pending_forks[i].parent_tgid;
        pid_t ptid = ctx->ptrace_pending_forks[i].parent_tid;

        if (ppid > 0 && (ppid == ptgid || ppid == ptid))
            return ptgid;
        if (ptrace_pid_dead_or_zombie(ptgid)) {
            dead_count++;
            only_dead = ptgid;
        }
    }
    if (dead_count == 1)
        return only_dead;
    return 0;
}

static pid_t ptrace_child_parent_lookup(struct kbox_supervisor_ctx *ctx,
                                        pid_t child)
{
    unsigned i;

    if (!ctx || child <= 0)
        return 0;
    for (i = 0; i < ctx->ptrace_child_parent_count; i++) {
        if (ctx->ptrace_child_parents[i].child == child)
            return ctx->ptrace_child_parents[i].parent_tgid;
    }
    return 0;
}

static void ptrace_child_parent_add(struct kbox_supervisor_ctx *ctx,
                                    pid_t child, pid_t parent_tgid)
{
    unsigned i;

    if (!ctx || child <= 0 || parent_tgid <= 0)
        return;
    for (i = 0; i < ctx->ptrace_child_parent_count; i++) {
        if (ctx->ptrace_child_parents[i].child == child) {
            ctx->ptrace_child_parents[i].parent_tgid = parent_tgid;
            return;
        }
    }
    if (ctx->ptrace_child_parent_count >= KBOX_PTRACE_RESOLVED_CHILD_MAX)
        return;
    i = ctx->ptrace_child_parent_count++;
    ctx->ptrace_child_parents[i].child = child;
    ctx->ptrace_child_parents[i].parent_tgid = parent_tgid;
}

static void ptrace_child_parent_remove(struct kbox_supervisor_ctx *ctx,
                                       pid_t child)
{
    unsigned i = 0;

    if (!ctx || child <= 0)
        return;
    while (i < ctx->ptrace_child_parent_count) {
        if (ctx->ptrace_child_parents[i].child == child) {
            ctx->ptrace_child_parents[i] =
                ctx->ptrace_child_parents[ctx->ptrace_child_parent_count - 1];
            ctx->ptrace_child_parent_count--;
            continue;
        }
        i++;
    }
}

static void ptrace_note_new_child_stop(struct kbox_supervisor_ctx *ctx,
                                       pid_t pid)
{
    pid_t parent_tgid;

    if (ctx->test_fork_kill_nth > 0) {
        pid_t hp = ptrace_child_parent_lookup(ctx, pid);

        if (hp <= 0)
            hp = ptrace_early_child_parent(ctx, pid);
        ctx->test_fork_seen++;
        if (ctx->test_fork_seen == ctx->test_fork_kill_nth && hp > 0) {
            /* Test-only deterministic external SIGKILL: the fork child is
             * already created and stopped, so killing the parent now does
             * not race with fork-not-yet-executed. */
            (void) kill(hp, SIGKILL);
            if (ptrace_debug_enabled())
                fprintf(stderr,
                        "kbox: test hook killing fork parent %d at child "
                        "stop %d\n",
                        (int) hp, (int) pid);
        }
    }
    if (ptrace_pending_remove(ctx->ptrace_pending_children,
                              &ctx->ptrace_pending_child_count, pid)) {
        if (ptrace_debug_enabled())
            fprintf(stderr, "kbox: ptrace child stop pid=%d -> resume\n",
                    (int) pid);
        ptrace_resume(pid, 0);
        return;
    }
    /* A SIGKILL can kill a fork parent while it is in the fork syscall,
     * before the supervisor processes PTRACE_EVENT_FORK; the static event
     * is then reported as a plain exit and lost.  The traced child still
     * stops initially and its fork parent is recorded in the pending fork
     * table (from the fork notification CONTINUE).  Resolve that table now
     * so the child inherits FDs even if the parent is already dead. */
    parent_tgid = ptrace_early_child_parent(ctx, pid);
    if (parent_tgid > 0) {
        pid_t ctgid = kbox_proc_fd_host_tgid(pid);
        int created = 0;

        if (ctgid <= 0)
            ctgid = pid;
        ptrace_tid_add(ctx, pid, ctgid);
        if (ctgid == pid)
            created = kbox_proc_fd_clone_from_tgid(KBOX_CTX_PROC_FD(ctx), parent_tgid,
                                                   pid, ctgid, ctx->sysnrs);
        ptrace_pending_fork_take(ctx, parent_tgid);
        ptrace_child_parent_add(ctx, pid, parent_tgid);
        (void) ptrace_pending_add(ctx->ptrace_resolved_children,
                                  &ctx->ptrace_resolved_child_count, pid);
        if (ptrace_debug_enabled())
            fprintf(stderr,
                    "kbox: ptrace early child stop pid=%d parent_tgid=%d "
                    "created=%d -> resume\n",
                    (int) pid, (int) parent_tgid, created);
        ptrace_resume(pid, 0);
        return;
    }
    if (ptrace_debug_enabled())
        fprintf(stderr, "kbox: ptrace early child stop pid=%d -> pending\n",
                (int) pid);
    (void) ptrace_pending_add(ctx->ptrace_pending_stops,
                              &ctx->ptrace_pending_stop_count, pid);
}

static void ptrace_note_fork_child(struct kbox_supervisor_ctx *ctx,
                                   pid_t newpid)
{
    if (newpid <= 0)
        return;
    if (ptrace_pending_remove(ctx->ptrace_pending_stops,
                              &ctx->ptrace_pending_stop_count, newpid)) {
        if (ptrace_debug_enabled())
            fprintf(stderr, "kbox: ptrace fork child=%d had early stop -> resume\n",
                    (int) newpid);
        ptrace_resume(newpid, 0);
        return;
    }
    if (ptrace_debug_enabled())
        fprintf(stderr, "kbox: ptrace fork child=%d waiting initial stop\n",
                (int) newpid);
    (void) ptrace_pending_add(ctx->ptrace_pending_children,
                              &ctx->ptrace_pending_child_count, newpid);
}

static int ptrace_handle_fork_event(struct kbox_supervisor_ctx *ctx,
                                    pid_t parent,
                                    pid_t newpid,
                                    unsigned int event)
{
    pid_t ctgid;
    pid_t ptgid;
    int created;

    if (!ctx || newpid <= 0)
        return 0;
    if (ptrace_pending_remove(ctx->ptrace_resolved_children,
                              &ctx->ptrace_resolved_child_count, newpid)) {
        if (ptrace_debug_enabled())
            fprintf(stderr,
                    "kbox: ptrace fork event parent=%d child=%d already "
                    "resolved\n",
                    (int) parent, (int) newpid);
        (void) ptrace_pending_fork_take(ctx,
                                        ptrace_tid_tgid(ctx, parent));
        return 1;
    }
    ptgid = ptrace_tid_tgid(ctx, parent);
    if (ptgid <= 0) {
        ptgid = kbox_proc_fd_host_tgid(parent);
        if (ptgid <= 0)
            ptgid = parent;
    }
    if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK)
        ctgid = newpid;
    else {
        ctgid = kbox_proc_fd_host_tgid(newpid);
        if (ctgid <= 0)
            ctgid = ptgid;
    }
    ptrace_tid_add(ctx, newpid, ctgid);
    ptrace_child_parent_add(ctx, newpid, ptgid);
    if (ctgid == newpid)
        supervise_vpid_note_new_child(newpid, ctx);
    if (ctgid != newpid) {
        if (ptrace_debug_enabled())
            fprintf(stderr, "kbox: ptrace clone thread tid=%d tgid=%d\n",
                    (int) newpid, (int) ctgid);
        (void) ptrace_pending_fork_take(ctx, ptgid);
        return 0;
    }
    created = kbox_proc_fd_clone_from_tgid(KBOX_CTX_PROC_FD(ctx), ptgid,
                                           newpid, ctgid, ctx->sysnrs);
    (void) ptrace_pending_fork_take(ctx, ptgid);
    if (ptrace_debug_enabled())
        fprintf(stderr,
                "kbox: ptrace fork event parent=%d(parent_tgid=%d) child=%d created=%d\n",
                (int) parent, (int) ptgid, (int) newpid, created);
    return 0;
}

static int supervise_reap_children_ptrace(struct kbox_supervisor_ctx *ctx,
                                          int *exit_code)
{
    for (;;) {
        int status = 0;
        pid_t w = waitpid(-1, &status, __WALL | WNOHANG);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ECHILD)
                return 0;
            return -1;
        }
        if (w == 0)
            return 0;
        ptrace_touch_keepalive(ctx);
        if (ptrace_debug_enabled())
            fprintf(stderr,
                    "kbox: ptrace reap pid=%d status=0x%x stopped=%d sig=%d event=%u\n",
                    (int) w, status, WIFSTOPPED(status) ? 1 : 0,
                    WIFSTOPPED(status) ? WSTOPSIG(status) : 0,
                    WIFSTOPPED(status) ? ((unsigned int) status >> 16) : 0);
        if (WIFEXITED(status)) {
            (void) ptrace_pending_remove(ctx->ptrace_pending_children,
                                         &ctx->ptrace_pending_child_count, w);
            (void) ptrace_pending_remove(ctx->ptrace_pending_stops,
                                         &ctx->ptrace_pending_stop_count, w);
            (void) ptrace_pending_remove(
                ctx->ptrace_resolved_children,
                &ctx->ptrace_resolved_child_count, w);
            ptrace_child_parent_remove(ctx, w);
            ptrace_tid_remove(ctx, w);
            if (w == ctx->child_pid) {
                *exit_code = WEXITSTATUS(status);
                return 1;
            }
            continue;
        }
        if (WIFSIGNALED(status)) {
            (void) ptrace_pending_remove(ctx->ptrace_pending_children,
                                         &ctx->ptrace_pending_child_count, w);
            (void) ptrace_pending_remove(ctx->ptrace_pending_stops,
                                         &ctx->ptrace_pending_stop_count, w);
            (void) ptrace_pending_remove(
                ctx->ptrace_resolved_children,
                &ctx->ptrace_resolved_child_count, w);
            ptrace_child_parent_remove(ctx, w);
            ptrace_tid_remove(ctx, w);
            if (w == ctx->child_pid) {
                *exit_code = 128 + WTERMSIG(status);
                return 1;
            }
            continue;
        }
        if (!WIFSTOPPED(status))
            continue;
        int sig = WSTOPSIG(status);
        unsigned int event = (unsigned int) status >> 16;
        if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK ||
            event == PTRACE_EVENT_CLONE) {
            unsigned long msg = 0;
            if (ptrace(PTRACE_GETEVENTMSG, w, 0, &msg) == 0 && msg > 0) {
                int early = ptrace_handle_fork_event(ctx, w, (pid_t) msg,
                                                     event);
                ptrace_resume(w, 0);
                if (!early)
                    ptrace_note_fork_child(ctx, (pid_t) msg);
            } else {
                ptrace_resume(w, 0);
            }
            continue;
        }
        if (event == PTRACE_EVENT_STOP) {
            if (w == ctx->child_pid) {
                ptrace_resume(w, 0);
            } else if (ptrace_is_new_child_stop(ctx, w)) {
                ptrace_note_new_child_stop(ctx, w);
            } else if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN ||
                       sig == SIGTTOU) {
                /* Job-control group-stop of an already known child: keep it
                 * group-stopped via LISTEN so its parent can observe
                 * WUNTRACED/WCONTINUED; SIGCONT resumes it. */
                ptrace_listen(w);
            } else {
                /* LISTEN wake (e.g. SIGCONT): let tracee continue. */
                ptrace_resume(w, 0);
            }
            continue;
        }
        if (sig == SIGSTOP && w != ctx->child_pid) {
            if (ptrace_is_new_child_stop(ctx, w)) {
                /* Initial stop of a newly auto-attached child. */
                ptrace_note_new_child_stop(ctx, w);
            } else {
                /* Deliver SIGSTOP so tracee enters job-control group-stop. */
                ptrace_resume(w, SIGSTOP);
            }
            continue;
        }
        if (sig == SIGTRAP) {
            ptrace_resume(w, 0);
            continue;
        }
        ptrace_resume(w, sig);
    }
}

static int supervise_reap_children(struct kbox_supervisor_ctx *ctx,
                                   int *exit_code)
{
    if (ctx && ctx->ptrace_active)
        return supervise_reap_children_ptrace(ctx, exit_code);
    return check_child(ctx->child_pid, exit_code);
}

/* Supervisor loop. */

/* Sit in a poll loop on two FDs:
 *   - listener_fd: seccomp notifications from the child.
 *   - sigchld_fd:  signalfd for SIGCHLD (instant child-exit wakeup).
 *
 * On SIGCHLD or POLLHUP, recheck child via non-blocking waitpid.
 * On POLLIN for the listener, receive notification, dispatch, respond.
 *
 * SIGCHLD must already be blocked by the caller before fork() so the
 * signal cannot be lost between fork and signalfd creation.
 *
 * Returns the child exit code, or -1 on fatal error.
 */
struct kbox_dispatch kbox_dispatch_complete_pending_accept(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting);
struct kbox_dispatch kbox_dispatch_complete_pending_poll(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting);
struct kbox_dispatch kbox_dispatch_complete_pending_recvmsg(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting);
struct kbox_dispatch kbox_dispatch_complete_pending_read(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting);
struct kbox_dispatch kbox_dispatch_complete_pending_write(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting);
struct kbox_dispatch kbox_dispatch_complete_pending_iov(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting);

static uint64_t supervise_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000u + (uint64_t) (ts.tv_nsec / 1000000);
}

static int supervise_next_timeout(struct kbox_supervisor_ctx *ctx,
                                  int base_timeout)
{
    int out = base_timeout;

    /* Fast path: most syscall batches have no timed pending poll.  Avoid the
     * scan and a clock_gettime() on every notification in that case. */
    if (ctx->ptrace_pending_stop_count || ctx->ptrace_pending_child_count) {
        if (out < 0 || out > 2)
            out = 2;
    } else if (ctx->ptrace_keepalive_until_ms) {
        uint64_t now = supervise_now_ms();
        if (now < ctx->ptrace_keepalive_until_ms) {
            if (out < 0 || out > 2)
                out = 2;
        } else {
            ctx->ptrace_keepalive_until_ms = 0;
        }
    }
    if (ctx->pending_polls_timed == 0)
        return out;
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        const struct kbox_pending_request *pe = &ctx->pending_polls[i];
        if (kbox_pending_is_active(pe) && pe->timeout_ms >= 0)
            goto have_timed_poll;
    }
    return out;

have_timed_poll:
    ;
    uint64_t now = supervise_now_ms();
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        const struct kbox_pending_request *pe = &ctx->pending_polls[i];
        if (!kbox_pending_is_active(pe) || pe->timeout_ms < 0)
            continue;
        long elapsed = (long) (now - pe->start_ms);
        long rem = pe->timeout_ms - elapsed;
        if (rem < 0)
            rem = 0;
        if (out < 0 || rem < out)
            out = (int) rem;
    }
    return out;
}

static void supervise_finish_pending_accept(struct kbox_supervisor_ctx *ctx,
                                            struct kbox_seccomp_notif_resp *resp)
{
    if (ctx->pending_accepts_active == 0)
        return;
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        struct kbox_pending_request *pe = &ctx->pending_accepts[i];
        if (!kbox_pending_is_active(pe))
            continue;
        if (kbox_notify_id_valid(ctx->listener_fd, pe->req.cookie) < 0) {
            kbox_pending_transition(pe, KBOX_PENDING_ABANDONED);
            kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
            if (ctx->pending_accepts_active)
                ctx->pending_accepts_active--;
            continue;
        }
        int still = 0;
        struct kbox_dispatch pd =
            kbox_dispatch_complete_pending_accept(ctx, pe, &still);
        if (still)
            continue;
        uint64_t id = pe->req.cookie;
        kbox_pending_transition(pe, KBOX_PENDING_RESPONDED);
        kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
        if (ctx->pending_accepts_active)
            ctx->pending_accepts_active--;
        build_response(resp, id, &pd);
        int r = kbox_notify_send(ctx->listener_fd, resp);
        if (r < 0 && ctx->verbose)
            fprintf(stderr, "kbox: deferred accept response: %s\n",
                    strerror(-r));
    }
}

static void supervise_finish_pending_poll(struct kbox_supervisor_ctx *ctx,
                                          struct kbox_seccomp_notif_resp *resp)
{
    if (ctx->pending_polls_active == 0)
        return;
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        struct kbox_pending_request *pe = &ctx->pending_polls[i];
        if (!kbox_pending_is_active(pe))
            continue;
        if (kbox_notify_id_valid(ctx->listener_fd, pe->req.cookie) < 0) {
            kbox_pending_transition(pe, KBOX_PENDING_ABANDONED);
            kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
            if (ctx->pending_polls_active)
                ctx->pending_polls_active--;
            if (pe->timeout_ms >= 0 && ctx->pending_polls_timed)
                ctx->pending_polls_timed--;
            continue;
        }
        int still = 0;
        struct kbox_dispatch pd =
            kbox_dispatch_complete_pending_poll(ctx, pe, &still);
        if (still)
            continue;
        uint64_t id = pe->req.cookie;
        int was_timed = pe->timeout_ms >= 0;
        kbox_pending_transition(pe, KBOX_PENDING_RESPONDED);
        kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
        if (ctx->pending_polls_active)
            ctx->pending_polls_active--;
        if (was_timed && ctx->pending_polls_timed)
            ctx->pending_polls_timed--;
        build_response(resp, id, &pd);
        int r = kbox_notify_send(ctx->listener_fd, resp);
        if (r < 0 && ctx->verbose)
            fprintf(stderr, "kbox: deferred poll response: %s\n",
                    strerror(-r));
    }
}

static void supervise_finish_pending_read(struct kbox_supervisor_ctx *ctx,
                                          struct kbox_seccomp_notif_resp *resp)
{
    if (ctx->pending_reads_active == 0)
        return;
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        struct kbox_pending_request *pe = &ctx->pending_reads[i];
        if (!kbox_pending_is_active(pe))
            continue;
        if (kbox_notify_id_valid(ctx->listener_fd, pe->req.cookie) < 0) {
            kbox_pending_transition(pe, KBOX_PENDING_ABANDONED);
            kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
            if (ctx->pending_reads_active)
                ctx->pending_reads_active--;
            continue;
        }
        int still = 0;
        struct kbox_dispatch pd =
            kbox_dispatch_complete_pending_read(ctx, pe, &still);
        if (still)
            continue;
        uint64_t id = pe->req.cookie;
        kbox_pending_transition(pe, KBOX_PENDING_RESPONDED);
        kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
        if (ctx->pending_reads_active)
            ctx->pending_reads_active--;
        build_response(resp, id, &pd);
        int r = kbox_notify_send(ctx->listener_fd, resp);
        if (r < 0 && ctx->verbose)
            fprintf(stderr, "kbox: deferred read response: %s\n",
                    strerror(-r));
    }
}

static void supervise_finish_pending_write(struct kbox_supervisor_ctx *ctx,
                                           struct kbox_seccomp_notif_resp *resp)
{
    if (ctx->pending_writes_active == 0)
        return;
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        struct kbox_pending_request *pe = &ctx->pending_writes[i];
        if (!kbox_pending_is_active(pe))
            continue;
        if (kbox_notify_id_valid(ctx->listener_fd, pe->req.cookie) < 0) {
            kbox_pending_transition(pe, KBOX_PENDING_ABANDONED);
            kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
            if (ctx->pending_writes_active)
                ctx->pending_writes_active--;
            continue;
        }
        int still = 0;
        struct kbox_dispatch pd =
            kbox_dispatch_complete_pending_write(ctx, pe, &still);
        if (still)
            continue;
        uint64_t id = pe->req.cookie;
        kbox_pending_transition(pe, KBOX_PENDING_RESPONDED);
        kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
        if (ctx->pending_writes_active)
            ctx->pending_writes_active--;
        build_response(resp, id, &pd);
        int r = kbox_notify_send(ctx->listener_fd, resp);
        if (r < 0 && ctx->verbose)
            fprintf(stderr, "kbox: deferred write response: %s\n",
                    strerror(-r));
    }
}

static void supervise_finish_pending_recvmsg(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_seccomp_notif_resp *resp)
{
    if (ctx->pending_recvmsgs_active == 0)
        return;
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        struct kbox_pending_request *pe = &ctx->pending_recvmsgs[i];
        if (!kbox_pending_is_active(pe))
            continue;
        if (kbox_notify_id_valid(ctx->listener_fd, pe->req.cookie) < 0) {
            kbox_pending_transition(pe, KBOX_PENDING_ABANDONED);
            kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
            pe->wake_fd = -1;
            if (ctx->pending_recvmsgs_active)
                ctx->pending_recvmsgs_active--;
            continue;
        }
        int still = 0;
        struct kbox_dispatch pd =
            kbox_dispatch_complete_pending_recvmsg(ctx, pe, &still);
        if (still)
            continue;
        uint64_t id = pe->req.cookie;
        kbox_pending_transition(pe, KBOX_PENDING_RESPONDED);
        kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
        pe->wake_fd = -1;
        if (ctx->pending_recvmsgs_active)
            ctx->pending_recvmsgs_active--;
        build_response(resp, id, &pd);
        int r = kbox_notify_send(ctx->listener_fd, resp);
        if (r < 0 && ctx->verbose)
            fprintf(stderr, "kbox: deferred recvmsg response: %s\n",
                    strerror(-r));
    }
}

static void supervise_finish_pending_iov(struct kbox_supervisor_ctx *ctx,
                                         struct kbox_seccomp_notif_resp *resp)
{
    if (ctx->pending_iovs_active == 0)
        return;
    for (int i = 0; i < KBOX_PENDING_MAX; i++) {
        struct kbox_pending_request *pe = &ctx->pending_iovs[i];
        if (!kbox_pending_is_active(pe))
            continue;
        if (kbox_notify_id_valid(ctx->listener_fd, pe->req.cookie) < 0) {
            kbox_pending_transition(pe, KBOX_PENDING_ABANDONED);
            kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
            if (ctx->pending_iovs_active)
                ctx->pending_iovs_active--;
            continue;
        }
        int still = 0;
        struct kbox_dispatch pd =
            kbox_dispatch_complete_pending_iov(ctx, pe, &still);
        if (still)
            continue;
        uint64_t id = pe->req.cookie;
        kbox_pending_transition(pe, KBOX_PENDING_RESPONDED);
        kbox_pending_transition(pe, KBOX_PENDING_EMPTY);
        if (ctx->pending_iovs_active)
            ctx->pending_iovs_active--;
        build_response(resp, id, &pd);
        int r = kbox_notify_send(ctx->listener_fd, resp);
        if (r < 0 && ctx->verbose)
            fprintf(stderr, "kbox: deferred iov response: %s\n",
                    strerror(-r));
    }
}


/* ------------------------------------------------------------------ */
/* Optional parallel seccomp supervisor workers (KBOX_SUPERVISOR_WORKERS) */
/* ------------------------------------------------------------------ */

struct kbox_mt_item {
    struct kbox_seccomp_notif notif;
    struct kbox_mt_item *next;
};

static int mt_debug_enabled(void)
{
    static int cached = -1;
    if (cached < 0)
        cached = getenv("KBOX_MT_DEBUG") != NULL;
    return cached;
}
static volatile int mt_dbg_seq;

enum kbox_mt_pool_state {
    KBOX_MT_INIT = 0,
    KBOX_MT_RUNNING,
    KBOX_MT_QUIESCING,
    KBOX_MT_STOPPED,
};

enum kbox_mt_worker_state {
    KBOX_MT_WORKER_INIT = 0,
    KBOX_MT_WORKER_READY,
    KBOX_MT_WORKER_STOPPED,
};

struct kbox_mt_state {
    struct kbox_supervisor_ctx *ctx;
    pthread_mutex_t qlock;
    int qevent;
    struct kbox_mt_item *qhead;
    struct kbox_mt_item *qtail;
    volatile int stop;
    int nworkers;
    volatile long n_handle;
    volatile long n_queue;
    volatile long n_leader;
    volatile int active;
    volatile int max_active;
    pthread_t *threads;
    struct kbox_mt_worker **workers;
    volatile int state;
};

struct kbox_mt_worker {
    struct kbox_mt_state *mt;
    struct kbox_supervisor_ctx *wctx;
    volatile int ready;
    volatile int state;
    pid_t root_tgid;
    pid_t tcache_pid[32];
    pid_t tcache_tgid[32];
    int tcache_n;
};

static int mt_env_workers(int lkl_cpus)
{
    return kbox_mt_workers_from_env(getenv("KBOX_SUPERVISOR_WORKERS"),
                                    lkl_cpus);
}

static void mt_queue_push(struct kbox_mt_state *mt,
                          const struct kbox_seccomp_notif *notif)
{
    struct kbox_mt_item *it = malloc(sizeof(*it));
    uint64_t one = 1;

    if (!it)
        return;
    it->notif = *notif;
    it->next = NULL;
    pthread_mutex_lock(&mt->qlock);
    if (mt->qtail)
        mt->qtail->next = it;
    else
        mt->qhead = it;
    mt->qtail = it;
    pthread_mutex_unlock(&mt->qlock);
    ssize_t wr = write(mt->qevent, &one, sizeof(one));
    (void) wr;
}

static struct kbox_mt_item *mt_queue_pop(struct kbox_mt_state *mt)
{
    struct kbox_mt_item *it;
    pthread_mutex_lock(&mt->qlock);
    it = mt->qhead;
    if (it) {
        mt->qhead = it->next;
        if (!mt->qhead)
            mt->qtail = NULL;
    }
    pthread_mutex_unlock(&mt->qlock);
    return it;
}

static int mt_worker_pid_is_root(struct kbox_mt_worker *w, pid_t pid)
{
    pid_t tgid;

    for (int i = 0; i < w->tcache_n; i++) {
        if (w->tcache_pid[i] == pid)
            return w->tcache_tgid[i] == w->root_tgid;
    }
    tgid = kbox_proc_fd_host_tgid(pid);
    if (w->tcache_n < 32) {
        w->tcache_pid[w->tcache_n] = pid;
        w->tcache_tgid[w->tcache_n] = tgid;
        w->tcache_n++;
    }
    return tgid == w->root_tgid;
}

static int mt_fd_safe(struct kbox_mt_worker *w, long fd, int allow_shadow)
{
    struct kbox_fd_table *t = w->wctx->fd_table;
    struct kbox_fd_entry *e;
    long lkl;
    int safe = 0;

    if (!t || fd < 0)
        return 0;
    kbox_dispatch_lock_enter();
    lkl = kbox_fd_table_get_lkl(t, fd);
    e = kbox_fd_table_entry(t, fd);
    if (lkl >= 0 && e && e->sup_fd < 0 && !e->lkl_tty && !e->listening &&
        e->shadow_writeback == KBOX_SHADOW_WB_NONE) {
        if (e->lifecycle == KBOX_FD_LIFECYCLE_VIRTUAL)
            safe = 1;
        else if (allow_shadow &&
                 (e->lifecycle == KBOX_FD_LIFECYCLE_LOCAL_ONLY_SHADOW ||
                  e->lifecycle == KBOX_FD_LIFECYCLE_SAME_FD_SHADOW))
            safe = 1;
    }
    kbox_dispatch_lock_exit();
    return safe;
}

static int mt_worker_can_handle(struct kbox_mt_worker *w,
                                const struct kbox_syscall_request *req)
{
    const struct kbox_host_nrs *h = w->mt->ctx->host_nrs;
    int nr = req->nr;

    if (!h || req->source != KBOX_SYSCALL_SOURCE_SECCOMP)
        return 0;
    if (!mt_worker_pid_is_root(w, req->pid))
        return 0;
    if (nr == h->getpid || nr == h->gettid || nr == h->getuid ||
        nr == h->geteuid || nr == h->getgid || nr == h->getegid ||
        nr == h->clock_gettime || nr == h->newfstatat ||
        nr == h->stat || nr == h->lstat || nr == h->statx)
        return 1;
    if (nr == h->fstat)
        return 0;
    if (nr == h->open || nr == h->openat) {
        int fi = (nr == h->open) ? 1 : 2;
        long fd_flags = (long) kbox_syscall_request_arg(req, (size_t) fi);
        if ((fd_flags & O_ACCMODE) != O_RDONLY)
            return 0;
        if (fd_flags & (O_CREAT | O_TRUNC | O_APPEND
#ifdef O_TMPFILE
                         | O_TMPFILE
#endif
                         | O_PATH))
            return 0;
        return 1;
    }
    if (nr == h->close)
        return 0;
    if (nr == h->read || nr == h->pread64)
        return mt_fd_safe(w, (long) kbox_syscall_request_arg(req, 0), 1);
    if (nr == h->write || nr == h->pwrite64)
        return mt_fd_safe(w, (long) kbox_syscall_request_arg(req, 0), 0);
    return 0;
}

static void mt_worker_scan_inherited(struct kbox_mt_worker *w)
{
    struct kbox_supervisor_ctx *c = w->wctx;
    char fd_dir_path[64];
    DIR *fd_dir;
    struct dirent *de;

    if (c->inherited_fds_state == KBOX_CACHE_VALID)
        return;
    kbox_dispatch_lock_enter();
    if (c->inherited_fds_state == KBOX_CACHE_VALID) {
        kbox_dispatch_lock_exit();
        return;
    }
    snprintf(fd_dir_path, sizeof(fd_dir_path), "/proc/%d/fd",
             (int) w->mt->ctx->child_pid);
    fd_dir = opendir(fd_dir_path);
    if (fd_dir) {
        while ((de = readdir(fd_dir)) != NULL) {
            char *endp;
            long ifd;
            if (de->d_name[0] == '.')
                continue;
            errno = 0;
            ifd = strtol(de->d_name, &endp, 10);
            if (errno || *endp != '\0' || ifd < 0 || ifd >= KBOX_FD_BASE)
                continue;
            if (kbox_fd_table_get_lkl(c->fd_table, ifd) != -1)
                continue;
            kbox_fd_table_insert_at(c->fd_table, ifd,
                                    KBOX_LKL_FD_SHADOW_ONLY, 0);
        }
        closedir(fd_dir);
    }
    c->inherited_fds_state = KBOX_CACHE_VALID;
    w->mt->ctx->inherited_fds_state = KBOX_CACHE_VALID;
    kbox_dispatch_lock_exit();
}

static void *mt_worker_main(void *arg)
{
    struct kbox_mt_worker *w = arg;
    struct kbox_mt_state *mt = w->mt;
    struct kbox_seccomp_notif notif;

    /* Bootstrap this worker's LKL host task before any other worker can
     * enter new_host_task(); concurrent first-syscall host-task creation
     * races on host0/host_task_id inside this LKL SMP prototype. */
    (void) kbox_lkl_close(w->wctx->sysnrs, -1);
    __atomic_store_n(&w->ready, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&w->state, KBOX_MT_WORKER_READY, __ATOMIC_RELEASE);

    while (!mt->stop && !supervisor_term_signal) {
        struct pollfd pfd;
        int pr;
        int ret;
        struct kbox_syscall_request req;
        struct kbox_dispatch d;
        struct kbox_seccomp_notif_resp resp;

        pfd.fd = mt->ctx->listener_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 100);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))
            break;
        if (!(pfd.revents & POLLIN))
            continue;
        ret = kbox_notify_recv(mt->ctx->listener_fd, &notif);
        if (ret < 0) {
            int e = -ret;
            if (e == EINTR || e == EAGAIN || e == ENOENT)
                continue;
            break;
        }
        if (notif.flags & KBOX_SECCOMP_NOTIF_FLAG_RESULT) {
            mt_queue_push(mt, &notif);
            continue;
        }
        if (kbox_syscall_request_from_notif(&notif, &req) < 0) {
            mt_queue_push(mt, &notif);
            continue;
        }
        if (!mt_worker_can_handle(w, &req)) {
            __atomic_add_fetch(&mt->n_queue, 1, __ATOMIC_RELAXED);
            if (mt_debug_enabled() && __atomic_add_fetch(&mt_dbg_seq, 1, __ATOMIC_RELAXED) < 200)
                fprintf(stderr, "MTDBG worker=%p queue nr=%d pid=%d\n", (void*)w, req.nr, (int)req.pid);
            mt_queue_push(mt, &notif);
            continue;
        }
        if (mt_debug_enabled() && __atomic_add_fetch(&mt_dbg_seq, 1, __ATOMIC_RELAXED) < 200)
            fprintf(stderr, "MTDBG worker=%p handle nr=%d pid=%d\n", (void*)w, req.nr, (int)req.pid);
        mt_worker_scan_inherited(w);
        __atomic_add_fetch(&mt->n_handle, 1, __ATOMIC_RELAXED);
        {
            int a = __atomic_add_fetch(&mt->active, 1, __ATOMIC_ACQ_REL);
            int m = __atomic_load_n(&mt->max_active, __ATOMIC_ACQUIRE);
            while (a > m && !__atomic_compare_exchange_n(&mt->max_active, &m, a, 1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        }
        w->wctx->lkl_fs_dirty = 0;
        d = kbox_dispatch_request(w->wctx, &req);
        __atomic_sub_fetch(&mt->active, 1, __ATOMIC_ACQ_REL);
        if (d.kind == KBOX_DISPATCH_DEFER) {
            /* Parallel-safe set has no deferred handlers.  Never leave the
             * guest blocked without a response: report EIO. */
            d = kbox_dispatch_errno(EIO);
        }
        if (w->wctx->lkl_fs_dirty)
            __atomic_store_n(&mt->ctx->lkl_fs_dirty, 1, __ATOMIC_RELEASE);
        build_response(&resp, notif.id, &d);
        (void) kbox_notify_send(mt->ctx->listener_fd, &resp);
    }
    __atomic_store_n(&w->state, KBOX_MT_WORKER_STOPPED, __ATOMIC_RELEASE);
    return NULL;
}

static void mt_start(struct kbox_mt_state *mt,
                     struct kbox_supervisor_ctx *ctx,
                     int nworkers)
{
    memset(mt, 0, sizeof(*mt));
    mt->ctx = ctx;
    mt->nworkers = 0;
    mt->state = KBOX_MT_STOPPED;
    if (nworkers <= 1)
        return;
    if (getenv("KBOX_SHARED_LKL") &&
        strcmp(getenv("KBOX_SHARED_LKL"), "0") != 0) {
        fprintf(stderr, "kbox: supervisor workers disabled with shared LKL\n");
        return;
    }
    pthread_mutex_init(&mt->qlock, NULL);
    mt->qevent = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC | EFD_SEMAPHORE);
    if (mt->qevent < 0) {
        pthread_mutex_destroy(&mt->qlock);
        return;
    }
    mt->threads = calloc((size_t) nworkers, sizeof(*mt->threads));
    mt->workers = calloc((size_t) nworkers, sizeof(*mt->workers));
    if (!mt->threads || !mt->workers)
        goto fail;
    for (int i = 0; i < nworkers; i++) {
        struct kbox_mt_worker *w = calloc(1, sizeof(*w));
        if (!w)
            goto fail;
        w->mt = mt;
        w->wctx = malloc(sizeof(*w->wctx));
        if (!w->wctx) {
            free(w);
            goto fail;
        }
        *w->wctx = *ctx;
        w->wctx->shared_vpid = &ctx->vpid;
        w->wctx->shared_proc_fd = KBOX_CTX_PROC_FD(ctx);
        w->wctx->fd_table = ctx->fd_table;
        w->wctx->web = NULL;
        w->wctx->pending_accepts_active = 0;
        w->wctx->pending_polls_active = 0;
        w->wctx->pending_polls_timed = 0;
        w->wctx->pending_recvmsgs_active = 0;
        w->wctx->pending_reads_active = 0;
        w->wctx->pending_writes_active = 0;
        w->wctx->pending_iovs_active = 0;
        w->wctx->lkl_fs_dirty = 0;
        w->wctx->no_read_shadow = 1;
        w->root_tgid = ctx->fd_table && ctx->fd_table->tgid > 0
                            ? ctx->fd_table->tgid : ctx->child_pid;
        mt->workers[i] = w;
        if (pthread_create(&mt->threads[i], NULL, mt_worker_main, w) != 0) {
            free(w->wctx);
            free(w);
            mt->workers[i] = NULL;
            goto fail;
        }
        mt->nworkers++;
        for (int spin = 0; spin < 5000 && !__atomic_load_n(&w->ready, __ATOMIC_ACQUIRE); spin++)
            usleep(1000);
    }
    __atomic_store_n(&mt->state, KBOX_MT_RUNNING, __ATOMIC_RELEASE);
    return;
fail:
    mt->stop = 1;
    for (int i = 0; i < mt->nworkers; i++) {
        pthread_join(mt->threads[i], NULL);
        free(mt->workers[i]->wctx);
        free(mt->workers[i]);
        mt->workers[i] = NULL;
    }
    free(mt->threads); mt->threads = NULL;
    free(mt->workers); mt->workers = NULL;
    close(mt->qevent); mt->qevent = -1;
    pthread_mutex_destroy(&mt->qlock);
    mt->nworkers = 0;
    __atomic_store_n(&mt->state, KBOX_MT_STOPPED, __ATOMIC_RELEASE);
    fprintf(stderr, "kbox: supervisor worker start failed; using single thread\n");
}

static void mt_stop(struct kbox_mt_state *mt)
{
    struct kbox_mt_item *it;
    if (mt->nworkers <= 0)
        return;
    __atomic_store_n(&mt->state, KBOX_MT_QUIESCING, __ATOMIC_RELEASE);
    mt->stop = 1;
    for (int i = 0; i < mt->nworkers; i++) {
        int joined = 0;
        for (int spin = 0; spin < 2000; spin++) {
            if (pthread_tryjoin_np(mt->threads[i], NULL) == 0) {
                joined = 1;
                break;
            }
            usleep(1000);
        }
        if (!joined)
            fprintf(stderr, "kbox: worker %d did not join; exiting supervisor\n", i);
    }
    if (mt_debug_enabled())
        fprintf(stderr, "MTDBG summary handle=%ld queue=%ld leader=%ld max_active=%d\n",
                mt->n_handle, mt->n_queue, mt->n_leader, mt->max_active);
    for (int i = 0; i < mt->nworkers; i++) {
        if (mt->threads[i] && pthread_tryjoin_np(mt->threads[i], NULL) == 0) {
            free(mt->workers[i]->wctx);
            free(mt->workers[i]);
        }
    }
    free(mt->threads);
    free(mt->workers);
    while ((it = mt_queue_pop(mt)) != NULL)
        free(it);
    close(mt->qevent);
    pthread_mutex_destroy(&mt->qlock);
    mt->nworkers = 0;
    __atomic_store_n(&mt->state, KBOX_MT_STOPPED, __ATOMIC_RELEASE);
}

static int supervise_loop(struct kbox_supervisor_ctx *ctx)
{
    struct kbox_seccomp_notif notif;
    struct kbox_seccomp_notif_resp resp;
    struct kbox_syscall_request req;
    struct kbox_dispatch d;
    struct pollfd pfds[2 + KBOX_PENDING_MAX];
    struct kbox_mt_state mt;
    int exit_code = -1;
    int ret;
    int sigchld_fd;
    int poll_timeout;

    /* Create a signalfd for SIGCHLD so poll() wakes immediately when the child
     * exits. SIGCHLD must already be blocked by the caller (before fork) to
     * avoid losing the signal in the race between fork and this point.
     */
    {
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGCHLD);
        sigchld_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    }
    if (sigchld_fd < 0) {
        fprintf(stderr, "signalfd: %s\n", strerror(errno));
        return -1;
    }
    mt_start(&mt, ctx, mt_env_workers(kbox_lkl_nr_cpus()));

    poll_timeout = -1;
#ifdef KBOX_HAS_WEB
    if (ctx->web)
        poll_timeout = 100;
#endif

    for (;;) {
        if (supervisor_term_signal) {
            exit_code = 128 + (int) supervisor_term_signal;
            goto out;
        }
        /* Poll for seccomp notifications and SIGCHLD simultaneously.
         * In the normal non-web steady state we block here instead of
         * doing a non-blocking waitpid() on every iteration; that extra
         * wait syscall shows up directly in the seccomp fast path on
         * syscall-heavy workloads.
         */
        pfds[0].fd = mt.nworkers > 1 ? mt.qevent : ctx->listener_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = sigchld_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int npfds = 2;
        if (ctx->pending_recvmsgs_active) {
            for (int pi = 0; pi < KBOX_PENDING_MAX; pi++) {
                const struct kbox_pending_request *pe =
                    &ctx->pending_recvmsgs[pi];
                if (!kbox_pending_is_active(pe) || pe->wake_fd < 0)
                    continue;
                pfds[npfds].fd = pe->wake_fd;
                pfds[npfds].events = POLLIN;
                pfds[npfds].revents = 0;
                npfds++;
            }
        }

        int cur_timeout = supervise_next_timeout(ctx, poll_timeout);
        ret = poll(pfds, (nfds_t) npfds, cur_timeout);
        if (ret < 0) {
            if (errno == EINTR) {
                if (supervisor_term_signal) {
                    exit_code = 128 + (int) supervisor_term_signal;
                    goto out;
                }
                continue;
            }
            fprintf(stderr, "poll(listener): %s\n", strerror(errno));
            goto out;
        }
        if (ret == 0) {
#ifdef KBOX_HAS_WEB
            /* Timer-driven telemetry sampling on poll timeout. */
            if (ctx->web) {
                kbox_web_set_fd_used(ctx->web,
                                     kbox_fd_table_count(ctx->fd_table));
                kbox_web_tick(ctx->web);
            }
#endif
            if (ctx->ptrace_active) {
                ret = supervise_reap_children(ctx, &exit_code);
                if (ret < 0) {
                    fprintf(stderr, "waitpid: %s\n", strerror(errno));
                    goto out;
                }
                if (ret == 1)
                    goto out;
            }
            supervise_finish_pending_accept(ctx, &resp);
            supervise_finish_pending_poll(ctx, &resp);
            supervise_finish_pending_read(ctx, &resp);
            supervise_finish_pending_write(ctx, &resp);
            supervise_finish_pending_iov(ctx, &resp);
            supervise_finish_pending_recvmsg(ctx, &resp);
            continue;
        }

        /* A deferred recvmsg wake FD became readable/HUP. */
        if (ret > 0) {
            int recvmsg_wake = 0;
            for (int pi = 2; pi < npfds; pi++) {
                if (pfds[pi].revents) {
                    recvmsg_wake = 1;
                    break;
                }
            }
            if (recvmsg_wake)
                supervise_finish_pending_recvmsg(ctx, &resp);
        }

        /* SIGCHLD received: drain the signalfd and check child. */
        if (pfds[1].revents & POLLIN) {
            struct signalfd_siginfo si;
            while (read(sigchld_fd, &si, sizeof(si)) > 0)
                ;
            ret = supervise_reap_children(ctx, &exit_code);
            if (ret < 0) {
                fprintf(stderr, "waitpid: %s\n", strerror(errno));
                goto out;
            }
            if (ret == 1)
                goto out;
        }

        /* POLLHUP / POLLERR on listener => recheck child. */
        if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            ret = supervise_reap_children(ctx, &exit_code);
            if (ret < 0) {
                fprintf(stderr, "waitpid: %s\n", strerror(errno));
                goto out;
            }
            if (ret == 1)
                goto out;
            continue;
        }

        /* No data on listener FD. */
        if (!(pfds[0].revents & POLLIN))
            continue;

        /* Receive notification. */
        if (mt.nworkers > 1) {
            struct kbox_mt_item *it;
            uint64_t evc;
            ssize_t rd = read(mt.qevent, &evc, sizeof(evc));
            (void) rd;
            it = mt_queue_pop(&mt);
            if (!it)
                continue;
            __atomic_add_fetch(&mt.n_leader, 1, __ATOMIC_RELAXED);
            if (mt_debug_enabled() && __atomic_add_fetch(&mt_dbg_seq, 1, __ATOMIC_RELAXED) < 200)
                fprintf(stderr, "MTDBG leader pop flags=%x\n", it->notif.flags);
            notif = it->notif;
            free(it);
        } else {
            ret = kbox_notify_recv(ctx->listener_fd, &notif);
            if (ret < 0) {
                int e = -ret;
                if (e == EINTR || e == EAGAIN || e == ENOENT) {
#ifdef KBOX_HAS_WEB
                    if (e == ENOENT && ctx->web)
                        kbox_web_counters(ctx->web)->recv_enoent++;
#endif
                    if (e == ENOENT) {
                        ret = supervise_reap_children(ctx, &exit_code);
                        if (ret < 0) {
                            fprintf(stderr, "waitpid: %s\n", strerror(errno));
                            goto out;
                        }
                        if (ret == 1)
                            goto out;
                    }
                    continue;
                }
                fprintf(stderr, "kbox_notify_recv: %s\n", strerror(e));
                goto out;
            }
        }

        /* A result record is one-way (not a syscall request); it must be
         * consumed before decoding seccomp_data. */
        if (notif.flags & KBOX_SECCOMP_NOTIF_FLAG_RESULT) {
            supervise_handle_result_record(ctx, &notif);
            continue;
        }

        /* Dispatch to LKL (with optional latency measurement). */
#ifdef KBOX_HAS_WEB
        uint64_t t_dispatch_start = 0;
        if (ctx->web)
            t_dispatch_start = kbox_clock_ns();
#endif
        if (kbox_syscall_request_from_notif(&notif, &req) < 0) {
            fprintf(stderr, "kbox: failed to decode seccomp notification\n");
            goto out;
        }
        if (mt.nworkers > 1 && mt_debug_enabled() && __atomic_add_fetch(&mt_dbg_seq, 1, __ATOMIC_RELAXED) < 200)
            fprintf(stderr, "MTDBG leader dispatch nr=%d pid=%d\n", req.nr, (int)req.pid);

        /* One-time scan: register every FD the child inherited from the
         * parent environment as SHADOW_ONLY.  Without this, FDs beyond
         * stdio (e.g. fd 3 from a logging daemon, fd 255 from bash)
         * would hit the EBADF policy.  Runs while the tracee is blocked
         * in USER_NOTIF so no race with the child's own FD operations.
         */
        if (ctx->inherited_fds_state != KBOX_CACHE_VALID) {
            char fd_dir_path[64];
            DIR *fd_dir;
            struct dirent *de;

            snprintf(fd_dir_path, sizeof(fd_dir_path), "/proc/%d/fd",
                     (int) ctx->child_pid);
            fd_dir = opendir(fd_dir_path);
            if (fd_dir) {
                while ((de = readdir(fd_dir)) != NULL) {
                    char *endp;
                    long ifd;

                    if (de->d_name[0] == '.')
                        continue;
                    errno = 0;
                    ifd = strtol(de->d_name, &endp, 10);
                    if (errno || *endp != '\0' || ifd < 0)
                        continue;
                    if (ifd >= KBOX_FD_BASE)
                        continue;
                    if (kbox_fd_table_get_lkl(ctx->fd_table, ifd) != -1)
                        continue;
                    kbox_fd_table_insert_at(ctx->fd_table, ifd,
                                            KBOX_LKL_FD_SHADOW_ONLY, 0);
                }
                closedir(fd_dir);
            }
            ctx->inherited_fds_state = KBOX_CACHE_VALID;
        }

        d = kbox_dispatch_request(ctx, &req);
        if (ctx->ptrace_fork_request_pid > 0) {
            pid_t target = ctx->ptrace_fork_request_pid;
            ctx->ptrace_fork_request_pid = 0;
            if (ptrace_attach_target(ctx, target) < 0) {
                fprintf(stderr, "kbox: ptrace fork opt-in failed for pid %d: %s\n",
                        (int) target, strerror(errno));
                d = kbox_dispatch_errno(EPERM);
            }
        }
        if (d.kind == KBOX_DISPATCH_DEFER) {
            supervise_finish_pending_accept(ctx, &resp);
            supervise_finish_pending_poll(ctx, &resp);
            supervise_finish_pending_read(ctx, &resp);
            supervise_finish_pending_write(ctx, &resp);
            supervise_finish_pending_iov(ctx, &resp);
            supervise_finish_pending_recvmsg(ctx, &resp);
            continue;
        }

        /* Fork-like CONTINUE creates the child asynchronously after SEND.
         * Prefer the future kernel RESULT record (child_pid + pidfs inode);
         * probe it once and fall back to the legacy fork_watch on EINVAL or
         * ENOMEM.  Legacy path still snapshots the parent's children before
         * sending so the post-send poll can detect the new pid while the
         * parent is still alive.
         */
        struct kbox_proc_fd_fork_watch fork_watch;
        int fork_watch_used = 0;
        int fork_like_continue =
            (d.kind == KBOX_DISPATCH_CONTINUE && d.creates_process &&
             req.source == KBOX_SYSCALL_SOURCE_SECCOMP);
        pid_t traced_fork_tgid = 0;
        int traced_fork_recorded = 0;
        if (fork_like_continue && ctx->ptrace_active &&
            supervise_pid_is_traced(ctx, req.pid)) {
            traced_fork_tgid = kbox_proc_fd_host_tgid(req.pid);
            if (traced_fork_tgid <= 0)
                traced_fork_tgid = req.pid;
            ptrace_pending_fork_add(ctx, req.pid, traced_fork_tgid);
            traced_fork_recorded = 1;
        }
        int fork_candidate = (d.kind == KBOX_DISPATCH_CONTINUE &&
                              d.creates_process && kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx)) &&
                              ctx->sysnrs &&
                              req.source == KBOX_SYSCALL_SOURCE_SECCOMP &&
                              ctx->fd_table && ctx->fd_table->tgid > 0 &&
                              !supervise_pid_is_traced(ctx, req.pid));
        pid_t fork_parent_tgid =
            ctx->fd_table ? ctx->fd_table->tgid : 0;
        int result_try =
            (fork_candidate && ctx->notif_result_state != KBOX_NOTIF_RESULT_UNSUPPORTED &&
             ctx->notif_result_pending_count <
                 KBOX_NOTIF_RESULT_PENDING_MAX);
        int result_requested = 0;
        if (fork_candidate && !result_try) {
            kbox_proc_fd_fork_watch_begin(KBOX_CTX_PROC_FD(ctx), fork_parent_tgid,
                                          &fork_watch);
            fork_watch_used = 1;
        }

        /* Build and send response. */
        build_response(&resp, notif.id, &d);
        if (result_try) {
            resp.flags |= (uint32_t) KBOX_SECCOMP_USER_NOTIF_FLAG_RESULT;
            result_requested = 1;
        }
        ret = kbox_notify_send(ctx->listener_fd, &resp);
        if (result_requested && (ret == -EINVAL || ret == -ENOMEM)) {
            int e = -ret;
            if (e == EINVAL)
                ctx->notif_result_state = KBOX_NOTIF_RESULT_UNSUPPORTED;
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: seccomp USER_NOTIF RESULT %s (%s); "
                        "falling back to fork_watch\n",
                        e == EINVAL ? "unsupported" : "ENOMEM",
                        strerror(e));
            result_requested = 0;
            if (fork_candidate && !fork_watch_used) {
                kbox_proc_fd_fork_watch_begin(KBOX_CTX_PROC_FD(ctx), fork_parent_tgid,
                                              &fork_watch);
                fork_watch_used = 1;
            }
            build_response(&resp, notif.id, &d);
            ret = kbox_notify_send(ctx->listener_fd, &resp);
        }

#ifdef KBOX_HAS_WEB
        /* Record telemetry after send (includes full round-trip). */
        if (ctx->web) {
            uint64_t latency = kbox_clock_ns() - t_dispatch_start;

            enum kbox_disposition disp;
            if (d.kind == KBOX_DISPATCH_CONTINUE)
                disp = KBOX_DISP_CONTINUE;
            else if (d.error == ENOSYS)
                disp = KBOX_DISP_ENOSYS;
            else
                disp = KBOX_DISP_RETURN;

            const char *sname = syscall_name_from_nr(ctx->host_nrs, req.nr);

            kbox_web_record_syscall(ctx->web, (uint32_t) req.pid, req.nr, sname,
                                    req.args, disp, d.val, d.error, latency);
        }
#endif

        if (ret < 0) {
            int e = -ret;
            /* ENOENT: tracee died between recv and send.
             * EBADF: notification ID invalidated (thread exit
             *        in a multi-threaded guest).
             * Both are harmless; loop around, waitpid picks
             * up the exit.
             */
            if (e == ENOENT || e == EBADF) {
#ifdef KBOX_HAS_WEB
                if (e == ENOENT && ctx->web)
                    kbox_web_counters(ctx->web)->send_enoent++;
#endif
                if (fork_watch_used)
                    kbox_proc_fd_fork_watch_destroy(&fork_watch);
                if (traced_fork_recorded)
                    ptrace_pending_fork_forget(ctx, req.pid,
                                               traced_fork_tgid);
                ret = supervise_reap_children(ctx, &exit_code);
                if (ret < 0) {
                    fprintf(stderr, "waitpid: %s\n", strerror(errno));
                    goto out;
                }
                if (ret == 1)
                    goto out;
                continue;
            }
            if (fork_watch_used)
                kbox_proc_fd_fork_watch_destroy(&fork_watch);
            if (traced_fork_recorded)
                ptrace_pending_fork_forget(ctx, req.pid, traced_fork_tgid);
            fprintf(stderr, "kbox_notify_send: %s\n", strerror(e));
            goto out;
        }
        if (ret == 0 && result_requested) {
            if (ctx->notif_result_state == KBOX_NOTIF_RESULT_UNKNOWN) {
                    ctx->notif_result_state = KBOX_NOTIF_RESULT_SUPPORTED;
                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: seccomp USER_NOTIF RESULT supported\n");
            }
            if (!supervise_result_pending_add(ctx, notif.id, fork_parent_tgid) &&
                ctx->verbose)
                fprintf(stderr,
                        "kbox: seccomp result pending table full; "
                        "child=%u will use lazy lookup\n",
                        (unsigned) 0);
        }
        if (ret == 0 && fork_watch_used) {
            (void) kbox_proc_fd_fork_watch_wait_cb(
                KBOX_CTX_PROC_FD(ctx), &fork_watch, ctx->sysnrs, 50,
                supervise_vpid_note_new_child, ctx);
            kbox_proc_fd_fork_watch_destroy(&fork_watch);
        }
        supervise_finish_pending_accept(ctx, &resp);
        supervise_finish_pending_poll(ctx, &resp);
            supervise_finish_pending_read(ctx, &resp);
            supervise_finish_pending_write(ctx, &resp);
            supervise_finish_pending_iov(ctx, &resp);
            supervise_finish_pending_recvmsg(ctx, &resp);
    }

out:
    mt_stop(&mt);
    close(sigchld_fd);
    return exit_code;
}

/* Public entry point. */

int kbox_run_supervisor(const struct kbox_sysnrs *sysnrs,
                        const char *command,
                        const char *const *args,
                        int nargs,
                        const char *host_root,
                        int exec_memfd,
                        int verbose,
                        int root_identity,
                        int normalize,
                        struct kbox_web_ctx *web)
{
    int sp[2]; /* socketpair */
    int go_pipe[2] = {-1, -1};
    pid_t pid;
    int listener_fd;
    int exit_code;
    int status;
    struct kbox_fd_table fd_table;
    struct kbox_supervisor_ctx ctx;
    sigset_t old_mask;

    /* Architecture-specific host syscall numbers for the BPF filter. */
#if defined(__x86_64__)
    const struct kbox_host_nrs *host_nrs = &HOST_NRS_X86_64;
#elif defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
    const struct kbox_host_nrs *host_nrs = &HOST_NRS_GENERIC;
#else
#error "Unsupported architecture"
#endif

    /* Own a process group so guest descendants inherit it; untraced-exec
     * and our own exit path can then reap the group without touching the
     * caller shell's job-control group.
     */
    (void) setpgid(0, 0);

    /* 1. Create socketpair for passing the listener FD. */
    if (socketpair_create(sp) < 0)
        return -1;
    if (pipe2(go_pipe, O_CLOEXEC) != 0) {
        fprintf(stderr, "pipe2: %s\n", strerror(errno));
        close(sp[0]);
        close(sp[1]);
        return -1;
    }

    /* Save the caller's mask so both parent and child can
     * restore it later.
     */
    {
        if (sigprocmask(SIG_SETMASK, NULL, &old_mask) < 0) {
            fprintf(stderr, "sigprocmask(SIG_SETMASK): %s\n", strerror(errno));
            close(sp[0]);
            close(sp[1]);
            return -1;
        }
    }

    /* 2. Fork. */
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fork: %s\n", strerror(errno));
        close(sp[0]);
        close(sp[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
        if (sigprocmask(SIG_SETMASK, &old_mask, NULL) < 0)
            fprintf(stderr, "sigprocmask(SIG_SETMASK): %s\n", strerror(errno));
        return -1;
    }

    if (pid == 0) {
        /* Child process. */
        close(sp[0]);
        close(go_pipe[1]);

        /* Raise RLIMIT_NOFILE so the host kernel allows FD numbers
         * above the default limit (typically 1024).  The guest shell
         * (busybox ash) saves/restores FDs via fcntl(F_DUPFD, minfd)
         * where minfd can be above 4096 when virtual FDs are in use.
         * Without this, the host kernel returns EINVAL.
         */
        {
            struct rlimit rl;
            rl.rlim_cur = 65536;
            rl.rlim_max = 65536;
            setrlimit(RLIMIT_NOFILE, &rl);
        }

        /* Prevent RT scheduling starvation: cap RLIMIT_RTPRIO to 0
         * so sched_setscheduler(SCHED_FIFO/RR) fails with EPERM.
         * This makes sched_* CONTINUE entries safe.
         */
        {
            struct rlimit rtlim = {0, 0};
            setrlimit(RLIMIT_RTPRIO, &rtlim);
        }

        /* 3a. No new privileges: required for seccomp. */
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            fprintf(stderr, "prctl(PR_SET_NO_NEW_PRIVS): %s\n",
                    strerror(errno));
            _exit(127);
        }

        /* Drop all ambient capabilities and clear the bounding set.
         * This limits what the child can do even if it somehow
         * gains privileges.  Errors are ignored: a given cap number
         * may not exist on this kernel.
         */
        prctl(47 /* PR_CAP_AMBIENT */, 4 /* PR_CAP_AMBIENT_CLEAR_ALL */, 0, 0,
              0);
        for (int cap = 0; cap <= 63; cap++)
            prctl(24 /* PR_CAPBSET_DROP */, cap, 0, 0, 0);

        /* 3b. Install BPF filter, get listener FD. */
        listener_fd = kbox_install_seccomp_listener(host_nrs);
        if (listener_fd < 0) {
            fprintf(stderr, "kbox_install_seccomp_listener failed\n");
            _exit(127);
        }

        /* 3c. Send listener FD to parent via SCM_RIGHTS.
         * sendmsg is in the BPF allow list so this bypasses seccomp. */
        if (send_fd(sp[1], listener_fd) < 0)
            _exit(127);

        /* 3d. Close socket and listener; parent owns them now. */
        close(sp[1]);
        close(listener_fd);

        /* 3d2. Wait for the supervisor's go byte.  The parent uses this
         * window to attach automatic ptrace fork tracking to this root
         * process before it can fork any child.  A low FD read is allowed
         * through the seccomp fast path; EOF means the supervisor aborted. */
        {
            char go;
            ssize_t n;

            do {
                n = read(go_pipe[0], &go, 1);
            } while (n < 0 && errno == EINTR);
            close(go_pipe[0]);
            if (n != 1)
                _exit(127);
        }

        /* 3e. Restore the inherited signal mask before exec, but drop
         * KBOX's internal SIGCHLD block (installed by kbox_boot_kernel for
         * LKL kernel threads). Otherwise guest shells such as busybox ash
         * inherit SIGCHLD blocked and spin forever in sigsuspend([CHLD])
         * waiting for background children. */
        {
            sigset_t guest_mask = old_mask;
            sigdelset(&guest_mask, SIGCHLD);
            if (sigprocmask(SIG_SETMASK, &guest_mask, NULL) < 0) {
                fprintf(stderr, "sigprocmask(SIG_SETMASK): %s\n",
                        strerror(errno));
                _exit(127);
            }
        }

        /* 3f. Build argv and exec.
         *
         * argv[0] = command, then args[0..nargs], then NULL.
         *
         * If exec_memfd >= 0 (image mode), use fexecve to exec
         * the memfd directly.  This allows running binaries from
         * the LKL filesystem without them existing on the host.
         */
        {
            const char **argv;
            int i;

            argv = malloc((size_t) (nargs + 2) * sizeof(char *));
            if (!argv)
                _exit(127);

            argv[0] = command;
            for (i = 0; i < nargs; i++)
                argv[i + 1] = args[i];
            argv[nargs + 1] = NULL;

            if (exec_memfd >= 0)
                fexecve(exec_memfd, (char *const *) argv,
                        kbox_exec_env_with_vpid(1));
            else
                execv(command, (char *const *) argv);

            /* exec only returns on failure. */
            fprintf(stderr, "exec(%s): %s\n", command, strerror(errno));
            free(argv);
        }
        _exit(127);
    }

    /* Parent process. */
    close(sp[1]);
    close(go_pipe[0]);
    supervisor_term_signal = 0;
    {
        struct sigaction term_sa;
        memset(&term_sa, 0, sizeof(term_sa));
        term_sa.sa_handler = supervisor_term_handler;
        sigemptyset(&term_sa.sa_mask);
        term_sa.sa_flags = 0;
        (void) sigaction(SIGTERM, &term_sa, NULL);
        (void) sigaction(SIGINT, &term_sa, NULL);
    }

    /* 4a. Receive listener FD from child. */
    listener_fd = recv_fd(sp[0]);
    close(sp[0]);

    if (listener_fd < 0) {
        /* Child probably died.  Reap and report. */
        pid_t w;
        status = 0;
        w = waitpid(pid, &status, WNOHANG);
        if (w == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
        }
        fprintf(stderr, "failed to receive seccomp listener fd\n");
        close(go_pipe[1]);
        if (sigprocmask(SIG_SETMASK, &old_mask, NULL) < 0)
            fprintf(stderr, "sigprocmask(SIG_SETMASK): %s\n", strerror(errno));
        return -1;
    }

    /* Linux 6.6+: for synchronous notification round trips, ask the kernel
     * to wake the supervisor/tracee on the current CPU.  Older kernels
     * reject the ioctl (EINVAL/ENOTTY); keep the default wake-up behavior. */
    (void) kbox_notify_set_flags(listener_fd,
                                  KBOX_SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP);

    /* 4b. Set up supervisor context. */
    kbox_fd_table_init(&fd_table);

    /* Register stdio (0, 1, 2) as host-passthrough FDs so the EBADF policy
     * for untracked FDs does not block inherited terminal/pipe I/O.
     */
    for (int i = 0; i < 3; i++) {
        kbox_fd_table_insert_at(&fd_table, i, KBOX_LKL_FD_SHADOW_ONLY, 0);
        /* The tracee inherits these from the supervisor: the same open file
         * description is visible to us at the same FD number. */
        kbox_fd_table_set_sup_fd(&fd_table, i, i);
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.sysnrs = sysnrs;
    ctx.host_nrs = host_nrs;
    ctx.fd_table = &fd_table;
    ctx.listener_fd = listener_fd;
    ctx.proc_self_fd_dirfd = -1;
    ctx.proc_mem_fd = -1;
    ctx.child_pid = pid;
    if (kbox_proc_fd_init(&ctx.proc_fd, pid, &fd_table) < 0) {
        fprintf(stderr, "kbox: proc fd table registry init failed\n");
        return -1;
    }
    kbox_vpid_init(&ctx.vpid, pid);
    ctx.host_root = host_root;
    ctx.verbose = verbose;
    ctx.root_identity = root_identity;
    {
        const char *na = getenv("KBOX_NET_ALLOWED");
        ctx.net_allowed = (na && strcmp(na, "0") != 0) ? 1 : 0;
    }
    {
        const char *sk = getenv("KBOX_SHADOW_SHARE_KEY");
        ctx.shadow_share_key = sk ? strtoull(sk, NULL, 16) : 0;
    }
    ctx.override_uid = (uid_t) -1;
    ctx.override_gid = (gid_t) -1;
    ctx.normalize = normalize;
    ctx.guest_mem_ops = &kbox_process_vm_guest_mem_ops;
    ctx.guest_mem_backend = KBOX_GUEST_MEM_PROCESS_VM;
    ctx.active_guest_mem_backend = KBOX_GUEST_MEM_PROCESS_VM;
    ctx.fd_inject_ops = NULL;
    ctx.fd_inject_mode = KBOX_FD_INJECT_UNSET;
    ctx.no_read_shadow = getenv("KBOX_READ_SHADOW") ? 0 : 1;
    ctx.exec_mode = KBOX_EXEC_MODE_UNSELECTED;
    kbox_exec_mode_transition(&ctx, KBOX_EXEC_MODE_SECCOMP_SUPERVISOR);
    ctx.web = web;
    ctx.ptrace_fork_mode = ptrace_fork_mode_from_env();
    {
        const char *kn = getenv("KBOX_TEST_FORK_KILL_NTH");
        if (kn && *kn)
            ctx.test_fork_kill_nth = atoi(kn);
    }
    kbox_vproc_build_identity(command, args, nargs, ctx.guest_comm,
                              sizeof(ctx.guest_comm), ctx.guest_cmdline,
                              sizeof(ctx.guest_cmdline),
                              &ctx.guest_cmdline_len);
    if (command && command[0] == '/')
        snprintf(ctx.guest_exe, sizeof(ctx.guest_exe), "%s", command);
    else
        ctx.guest_exe[0] = '\0';

    /* 4b2. Default automatic ptrace fork-event tracking for the root guest
     * subtree.  The root child is still blocked in the startup handshake, so
     * seizing it here is race-free: every fork/vfork/clone event from the
     * root and its descendants will be observed while the parent is stopped,
     * before it can resume and be killed by an external actor. */
    if (ctx.ptrace_fork_mode != 1) {
        if (ptrace_attach_target(&ctx, pid) < 0) {
            if (ctx.ptrace_fork_mode == 2) {
                fprintf(stderr,
                        "kbox: KBOX_PTRACE_FORK=require but PTRACE_SEIZE(%d) "
                        "failed: %s\n",
                        (int) pid, strerror(errno));
                close(go_pipe[1]);
                kill(pid, SIGKILL);
                waitpid(pid, &status, 0);
                kbox_proc_fd_destroy_all(&ctx.proc_fd, ctx.sysnrs);
                kbox_vpid_destroy(&ctx.vpid);
                close(listener_fd);
                if (sigprocmask(SIG_SETMASK, &old_mask, NULL) < 0)
                    fprintf(stderr, "sigprocmask(SIG_SETMASK): %s\n",
                            strerror(errno));
                return -1;
            }
            if (ctx.verbose || ptrace_debug_enabled())
                fprintf(stderr,
                        "kbox: auto ptrace fork tracking unavailable for "
                        "pid %d: %s (legacy fork-watch fallback)\n",
                        (int) pid, strerror(errno));
        }
    }
    {
        char go = 'G';

        if (write(go_pipe[1], &go, 1) != 1) {
            if (ctx.verbose)
                fprintf(stderr, "kbox: root startup go write failed: %s\n",
                        strerror(errno));
        }
        close(go_pipe[1]);
    }

    /* 4c. Enter supervisor loop. */
    exit_code = supervise_loop(&ctx);
    kbox_proc_fd_destroy_all(&ctx.proc_fd, ctx.sysnrs);
    kbox_vpid_destroy(&ctx.vpid);

    /* Restore the caller's signal mask now that the signalfd is closed. */
    if (sigprocmask(SIG_SETMASK, &old_mask, NULL) < 0)
        fprintf(stderr, "sigprocmask(SIG_SETMASK): %s\n", strerror(errno));

    if (ctx.proc_mem_fd >= 0)
        close(ctx.proc_mem_fd);
    if (ctx.proc_self_fd_dirfd >= 0)
        close(ctx.proc_self_fd_dirfd);
    close(listener_fd);

    {
        int term_sig = (int) supervisor_term_signal;
        if (exit_code < 0 || term_sig != 0) {
            kill_group_peers();
            if (kill(pid, SIGKILL) < 0 && errno != ESRCH)
                fprintf(stderr, "kill(%d): %s\n", (int) pid, strerror(errno));
            while (waitpid(pid, &status, 0) < 0) {
                if (errno == EINTR)
                    continue;
                if (errno != ECHILD)
                    fprintf(stderr, "waitpid: %s\n", strerror(errno));
                break;
            }
            return term_sig ? 128 + term_sig : -1;
        }
    }
    /* Root tracee already exited; reap any remaining background guest
     * processes that inherited our process group.
     */
    kill_group_peers();
    /* Propagate the guest's own status: a container runtime hands the
     * container process's exit code back to its caller.  Only a fatal
     * supervisor error (the -1 branch above) is kbox's own failure. */
    if (exit_code != 0 && ctx.verbose)
        fprintf(stderr, "child exited with status %d\n", exit_code);
    return exit_code;
}
