/* SPDX-License-Identifier: MIT */

/* Syscall dispatch engine for the seccomp supervisor.
 *
 * Each intercepted syscall notification is dispatched to a handler that either
 * forwards it through LKL (RETURN) or lets host kernel handle it (CONTINUE).
 * This is the beating heart of kbox: every file open, read, write, stat, and
 * directory operation the tracee makes gets routed through here.
 *
 * Single-threaded dispatch contract
 * ----------------------------------
 * All notification processing runs on a single thread (supervisor loop in
 * seccomp mode, SIGSYS handler in trap/rewrite mode). The following state is
 * protected only by this single-threaded invariant:
 *
 *   dispatch_scratch[]     Static I/O buffer (this file).
 *   kbox_fd_table entries  FD table (fd-table.c).
 *   Path scratch buffers   Translation/literal caches (path.c).
 *   shadow_sockets[]       SLIRP socket array (net-slirp.c).
 *   saved_guest_segv/bus   Fault handler saved actions (procmem.c).
 *   fault_armed            Thread-local; single-threaded guest means
 *                          only one thread ever arms it.
 *
 * If parallel dispatch or multi-threaded guest support is introduced,
 * every item above needs locking or per-thread allocation.
 */

#include "vproc.h"
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
/* seccomp types via seccomp.h -> seccomp-defs.h */
#include <signal.h>
#include <stdio.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <poll.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include "shared-journal.h"
#include "dispatch-context.h"

/* pidfd_getfd is used to obtain a supervisor copy of a tracee FD that shares
 * the same file description (needed for emulating dup on host-passthrough FDs).
 * Available since Linux 5.6; kbox requires 5.13+ for seccomp USER_NOTIF.
 */
#ifndef __NR_pidfd_open
#if defined(__x86_64__)
#define __NR_pidfd_open 434
#elif defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define __NR_pidfd_open 434
#endif
#endif
#ifndef __NR_pidfd_getfd
#if defined(__x86_64__)
#define __NR_pidfd_getfd 438
#elif defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define __NR_pidfd_getfd 438
#endif
#endif
#ifndef __NR_faccessat2
#if defined(__x86_64__)
#define __NR_faccessat2 439
#elif defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define __NR_faccessat2 439
#endif
#endif
#ifndef __NR_statx
#if defined(__x86_64__)
#define __NR_statx 332
#elif defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
#define __NR_statx 291
#endif
#endif

#include "dispatch-internal.h"
#include "fd-table.h"
#include "kbox/elf.h"

/* An FD that kbox does not track can still be a real descriptor in the tracee
 * (socketpair ends handed straight to the guest, and the dups wget makes of
 * them for its TLS helper).  In trap mode the tracee shares our address space,
 * so fcntl() tells us whether the descriptor exists. */
static int untracked_real_fd(const struct kbox_syscall_request *req, long fd)
{
    if (!request_uses_trap_signals(req))
        return 0;
    if (fd < 0 || fd > 1024 * 1024)
        return 0;
    return fcntl((int) fd, F_GETFD) >= 0;
}

#include "kbox/identity.h"
#include "kbox/path.h"
#include "lkl-wrap.h"
#include "loader-launch.h"
#include "net.h"
#include "procmem.h"
#include "rewrite.h"
#include "seccomp.h"
#include "shadow-fd.h"
#include "state-slot.h"
#include "syscall-nr.h"
#include "syscall-trap-signal.h"
#include "syscall-trap.h"


/* Probe where the post-exec arch_prctl dispatch stops. */
static void ap_trace(char tag)
{
    static int fd = -2;

    if (fd == -2)
        fd = open("/tmp/kbox-ap.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        ssize_t wr = write(fd, &tag, 1);

        (void) wr;
    }
}


/* Static scratch buffer for I/O dispatch. Dispatcher is single-threaded and
 * non-reentrant: only one syscall is dispatched at a time. Using static buffer
 * instead of malloc avoids heap allocation from the SIGSYS handler in trap /
 * rewrite mode, where the guest may hold glibc heap locks.
 */
__thread uint8_t dispatch_scratch[KBOX_IO_CHUNK_LEN];

/* Serialize the non-LKL portions of dispatch across supervisor workers while
 * allowing the actual LKL kernel syscall to run concurrently on another CPU.
 * The recursive depth counter is thread-local; nested dispatch calls keep the
 * mutex held.  lkl-wrap calls the pre/post hooks around every lkl_syscall(). */
static pthread_mutex_t kbox_dispatch_mutex = PTHREAD_MUTEX_INITIALIZER;
static __thread int kbox_dispatch_depth;
static __thread int kbox_lkl_unlocked_depth;

void kbox_dispatch_lock_enter(void)
{
    static int lockmode = -1;
    if (lockmode < 0)
        lockmode = getenv("KBOX_DISPATCH_LOCK") != NULL;
    if (!lockmode)
        return;
    if (kbox_dispatch_depth++ == 0)
        pthread_mutex_lock(&kbox_dispatch_mutex);
}

void kbox_dispatch_lock_exit(void)
{
    if (kbox_dispatch_depth <= 0)
        return;
    if (--kbox_dispatch_depth == 0)
        pthread_mutex_unlock(&kbox_dispatch_mutex);
}

void kbox_lkl_call_pre(void)
{
    static int serial = -1;
    if (serial < 0)
        serial = getenv("KBOX_DISPATCH_SERIAL") != NULL;
    if (serial)
        return;
    if (kbox_dispatch_depth > 0 && kbox_lkl_unlocked_depth++ == 0)
        pthread_mutex_unlock(&kbox_dispatch_mutex);
}

void kbox_lkl_call_post(void)
{
    static int serial = -1;
    if (serial < 0)
        serial = getenv("KBOX_DISPATCH_SERIAL") != NULL;
    if (serial)
        return;
    if (kbox_lkl_unlocked_depth > 0 && --kbox_lkl_unlocked_depth == 0)
        pthread_mutex_lock(&kbox_dispatch_mutex);
}

static struct kbox_dispatch emulate_trap_rt_sigprocmask(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long how = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t set_ptr = kbox_syscall_request_arg(req, 1);
    uint64_t old_ptr = kbox_syscall_request_arg(req, 2);
    size_t sigset_size = (size_t) kbox_syscall_request_arg(req, 3);
    unsigned char current[sizeof(sigset_t)];
    unsigned char next[sizeof(sigset_t)];
    unsigned char pending[sizeof(sigset_t)];
    unsigned char set_mask[sizeof(sigset_t)];
    size_t mask_len;

    memset(current, 0, sizeof(current));
    memset(next, 0, sizeof(next));

    if (sigset_size == 0 || sigset_size > sizeof(current))
        return kbox_dispatch_errno(EINVAL);
    mask_len = sigset_size;

    /* In TRAP mode the signal mask lives in the ucontext delivered by kernel;
     * modifying it there takes effect when the handler returns.
     * In REWRITE mode there is no ucontext; the rewrite dispatch runs as normal
     * function call, so fall back to sigprocmask(2) directly.
     */
    if (kbox_syscall_trap_get_sigmask(current, sizeof(current)) < 0) {
        sigset_t tmp;
        if (sigprocmask(SIG_SETMASK, NULL, &tmp) < 0)
            return kbox_dispatch_errno(EIO);
        memcpy(current, &tmp, sizeof(current));
    }

    memset(set_mask, 0, sizeof(set_mask));
    memcpy(next, current, sizeof(next));

    if (set_ptr != 0) {
        int rc = guest_mem_read(ctx, kbox_syscall_request_pid(req), set_ptr,
                                set_mask, mask_len);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        /* Never let the guest actually block kbox's reserved SIGSYS.  Strip
         * the bit instead of failing the whole call: musl's raise() calls
         * __block_app_sigs() (mask includes SIGSYS), then __restore_sigs()
         * with the returned old mask.  An EPERM leaves the old mask
         * uninitialized and the subsequent restore unblocks the pending
         * signal, terminating the process. */
        kbox_syscall_trap_sigset_strip_reserved(set_mask, mask_len);
    }

    if (old_ptr != 0) {
        /* Strip SIGSYS from the reported mask -- the guest must not
         * observe kbox's reserved signal in its signal state.
         */
        unsigned char visible[sizeof(sigset_t)];

        memcpy(visible, current, sizeof(visible));
        kbox_syscall_trap_sigset_strip_reserved(visible, sizeof(visible));
        int rc = guest_mem_write(ctx, kbox_syscall_request_pid(req), old_ptr,
                                 visible, mask_len);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }

    if (set_ptr != 0) {
        switch (how) {
        case SIG_BLOCK:
            for (size_t i = 0; i < mask_len; i++)
                next[i] |= set_mask[i];
            break;
        case SIG_UNBLOCK:
            for (size_t i = 0; i < mask_len; i++)
                next[i] &= (unsigned char) ~set_mask[i];
            break;
        case SIG_SETMASK:
            memcpy(next, set_mask, mask_len);
            break;
        default:
            return kbox_dispatch_errno(EINVAL);
        }
    }

    if (kbox_syscall_trap_set_sigmask(next, sizeof(next)) < 0) {
        /* Rewrite mode has no ucontext.  Record the guest mask now and apply
         * it only on the fs_leave return path: calling sigprocmask(2) here
         * would deliver any pending unblocked signal inside kbox dispatch
         * while the host alt stack / host FS are still active. */
        (void) kbox_syscall_trap_set_shadow_sigmask(next, sizeof(next));
        kbox_syscall_trap_mark_sigmask_apply();
    }

    if (kbox_syscall_trap_get_pending(pending, sizeof(pending)) == 0) {
        for (size_t i = 0; i < sizeof(pending); i++)
            pending[i] &= next[i];
        (void) kbox_syscall_trap_set_pending(pending, sizeof(pending));
    }

    return kbox_dispatch_value(0);
}

static int trap_sigmask_contains_signal(int signo)
{
    sigset_t current;

    if (signo <= 0)
        return 0;
    if (kbox_syscall_trap_get_sigmask(&current, sizeof(current)) < 0 &&
        kbox_syscall_trap_get_shadow_sigmask(&current, sizeof(current)) < 0)
        return 0;
    return sigismember(&current, signo) == 1;
}

static int self_signal_block_for_defer(int sig, uint64_t *oldmask)
{
    uint64_t mask;

    if (sig <= 0 || sig > 64 || !oldmask)
        return 0;
    mask = 1ULL << (unsigned) (sig - 1);
    *oldmask = 0;
    return kbox_syscall_trap_host_syscall6(
               __NR_rt_sigprocmask, SIG_BLOCK,
               (uint64_t) (uintptr_t) &mask,
               (uint64_t) (uintptr_t) oldmask, 8, 0, 0) == 0;
}

static void self_signal_restore_mask(uint64_t oldmask)
{
    (void) kbox_syscall_trap_host_syscall6(
        __NR_rt_sigprocmask, SIG_SETMASK, (uint64_t) (uintptr_t) &oldmask, 0,
        8, 0, 0);
}

static struct kbox_dispatch emulate_trap_rt_sigpending(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    uint64_t set_ptr = kbox_syscall_request_arg(req, 0);
    size_t sigset_size = (size_t) kbox_syscall_request_arg(req, 1);
    unsigned char pending[sizeof(sigset_t)];
    int rc;

    if (set_ptr == 0)
        return kbox_dispatch_errno(EFAULT);
    if (sigset_size == 0 || sigset_size > sizeof(pending))
        return kbox_dispatch_errno(EINVAL);
    if (kbox_syscall_trap_get_pending(pending, sizeof(pending)) < 0)
        return kbox_dispatch_errno(EIO);

    /* Strip SIGSYS from pending set -- the guest must not observe
     * kbox's reserved signal as pending.
     */
    kbox_syscall_trap_sigset_strip_reserved(pending, sizeof(pending));

    rc = guest_mem_write(ctx, kbox_syscall_request_pid(req), set_ptr, pending,
                         sigset_size);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    return kbox_dispatch_value(0);
}

#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

/* Guest-visible sigaltstack for the in-process trap/rewrite runtimes.  The
 * host kernel's real alt stack for the thread is reserved by kbox for its own
 * SIGSYS frames (SA_ONSTACK), so guest sigaltstack must not reach it. */
static struct kbox_dispatch emulate_trap_rt_sigaltstack(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    uint64_t new_ptr = kbox_syscall_request_arg(req, 0);
    uint64_t old_ptr = kbox_syscall_request_arg(req, 1);
    stack_t current;
    stack_t next;
    int rc;

    if (kbox_syscall_trap_get_altstack(&current) < 0)
        return kbox_dispatch_errno(EIO);

    if (new_ptr != 0) {
        rc = guest_mem_read(ctx, kbox_syscall_request_pid(req), new_ptr,
                            &next, sizeof(next));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        if (next.ss_flags & ~(SS_ONSTACK | SS_DISABLE | (int) SS_AUTODISARM))
            return kbox_dispatch_errno(EINVAL);
        if (next.ss_flags & SS_DISABLE) {
            memset(&next, 0, sizeof(next));
            next.ss_flags = SS_DISABLE;
        } else {
            /* The kernel accepts SS_ONSTACK in the input flags and clears it
             * in the stored stack; match that behaviour. */
            next.ss_flags &= ~SS_ONSTACK;
            if (next.ss_size < 2048)
                return kbox_dispatch_errno(ENOMEM);
        }
    }

    if (old_ptr != 0) {
        rc = guest_mem_write(ctx, kbox_syscall_request_pid(req), old_ptr,
                             &current, sizeof(current));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }
    if (new_ptr != 0) {
        rc = kbox_syscall_trap_set_altstack(&next);
        if (rc < 0)
            return kbox_dispatch_errno(rc == -EPERM ? EPERM : EIO);
    }
    return kbox_dispatch_value(0);
}

#if defined(__x86_64__)
/* Guest signal-handler trampoline/restorer virtualization.
 *
 * In the in-process trap/rewrite runtimes the guest shares kbox's address
 * space and the host per-thread alt stack is reserved for kbox's own SIGSYS
 * frames.  Guest handlers with SA_ONSTACK must therefore run on the *virtual*
 * guest altstack, not the host alt stack.  We install a host trampoline for
 * such actions: the kernel delivers the trampoline on the guest's current
 * stack (no host SA_ONSTACK), then it switches to the guest alt stack, calls
 * the guest handler, and returns through the kernel's normal restorer.
 */
#define g_guest_sigwrap (kbox_state_slot_get()->guest_sigwrap)

#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000UL
#endif

extern void kbox_guest_sig_restorer(void);
extern void kbox_call_guest_handler(uint64_t handler, int signo, void *si,
                                    void *uc, void *stack_top);

__asm__(
    ".text\n"
    ".globl kbox_guest_sig_restorer\n"
    ".type kbox_guest_sig_restorer,@function\n"
    "kbox_guest_sig_restorer:\n"
    "  mov $15, %rax\n"
    "  syscall\n"
    ".size kbox_guest_sig_restorer, .-kbox_guest_sig_restorer\n"
    ".globl kbox_call_guest_handler\n"
    ".type kbox_call_guest_handler,@function\n"
    "kbox_call_guest_handler:\n"
    "  push %rbp\n"
    "  push %rbx\n"
    "  push %r12\n"
    "  push %r13\n"
    "  push %r14\n"
    "  push %r15\n"
    "  mov %rsp, %rbx\n"
    "  mov %rdi, %r12\n"
    "  mov %esi, %r13d\n"
    "  mov %rdx, %r14\n"
    "  mov %rcx, %r15\n"
    "  mov %r8, %r10\n"
    "  andq $-16, %r10\n"
    "  subq $16, %r10\n"
    "  mov %rbx, (%r10)\n"
    "  mov %r10, %rsp\n"
    "  mov %r13d, %edi\n"
    "  mov %r14, %rsi\n"
    "  mov %r15, %rdx\n"
    "  call *%r12\n"
    "  mov (%rsp), %rsp\n"
    "  pop %r15\n"
    "  pop %r14\n"
    "  pop %r13\n"
    "  pop %r12\n"
    "  pop %rbx\n"
    "  pop %rbp\n"
    "  ret\n"
    ".size kbox_call_guest_handler, .-kbox_call_guest_handler\n");

static long guest_sig_host_rt_sigaction(int sig, const void *act, void *old)
{
    return (long) kbox_syscall_trap_host_syscall6(
        __NR_rt_sigaction, (uint64_t) sig, (uint64_t) (uintptr_t) act,
        (uint64_t) (uintptr_t) old, 8, 0, 0);
}

static void kbox_guest_sig_trampoline(int signo, siginfo_t *si, void *uc)
{
    struct kbox_guest_sigwrap *slot;
    uint64_t handler;
    uint64_t flags;
    stack_t ss;

    if (signo <= 0 || signo >= 65)
        return;
    slot = &g_guest_sigwrap[signo];
    if (!slot->active)
        return;
    handler = slot->guest.handler;
    flags = slot->guest.flags;
    if (flags & SA_RESETHAND) {
        /* Host action was installed with SA_RESETHAND and is reset to default
         * by the kernel after delivery; mirror that in guest-visible state. */
        memset(&slot->guest, 0, sizeof(slot->guest));
        slot->active = 0;
    }
    if (handler <= 1)
        return;

    if ((flags & SA_ONSTACK) &&
        kbox_syscall_trap_get_altstack(&ss) == 0 &&
        !(ss.ss_flags & (SS_DISABLE | SS_ONSTACK)) && ss.ss_sp &&
        ss.ss_size >= 4096) {
        char *top = (char *) ss.ss_sp + ss.ss_size;

        kbox_syscall_trap_set_altstack_on_stack(1);
        kbox_call_guest_handler(handler, signo, si, uc, top);
        kbox_syscall_trap_set_altstack_on_stack(0);
        return;
    }
    /* No usable guest alt stack (or already on it): call directly on the
     * current stack.  The host action has no SA_ONSTACK, so this matches the
     * stack the guest would see for a non-altstack delivery. */
    if (flags & SA_SIGINFO) {
        void (*fn)(int, void *, void *) =
            (void (*)(int, void *, void *)) (uintptr_t) handler;
        fn(signo, si, uc);
    } else {
        void (*fn)(int) = (void (*)(int)) (uintptr_t) handler;
        fn(signo);
    }
}

static int emulate_trap_rt_sigaction(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx,
                                     struct kbox_dispatch *out)
{
    int sig = (int) to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t act_ptr = kbox_syscall_request_arg(req, 1);
    uint64_t old_ptr = kbox_syscall_request_arg(req, 2);
    size_t sigsetsize = (size_t) kbox_syscall_request_arg(req, 3);
    struct kbox_guest_sigact newact;
    struct kbox_guest_sigact oldact;
    int wrapped;
    int has_new = act_ptr != 0;
    int want_wrap;
    long rr;

    if (sigsetsize != 8 || sig <= 0 || sig > 64 || sig == SIGSYS)
        return 0;
    wrapped = g_guest_sigwrap[sig].active;
    if (has_new) {
        int rc = guest_mem_read(ctx, kbox_syscall_request_pid(req), act_ptr,
                                &newact, sizeof(newact));
        if (rc < 0) {
            *out = kbox_dispatch_errno(-rc);
            return 1;
        }
    }
    want_wrap = has_new && newact.handler > 1 &&
                (newact.flags & (uint64_t) SA_ONSTACK) != 0;
    if (!wrapped && !want_wrap)
        return 0;

    if (!has_new) {
        /* Query: only intercepted while the action is wrapped. */
        if (old_ptr != 0) {
            int rc = guest_mem_write(ctx, kbox_syscall_request_pid(req),
                                     old_ptr, &g_guest_sigwrap[sig].guest,
                                     sizeof(oldact));
            if (rc < 0) {
                *out = kbox_dispatch_errno(-rc);
                return 1;
            }
        }
        *out = kbox_dispatch_value(0);
        return 1;
    }

    if (wrapped) {
        oldact = g_guest_sigwrap[sig].guest;
    } else if (old_ptr != 0) {
        rr = guest_sig_host_rt_sigaction(sig, NULL, &oldact);
        if (rr < 0) {
            *out = kbox_dispatch_errno((int) -rr);
            return 1;
        }
    }

    if (want_wrap) {
        struct kbox_guest_sigact hostnew;

        memset(&hostnew, 0, sizeof(hostnew));
        hostnew.handler = (uint64_t) (uintptr_t) &kbox_guest_sig_trampoline;
        hostnew.flags =
            (newact.flags & ~((uint64_t) SA_ONSTACK | (uint64_t) SA_RESTORER)) |
            (uint64_t) (SA_SIGINFO | SA_RESTORER);
        hostnew.restorer = (uint64_t) (uintptr_t) &kbox_guest_sig_restorer;
        hostnew.mask =
            newact.mask & ~(1ULL << (unsigned) (SIGSYS - 1));
        rr = guest_sig_host_rt_sigaction(sig, &hostnew, NULL);
        if (rr < 0) {
            *out = kbox_dispatch_errno((int) -rr);
            return 1;
        }
        g_guest_sigwrap[sig].guest = newact;
        g_guest_sigwrap[sig].active = 1;
        g_guest_sigwrap[sig].state = KBOX_GUEST_SIGWRAP_ACTIVE;
    } else {
        /* Unwrap: install the guest's new action directly on the host. */
        rr = guest_sig_host_rt_sigaction(sig, &newact, NULL);
        if (rr < 0) {
            *out = kbox_dispatch_errno((int) -rr);
            return 1;
        }
        g_guest_sigwrap[sig].active = 0;
        g_guest_sigwrap[sig].state = KBOX_GUEST_SIGWRAP_INACTIVE;
        memset(&g_guest_sigwrap[sig].guest, 0,
               sizeof(g_guest_sigwrap[sig].guest));
    }

    if (old_ptr != 0) {
        int rc = guest_mem_write(ctx, kbox_syscall_request_pid(req), old_ptr,
                                 &oldact, sizeof(oldact));
        if (rc < 0) {
            *out = kbox_dispatch_errno(-rc);
            return 1;
        }
    }
    *out = kbox_dispatch_value(0);
    return 1;
}
#else
static int emulate_trap_rt_sigaction(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx,
                                     struct kbox_dispatch *out)
{
    (void) req;
    (void) ctx;
    (void) out;
    return 0;
}
#endif

struct kbox_fd_inject_ops {
    int (*addfd)(const struct kbox_supervisor_ctx *ctx,
                 uint64_t cookie,
                 int srcfd,
                 uint32_t newfd_flags);
    int (*addfd_at)(const struct kbox_supervisor_ctx *ctx,
                    uint64_t cookie,
                    int srcfd,
                    int target_fd,
                    uint32_t newfd_flags);
};

static int seccomp_request_addfd(const struct kbox_supervisor_ctx *ctx,
                                 uint64_t cookie,
                                 int srcfd,
                                 uint32_t newfd_flags)
{
    return kbox_notify_addfd(ctx->listener_fd, cookie, srcfd, newfd_flags);
}

static int seccomp_request_addfd_at(const struct kbox_supervisor_ctx *ctx,
                                    uint64_t cookie,
                                    int srcfd,
                                    int target_fd,
                                    uint32_t newfd_flags)
{
    return kbox_notify_addfd_at(ctx->listener_fd, cookie, srcfd, target_fd,
                                newfd_flags);
}

static const struct kbox_fd_inject_ops seccomp_fd_inject_ops = {
    .addfd = seccomp_request_addfd,
    .addfd_at = seccomp_request_addfd_at,
};

static int local_request_addfd(const struct kbox_supervisor_ctx *ctx,
                               uint64_t cookie,
                               int srcfd,
                               uint32_t newfd_flags)
{
    int ret;

    (void) ctx;
    (void) cookie;
#ifdef F_DUPFD_CLOEXEC
    if (newfd_flags & O_CLOEXEC) {
        ret = (int) kbox_syscall_trap_host_syscall6(SYS_fcntl, (uint64_t) srcfd,
                                                    (uint64_t) F_DUPFD_CLOEXEC,
                                                    0, 0, 0, 0);
        return ret >= 0 ? ret : -(int) -ret;
    }
#endif
    ret = (int) kbox_syscall_trap_host_syscall6(SYS_fcntl, (uint64_t) srcfd,
                                                (uint64_t) F_DUPFD, 0, 0, 0, 0);
    return ret >= 0 ? ret : -(int) -ret;
}

static int local_request_addfd_at(const struct kbox_supervisor_ctx *ctx,
                                  uint64_t cookie,
                                  int srcfd,
                                  int target_fd,
                                  uint32_t newfd_flags)
{
    (void) ctx;
    (void) cookie;
#ifdef __linux__
    {
        int ret = (int) kbox_syscall_trap_host_syscall6(
            SYS_dup3, (uint64_t) srcfd, (uint64_t) target_fd,
            (uint64_t) ((newfd_flags & O_CLOEXEC) ? O_CLOEXEC : 0), 0, 0, 0);
        return ret >= 0 ? ret : -(int) -ret;
    }
#else
    (void) srcfd;
    (void) target_fd;
    (void) newfd_flags;
    return -ENOSYS;
#endif
}

static const struct kbox_fd_inject_ops local_fd_inject_ops = {
    .addfd = local_request_addfd,
    .addfd_at = local_request_addfd_at,
};

int request_addfd(const struct kbox_supervisor_ctx *ctx,
                  const struct kbox_syscall_request *req,
                  int srcfd,
                  uint32_t newfd_flags)
{
    if (!ctx || !ctx->fd_inject_ops || !ctx->fd_inject_ops->addfd || !req)
        return -EINVAL;
    return ctx->fd_inject_ops->addfd(ctx, kbox_syscall_request_cookie(req),
                                     srcfd, newfd_flags);
}

int request_addfd_at(const struct kbox_supervisor_ctx *ctx,
                     const struct kbox_syscall_request *req,
                     int srcfd,
                     int target_fd,
                     uint32_t newfd_flags)
{
    if (!ctx || !ctx->fd_inject_ops || !ctx->fd_inject_ops->addfd_at || !req)
        return -EINVAL;
    return ctx->fd_inject_ops->addfd_at(ctx, kbox_syscall_request_cookie(req),
                                        srcfd, target_fd, newfd_flags);
}
/* Inject a host shadow socket FD into the reserved low range [512, 1024)
 * (then [1024, 2048) as overflow) so the BPF sendmsg rule can trap it while
 * allowing ordinary low FDs straight through to the host kernel. */
int kbox_inject_shadow_socket_fd(struct kbox_supervisor_ctx *ctx,
                                 const struct kbox_syscall_request *req,
                                 int srcfd,
                                 uint32_t newfd_flags)
{
    if (!ctx || !req)
        return -EINVAL;
    long last = 2048;
    for (long fd = KBOX_SHADOW_SOCKET_FD_MIN; fd < last; fd++) {
        if (child_fd_is_open(ctx, fd))
            continue;
        struct kbox_fd_entry *ent = fd_table_entry(ctx->fd_table, fd);
        if (ent && ent->lkl_fd != -1)
            continue; /* stale table slot: skip rather than overwrite */
        int r = request_addfd_at(ctx, req, srcfd, (int) fd, newfd_flags);
        if (r >= 0)
            return r;
        if (r == -EBUSY || r == -EEXIST || r == -EINVAL)
            continue;
        return r;
    }
    return -EMFILE;
}


void kbox_dispatch_bind_guest_mem(struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_guest_mem *gm,
                                  pid_t pid)
{
    kbox_guest_mem_bind_ctx(ctx, gm, pid);
}

void kbox_dispatch_save_guest_mem_ctx(
    const struct kbox_supervisor_ctx *ctx,
    struct kbox_guest_mem_ctx_snapshot *out)
{
    if (!ctx || !out)
        return;
    out->active = ctx->active_guest_mem;
    out->active_backend = ctx->active_guest_mem_backend;
    out->guest_backend = ctx->guest_mem_backend;
    out->guest_ops = ctx->guest_mem_ops;
    out->bind_state = ctx->dispatch_bind_state;
}

void kbox_dispatch_restore_guest_mem_ctx(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_guest_mem_ctx_snapshot *saved)
{
    if (!ctx || !saved)
        return;
    ctx->active_guest_mem = saved->active;
    ctx->active_guest_mem_backend = saved->active_backend;
    ctx->guest_mem_backend = saved->guest_backend;
    ctx->guest_mem_ops = saved->guest_ops;
    ctx->dispatch_bind_state = KBOX_DISPATCH_BIND_RESTORED;
}

static void dispatch_sync_process_cwd(struct kbox_supervisor_ctx *ctx)
{
    char cw[KBOX_MAX_PATH];

    if (!ctx || !ctx->fd_table || !ctx->sysnrs)
        return;
    if (!ctx->fd_table->guest_exe[0] && ctx->guest_exe[0])
        snprintf(ctx->fd_table->guest_exe,
                 sizeof(ctx->fd_table->guest_exe), "%s", ctx->guest_exe);
    if (!ctx->fd_table->guest_cwd[0]) {
        long r = kbox_lkl_getcwd(ctx->sysnrs, cw, (long) sizeof(cw));
        if (r > 0)
            snprintf(ctx->fd_table->guest_cwd,
                     sizeof(ctx->fd_table->guest_cwd), "%s", cw);
        else
            snprintf(ctx->fd_table->guest_cwd,
                     sizeof(ctx->fd_table->guest_cwd), "/");
    }
    if (!ctx->lkl_cwd_cache[0]) {
        long r = kbox_lkl_getcwd(ctx->sysnrs, cw, (long) sizeof(cw));
        if (r > 0)
            snprintf(ctx->lkl_cwd_cache, sizeof(ctx->lkl_cwd_cache), "%s", cw);
        else
            snprintf(ctx->lkl_cwd_cache, sizeof(ctx->lkl_cwd_cache), "/");
    }
    if (strcmp(ctx->fd_table->guest_cwd, ctx->lkl_cwd_cache) != 0) {
        long r = kbox_lkl_chdir(ctx->sysnrs, ctx->fd_table->guest_cwd);
        if (r >= 0)
            snprintf(ctx->lkl_cwd_cache, sizeof(ctx->lkl_cwd_cache), "%s",
                     ctx->fd_table->guest_cwd);
    }
}

static void shared_path_event_apply(struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_shared_path_event *ev)
{
    if (!ctx || !ev)
        return;
    if (kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx))) {
        if (ev->op == KBOX_SHARED_PATH_RENAME) {
            if (ev->dest_deleted) {
                kbox_proc_fd_mark_path_deleted(KBOX_CTX_PROC_FD(ctx), ev->path_b);
                if (ev->path_c[0] &&
                    strcmp(ev->path_c, ev->path_b) != 0)
                    kbox_proc_fd_mark_path_deleted(KBOX_CTX_PROC_FD(ctx),
                                                   ev->path_c);
            }
            kbox_proc_fd_rename_paths(KBOX_CTX_PROC_FD(ctx), ev->path_a, ev->path_b);
        } else if (ev->op == KBOX_SHARED_PATH_EXCHANGE) {
            kbox_proc_fd_exchange_paths(KBOX_CTX_PROC_FD(ctx), ev->path_a,
                                        ev->path_b);
        } else if (ev->op == KBOX_SHARED_PATH_MARK_DELETED) {
            kbox_proc_fd_mark_path_deleted(KBOX_CTX_PROC_FD(ctx), ev->path_a);
        }
    } else if (ctx->fd_table) {
        if (ev->op == KBOX_SHARED_PATH_RENAME) {
            if (ev->dest_deleted) {
                kbox_fd_table_mark_path_deleted(ctx->fd_table, ev->path_b);
                if (ev->path_c[0] &&
                    strcmp(ev->path_c, ev->path_b) != 0)
                    kbox_fd_table_mark_path_deleted(ctx->fd_table,
                                                    ev->path_c);
            }
            kbox_fd_table_rename_path_prefix(ctx->fd_table, ev->path_a,
                                             ev->path_b);
        } else if (ev->op == KBOX_SHARED_PATH_EXCHANGE) {
            kbox_fd_table_exchange_path_prefixes(ctx->fd_table, ev->path_a,
                                                 ev->path_b);
        } else if (ev->op == KBOX_SHARED_PATH_MARK_DELETED) {
            kbox_fd_table_mark_path_deleted(ctx->fd_table, ev->path_a);
        }
    }
}

static pthread_mutex_t g_shared_path_journal_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_shared_path_journal_seq;

static int shared_path_journal_next(void *opaque,
                                   uint64_t *cursor,
                                   struct kbox_shared_path_event *ev)
{
    (void) opaque;
    return kbox_lkl_shared_path_journal_next(cursor, ev);
}

static void shared_path_journal_apply(void *opaque,
                                      const struct kbox_shared_path_event *ev)
{
    shared_path_event_apply((struct kbox_supervisor_ctx *) opaque, ev);
}

static void shared_path_journal_sync(struct kbox_supervisor_ctx *ctx)
{
    static const struct kbox_shared_journal_ops ops = {
        shared_path_journal_next,
        shared_path_journal_apply,
    };
    int overflowed = 0;
    int rc;

    if (!ctx || !kbox_lkl_shared_active())
        return;
    pthread_mutex_lock(&g_shared_path_journal_mutex);
    rc = kbox_shared_journal_drain(&g_shared_path_journal_seq, (int32_t) getpid(),
                                   &ops, ctx, &overflowed);
    if (rc < 0 && overflowed) {
        static int overflow_warned;
        if (!overflow_warned) {
            overflow_warned = 1;
            fprintf(stderr,
                    "kbox: shared path journal overflow; fd paths may be stale\n");
        }
    }
    ctx->shared_path_journal_seq = g_shared_path_journal_seq;
    pthread_mutex_unlock(&g_shared_path_journal_mutex);
}

static void shared_path_journal_emit(struct kbox_supervisor_ctx *ctx,
                                     int op,
                                     const char *path_a,
                                     const char *path_b,
                                     const char *path_c,
                                     int dest_deleted)
{
    if (!ctx || !kbox_lkl_shared_active())
        return;
    (void) kbox_lkl_shared_path_journal_record(op, path_a, path_b, path_c,
                                               dest_deleted);
    /* Consume intervening events and mark our own event as seen. */
    shared_path_journal_sync(ctx);
}

int kbox_dispatch_prepare_request_ctx(struct kbox_supervisor_ctx *ctx,
                                      const struct kbox_syscall_request *req)
{
    pid_t pid;
    const struct kbox_guest_mem_ops *want_ops;
    uintptr_t want_opaque;

    if (!ctx || !req)
        return -1;

    shared_path_journal_sync(ctx);
    pid = kbox_syscall_request_pid(req);
    if (kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx))) {
        struct kbox_fd_table *pt =
            kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), pid, ctx->sysnrs);
        if (!pt)
            return -1;
        ctx->fd_table = pt;
    }
    dispatch_sync_process_cwd(ctx);
    want_ops = req->guest_mem.ops ? req->guest_mem.ops
                                  : &kbox_process_vm_guest_mem_ops;
    want_opaque = req->guest_mem.ops ? req->guest_mem.opaque
                                     : (uintptr_t) pid;
    if (ctx->active_guest_mem.ops != want_ops ||
        ctx->active_guest_mem.opaque != want_opaque)
        kbox_dispatch_bind_guest_mem(ctx, &req->guest_mem, req->pid);
    if (ctx->fd_table && !kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx)) &&
        ctx->fd_table->current_owner != pid)
        ctx->fd_table->current_owner = pid;
    if (ctx->fd_inject_ops && ctx->exec_mode != KBOX_EXEC_MODE_UNSELECTED)
        return 0;
    if (!ctx->fd_inject_ops) {
        if (kbox_dispatch_uses_local_inject(req->source)) {
            ctx->fd_inject_ops = &local_fd_inject_ops;
            ctx->fd_inject_mode = KBOX_FD_INJECT_LOCAL;
        } else {
            ctx->fd_inject_ops = &seccomp_fd_inject_ops;
            ctx->fd_inject_mode = KBOX_FD_INJECT_SECCOMP;
        }
    }
    if (ctx->exec_mode == KBOX_EXEC_MODE_UNSELECTED)
        kbox_exec_mode_transition(ctx,
                                  kbox_dispatch_exec_mode_for_source(req->source));
    return 0;
}

int guest_mem_read(const struct kbox_supervisor_ctx *ctx,
                   pid_t pid,
                   uint64_t remote_addr,
                   void *out,
                   size_t len)
{
    (void) pid;
    return kbox_guest_mem_read(&ctx->active_guest_mem, remote_addr, out, len);
}

int guest_mem_write(const struct kbox_supervisor_ctx *ctx,
                    pid_t pid,
                    uint64_t remote_addr,
                    const void *in,
                    size_t len)
{
    (void) pid;
    return kbox_guest_mem_write(&ctx->active_guest_mem, remote_addr, in, len);
}

int guest_mem_write_force(const struct kbox_supervisor_ctx *ctx,
                          pid_t pid,
                          uint64_t remote_addr,
                          const void *in,
                          size_t len)
{
    (void) pid;
    return kbox_guest_mem_write_force(&ctx->active_guest_mem, remote_addr, in,
                                      len);
}

int guest_mem_read_string(const struct kbox_supervisor_ctx *ctx,
                          pid_t pid,
                          uint64_t remote_addr,
                          char *buf,
                          size_t max_len)
{
    (void) pid;
    return kbox_guest_mem_read_string(&ctx->active_guest_mem, remote_addr, buf,
                                      max_len);
}

int guest_mem_read_open_how(const struct kbox_supervisor_ctx *ctx,
                            pid_t pid,
                            uint64_t remote_addr,
                            uint64_t size,
                            struct kbox_open_how *out)
{
    (void) pid;

    return kbox_guest_mem_read_open_how(&ctx->active_guest_mem, remote_addr,
                                        size, out);
}

/* Stat ABI conversion. */

/* Convert LKL's generic-arch stat layout to the host's struct stat.
 *
 * LKL always fills stat buffers using the asm-generic layout regardless of the
 * host architecture. On x86_64 the two layouts differ:
 *   generic: st_mode (u32) at offset 16, st_nlink (u32) at offset 20
 *   x86_64:  st_nlink (u64) at offset 16, st_mode (u32) at offset 24
 *
 * On aarch64 the kernel uses the generic layout, but C library's struct stat
 * may still have different padding, so convert explicitly on all arch.
 */
void kbox_lkl_stat_to_host(const struct kbox_lkl_stat *src, struct stat *dst)
{
    memset(dst, 0, sizeof(*dst));
    dst->st_dev = (dev_t) src->st_dev;
    dst->st_ino = (ino_t) src->st_ino;
    dst->st_mode = (mode_t) src->st_mode;
    dst->st_nlink = (nlink_t) src->st_nlink;
    dst->st_uid = (uid_t) src->st_uid;
    dst->st_gid = (gid_t) src->st_gid;
    dst->st_rdev = (dev_t) src->st_rdev;
    dst->st_size = (off_t) src->st_size;
    dst->st_blksize = (blksize_t) src->st_blksize;
    dst->st_blocks = (blkcnt_t) src->st_blocks;
    dst->st_atim.tv_sec = (time_t) src->st_atime_sec;
    dst->st_atim.tv_nsec = (long) src->st_atime_nsec;
    dst->st_mtim.tv_sec = (time_t) src->st_mtime_sec;
    dst->st_mtim.tv_nsec = (long) src->st_mtime_nsec;
    dst->st_ctim.tv_sec = (time_t) src->st_ctime_sec;
    dst->st_ctim.tv_nsec = (long) src->st_ctime_nsec;
}

/* Dispatch result constructors. */

struct kbox_dispatch kbox_dispatch_continue(void)
{
    return (struct kbox_dispatch) {
        .kind = KBOX_DISPATCH_CONTINUE,
        .val = 0,
        .error = 0,
    };
}

struct kbox_dispatch kbox_dispatch_errno(int err)
{
    if (err <= 0)
        err = EIO;
    return (struct kbox_dispatch) {
        .kind = KBOX_DISPATCH_RETURN,
        .val = 0,
        .error = err,
    };
}

struct kbox_dispatch kbox_dispatch_value(int64_t val)
{
    return (struct kbox_dispatch) {
        .kind = KBOX_DISPATCH_RETURN,
        .val = val,
        .error = 0,
    };
}

struct kbox_dispatch kbox_dispatch_from_lkl(long ret)
{
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    return kbox_dispatch_value((int64_t) ret);
}

/* Path and FD helper functions. */

/* Check if the original guest path at a given arg index starts with '/'.
 * Used to gate virtual-path CONTINUE on originally-absolute paths: relative
 * paths like "./proc" normalize to "/proc" but should go through LKL, while
 * absolute "/proc/self/status" should CONTINUE to the host kernel.
 */
static bool guest_path_is_absolute(const struct kbox_supervisor_ctx *ctx,
                                   const struct kbox_syscall_request *req,
                                   size_t arg_idx)
{
    uint8_t first = 0;
    if (guest_mem_read(ctx, kbox_syscall_request_pid(req),
                       kbox_syscall_request_arg(req, arg_idx), &first, 1) == 0)
        return first == '/';
    return false;
}

static int path_is_lkl_pty(const char *path)
{
    if (!path)
        return 0;
    return strcmp(path, "/dev/ptmx") == 0 ||
           strncmp(path, "/dev/pts/", 9) == 0;
}

static bool is_host_safe_dev_path(const char *path)
{
    static const char *const paths[] = {
        "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (strcmp(path, paths[i]) == 0)
            return true;
    }
    return false;
}

static int host_inherited_pty_path(const char *path)
{
    char link[64], tgt[512];
    if (!path || strncmp(path, "/dev/pts/", 9) != 0 || path[9] == '\0')
        return 0;
    for (int fd = 0; fd <= 2; fd++) {
        ssize_t n;
        snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        n = readlink(link, tgt, sizeof(tgt) - 1);
        if (n <= 0)
            continue;
        tgt[n] = '\0';
        if (strcmp(tgt, path) == 0)
            return 1;
    }
    return 0;
}

static bool is_lkl_proc_idmap_path(const char *p)
{
    if (!p || strncmp(p, "/proc/", 6) != 0)
        return false;
    const char *q = p + 6;
    if (strncmp(q, "self/", 5) == 0)
        q += 5;
    else if (strncmp(q, "thread-self/", 12) == 0)
        q += 12;
    else if (*q >= '0' && *q <= '9') {
        while (*q >= '0' && *q <= '9') q++;
        if (*q != '/') return false;
        q++;
    } else
        return false;
    return strcmp(q, "uid_map") == 0 || strcmp(q, "gid_map") == 0 ||
           strcmp(q, "setgroups") == 0 || strcmp(q, "projid_map") == 0;
}

static bool should_continue_virtual_path(const struct kbox_supervisor_ctx *ctx,
                                         const struct kbox_syscall_request *req,
                                         size_t path_idx,
                                         const char *translated)
{
    /* user namespace id maps must be served by LKL procfs (host /proc
     * would operate on the host process credentials and return EPERM). */
    if (is_lkl_proc_idmap_path(translated))
        return false;
    /* Keep the cheap non-virtual check first: guest_path_is_absolute() reads
     * guest memory (process_vm_readv) and must not run on ordinary host-side
     * paths like /etc/passwd. */
    if (!kbox_is_lkl_virtual_path(translated))
        return false;
    /* /proc keeps the legacy host passthrough (virtual entries are emulated
     * earlier).  /sys and general /dev now go to LKL's sysfs/devtmpfs; only
     * the host-integrated TTY paths and the benign core character devices
     * stay on the host.  The core devices must remain host-injected so that
     * open() after close(0/1/2) returns the low FD the caller expects
     * (busybox ash background jobs open /dev/null assuming it is FD 0). */
    int host_pty = host_inherited_pty_path(translated);
    if (host_pty) {
        struct kbox_lkl_stat lst;
        /* Prefer an LKL-created pty with the same number if it exists. */
        if (kbox_lkl_newfstatat(ctx->sysnrs, AT_FDCWD_LINUX, translated,
                                &lst, 0) >= 0)
            host_pty = 0;
    }
    if (!kbox_is_tty_like_path(translated) &&
        !is_host_safe_dev_path(translated) && !host_pty) {
        if (!(strncmp(translated, "/proc", 5) == 0 &&
              (translated[5] == '\0' || translated[5] == '/')))
            return false;
    }
    return guest_path_is_absolute(ctx, req, path_idx);
}

/* Rewrite /dev/std* and /dev/fd* follow-path lookups to the virtual
 * /proc/self/fd namespace.  lstat/readlink deliberately do not call this. */
static int vproc_rewrite_dev_follow_alias(char *path, size_t cap, int follow)
{
    const char *repl = NULL;
    if (!path || !follow || cap == 0)
        return 0;
    if (strcmp(path, "/dev/stdin") == 0)
        repl = "/proc/self/fd/0";
    else if (strcmp(path, "/dev/stdout") == 0)
        repl = "/proc/self/fd/1";
    else if (strcmp(path, "/dev/stderr") == 0)
        repl = "/proc/self/fd/2";
    else if (strcmp(path, "/dev/fd") == 0)
        repl = "/proc/self/fd";
    else if (strncmp(path, "/dev/fd/", 8) == 0) {
        size_t len = strlen(path);
        size_t newlen = len - 7 + 13;
        if (newlen + 1 > cap)
            return 0;
        memmove(path + 13, path + 7, len - 7 + 1);
        memcpy(path, "/proc/self/fd", 13);
        return 1;
    } else {
        return 0;
    }
    if (strlen(repl) + 1 > cap)
        return 0;
    memcpy(path, repl, strlen(repl) + 1);
    return 1;
}

static int vproc_rewrite_dev_fd_dir(char *path, size_t cap)
{
    if (!path || cap < 14)
        return 0;
    if (strcmp(path, "/dev/fd") == 0 || strcmp(path, "/dev/fd/") == 0) {
        memcpy(path, "/proc/self/fd", 14);
        return 1;
    }
    return 0;
}

static struct kbox_fd_table *fd_table_for_guest_pid(
    struct kbox_supervisor_ctx *ctx,
    pid_t req_pid,
    int is_self,
    pid_t vpid,
    pid_t *real_out);

/* Parse /proc/{self,thread-self,<pid>}/{exe,root,cwd}[/suffix].  Returns kind
 * 1=exe, 2=root, 3=cwd; is_self/vpid identify the target process; suffix is
 * "" or "/...".  Numeric PID 1 is PID 1 (the agent in kboxd), not self. */
static int vproc_parse_magic_path(const char *path,
                                  int *kind_out,
                                  int *is_self_out,
                                  pid_t *vpid_out,
                                  const char **suffix_out)
{
    const char *p, *q, *suffix;
    size_t klen;
    int kind;
    int is_self = 1;
    pid_t vpid = 0;

    if (!path || strncmp(path, "/proc/", 6) != 0)
        return 0;
    p = path + 6;
    if (strncmp(p, "self", 4) == 0 && p[4] == '/') {
        q = p + 5;
    } else if (strncmp(p, "thread-self", 11) == 0 && p[11] == '/') {
        q = p + 12;
    } else if (*p >= '0' && *p <= '9') {
        pid_t num = 0;
        while (*p >= '0' && *p <= '9') {
            if (num > 100000000)
                return 0;
            num = num * 10 + (*p - '0');
            p++;
        }
        if (*p != '/')
            return 0;
        is_self = 0;
        vpid = num;
        q = p + 1;
    } else {
        return 0;
    }
    if (strncmp(q, "exe", 3) == 0) {
        kind = 1;
        klen = 3;
    } else if (strncmp(q, "root", 4) == 0) {
        kind = 2;
        klen = 4;
    } else if (strncmp(q, "cwd", 3) == 0) {
        kind = 3;
        klen = 3;
    } else {
        return 0;
    }
    suffix = q + klen;
    if (*suffix != '\0' && *suffix != '/')
        return 0;
    if (kind_out)
        *kind_out = kind;
    if (is_self_out)
        *is_self_out = is_self;
    if (vpid_out)
        *vpid_out = vpid;
    if (suffix_out)
        *suffix_out = suffix;
    return 1;
}

static int vproc_magic_base(struct kbox_supervisor_ctx *ctx,
                            const struct kbox_syscall_request *req,
                            int kind,
                            int is_self,
                            pid_t vpid,
                            char *base,
                            size_t cap)
{
    struct kbox_fd_table *t = NULL;

    if (!ctx || !base || cap == 0)
        return 0;
    if (kind == 2) {
        snprintf(base, cap, "/");
        return 1;
    }
    if (ctx->fd_table || kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx))) {
        if (is_self)
            t = ctx->fd_table;
        else if (req)
            t = fd_table_for_guest_pid(ctx, kbox_syscall_request_pid(req), 0,
                                       vpid, NULL);
    }
    if (kind == 3) {
        if (t && t->guest_cwd[0]) {
            snprintf(base, cap, "%s", t->guest_cwd);
        } else {
            long r = kbox_lkl_getcwd(ctx->sysnrs, base, (long) cap);
            if (r <= 0)
                snprintf(base, cap, "/");
        }
        return 1;
    }
    if (t && t->guest_exe[0])
        snprintf(base, cap, "%s", t->guest_exe);
    else
        snprintf(base, cap, "%s",
                 (ctx->guest_exe[0] != '\0') ? ctx->guest_exe : "/bin/sh");
    return 1;
}

/* Rewrite /proc/{self,thread-self,<pid>}/{exe,root,cwd}[/suffix] to the guest
 * path it denotes.  Magic-link open/stat/access-follow must not fall through
 * to the host or to LKL's synthetic proc task.  lstat/readlink intentionally
 * do not call this helper.  O_PATH|O_NOFOLLOW on the final magic component is
 * handled before this call by the open entry points (synthetic symlink). */
static int vproc_rewrite_magic_path(struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req,
                                    char *path,
                                    size_t cap)
{
    int kind, is_self;
    pid_t vpid;
    const char *suffix;
    char base[KBOX_MAX_PATH];
    char tmp[KBOX_MAX_PATH];
    int n;

    if (!ctx || !path || cap == 0 ||
        !vproc_parse_magic_path(path, &kind, &is_self, &vpid, &suffix))
        return 0;
    vproc_magic_base(ctx, req, kind, is_self, vpid, base, sizeof(base));
    if (strcmp(base, "/") == 0)
        n = snprintf(tmp, sizeof(tmp), "%s", suffix[0] ? suffix : "/");
    else
        n = snprintf(tmp, sizeof(tmp), "%s%s", base, suffix);
    if (n < 0 || (size_t) n >= sizeof(tmp) || (size_t) n >= cap)
        return 0;
    memcpy(path, tmp, (size_t) n + 1);
    return 1;
}

/* Hidden LKL tmpfs objects for O_PATH emulation.  They are unlinked before
 * the fd is returned, so the guest never observes the temporary name. */
#define opath_hidden_seq (kbox_state_slot_get()->opath_hidden_seq)

static int opath_hidden_path(const struct kbox_syscall_request *req,
                             const char *tag,
                             char *buf,
                             size_t cap)
{
    unsigned long long seq = __sync_fetch_and_add(&opath_hidden_seq, 1);
    int n = snprintf(buf, cap, "/tmp/.kbox-%s-%d-%llu", tag,
                     (int) kbox_syscall_request_pid(req), seq);
    return n > 0 && (size_t) n < cap;
}

static struct kbox_dispatch finish_lkl_opath_fd(
    struct kbox_supervisor_ctx *ctx,
    long lkl_fd,
    long host_flags_raw,
    const char *guest_path)
{
    long vfd = kbox_fd_table_insert(ctx->fd_table, lkl_fd, 0);
    if (vfd < 0) {
        (void) kbox_lkl_close(ctx->sysnrs, lkl_fd);
        return kbox_dispatch_errno(EMFILE);
    }
    kbox_fd_table_set_opath(ctx->fd_table, vfd, 1);
    if (host_flags_raw & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, vfd, 1);
    if (guest_path && guest_path[0]) {
        (void) kbox_fd_table_set_guest_path(ctx->fd_table, vfd, guest_path);
        kbox_fd_table_set_guest_path_resolved(ctx->fd_table, vfd, 1);
    }
    return kbox_dispatch_value(vfd);
}

static struct kbox_dispatch finish_lkl_alias_fd(
    struct kbox_supervisor_ctx *ctx,
    long lkl_fd,
    long host_flags_raw,
    const char *guest_path)
{
    long vfd = kbox_fd_table_insert(ctx->fd_table, lkl_fd, 0);
    if (vfd < 0) {
        (void) kbox_lkl_close(ctx->sysnrs, lkl_fd);
        return kbox_dispatch_errno(EMFILE);
    }
    if (host_flags_raw & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, vfd, 1);
#ifdef O_PATH
    if (host_flags_raw & O_PATH)
        kbox_fd_table_set_opath(ctx->fd_table, vfd, 1);
#endif
    if (guest_path && guest_path[0]) {
        (void) kbox_fd_table_set_guest_path(ctx->fd_table, vfd, guest_path);
        kbox_fd_table_set_guest_path_resolved(ctx->fd_table, vfd, 1);
    }
    return kbox_dispatch_value(vfd);
}

static int vproc_emit_lkl_symlink_opath(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    const char *target,
    long host_flags_raw,
    const char *guest_path,
    struct kbox_dispatch *out)
{
    char tmp[KBOX_MAX_PATH];
    long lflags = host_to_lkl_open_flags(O_PATH | O_NOFOLLOW | O_CLOEXEC);
    long sym_ret, open_ret;

    if (!target || !out || !opath_hidden_path(req, "opath-sym", tmp,
                                               sizeof(tmp)))
        return 0;
    sym_ret = kbox_lkl_symlinkat(ctx->sysnrs, target, AT_FDCWD_LINUX, tmp);
    if (sym_ret < 0) {
        *out = kbox_dispatch_errno((int) (-sym_ret));
        return 1;
    }
    open_ret = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, tmp, lflags, 0);
    (void) kbox_lkl_unlinkat(ctx->sysnrs, AT_FDCWD_LINUX, tmp, 0);
    if (open_ret < 0) {
        *out = kbox_dispatch_errno((int) (-open_ret));
        return 1;
    }
    *out = finish_lkl_opath_fd(ctx, open_ret, host_flags_raw, guest_path);
    return 1;
}

static int vproc_emit_lkl_regular_opath(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    const void *content,
    size_t len,
    long host_flags_raw,
    const char *guest_path,
    struct kbox_dispatch *out)
{
    char tmp[KBOX_MAX_PATH];
    const char *p = (const char *) content;
    size_t off = 0;
    long lflags = host_to_lkl_open_flags(O_RDWR | O_CREAT | O_EXCL | O_TRUNC |
                                         O_CLOEXEC);
    long oflags = host_to_lkl_open_flags(O_PATH | O_NOFOLLOW | O_CLOEXEC);
    long ret;

    if (!out || !opath_hidden_path(req, "opath-file", tmp, sizeof(tmp)))
        return 0;
    ret = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, tmp, lflags, 0444);
    if (ret < 0) {
        *out = kbox_dispatch_errno((int) (-ret));
        return 1;
    }
    while (off < len) {
        long w = kbox_lkl_write(ctx->sysnrs, ret, p + off, (long) (len - off));
        if (w < 0 && w == -EINTR)
            continue;
        if (w <= 0) {
            (void) kbox_lkl_close(ctx->sysnrs, ret);
            (void) kbox_lkl_unlinkat(ctx->sysnrs, AT_FDCWD_LINUX, tmp, 0);
            *out = kbox_dispatch_errno(w < 0 ? (int) (-w) : EIO);
            return 1;
        }
        off += (size_t) w;
    }
    (void) kbox_lkl_close(ctx->sysnrs, ret);
    ret = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, tmp, oflags, 0);
    (void) kbox_lkl_unlinkat(ctx->sysnrs, AT_FDCWD_LINUX, tmp, 0);
    if (ret < 0) {
        *out = kbox_dispatch_errno((int) (-ret));
        return 1;
    }
    *out = finish_lkl_opath_fd(ctx, ret, host_flags_raw, guest_path);
    return 1;
}

static int path_is_proc_self_exe(const char *path)
{
    const char *p, *q;
    size_t clen;
    if (!path || strncmp(path, "/proc/", 6) != 0)
        return 0;
    p = path + 6;
    if (strncmp(p, "self", 4) == 0)
        clen = 4;
    else if (strncmp(p, "thread-self", 11) == 0)
        clen = 11;
    else if (p[0] == '1')
        clen = 1;
    else
        return 0;
    if (p[clen] != '/')
        return 0;
    q = p + clen + 1;
    return strcmp(q, "exe") == 0;
}

static int path_is_proc_fd_alias(const char *path)
{
    if (!path || strncmp(path, "/proc/", 6) != 0)
        return 0;
    static const char *const prefixes[] = {
        "/proc/self/fd/", "/proc/thread-self/fd/",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t len = strlen(prefixes[i]);
        if (strncmp(path, prefixes[i], len) == 0 && path[len] != '\0')
            return 1;
    }
    return 0;
}
static int path_is_numeric_pid_fd_alias(const char *path)
{
    const char *p;
    if (!path || strncmp(path, "/proc/", 6) != 0)
        return 0;
    p = path + 6;
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9')
        p++;
    if (strncmp(p, "/fd/", 4) != 0)
        return 0;
    p += 4;
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9')
        p++;
    return *p == '\0';
}

/* Resolve dirfd for *at() syscalls.
 *
 * If the path is absolute, AT_FDCWD is fine regardless of dirfd. If dirfd is
 * AT_FDCWD, pass it through. Otherwise look up the virtual FD in the table to
 * get the LKL fd.  Returns -1 if the fd is not in the table (caller should
 * CONTINUE).
 */
long resolve_open_dirfd(const char *path,
                        long dirfd,
                        const struct kbox_fd_table *table)
{
    if (path[0] == '/')
        return AT_FDCWD_LINUX;
    if (dirfd == AT_FDCWD_LINUX)
        return AT_FDCWD_LINUX;
    return kbox_fd_table_get_lkl(table, dirfd);
}

int read_guest_string(const struct kbox_supervisor_ctx *ctx,
                      pid_t pid,
                      uint64_t addr,
                      char *buf,
                      size_t size)
{
    return guest_mem_read_string(ctx, pid, addr, buf, size);
}

static struct kbox_translated_path_cache_entry *find_translated_path_cache(
    struct kbox_supervisor_ctx *ctx,
    const char *guest_path)
{
    size_t i;

    if (!ctx || !guest_path)
        return NULL;
    for (i = 0; i < KBOX_TRANSLATED_PATH_CACHE_MAX; i++) {
        struct kbox_translated_path_cache_entry *entry =
            &ctx->translated_path_cache[i];
        if (entry->state == KBOX_CACHE_VALID &&
            entry->generation == ctx->path_translation_generation &&
            strcmp(entry->guest_path, guest_path) == 0) {
            return entry;
        }
    }
    return NULL;
}

static struct kbox_translated_path_cache_entry *reserve_translated_path_cache(
    struct kbox_supervisor_ctx *ctx)
{
    size_t i;

    if (!ctx)
        return NULL;
    for (i = 0; i < KBOX_TRANSLATED_PATH_CACHE_MAX; i++) {
        if (ctx->translated_path_cache[i].state != KBOX_CACHE_VALID)
            return &ctx->translated_path_cache[i];
    }
    return &ctx->translated_path_cache[0];
}

static struct kbox_literal_path_cache_entry *find_literal_path_cache(
    struct kbox_supervisor_ctx *ctx,
    pid_t pid,
    uint64_t guest_addr)
{
    size_t i;

    if (!ctx || guest_addr == 0)
        return NULL;
    for (i = 0; i < KBOX_LITERAL_PATH_CACHE_MAX; i++) {
        struct kbox_literal_path_cache_entry *entry =
            &ctx->literal_path_cache[i];
        if (entry->state == KBOX_CACHE_VALID &&
            entry->generation == ctx->path_translation_generation &&
            entry->pid == pid && entry->guest_addr == guest_addr) {
            return entry;
        }
    }
    return NULL;
}

static struct kbox_literal_path_cache_entry *reserve_literal_path_cache(
    struct kbox_supervisor_ctx *ctx)
{
    size_t i;

    if (!ctx)
        return NULL;
    for (i = 0; i < KBOX_LITERAL_PATH_CACHE_MAX; i++) {
        if (ctx->literal_path_cache[i].state != KBOX_CACHE_VALID)
            return &ctx->literal_path_cache[i];
    }
    return &ctx->literal_path_cache[0];
}

int guest_addr_is_writable(pid_t pid, uint64_t addr)
{
    char maps_path[64];
    FILE *fp;
    char line[256];

    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int) pid);
    fp = fopen(maps_path, "re");
    if (!fp)
        return 1;

    while (fgets(line, sizeof(line), fp)) {
        unsigned long long start, end;
        char perms[8];

        if (sscanf(line, "%llx-%llx %7s", &start, &end, perms) != 3)
            continue;
        if (addr < start || addr >= end)
            continue;
        fclose(fp);
        return strchr(perms, 'w') != NULL;
    }

    fclose(fp);
    return 1;
}

struct guest_file_backing_interval {
    uint64_t file_start;
    uint64_t file_end;
    unsigned long long inode;
    char dev[32];
};

/* Return 1 if any part of [addr, addr+len) is backed by a shared file mapping.
 * Such a mapping can be written through another descriptor, so kbox refuses to
 * let it become executable at mmap time; mprotect has to agree.  Returns 0 when
 * the range holds no shared file mapping and -1 when /proc/<pid>/maps is
 * unreadable. */
int guest_range_has_shared_file_mapping(pid_t pid, uint64_t addr, uint64_t len)
{
    char maps_path[64];
    FILE *fp;
    char line[512];
    uint64_t end_addr;

    if (len == 0)
        return 0;
    if (__builtin_add_overflow(addr, len, &end_addr))
        end_addr = UINT64_MAX;

    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int) pid);
    fp = fopen(maps_path, "re");
    if (!fp)
        return -1;

    while (fgets(line, sizeof(line), fp)) {
        unsigned long long start, end, inode, offset;
        char perms[8];
        char dev[32];

        if (sscanf(line, "%llx-%llx %7s %llx %31s %llu", &start, &end, perms,
                   &offset, dev, &inode) != 6)
            continue;
        if (inode == 0)
            continue;
        if (strchr(perms, 's') == NULL)
            continue;
        if (end <= addr || start >= end_addr)
            continue;
        fclose(fp);
        return 1;
    }

    fclose(fp);
    return 0;
}

int guest_range_has_shared_file_write_mapping(pid_t pid,
                                              uint64_t addr,
                                              uint64_t len)
{
    char maps_path[64];
    FILE *fp;
    char line[512];
    uint64_t end_addr;
    struct guest_file_backing_interval *targets = NULL;
    size_t target_count = 0;
    size_t target_cap = 0;
    int rc = 0;

    if (len == 0)
        return 0;
    if (__builtin_add_overflow(addr, len, &end_addr))
        end_addr = UINT64_MAX;

    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int) pid);
    fp = fopen(maps_path, "re");
    if (!fp)
        return -1;

    while (fgets(line, sizeof(line), fp)) {
        unsigned long long start, end, inode;
        unsigned long long offset;
        char perms[8];
        char dev[32];
        uint64_t overlap_start;
        uint64_t overlap_end;
        struct guest_file_backing_interval *new_targets;

        if (sscanf(line, "%llx-%llx %7s %llx %31s %llu", &start, &end, perms,
                   &offset, dev, &inode) != 6)
            continue;
        if (inode == 0)
            continue;
        if (end <= addr || start >= end_addr)
            continue;
        if (strchr(perms, 's') == NULL)
            continue;
        overlap_start = addr > start ? addr : (uint64_t) start;
        overlap_end = end_addr < end ? end_addr : (uint64_t) end;
        if (overlap_start >= overlap_end)
            continue;
        if (target_count == target_cap) {
            size_t new_cap = target_cap == 0 ? 4 : target_cap * 2;

            new_targets = realloc(targets, new_cap * sizeof(*targets));
            if (!new_targets) {
                rc = -1;
                goto out;
            }
            targets = new_targets;
            target_cap = new_cap;
        }
        if (__builtin_add_overflow((uint64_t) offset,
                                   overlap_start - (uint64_t) start,
                                   &targets[target_count].file_start)) {
            rc = -1;
            goto out;
        }
        if (__builtin_add_overflow(targets[target_count].file_start,
                                   overlap_end - overlap_start,
                                   &targets[target_count].file_end)) {
            rc = -1;
            goto out;
        }
        targets[target_count].inode = inode;
        memcpy(targets[target_count].dev, dev,
               sizeof(targets[target_count].dev));
        targets[target_count].dev[sizeof(targets[target_count].dev) - 1] = '\0';
        target_count++;
    }

    fclose(fp);
    fp = NULL;

    if (target_count == 0)
        goto out;

    fp = fopen(maps_path, "re");
    if (!fp) {
        rc = -1;
        goto out;
    }

    while (fgets(line, sizeof(line), fp)) {
        unsigned long long start, end, inode;
        unsigned long long offset;
        char perms[8];
        char dev[32];
        uint64_t map_file_start;
        uint64_t map_file_end;
        size_t i;

        if (sscanf(line, "%llx-%llx %7s %llx %31s %llu", &start, &end, perms,
                   &offset, dev, &inode) != 6)
            continue;
        if (inode == 0)
            continue;
        if (strchr(perms, 's') == NULL || strchr(perms, 'w') == NULL)
            continue;
        map_file_start = (uint64_t) offset;
        if (__builtin_add_overflow(map_file_start,
                                   (uint64_t) end - (uint64_t) start,
                                   &map_file_end)) {
            rc = -1;
            goto out;
        }
        for (i = 0; i < target_count; i++) {
            if (targets[i].inode != inode)
                continue;
            if (strcmp(targets[i].dev, dev) != 0)
                continue;
            if (map_file_end <= targets[i].file_start ||
                map_file_start >= targets[i].file_end) {
                continue;
            }
            rc = 1;
            goto out;
        }
    }

out:
    if (fp)
        fclose(fp);
    free(targets);
    return rc;
}

void invalidate_translated_path_cache(struct kbox_supervisor_ctx *ctx)
{
    size_t i;

    if (!ctx)
        return;
    ctx->path_translation_generation++;
    for (i = 0; i < KBOX_TRANSLATED_PATH_CACHE_MAX; i++)
        ctx->translated_path_cache[i].state = KBOX_CACHE_EMPTY;
    for (i = 0; i < KBOX_LITERAL_PATH_CACHE_MAX; i++)
        ctx->literal_path_cache[i].state = KBOX_CACHE_EMPTY;
}

int translate_guest_path(const struct kbox_supervisor_ctx *ctx,
                         pid_t pid,
                         uint64_t addr,
                         const char *host_root,
                         char *translated,
                         size_t size)
{
    struct kbox_supervisor_ctx *mutable_ctx =
        (struct kbox_supervisor_ctx *) ctx;
    char pathbuf[KBOX_MAX_PATH];
    struct kbox_literal_path_cache_entry *literal_entry;
    struct kbox_translated_path_cache_entry *entry;

    literal_entry = find_literal_path_cache(mutable_ctx, pid, addr);
    if (literal_entry) {
        size_t len = strlen(literal_entry->translated);

        if (len >= size)
            return -ENAMETOOLONG;
        memcpy(translated, literal_entry->translated, len + 1);
        return 0;
    }

    int rc = read_guest_string(ctx, pid, addr, pathbuf, sizeof(pathbuf));
    if (rc < 0)
        return rc;

    entry = find_translated_path_cache(mutable_ctx, pathbuf);
    if (entry) {
        if (strlen(entry->translated) >= size)
            return -ENAMETOOLONG;
        memcpy(translated, entry->translated, strlen(entry->translated) + 1);
        return 0;
    }

    rc = kbox_translate_path_for_lkl(pid, pathbuf, host_root, translated, size);
    if (rc < 0)
        return rc;

    entry = reserve_translated_path_cache(mutable_ctx);
    if (entry) {
        entry->state = KBOX_CACHE_VALID;
        entry->generation = mutable_ctx->path_translation_generation;
        strncpy(entry->guest_path, pathbuf, sizeof(entry->guest_path) - 1);
        entry->guest_path[sizeof(entry->guest_path) - 1] = '\0';
        strncpy(entry->translated, translated, sizeof(entry->translated) - 1);
        entry->translated[sizeof(entry->translated) - 1] = '\0';
    }

    if (!guest_addr_is_writable(pid, addr)) {
        literal_entry = reserve_literal_path_cache(mutable_ctx);
        if (literal_entry) {
            literal_entry->state = KBOX_CACHE_VALID;
            literal_entry->generation =
                mutable_ctx->path_translation_generation;
            literal_entry->pid = pid;
            literal_entry->guest_addr = addr;
            strncpy(literal_entry->translated, translated,
                    sizeof(literal_entry->translated) - 1);
            literal_entry->translated[sizeof(literal_entry->translated) - 1] =
                '\0';
        }
    }
    return 0;
}

int translate_request_path(const struct kbox_syscall_request *req,
                           const struct kbox_supervisor_ctx *ctx,
                           size_t path_idx,
                           const char *host_root,
                           char *translated,
                           size_t size)
{
    return translate_guest_path(ctx, kbox_syscall_request_pid(req),
                                kbox_syscall_request_arg(req, path_idx),
                                host_root, translated, size);
}

static bool host_dirfd_targets_proc(const struct kbox_supervisor_ctx *ctx,
                                    long fd)
{
    char link_path[64];
    char target[KBOX_MAX_PATH];
    ssize_t n;

    if (!ctx || ctx->child_pid <= 0 || fd < 0)
        return false;

    snprintf(link_path, sizeof(link_path), /* format-ok */
             "/proc/%d/fd/%ld", (int) ctx->child_pid, fd);
    n = readlink(link_path, target, sizeof(target) - 1);
    if (n < 0)
        return false;
    target[n] = '\0';

    if (strcmp(target, "/proc") == 0)
        return true;
    return strncmp(target, "/proc/", 6) == 0;
}

int translate_request_at_path(const struct kbox_syscall_request *req,
                              struct kbox_supervisor_ctx *ctx,
                              size_t dirfd_idx,
                              size_t path_idx,
                              char *translated,
                              size_t size,
                              long *lkl_dirfd)
{
    long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, dirfd_idx));

    /* If dirfd is not AT_FDCWD and not tracked in our FD table, this is a
     * host-kernel FD (e.g., from a CONTINUE'd openat on /proc or /sys).
     * For relative or empty paths the host kernel must resolve them against
     * that dirfd, so signal CONTINUE by setting *lkl_dirfd = -1.
     *
     * Reject unsafe relative lookups instead of translating them through LKL:
     * translating "../../etc/passwd" against the guest cwd would silently
     * change syscall semantics, and continuing it against the host dirfd could
     * escape the virtual namespace.
     *
     * For absolute paths dirfd is irrelevant and normal translation proceeds.
     */
    if (raw_dirfd != AT_FDCWD_LINUX && raw_dirfd >= 0 &&
        kbox_fd_table_get_lkl(ctx->fd_table, raw_dirfd) < 0) {
        char pathbuf[KBOX_MAX_PATH];
        bool proc_dirfd = host_dirfd_targets_proc(ctx, raw_dirfd);
        int rc = read_guest_string(ctx, kbox_syscall_request_pid(req),
                                   kbox_syscall_request_arg(req, path_idx),
                                   pathbuf, sizeof(pathbuf));
        if (rc < 0)
            return rc;
        if (pathbuf[0] != '/') {
            if (kbox_relative_path_has_dotdot(pathbuf) ||
                (proc_dirfd && kbox_relative_proc_escape_path(pathbuf))) {
                return -EPERM;
            }
            *lkl_dirfd = -1;
            if (size > 0)
                translated[0] = '\0';
            return 0;
        }
        /* Absolute path: dirfd is ignored, so normal translation is safe. */
    }

    int rc = translate_request_path(req, ctx, path_idx, ctx->host_root,
                                    translated, size);
    if (rc < 0)
        return rc;

    *lkl_dirfd = resolve_open_dirfd(translated, raw_dirfd, ctx->fd_table);
    return 0;
}

int should_continue_for_dirfd(long lkl_dirfd)
{
    return lkl_dirfd < 0 && lkl_dirfd != AT_FDCWD_LINUX;
}

int child_fd_is_open(const struct kbox_supervisor_ctx *ctx, long fd)
{
    char link_path[64];
    char target[1];
    pid_t pid;

    if (!ctx || ctx->child_pid <= 0 || fd < 0)
        return 0;
    /* Per-process FD tables: the fd must be probed in the process that owns
     * the current table, not always the root child.  A forked job child has
     * its own fd numbers; probing the root made socketpair() inject both
     * ends at the same low fd (512,512). */
    pid = (ctx->fd_table && ctx->fd_table->tgid > 0) ? ctx->fd_table->tgid
                                                     : ctx->child_pid;
    snprintf(link_path, sizeof(link_path), "/proc/%d/fd/%ld", (int) pid, fd);
    if (readlink(link_path, target, sizeof(target)) >= 0)
        return 1;
    return errno != ENOENT;
}

long allocate_passthrough_hostonly_fd(struct kbox_supervisor_ctx *ctx)
{
    long base_fd = KBOX_FD_HOSTONLY_BASE;
    long end_fd = KBOX_FD_BASE + KBOX_FD_TABLE_MAX;
    long start_fd;
    long fd;

    if (!ctx || !ctx->fd_table)
        return -1;

    start_fd = ctx->fd_table->next_hostonly_fd;
    if (start_fd < base_fd || start_fd >= end_fd)
        start_fd = base_fd;

    for (fd = start_fd; fd < end_fd; fd++) {
        if (!child_fd_is_open(ctx, fd)) {
            ctx->fd_table->next_hostonly_fd = fd + 1;
            return fd;
        }
    }
    for (fd = base_fd; fd < start_fd; fd++) {
        if (!child_fd_is_open(ctx, fd)) {
            ctx->fd_table->next_hostonly_fd = fd + 1;
            return fd;
        }
    }

    return -1;
}

long next_hostonly_fd_hint(const struct kbox_supervisor_ctx *ctx)
{
    long fd;
    long end_fd = KBOX_FD_BASE + KBOX_FD_TABLE_MAX;

    if (!ctx || !ctx->fd_table)
        return -1;

    fd = ctx->fd_table->next_hostonly_fd;
    if (fd < KBOX_FD_HOSTONLY_BASE || fd >= end_fd)
        fd = KBOX_FD_HOSTONLY_BASE;
    return fd;
}

static long allocate_writable_shadow_fd(struct kbox_supervisor_ctx *ctx)
{
    long base_fd = KBOX_FD_FAST_BASE;
    long end_fd = KBOX_FD_HOSTONLY_BASE;
    long start_fd;
    long fd;

    if (!ctx || !ctx->fd_table)
        return -1;

    start_fd = ctx->fd_table->next_fast_fd;
    if (start_fd < base_fd || start_fd >= end_fd)
        start_fd = base_fd;

    for (fd = start_fd; fd < end_fd; fd++) {
        struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

        if (entry && entry->lkl_fd == -1 && !child_fd_is_open(ctx, fd)) {
            ctx->fd_table->next_fast_fd = fd + 1;
            return fd;
        }
    }
    for (fd = base_fd; fd < start_fd; fd++) {
        struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

        if (entry && entry->lkl_fd == -1 && !child_fd_is_open(ctx, fd)) {
            ctx->fd_table->next_fast_fd = fd + 1;
            return fd;
        }
    }

    return -1;
}

int ensure_proc_self_fd_dir(struct kbox_supervisor_ctx *ctx)
{
    if (!ctx)
        return -1;
    if (ctx->proc_self_fd_dirfd >= 0)
        return ctx->proc_self_fd_dirfd;

    ctx->proc_self_fd_dirfd =
        open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return ctx->proc_self_fd_dirfd;
}

static pthread_mutex_t g_proc_mem_lock = PTHREAD_MUTEX_INITIALIZER;

static int ensure_proc_mem_fd_locked(struct kbox_supervisor_ctx *ctx)
{
    char path[64];

    if (!ctx || ctx->child_pid <= 0)
        return -1;
    if (ctx->proc_mem_fd >= 0)
        return ctx->proc_mem_fd;

    snprintf(path, sizeof(path), "/proc/%d/mem", (int) ctx->child_pid);
    ctx->proc_mem_fd = open(path, O_RDWR | O_CLOEXEC);
    return ctx->proc_mem_fd;
}

int ensure_proc_mem_fd(struct kbox_supervisor_ctx *ctx)
{
    int fd;

    pthread_mutex_lock(&g_proc_mem_lock);
    fd = ensure_proc_mem_fd_locked(ctx);
    pthread_mutex_unlock(&g_proc_mem_lock);
    return fd;
}

/* Close and forget the cached /proc/<child>/mem FD.  Must be serialized with
 * metadata writes because worker threads may otherwise keep using an FD that
 * still refers to the pre-exec mm (pwrite returns short/0 => spurious EIO). */
void kbox_proc_mem_fd_invalidate(struct kbox_supervisor_ctx *ctx)
{
    if (!ctx)
        return;
    pthread_mutex_lock(&g_proc_mem_lock);
    if (ctx->proc_mem_fd >= 0) {
        close(ctx->proc_mem_fd);
        ctx->proc_mem_fd = -1;
    }
    pthread_mutex_unlock(&g_proc_mem_lock);
}

int guest_mem_write_small_metadata(const struct kbox_supervisor_ctx *ctx,
                                   pid_t pid,
                                   uint64_t remote_addr,
                                   const void *in,
                                   size_t len)
{
    struct kbox_supervisor_ctx *mutable_ctx =
        (struct kbox_supervisor_ctx *) ctx;
    ssize_t n;
    int fd;
    int saved_errno;

    if (!ctx || !in)
        return -EFAULT;
    if (len == 0)
        return 0;
    if (remote_addr == 0)
        return -EFAULT;
    if (pid != ctx->child_pid ||
        ctx->active_guest_mem_backend != KBOX_GUEST_MEM_PROCESS_VM)
        return guest_mem_write(ctx, pid, remote_addr, in, len);

    pthread_mutex_lock(&g_proc_mem_lock);
    fd = ensure_proc_mem_fd_locked(mutable_ctx);
    if (fd < 0) {
        pthread_mutex_unlock(&g_proc_mem_lock);
        return guest_mem_write(ctx, pid, remote_addr, in, len);
    }
    n = pwrite(fd, in, len, (off_t) remote_addr);
    saved_errno = errno;
    pthread_mutex_unlock(&g_proc_mem_lock);
    if (n < 0) {
        errno = saved_errno;
        return guest_mem_write(ctx, pid, remote_addr, in, len);
    }
    if ((size_t) n != len) {
        /* A cached /proc/<pid>/mem FD can still refer to the pre-exec mm
         * (short/0 write).  Drop it and retry via process_vm_writev. */
        kbox_proc_mem_fd_invalidate(mutable_ctx);
        return guest_mem_write(ctx, pid, remote_addr, in, len);
    }
    return 0;
}

/* Build the host-side path for a guest-relative (translated) path.
 * When host_root is set, translated is relative to host_root (the prefix was
 * stripped by kbox_translate_path_for_lkl).  Re-prefix it so open() resolves
 * against the correct directory instead of the supervisor's real root.
 */
static int build_host_open_path(const struct kbox_supervisor_ctx *ctx,
                                const char *translated,
                                char *out,
                                size_t out_size)
{
    int n;

    if (!ctx->host_root) {
        n = snprintf(out, out_size, "%s", translated);
        return (n >= 0 && (size_t) n < out_size) ? 0 : -1;
    }

    /* translated is absolute (starts with '/'), skip the leading '/' when
     * joining to avoid double-slash.
     */
    const char *tail = translated;
    if (*tail == '/')
        tail++;
    n = snprintf(out, out_size, "%s/%s", ctx->host_root, tail);
    return (n >= 0 && (size_t) n < out_size) ? 0 : -1;
}

int reopen_cached_shadow_fd(struct kbox_supervisor_ctx *ctx,
                            const struct kbox_path_shadow_cache_entry *entry)
{
    char fd_name[32];
    int dirfd;
    int fd;

    if (!entry)
        return -1;
    if (entry->path[0] != '\0') {
        char host_path[KBOX_MAX_PATH];
        if (build_host_open_path(ctx, entry->path, host_path,
                                 sizeof(host_path)) == 0) {
            fd = open(host_path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0)
                return fd;
        }
    }
    fd = entry->memfd;
    if (fd < 0)
        return -1;
    dirfd = ensure_proc_self_fd_dir(ctx);
    if (dirfd < 0)
        return -1;
    snprintf(fd_name, sizeof(fd_name), "%d", fd);
    return openat(dirfd, fd_name, O_RDONLY | O_CLOEXEC);
}

/* Promote a read-only regular LKL FD to a host-visible shadow at the same guest
 * FD number on first eligible read-only access. This avoids paying memfd copy
 * cost at open time while still letting later read/lseek/fstat/mmap operations
 * run on a real host FD.
 *
 * Returns:
 *   1  shadow is available (same-fd injected for seccomp, local-only for
 *      trap/rewrite)
 *   0  shadow promotion not applicable
 *  -1  promotion attempted but failed
 */
int ensure_same_fd_shadow(struct kbox_supervisor_ctx *ctx,
                          const struct kbox_syscall_request *req,
                          long fd,
                          long lkl_fd)
{
    struct kbox_fd_entry *entry;
    long flags;
    int memfd;

    off_t cur_off;

    if (!ctx || !req || !ctx->fd_table || fd < 0 || lkl_fd < 0)
        return 0;
    if (ctx->no_read_shadow)
        return 0;

    entry = fd_table_entry(ctx->fd_table, fd);
    if (!entry)
        return 0;
    if (entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW ||
        entry->host_fd == KBOX_FD_LOCAL_ONLY_SHADOW) {
        return 1;
    }
    if (entry->host_fd >= 0)
        return 0;

    flags = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY)
        return 0;

    memfd = kbox_shadow_create(ctx->sysnrs, lkl_fd);
    if (memfd < 0)
        return -1;
    kbox_shadow_seal(memfd);

    cur_off = (off_t) kbox_lkl_lseek(ctx->sysnrs, lkl_fd, 0, SEEK_CUR);
    if (cur_off >= 0 && lseek(memfd, cur_off, SEEK_SET) < 0) {
        close(memfd);
        return -1;
    }

    /* Keep lazy read shadows local to the supervisor in all modes.
     * Injecting them at the guest FD number lets read(2)/lseek(2) CONTINUE,
     * but it reintroduces a close/open reuse race under concurrent seccomp
     * notifications. The local-shadow handlers already cover read/lseek/fstat
     * safely, so prefer them over same-fd injection here.
     */
    entry->host_fd = KBOX_FD_LOCAL_ONLY_SHADOW;
    entry->shadow_sp = memfd;
    entry->shadow_writeback = KBOX_SHADOW_WB_NONE;
    kbox_fd_shadow_transition(entry, KBOX_SHADOW_MAT_LOCAL_ONLY);
    kbox_fd_entry_sync_lifecycle(entry);

    if (ctx->verbose) {
        fprintf(stderr, "kbox: lazy shadow promote fd=%ld lkl_fd=%ld mode=%s\n",
                fd, lkl_fd,
                entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW ? "same-fd"
                                                              : "local-only");
    }
    return 1;
}

static struct kbox_dispatch forward_local_shadow_read_like(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    struct kbox_fd_entry *entry,
    long lkl_fd,
    int is_pread)
{
    uint64_t remote_buf = kbox_syscall_request_arg(req, 1);
    int64_t count_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    size_t count;
    size_t total = 0;
    uint8_t *scratch = dispatch_scratch;
    pid_t pid = kbox_syscall_request_pid(req);

    if (!entry || entry->shadow_sp < 0)
        return kbox_dispatch_continue();
    if (count_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);
    count = (size_t) count_raw;
    if (count == 0)
        return kbox_dispatch_value(0);
    if (count > 1024 * 1024)
        count = 1024 * 1024;

    while (total < count) {
        size_t chunk_len = KBOX_IO_CHUNK_LEN;
        ssize_t nr;

        if (chunk_len > count - total)
            chunk_len = count - total;
        if (is_pread) {
            long offset = to_c_long_arg(kbox_syscall_request_arg(req, 3));
            long pread_off;
            if (__builtin_add_overflow(offset, (long) total, &pread_off)) {
                if (total == 0)
                    return kbox_dispatch_errno(EOVERFLOW);
                break;
            }
            nr = pread(entry->shadow_sp, scratch, chunk_len, (off_t) pread_off);
        } else {
            nr = read(entry->shadow_sp, scratch, chunk_len);
        }
        if (nr < 0) {
            if (total == 0)
                return kbox_dispatch_errno(errno);
            break;
        }
        if (nr == 0)
            break;
        uint64_t remote;
        if (__builtin_add_overflow(remote_buf, (uint64_t) total, &remote)) {
            if (total == 0)
                return kbox_dispatch_errno(EFAULT);
            break;
        }
        if (guest_mem_write(ctx, pid, remote, scratch, (size_t) nr) < 0) {
            return kbox_dispatch_errno(EFAULT);
        }
        total += (size_t) nr;
        if ((size_t) nr < chunk_len)
            break;
    }

    if (!is_pread) {
        off_t cur_off = lseek(entry->shadow_sp, 0, SEEK_CUR);
        if (cur_off >= 0)
            (void) kbox_lkl_lseek(ctx->sysnrs, lkl_fd, (long) cur_off,
                                  SEEK_SET);
    }

    return kbox_dispatch_value((int64_t) total);
}

static struct kbox_dispatch forward_local_shadow_lseek(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    struct kbox_fd_entry *entry,
    long lkl_fd)
{
    long off;
    long whence;
    off_t ret;

    if (!entry || entry->shadow_sp < 0)
        return kbox_dispatch_continue();

    off = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    whence = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    ret = lseek(entry->shadow_sp, (off_t) off, (int) whence);
    if (ret < 0)
        return kbox_dispatch_errno(errno);

    (void) kbox_lkl_lseek(ctx->sysnrs, lkl_fd, (long) ret, SEEK_SET);
    return kbox_dispatch_value((int64_t) ret);
}

static struct kbox_dispatch forward_local_shadow_fstat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    struct kbox_fd_entry *entry)
{
    struct stat host_stat;
    uint64_t remote_stat = kbox_syscall_request_arg(req, 1);

    if (!entry || entry->shadow_sp < 0)
        return kbox_dispatch_continue();
    if (remote_stat == 0)
        return kbox_dispatch_errno(EFAULT);
    if (fstat(entry->shadow_sp, &host_stat) < 0)
        return kbox_dispatch_errno(errno);
    if (guest_mem_write(ctx, kbox_syscall_request_pid(req), remote_stat,
                        &host_stat, sizeof(host_stat)) < 0) {
        return kbox_dispatch_errno(EFAULT);
    }
    return kbox_dispatch_value(0);
}

/* statx struct field offsets (standard on x86_64 and aarch64). */
#define STATX_MODE_OFFSET 0x20
#define STATX_UID_OFFSET 0x48
#define STATX_GID_OFFSET 0x4c
#define STATX_BUF_SIZE 0x100

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2
#endif

static void guest_path_normalize(const char *in, char *out, size_t cap)
{
    size_t len = 0;

    if (!out || cap < 2 || !in)
        return;
    out[0] = '/';
    out[1] = '\0';
    len = 1;
    const char *p = in;
    while (*p) {
        while (*p == '/')
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != '/')
            p++;
        size_t clen = (size_t) (p - start);
        if (clen == 1 && start[0] == '.')
            continue;
        if (clen == 2 && start[0] == '.' && start[1] == '.') {
            while (len > 1 && out[len - 1] != '/')
                len--;
            if (len > 1)
                len--;
            out[len] = '\0';
            continue;
        }
        size_t add = (len > 1 ? 1 : 0) + clen;
        if (len + add + 1 >= cap)
            break;
        if (len > 1)
            out[len++] = '/';
        memcpy(out + len, start, clen);
        len += clen;
        out[len] = '\0';
    }
    if (len == 0) {
        out[0] = '/';
        out[1] = '\0';
    }
}

static int guest_path_resolve_raw(struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_syscall_request *req,
                                  const char *raw,
                                  int has_dirfd,
                                  size_t dirfd_idx,
                                  char *out,
                                  size_t cap)
{
    char base[KBOX_MAX_PATH];
    char joined[KBOX_MAX_PATH * 2];

    if (!out || cap < 2 || !raw || !raw[0])
        return 0;
    out[0] = '\0';
    if (raw[0] == '/') {
        guest_path_normalize(raw, out, cap);
        return out[0] != '\0';
    }
    if (has_dirfd) {
        long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, dirfd_idx));
        if (raw_dirfd != AT_FDCWD_LINUX) {
            const char *bp =
                kbox_fd_table_get_guest_path(ctx->fd_table, raw_dirfd);
            if (!bp || bp[0] != '/')
                return 0;
            snprintf(base, sizeof(base), "%s", bp);
        } else {
            long r = kbox_lkl_getcwd(ctx->sysnrs, base, (long) sizeof(base));
            if (r <= 0 || base[0] != '/')
                return 0;
        }
    } else {
        long r = kbox_lkl_getcwd(ctx->sysnrs, base, (long) sizeof(base));
        if (r <= 0 || base[0] != '/')
            return 0;
    }
    snprintf(joined, sizeof(joined), "%s/%s", base, raw);
    guest_path_normalize(joined, out, cap);
    return out[0] != '\0';
}

static int vproc_canonicalize_guest_path(const struct kbox_supervisor_ctx *ctx,
                                         const char *in,
                                         char *out,
                                         size_t cap);

struct vproc_rename_state {
    int active;
    int exchange;
    int dest_exists;
    int same_inode;
    char oldg[KBOX_MAX_PATH];
    char newg[KBOX_MAX_PATH];
    char dest_canon[KBOX_MAX_PATH];
};

static int vproc_canonicalize_path_cb(void *opaque,
                                      const char *in,
                                      char *out,
                                      size_t cap)
{
    return vproc_canonicalize_guest_path(
        (struct kbox_supervisor_ctx *) opaque, in, out, cap);
}

static void vproc_prepare_rename_paths(struct kbox_supervisor_ctx *ctx)
{
    if (!ctx || !kbox_fd_path_enabled())
        return;
    kbox_proc_fd_resolve_paths(KBOX_CTX_PROC_FD(ctx), vproc_canonicalize_path_cb, ctx);
}

static void vproc_canonical_dest_path(const struct kbox_supervisor_ctx *ctx,
                                      const char *newg,
                                      char *out,
                                      size_t cap)
{
    const char *slash;
    const char *base;
    char parent[KBOX_MAX_PATH];
    char canon[KBOX_MAX_PATH];
    const char *cp;
    size_t plen;

    if (!out || cap < 2)
        return;
    out[0] = '\0';
    if (!ctx || !newg || newg[0] != '/')
        return;
    slash = strrchr(newg, '/');
    if (!slash || !slash[1])
        return;
    base = slash + 1;
    if (slash == newg) {
        snprintf(parent, sizeof(parent), "/");
    } else {
        plen = (size_t) (slash - newg);
        if (plen >= sizeof(parent))
            return;
        memcpy(parent, newg, plen);
        parent[plen] = '\0';
    }
    cp = parent;
    if (vproc_canonicalize_guest_path(ctx, parent, canon, sizeof(canon)))
        cp = canon;
    if (cap == 0)
        return;
    if (strcmp(cp, "/") == 0) {
        size_t blen = strlen(base);
        if (blen > cap - 1)
            blen = cap - 1;
        out[0] = '/';
        memcpy(out + 1, base, blen);
        out[1 + blen] = '\0';
    } else {
        size_t clen = strlen(cp);
        size_t blen = strlen(base);
        if (clen > cap - 1)
            clen = cap - 1;
        memcpy(out, cp, clen);
        out[clen] = '\0';
        if (clen + 1 < cap) {
            out[clen++] = '/';
            if (blen > cap - 1 - clen)
                blen = cap - 1 - clen;
            memcpy(out + clen, base, blen);
            out[clen + blen] = '\0';
        }
    }
}

static void vproc_rename_state_init(struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req,
                                    const char *oldtrans,
                                    const char *newtrans,
                                    int has_dirfd,
                                    size_t old_dirfd_idx,
                                    size_t new_dirfd_idx,
                                    int exchange,
                                    struct vproc_rename_state *st)
{
    memset(st, 0, sizeof(*st));
    st->exchange = exchange;
    if (!ctx || !req || !oldtrans || !newtrans || !kbox_fd_path_enabled())
        return;
    vproc_prepare_rename_paths(ctx);
    if (!guest_path_resolve_raw(ctx, req, oldtrans, has_dirfd, old_dirfd_idx,
                                st->oldg, sizeof(st->oldg)))
        return;
    if (!guest_path_resolve_raw(ctx, req, newtrans, has_dirfd, new_dirfd_idx,
                                st->newg, sizeof(st->newg)))
        return;
    if (strcmp(st->oldg, st->newg) == 0)
        return;
    st->active = 1;
}

static void vproc_rename_preflight_lkl(struct kbox_supervisor_ctx *ctx,
                                      long olddirfd,
                                      const char *oldtrans,
                                      long newdirfd,
                                      const char *newtrans,
                                      struct vproc_rename_state *st)
{
    struct kbox_lkl_stat os;
    struct kbox_lkl_stat ns;
    long ro;
    long rn;

    if (!st || !st->active)
        return;
    memset(&os, 0, sizeof(os));
    memset(&ns, 0, sizeof(ns));
    ro = kbox_lkl_newfstatat(ctx->sysnrs, olddirfd, oldtrans, &os,
                             AT_SYMLINK_NOFOLLOW);
    rn = kbox_lkl_newfstatat(ctx->sysnrs, newdirfd, newtrans, &ns,
                             AT_SYMLINK_NOFOLLOW);
    st->dest_exists = (rn == 0);
    st->same_inode = (ro == 0 && rn == 0 && os.st_dev == ns.st_dev &&
                      os.st_ino == ns.st_ino);
    if (st->dest_exists && !st->exchange)
        vproc_canonical_dest_path(ctx, st->newg, st->dest_canon,
                                  sizeof(st->dest_canon));
}

static void vproc_rename_preflight_host(struct kbox_supervisor_ctx *ctx,
                                        int olddirfd,
                                        const char *oldtrans,
                                        int newdirfd,
                                        const char *newtrans,
                                        struct vproc_rename_state *st)
{
    struct stat os;
    struct stat ns;
    int ro;
    int rn;

    if (!st || !st->active)
        return;
    ro = fstatat(olddirfd, oldtrans, &os, AT_SYMLINK_NOFOLLOW);
    rn = fstatat(newdirfd, newtrans, &ns, AT_SYMLINK_NOFOLLOW);
    st->dest_exists = (rn == 0);
    st->same_inode = (ro == 0 && rn == 0 && os.st_dev == ns.st_dev &&
                      os.st_ino == ns.st_ino);
    if (st->dest_exists && !st->exchange)
        vproc_canonical_dest_path(ctx, st->newg, st->dest_canon,
                                  sizeof(st->dest_canon));
}

static void vproc_apply_rename_state(struct kbox_supervisor_ctx *ctx,
                                     const struct vproc_rename_state *st)
{
    if (!ctx || !st || !st->active)
        return;
    if (st->same_inode)
        return;
    if (kbox_lkl_shared_active())
        shared_path_journal_sync(ctx);
    if (!st->exchange && st->dest_exists) {
        kbox_proc_fd_mark_path_deleted(KBOX_CTX_PROC_FD(ctx), st->newg);
        if (st->dest_canon[0] && strcmp(st->dest_canon, st->newg) != 0)
            kbox_proc_fd_mark_path_deleted(KBOX_CTX_PROC_FD(ctx), st->dest_canon);
    }
    if (st->exchange) {
        kbox_proc_fd_exchange_paths(KBOX_CTX_PROC_FD(ctx), st->oldg, st->newg);
        shared_path_journal_emit(ctx, KBOX_SHARED_PATH_EXCHANGE, st->oldg,
                                 st->newg, NULL, 0);
    } else {
        kbox_proc_fd_rename_paths(KBOX_CTX_PROC_FD(ctx), st->oldg, st->newg);
        shared_path_journal_emit(ctx, KBOX_SHARED_PATH_RENAME, st->oldg,
                                 st->newg,
                                 st->dest_canon[0] ? st->dest_canon : NULL,
                                 st->dest_exists ? 1 : 0);
    }
}

static void vproc_apply_unlink_deleted(struct kbox_supervisor_ctx *ctx,
                                       const struct kbox_syscall_request *req,
                                       int has_dirfd,
                                       size_t dirfd_idx,
                                       size_t path_idx)
{
    char raw[KBOX_MAX_PATH];
    char path[KBOX_MAX_PATH];
    pid_t pid;

    if (!ctx || !req || !kbox_fd_path_enabled())
        return;
    pid = kbox_syscall_request_pid(req);
    if (read_guest_string(ctx, pid, kbox_syscall_request_arg(req, path_idx),
                          raw, sizeof(raw)) < 0)
        return;
    if (!guest_path_resolve_raw(ctx, req, raw, has_dirfd, dirfd_idx, path,
                                sizeof(path)))
        return;
    if (kbox_lkl_shared_active())
        shared_path_journal_sync(ctx);
    kbox_proc_fd_mark_path_deleted(KBOX_CTX_PROC_FD(ctx), path);
    shared_path_journal_emit(ctx, KBOX_SHARED_PATH_MARK_DELETED, path, NULL,
                             NULL, 0);
}

static struct kbox_dispatch track_open_dispatch_path(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_dispatch d,
    const char *guest_path)
{
    if (guest_path && guest_path[0] && d.kind == KBOX_DISPATCH_RETURN &&
        d.error == 0 && d.val >= 0)
        (void) kbox_fd_table_set_guest_path(ctx->fd_table, (long) d.val,
                                            guest_path);
    return d;
}

static struct kbox_dispatch finish_open_dispatch(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    long lkl_fd,
    long flags,
    const char *translated,
    const char *guest_path)
{
    struct kbox_dispatch shadow_dispatch;

    /* The shadow helpers mirror a guest path onto a host path. Paths that
     * exist only inside the image (a file created under a directory the host
     * does not have) make them fail with ENOENT even though the LKL open
     * above already succeeded. Keep the LKL fd in that case. */
    if (req && try_cached_shadow_open_dispatch(ctx, req, flags, translated,
                                               &shadow_dispatch) &&
        shadow_dispatch.error == 0) {
        return track_open_dispatch_path(ctx, shadow_dispatch, guest_path);
    }

    /* Only read-only opens may use a writeback shadow. For writable opens the
     * shadow is a memfd: every write lands there instead of in LKL, and it is
     * never synced back, so the file ends up empty on disk even though the
     * guest saw the data. Keep writable fds on LKL. */
    if (req && (flags & O_ACCMODE) == O_RDONLY &&
        try_writeback_shadow_open(ctx, req, lkl_fd, flags, translated,
                                  &shadow_dispatch) &&
        shadow_dispatch.error == 0) {
        return track_open_dispatch_path(ctx, shadow_dispatch, guest_path);
    }

    long vfd = kbox_fd_table_insert_open_ex(
        ctx->fd_table, lkl_fd, kbox_is_tty_like_path(translated),
        path_is_lkl_pty(translated), (flags & O_CLOEXEC) ? 1 : 0,
#ifdef O_PATH
        (flags & O_PATH) ? 1 : 0,
#else
        0,
#endif
        guest_path);
    if (vfd < 0) {
        lkl_close_and_invalidate(ctx, lkl_fd);
        return kbox_dispatch_errno(EMFILE);
    }
    return kbox_dispatch_value((int64_t) vfd);
}

void normalize_host_stat_if_needed(struct kbox_supervisor_ctx *ctx,
                                   const char *path,
                                   struct stat *host_stat)
{
    if (!ctx->normalize)
        return;

    uint32_t n_mode, n_uid, n_gid;
    if (!kbox_normalized_permissions(path, &n_mode, &n_uid, &n_gid))
        return;

    host_stat->st_mode = (host_stat->st_mode & S_IFMT) | (n_mode & ~S_IFMT);
    host_stat->st_uid = n_uid;
    host_stat->st_gid = n_gid;
}

void normalize_statx_if_needed(struct kbox_supervisor_ctx *ctx,
                               const char *path,
                               uint8_t *statx_buf)
{
    if (!ctx->normalize)
        return;

    uint32_t n_mode, n_uid, n_gid;
    if (!kbox_normalized_permissions(path, &n_mode, &n_uid, &n_gid))
        return;

    uint16_t mode_le = (uint16_t) n_mode;
    memcpy(&statx_buf[STATX_MODE_OFFSET], &mode_le, 2);
    memcpy(&statx_buf[STATX_UID_OFFSET], &n_uid, 4);
    memcpy(&statx_buf[STATX_GID_OFFSET], &n_gid, 4);
}

void invalidate_path_shadow_cache(struct kbox_supervisor_ctx *ctx)
{
    size_t i;

    if (!ctx)
        return;
    if (ctx->host_root) {
        for (i = 0; i < KBOX_PATH_SHADOW_CACHE_MAX; i++) {
            if (kbox_path_shadow_cache_entry_valid(
                    &ctx->path_shadow_cache[i]) &&
                ctx->path_shadow_cache[i].memfd >= 0) {
                close(ctx->path_shadow_cache[i].memfd);
            }
            memset(&ctx->path_shadow_cache[i], 0,
                   sizeof(ctx->path_shadow_cache[i]));
            ctx->path_shadow_cache[i].memfd = -1;
        }
    }
    invalidate_translated_path_cache(ctx);
}

static struct kbox_path_shadow_cache_entry *find_path_shadow_cache(
    struct kbox_supervisor_ctx *ctx,
    const char *translated)
{
    size_t i;

    if (!ctx || !translated)
        return NULL;
    for (i = 0; i < KBOX_PATH_SHADOW_CACHE_MAX; i++) {
        struct kbox_path_shadow_cache_entry *entry = &ctx->path_shadow_cache[i];
        if (kbox_path_shadow_cache_entry_valid(entry) &&
            strcmp(entry->path, translated) == 0)
            return entry;
    }
    return NULL;
}

static struct kbox_path_shadow_cache_entry *reserve_path_shadow_cache_slot(
    struct kbox_supervisor_ctx *ctx,
    const char *translated)
{
    size_t i;
    struct kbox_path_shadow_cache_entry *entry;

    entry = find_path_shadow_cache(ctx, translated);
    if (entry)
        return entry;

    for (i = 0; i < KBOX_PATH_SHADOW_CACHE_MAX; i++) {
        entry = &ctx->path_shadow_cache[i];
        if (!kbox_path_shadow_cache_entry_valid(entry))
            return entry;
    }

    entry = &ctx->path_shadow_cache[0];
    if (entry->memfd >= 0)
        close(entry->memfd);
    memset(entry, 0, sizeof(*entry));
    entry->memfd = -1;
    return entry;
}

int ensure_path_shadow_cache(struct kbox_supervisor_ctx *ctx,
                             const char *translated)
{
    struct kbox_path_shadow_cache_entry *entry;
    struct stat host_stat;
    int host_fd;

    if (!ctx || !translated || translated[0] == '\0' ||
        ctx->active_writeback_shadows > 0 ||
        kbox_is_lkl_virtual_path(translated) ||
        kbox_is_tty_like_path(translated))
        return 0;
    /* The path shadow cache sources read-only files from the host root.  In
     * image mode (host_root == NULL) the translated path is a guest path, so
     * falling through here opened files from the *host* rootfs (measured:
     * stat("/usr/bin/curl") in the guest returned the host curl's inode/size
     * even though the image had no /usr/bin/curl).  No host-root shadow in
     * image mode; LKL serves the file directly. */
    if (!ctx->host_root)
        return 0;

    entry = find_path_shadow_cache(ctx, translated);
    if (entry)
        return 1;

    {
        char host_path[KBOX_MAX_PATH];
        if (build_host_open_path(ctx, translated, host_path,
                                 sizeof(host_path)) < 0)
            return 0;
        host_fd = open(host_path, O_RDONLY | O_CLOEXEC);
    }
    if (host_fd < 0)
        return 0;

    if (fstat(host_fd, &host_stat) < 0) {
        close(host_fd);
        return 0;
    }
    if (!S_ISREG(host_stat.st_mode)) {
        close(host_fd);
        return 0;
    }
    normalize_host_stat_if_needed(ctx, translated, &host_stat);

    entry = reserve_path_shadow_cache_slot(ctx, translated);
    if (!entry) {
        close(host_fd);
        return 0;
    }

    entry->state = KBOX_CACHE_VALID;
    entry->memfd = host_fd;
    strncpy(entry->path, translated, sizeof(entry->path) - 1);
    entry->path[sizeof(entry->path) - 1] = '\0';
    entry->host_stat = host_stat;
    return 1;
}

int try_cached_shadow_open_dispatch(struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req,
                                    long flags,
                                    const char *translated,
                                    struct kbox_dispatch *out)
{
    struct kbox_path_shadow_cache_entry *entry;
    int injected;
    int dup_fd;

    if (!ctx || !req || !translated || !out)
        return 0;
    if ((flags & O_ACCMODE) != O_RDONLY)
        return 0;
    if (flags & ~(O_RDONLY | O_CLOEXEC))
        return 0;
    if (!ensure_path_shadow_cache(ctx, translated))
        return 0;

    entry = find_path_shadow_cache(ctx, translated);
    if (!kbox_path_shadow_cache_entry_valid(entry) || entry->memfd < 0)
        return 0;

    dup_fd = reopen_cached_shadow_fd(ctx, entry);
    if (dup_fd < 0)
        return 0;

    /* Let the kernel pick a fresh host-visible FD. Reusing a fixed target FD
     * races with concurrent close(2): the supervisor removes its bookkeeping
     * before the kernel replays the close, so another thread can reuse that FD
     * number and have the older close tear down the new file.
     */
    injected =
        request_addfd(ctx, req, dup_fd, (flags & O_CLOEXEC) ? O_CLOEXEC : 0);
    close(dup_fd);
    if (injected < 0)
        return 0;

    *out = kbox_dispatch_value((int64_t) injected);
    return 1;
}

int try_cached_shadow_stat_dispatch(struct kbox_supervisor_ctx *ctx,
                                    const char *translated,
                                    uint64_t remote_stat,
                                    pid_t pid)
{
    struct kbox_path_shadow_cache_entry *entry;

    if (!ctx || !translated || remote_stat == 0)
        return 0;
    if (!ensure_path_shadow_cache(ctx, translated))
        return 0;

    entry = find_path_shadow_cache(ctx, translated);
    if (!entry)
        return 0;

    return guest_mem_write_small_metadata(ctx, pid, remote_stat,
                                          &entry->host_stat,
                                          sizeof(entry->host_stat)) == 0;
}

void note_shadow_writeback_open(struct kbox_supervisor_ctx *ctx,
                                struct kbox_fd_entry *entry)
{
    if (!ctx || !entry || entry->shadow_writeback != KBOX_SHADOW_WB_NONE)
        return;
    kbox_fd_writeback_transition(entry, KBOX_SHADOW_WB_ACTIVE);
    if (entry->shadow_sp >= 0)
        (void) kbox_shadow_track_init(entry->shadow_sp);
    ctx->active_writeback_shadows =
        kbox_fd_table_count_writeback(ctx->fd_table);
    invalidate_path_shadow_cache(ctx);
}

void note_shadow_writeback_close(struct kbox_supervisor_ctx *ctx,
                                 struct kbox_fd_entry *entry)
{
    if (!ctx || !entry || entry->shadow_writeback == KBOX_SHADOW_WB_NONE)
        return;
    kbox_fd_writeback_transition(entry, KBOX_SHADOW_WB_NONE);
    ctx->active_writeback_shadows =
        kbox_fd_table_count_writeback(ctx->fd_table);
}

void close_cloexec_with_writeback(struct kbox_supervisor_ctx *ctx, pid_t pid)
{
    if (!ctx || !ctx->fd_table)
        return;
    size_t n = 0;
    long *fds = kbox_fd_table_live_fds(ctx->fd_table, &n);
    for (size_t i = 0; i < n; i++) {
        struct kbox_fd_entry *entry =
            kbox_fd_table_entry(ctx->fd_table, fds[i]);
        if (!entry || entry->lkl_fd == -1 || !entry->cloexec)
            continue;
        if (entry->lkl_fd >= 0)
            invalidate_stat_cache_fd(ctx, entry->lkl_fd);
        if (entry->shadow_writeback) {
            (void) sync_shadow_writeback(ctx, entry);
            note_shadow_writeback_close(ctx, entry);
        }
    }
    free(fds);
    kbox_fd_table_close_cloexec(ctx->fd_table, ctx->sysnrs, pid);
}

static long remove_fd_table_entry_with_writeback(
    struct kbox_supervisor_ctx *ctx,
    long fd)
{
    struct kbox_fd_entry *entry;

    if (!ctx || !ctx->fd_table)
        return -1;

    entry = fd_table_entry(ctx->fd_table, fd);
    if (entry && entry->shadow_writeback) {
        (void) sync_shadow_writeback(ctx, entry);
        note_shadow_writeback_close(ctx, entry);
    }
    return kbox_fd_table_remove(ctx->fd_table, fd);
}

int try_writeback_shadow_open(struct kbox_supervisor_ctx *ctx,
                              const struct kbox_syscall_request *req,
                              long lkl_fd,
                              long flags,
                              const char *translated,
                              struct kbox_dispatch *out)
{
    struct kbox_fd_entry *entry;
    int memfd;
    long target_fd;
    int injected;

    if (!ctx || !req || !out || lkl_fd < 0 || !translated)
        return 0;
    if ((flags & O_ACCMODE) == O_RDONLY)
        return 0;
    if (kbox_is_lkl_virtual_path(translated) ||
        kbox_is_tty_like_path(translated))
        return 0;

    memfd = kbox_shadow_create(ctx->sysnrs, lkl_fd);
    if (memfd < 0)
        return 0;
    /* Do NOT seal: this shadow is for a writable FD; the tracee needs
     * write access.  Only read-only shadows (ensure_same_fd_shadow) are
     * sealed.
     */

    target_fd = allocate_writable_shadow_fd(ctx);
    if (target_fd < 0) {
        close(memfd);
        return 0;
    }

    /* Install only in the fast-shadow band.  Host-only FDs are allowed to
     * close directly in BPF, which would bypass writeback, and kernel-picked
     * ADDFD results can also exceed the fd-table range.  Unlike the old
     * preallocation approach, the fd-table entry is published only after
     * ADDFD_AT succeeds and after child_fd_is_open() has verified that no
     * pending close still owns this tracee fd number.
     */
    injected = request_addfd_at(ctx, req, memfd, (int) target_fd,
                                (flags & O_CLOEXEC) ? O_CLOEXEC : 0);
    if (injected < 0) {
        close(memfd);
        return 0;
    }

    /* SECCOMP_ADDFD_FLAG_SETFD guarantees injected == target_fd on success.
     * A mismatch means the kernel API contract broke; the tracee would hold
     * an untracked FD we cannot revoke.  Crash loudly instead of leaking.
     */
    if (injected != target_fd) {
        fprintf(stderr,
                "kbox: ADDFD_AT returned %d, expected %ld -- aborting\n",
                injected, target_fd);
        abort();
    }

    /* allocate_writable_shadow_fd validated target_fd is in-range and free.
     * insert_at must not fail here; if it does, the tracee holds a live FD
     * with no supervisor bookkeeping.
     */
    if (kbox_fd_table_insert_at(ctx->fd_table, injected, lkl_fd, 0) < 0) {
        fprintf(stderr,
                "kbox: fd_table_insert_at(%d) failed after ADDFD -- aborting\n",
                injected);
        abort();
    }

    entry = fd_table_entry(ctx->fd_table, injected);
    entry->host_fd = KBOX_FD_HOST_SAME_FD_SHADOW;
    entry->shadow_sp = memfd;
    kbox_fd_shadow_transition(entry, KBOX_SHADOW_MAT_SAME_FD);
    kbox_fd_entry_sync_lifecycle(entry);
    note_shadow_writeback_open(ctx, entry);
    if (ctx->verbose) {
        fprintf(stderr,
                "kbox: writable shadow promote fd=%d lkl_fd=%ld path=%s\n",
                injected, lkl_fd, translated);
    }
    *out = kbox_dispatch_value((int64_t) injected);
    return 1;
}

typedef long (*kbox_getdents_fn)(const struct kbox_sysnrs *sysnrs,
                                 long fd,
                                 void *buf,
                                 long count);

int dup_tracee_fd(pid_t pid, int tracee_fd);
static int dup_tracee_fd_alt(struct kbox_supervisor_ctx *ctx, pid_t pid,
                             int tracee_fd);

/* Gate a CONTINUE syscall that takes an FD in arg0.  Deny if the FD is
 * untracked and in a blocked range; otherwise let the host kernel handle it.
 */
static struct kbox_dispatch forward_fd_gated_continue(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (fd_should_deny_io(fd, lkl_fd))
        return kbox_dispatch_errno(EBADF);
    return kbox_dispatch_continue();
}

/* Gate epoll_ctl: two FD args (epfd=arg0, fd=arg2). */
static struct kbox_dispatch forward_epoll_ctl_gated(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long epfd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long lkl_ep = kbox_fd_table_get_lkl(ctx->fd_table, epfd);
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (fd_should_deny_io(epfd, lkl_ep) || fd_should_deny_io(fd, lkl_fd))
        return kbox_dispatch_errno(EBADF);
    return kbox_dispatch_continue();
}

/* Translate /proc/self and /proc/thread-self references to the tracee's
 * actual PID so the supervisor operates on the tracee's proc entries rather
 * than its own.
 */
void translate_proc_self(const char *path,
                         pid_t pid,
                         char *sv_path,
                         size_t sv_path_len)
{
    if (strncmp(path, "/proc/thread-self/", 18) == 0)
        snprintf(sv_path, sv_path_len, "/proc/%d/task/%d/%s", (int) pid,
                 (int) pid, path + 18);
    else if (strcmp(path, "/proc/thread-self") == 0)
        snprintf(sv_path, sv_path_len, "/proc/%d/task/%d", (int) pid,
                 (int) pid);
    else if (strncmp(path, "/proc/self/", 11) == 0)
        snprintf(sv_path, sv_path_len, "/proc/%d/%s", (int) pid, path + 11);
    else if (strcmp(path, "/proc/self") == 0)
        snprintf(sv_path, sv_path_len, "/proc/%d", (int) pid);
    else
        snprintf(sv_path, sv_path_len, "%s", path);
}

static int virtual_proc_path_kind(const char *path)
{
    return (int) kbox_vproc_path_kind(path);
}

struct kbox_vproc_dirent {
    char name[32];
    uint8_t type;
};

struct vproc_target {
    pid_t real;
    pid_t vpid;
    int valid;
};

static int vproc_is_seccomp(const struct kbox_supervisor_ctx *ctx)
{
    return ctx && ctx->listener_fd >= 0;
}

static int vproc_host_ppid(pid_t pid, pid_t *ppid_out)
{
    char path[64];
    char buf[1024];
    int fd;
    ssize_t n;
    char *close_p;
    char *p;
    int ppid = 0;
    int any = 0;

    if (!ppid_out || pid <= 0)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    close_p = strrchr(buf, ')');
    if (!close_p)
        return 0;
    p = close_p + 1;
    while (*p == ' ')
        p++;
    if (!*p)
        return 0;
    p++;
    while (*p == ' ')
        p++;
    while (*p >= '0' && *p <= '9') {
        ppid = ppid * 10 + (*p - '0');
        any = 1;
        p++;
    }
    if (!any)
        return 0;
    *ppid_out = (pid_t) ppid;
    return 1;
}

static int vproc_guest_member(const struct kbox_supervisor_ctx *ctx, pid_t pid)
{
    pid_t cur;
    pid_t pp;

    if (!ctx || pid <= 0)
        return 0;
    if (pid == ctx->child_pid)
        return 1;
    if (!vproc_is_seccomp(ctx))
        return 0;
    if (kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), pid) > 0)
        return 1;
    cur = pid;
    for (int i = 0; i < 64; i++) {
        if (cur == ctx->child_pid)
            return 1;
        if (!vproc_host_ppid(cur, &pp))
            return 0;
        if (pp == ctx->child_pid)
            return 1;
        if (pp <= 1 || pp == cur || pp == getpid())
            return 0;
        cur = pp;
    }
    return 0;
}

static pid_t vproc_vpid_for_real(const struct kbox_supervisor_ctx *ctx,
                                 pid_t real)
{
    pid_t vpid;

    if (!ctx || real <= 0)
        return 0;
    if (real == ctx->child_pid)
        return 1;
    if (vproc_is_seccomp(ctx)) {
        vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), real);
        if (vpid > 0)
            return vpid;
    }
    return real;
}

static pid_t vproc_real_for_vpid(const struct kbox_supervisor_ctx *ctx,
                                 pid_t vpid)
{
    pid_t real;

    if (!ctx || vpid <= 0)
        return 0;
    if (vpid == 1)
        return ctx->child_pid;
    if (vproc_is_seccomp(ctx)) {
        real = kbox_vpid_real_for_vpid(KBOX_CTX_VPID(ctx), vpid);
        if (real > 0)
            return real;
    }
    if (vproc_guest_member(ctx, vpid))
        return vpid;
    return 0;
}

static pid_t vproc_guest_ppid_vpid(const struct kbox_supervisor_ctx *ctx,
                                   pid_t vpid)
{
    pid_t real;
    pid_t pp;
    pid_t stored;

    if (!vproc_is_seccomp(ctx))
        return 0;
    real = vproc_real_for_vpid(ctx, vpid);
    if (!real)
        return 0;
    if (real == ctx->child_pid)
        return 0;
    stored = kbox_vpid_ppid_for_vpid(KBOX_CTX_VPID(ctx), vpid);
    if (stored > 0)
        return stored;
    if (!vproc_host_ppid(real, &pp))
        return 0;
    if (pp == ctx->child_pid)
        return 1;
    if (pp == getpid())
        return 1;
    if (vproc_guest_member(ctx, pp))
        return vproc_vpid_for_real(ctx, pp);
    /* In a PID namespace an orphan is reparented to init (PID 1), never to
     * the host parent outside the namespace. */
    return 1;
}

static struct kbox_vproc_dir_state *vproc_dir_lookup(
    struct kbox_supervisor_ctx *ctx,
    pid_t pid,
    int fd)
{
    if (!ctx || fd < 0)
        return NULL;
    for (int i = 0; i < KBOX_VPROC_DIR_MAX; i++) {
        if (ctx->vproc_dirs[i].kind && ctx->vproc_dirs[i].pid == pid &&
            ctx->vproc_dirs[i].fd == fd)
            return &ctx->vproc_dirs[i];
    }
    return NULL;
}

static void vproc_dir_track(struct kbox_supervisor_ctx *ctx,
                            pid_t pid,
                            int fd,
                            int kind,
                            pid_t target_vpid)
{
    int free_slot = -1;

    if (!ctx || fd < 0)
        return;
    for (int i = 0; i < KBOX_VPROC_DIR_MAX; i++) {
        if (ctx->vproc_dirs[i].pid == pid && ctx->vproc_dirs[i].fd == fd) {
            ctx->vproc_dirs[i].kind = kind;
            ctx->vproc_dirs[i].target_vpid = target_vpid;
            ctx->vproc_dirs[i].next = 0;
            return;
        }
        if (free_slot < 0 && ctx->vproc_dirs[i].fd == 0 &&
            ctx->vproc_dirs[i].pid == 0)
            free_slot = i;
    }
    if (free_slot >= 0) {
        ctx->vproc_dirs[free_slot].pid = pid;
        ctx->vproc_dirs[free_slot].fd = fd;
        ctx->vproc_dirs[free_slot].kind = kind;
        ctx->vproc_dirs[free_slot].target_vpid = target_vpid;
        ctx->vproc_dirs[free_slot].next = 0;
    }
}

static void vproc_dir_untrack(struct kbox_supervisor_ctx *ctx,
                              pid_t pid,
                              int fd)
{
    struct kbox_vproc_dir_state *e = vproc_dir_lookup(ctx, pid, fd);

    if (e) {
        memset(e, 0, sizeof(*e));
    }
}

static int vproc_suffix_kind(const char *suffix)
{
    if (strcmp(suffix, "status") == 0)
        return KBOX_VPROC_STATUS;
    if (strcmp(suffix, "comm") == 0)
        return KBOX_VPROC_COMM;
    if (strcmp(suffix, "cmdline") == 0)
        return KBOX_VPROC_CMDLINE;
    if (strcmp(suffix, "stat") == 0)
        return KBOX_VPROC_STAT;
    if (strcmp(suffix, "statm") == 0)
        return KBOX_VPROC_STATM;
    if (strcmp(suffix, "maps") == 0)
        return KBOX_VPROC_MAPS;
    return 0;
}

static int vproc_parse_pid_file(const char *path,
                                int *is_self,
                                pid_t *num,
                                int *kind)
{
    const char *p;
    int self = 0;
    pid_t n = 0;
    int k;

    if (!path || strncmp(path, "/proc/", 6) != 0)
        return 0;
    p = path + 6;
    if (strncmp(p, "self/", 5) == 0) {
        self = 1;
        p += 5;
    } else if (strncmp(p, "thread-self/", 12) == 0) {
        self = 1;
        p += 12;
    } else {
        const char *q = p;
        if (*q < '0' || *q > '9')
            return 0;
        while (*q >= '0' && *q <= '9') {
            if (n > 100000000)
                return 0;
            n = n * 10 + (*q - '0');
            q++;
        }
        if (*q != '/')
            return 0;
        p = q + 1;
    }
    k = vproc_suffix_kind(p);
    if (!k)
        return 0;
    if (is_self)
        *is_self = self;
    if (num)
        *num = n;
    if (kind)
        *kind = k;
    return 1;
}

static int vproc_parse_pid_dir(const char *path, int *is_self, pid_t *num)
{
    const char *p;
    pid_t n = 0;

    if (!path || strncmp(path, "/proc/", 6) != 0)
        return 0;
    p = path + 6;
    if (strcmp(p, "self") == 0 || strcmp(p, "thread-self") == 0) {
        if (is_self)
            *is_self = 1;
        if (num)
            *num = 0;
        return 1;
    }
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9') {
        if (n > 100000000)
            return 0;
        n = n * 10 + (*p - '0');
        p++;
    }
    if (*p != '\0')
        return 0;
    if (is_self)
        *is_self = 0;
    if (num)
        *num = n;
    return 1;
}

static int vproc_resolve_pid_file(const struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_syscall_request *req,
                                  const char *path,
                                  int *kind_out,
                                  struct vproc_target *t)
{
    int self = 0;
    pid_t num = 0;
    int kind = 0;
    pid_t req_pid = kbox_syscall_request_pid(req);
    pid_t real;

    if (!vproc_parse_pid_file(path, &self, &num, &kind))
        return 0;
    if (self)
        real = req_pid;
    else
        real = (num == 1) ? ctx->child_pid : vproc_real_for_vpid(ctx, num);
    if (!real || !vproc_guest_member(ctx, real))
        return -1;
    t->real = real;
    t->vpid = vproc_vpid_for_real(ctx, real);
    t->valid = 1;
    *kind_out = kind;
    return 1;
}

static int vproc_resolve_pid_dir(const struct kbox_supervisor_ctx *ctx,
                                 const struct kbox_syscall_request *req,
                                 const char *path,
                                 int *dkind_out,
                                 pid_t *target_vpid)
{
    int dk = kbox_vproc_dir_kind(path);
    int self = 0;
    pid_t num = 0;
    pid_t req_pid = kbox_syscall_request_pid(req);
    pid_t real;
    char fd_base[KBOX_MAX_PATH];

    if (!dk && kbox_fd_path_enabled()) {
        size_t plen = strlen(path);
        size_t cut = 0;
        int subkind = 0;

        if (plen > 3 && strcmp(path + plen - 3, "/fd") == 0) {
            cut = plen - 3;
            subkind = 5;
        } else if (plen > 7 && strcmp(path + plen - 7, "/fdinfo") == 0) {
            cut = plen - 7;
            subkind = 6;
        }
        if (cut && cut < sizeof(fd_base)) {
            memcpy(fd_base, path, cut);
            fd_base[cut] = '\0';
            if (vproc_parse_pid_dir(fd_base, &self, &num)) {
                dk = subkind;
                real = self ? req_pid
                            : ((num == 1) ? ctx->child_pid
                                          : vproc_real_for_vpid(ctx, num));
                if (!real || !vproc_guest_member(ctx, real))
                    return -1;
                *target_vpid = vproc_vpid_for_real(ctx, real);
                *dkind_out = subkind;
                return 1;
            }
        }
    }
    if (dk) {
        if (dk == 2) {
            if (!vproc_parse_pid_dir(path, &self, &num))
                return -1;
            real = self ? req_pid
                        : ((num == 1) ? ctx->child_pid
                                      : vproc_real_for_vpid(ctx, num));
            if (!real || !vproc_guest_member(ctx, real))
                return -1;
            *target_vpid = vproc_vpid_for_real(ctx, real);
        } else {
            *target_vpid = 0;
        }
        *dkind_out = dk;
        return 1;
    }
    if (!vproc_parse_pid_dir(path, &self, &num))
        return 0;
    real = self ? req_pid
                : ((num == 1) ? ctx->child_pid
                              : vproc_real_for_vpid(ctx, num));
    if (!real || !vproc_guest_member(ctx, real))
        return -1;
    *dkind_out = 2;
    *target_vpid = vproc_vpid_for_real(ctx, real);
    return 1;
}

/* Resolve a relative path against a synthetic /proc directory fd into the
 * guest-visible absolute /proc path. Returns 1 when handled, 0 when normal
 * translation should run, or a negative errno. */
static int vproc_join_relative(char *out, size_t cap, const char *prefix,
                               const char *rel)
{
    size_t plen = strlen(prefix);
    size_t rlen = strlen(rel);
    if (plen + rlen + 1 > cap)
        return 0;
    memcpy(out, prefix, plen);
    memcpy(out + plen, rel, rlen + 1);
    return 1;
}

static int vproc_resolve_relative(const struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_syscall_request *req,
                                  size_t dirfd_idx,
                                  size_t path_idx,
                                  char *out,
                                  size_t out_cap)
{
    pid_t pid = kbox_syscall_request_pid(req);
    long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, dirfd_idx));
    struct kbox_vproc_dir_state *e =
        vproc_dir_lookup((struct kbox_supervisor_ctx *) ctx, pid,
                         (int) raw_dirfd);
    char rel[KBOX_MAX_PATH];
    int rc;

    if (!e)
        return 0;
    rc = read_guest_string(ctx, pid, kbox_syscall_request_arg(req, path_idx),
                           rel, sizeof(rel));
    if (rc < 0)
        return rc;
    if (rel[0] == '/')
        return 0;
    if (rel[0] == '\0') {
        if (e->kind == 1)
            snprintf(out, out_cap, "/proc");
        else if (e->kind == 2)
            snprintf(out, out_cap, "/proc/%d", (int) e->target_vpid);
        else if (e->kind == 3)
            snprintf(out, out_cap, "/proc/sys");
        else if (e->kind == 5)
            snprintf(out, out_cap, "/proc/%d/fd", (int) e->target_vpid);
        else if (e->kind == 6)
            snprintf(out, out_cap, "/proc/%d/fdinfo", (int) e->target_vpid);
        else
            snprintf(out, out_cap, "/proc/sys/kernel");
        return 1;
    }
    {
        char prefix[64];
        if (e->kind == 1)
            snprintf(prefix, sizeof(prefix), "/proc/");
        else if (e->kind == 2)
            snprintf(prefix, sizeof(prefix), "/proc/%d/",
                     (int) e->target_vpid);
        else if (e->kind == 3)
            snprintf(prefix, sizeof(prefix), "/proc/sys/");
        else if (e->kind == 5)
            snprintf(prefix, sizeof(prefix), "/proc/%d/fd/",
                     (int) e->target_vpid);
        else if (e->kind == 6)
            snprintf(prefix, sizeof(prefix), "/proc/%d/fdinfo/",
                     (int) e->target_vpid);
        else
            snprintf(prefix, sizeof(prefix), "/proc/sys/kernel/");
        return vproc_join_relative(out, out_cap, prefix, rel);
    }
}

static size_t vproc_add_dirent(struct kbox_vproc_dirent *out,
                               size_t max,
                               size_t n,
                               const char *name,
                               uint8_t type)
{
    if (n >= max || !name)
        return n;
    snprintf(out[n].name, sizeof(out[n].name), "%s", name);
    out[n].type = type;
    return n + 1;
}

static int vproc_pid_cmp(const void *a, const void *b)
{
    pid_t pa = *(const pid_t *) a;
    pid_t pb = *(const pid_t *) b;
    return (pa > pb) - (pa < pb);
}

static int vproc_long_cmp(const void *a, const void *b)
{
    long fa = *(const long *) a;
    long fb = *(const long *) b;
    return (fa > fb) - (fa < fb);
}

static size_t vproc_build_dir_entries(struct kbox_supervisor_ctx *ctx,
                                      int dkind,
                                      pid_t target_vpid,
                                      struct kbox_vproc_dirent *out,
                                      size_t max)
{
    size_t n = 0;

    if (!out || max == 0)
        return 0;
    if (dkind == 1) {
        pid_t pids[128];
        size_t npids = 0;
        DIR *dir;
        struct dirent *de;

        n = vproc_add_dirent(out, max, n, ".", DT_DIR);
        n = vproc_add_dirent(out, max, n, "..", DT_DIR);
        n = vproc_add_dirent(out, max, n, "1", DT_DIR);
        if (vproc_is_seccomp(ctx)) {
            unsigned vcap = kbox_vpid_capacity(KBOX_CTX_VPID(ctx));
            for (unsigned i = 0; i < vcap; i++) {
                const struct kbox_vpid_entry *e =
                    kbox_vpid_entry_at(KBOX_CTX_VPID(ctx), i);
                int dup = 0;
                if (!e || e->state != KBOX_VPID_ENTRY_ALLOCATED ||
                    e->vpid <= 1)
                    continue;
                for (size_t k = 0; k < npids; k++) {
                    if (pids[k] == e->vpid) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup && npids < 128)
                    pids[npids++] = e->vpid;
            }
            /* Transitional fallback for unshimmed (legacy hybrid) guest
             * children: keep their host PIDs visible until static-binary
             * rewriting maps them too. */
            dir = opendir("/proc");
            if (dir) {
                while ((de = readdir(dir)) != NULL && npids < 128) {
                    const char *q = de->d_name;
                    pid_t pid = 0;
                    int dup = 0;
                    if (*q < '0' || *q > '9')
                        continue;
                    while (*q >= '0' && *q <= '9') {
                        if (pid > 100000000)
                            break;
                        pid = pid * 10 + (*q - '0');
                        q++;
                    }
                    if (*q != '\0' || pid <= 0 || pid == ctx->child_pid)
                        continue;
                    if (!vproc_guest_member(ctx, pid))
                        continue;
                    if (kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), pid) > 0)
                        continue;
                    for (size_t k = 0; k < npids; k++) {
                        if (pids[k] == pid) {
                            dup = 1;
                            break;
                        }
                    }
                    if (!dup)
                        pids[npids++] = pid;
                }
                closedir(dir);
            }
            qsort(pids, npids, sizeof(pids[0]), vproc_pid_cmp);
            for (size_t i = 0; i < npids; i++) {
                char num[24];
                snprintf(num, sizeof(num), "%d", (int) pids[i]);
                n = vproc_add_dirent(out, max, n, num, DT_DIR);
            }
        }
        n = vproc_add_dirent(out, max, n, "self", DT_LNK);
        n = vproc_add_dirent(out, max, n, "thread-self", DT_LNK);
        n = vproc_add_dirent(out, max, n, "version", DT_REG);
        n = vproc_add_dirent(out, max, n, "cpuinfo", DT_REG);
        n = vproc_add_dirent(out, max, n, "meminfo", DT_REG);
        n = vproc_add_dirent(out, max, n, "loadavg", DT_REG);
        n = vproc_add_dirent(out, max, n, "uptime", DT_REG);
        n = vproc_add_dirent(out, max, n, "mounts", DT_REG);
        n = vproc_add_dirent(out, max, n, "sys", DT_DIR);
    } else if (dkind == 2) {
        n = vproc_add_dirent(out, max, n, ".", DT_DIR);
        n = vproc_add_dirent(out, max, n, "..", DT_DIR);
        n = vproc_add_dirent(out, max, n, "status", DT_REG);
        n = vproc_add_dirent(out, max, n, "comm", DT_REG);
        n = vproc_add_dirent(out, max, n, "cmdline", DT_REG);
        n = vproc_add_dirent(out, max, n, "stat", DT_REG);
        n = vproc_add_dirent(out, max, n, "statm", DT_REG);
        n = vproc_add_dirent(out, max, n, "maps", DT_REG);
    } else if (dkind == 3) {
        n = vproc_add_dirent(out, max, n, ".", DT_DIR);
        n = vproc_add_dirent(out, max, n, "..", DT_DIR);
        n = vproc_add_dirent(out, max, n, "kernel", DT_DIR);
    } else if (dkind == 4) {
        n = vproc_add_dirent(out, max, n, ".", DT_DIR);
        n = vproc_add_dirent(out, max, n, "..", DT_DIR);
        n = vproc_add_dirent(out, max, n, "ostype", DT_REG);
        n = vproc_add_dirent(out, max, n, "osrelease", DT_REG);
        n = vproc_add_dirent(out, max, n, "hostname", DT_REG);
    } else if (dkind == 5 || dkind == 6) {
        pid_t real = target_vpid == 1 ? ctx->child_pid
                                      : vproc_real_for_vpid(ctx, target_vpid);
        struct kbox_fd_table *t = NULL;
        long *fds = NULL;
        size_t nfds = 0;

        n = vproc_add_dirent(out, max, n, ".", DT_DIR);
        n = vproc_add_dirent(out, max, n, "..", DT_DIR);
        if (real > 0 && vproc_guest_member(ctx, real))
            t = kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), real, ctx->sysnrs);
        if (t)
            fds = kbox_fd_table_live_fds(t, &nfds);
        if (fds) {
            qsort(fds, nfds, sizeof(fds[0]), vproc_long_cmp);
            for (size_t i = 0; i < nfds; i++) {
                char num[32];
                snprintf(num, sizeof(num), "%ld", fds[i]);
                n = vproc_add_dirent(out, max, n, num, DT_LNK);
            }
            free(fds);
        }
    }
    return n;
}

static struct kbox_dispatch vproc_getdents64(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    struct kbox_vproc_dir_state *state)
{
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_dirp = kbox_syscall_request_arg(req, 1);
    int64_t count_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    size_t count, used = 0;
    uint8_t *buf;
    struct kbox_vproc_dirent entries[160];
    size_t entry_count;
    int wrc;

    if (count_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    count = (size_t) count_raw;
    if (count == 0)
        return kbox_dispatch_value(0);
    if (remote_dirp == 0)
        return kbox_dispatch_errno(EFAULT);
    if (count > KBOX_IO_CHUNK_LEN)
        count = KBOX_IO_CHUNK_LEN;
    entry_count = vproc_build_dir_entries(ctx, state->kind, state->target_vpid,
                                          entries, 160);
    buf = dispatch_scratch;
    while (state->next < entry_count) {
        const struct kbox_vproc_dirent *e = &entries[state->next];
        size_t namelen = strlen(e->name);
        size_t reclen = (19 + namelen + 1 + 7) & ~(size_t) 7;
        if (reclen > count - used)
            break;
        uint8_t *d = buf + used;
        memset(d, 0, reclen);
        uint64_t ino = 0x5650524f43000000ULL + (uint64_t) state->kind * 0x1000 +
                       (uint64_t) (state->next + 1);
        uint64_t off = (uint64_t) (state->next + 1);
        memcpy(d + 0, &ino, 8);
        memcpy(d + 8, &off, 8);
        uint16_t rl = (uint16_t) reclen;
        memcpy(d + 16, &rl, 2);
        d[18] = e->type;
        memcpy(d + 19, e->name, namelen + 1);
        used += reclen;
        state->next++;
    }
    wrc = guest_mem_write(ctx, pid, remote_dirp, buf, used);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    return kbox_dispatch_value((int64_t) used);
}

static struct kbox_dispatch forward_getdents_common(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    kbox_getdents_fn getdents_fn,
    int is64)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    uint64_t remote_dirp = kbox_syscall_request_arg(req, 1);
    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);
    int64_t count_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    size_t count, n;
    uint8_t *buf;
    long ret;
    int wrc;
    struct kbox_vproc_dir_state *vstate =
        vproc_dir_lookup(ctx, kbox_syscall_request_pid(req), (int) fd);

    if (vstate && is64)
        return vproc_getdents64(req, ctx, vstate);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0) {
        if (untracked_real_fd(req, fd))
            return kbox_dispatch_continue();
        return kbox_dispatch_errno(EBADF);
    }
    if (count_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    count = (size_t) count_raw;
    if (count == 0)
        return kbox_dispatch_value(0);
    if (remote_dirp == 0)
        return kbox_dispatch_errno(EFAULT);
    if (count > KBOX_IO_CHUNK_LEN)
        count = KBOX_IO_CHUNK_LEN;
    buf = dispatch_scratch;
    ret = getdents_fn(ctx->sysnrs, lkl_fd, buf, (long) count);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    n = (size_t) ret;
    if (n > count)
        return kbox_dispatch_errno(EIO);
    wrc = guest_mem_write(ctx, kbox_syscall_request_pid(req), remote_dirp, buf,
                          n);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    return kbox_dispatch_value((int64_t) n);
}

static void virtual_proc_ids(const struct kbox_supervisor_ctx *ctx,
                             unsigned *uid,
                             unsigned *gid)
{
    if (!uid || !gid)
        return;
    if (!ctx || ctx->root_identity) {
        *uid = 0;
        *gid = 0;
        return;
    }
    if (ctx->override_uid != (uid_t) -1)
        *uid = (unsigned) ctx->override_uid;
    else
        *uid = (unsigned) getuid();
    if (ctx->override_gid != (gid_t) -1)
        *gid = (unsigned) ctx->override_gid;
    else
        *gid = (unsigned) getgid();
}

static void virtual_proc_identity(const struct kbox_supervisor_ctx *ctx,
                                  pid_t real_pid,
                                  char *comm,
                                  size_t comm_cap,
                                  char *cmdline,
                                  size_t cmdline_cap,
                                  size_t *cmdline_len)
{
    const char *src_comm = (ctx && ctx->guest_comm[0]) ? ctx->guest_comm : "kbox";
    const char *src_cmd = ctx ? ctx->guest_cmdline : NULL;
    size_t src_cmd_len = ctx ? ctx->guest_cmdline_len : 0;
    char host_cmd[2048];
    char link_path[64];
    int fd;
    ssize_t n;

    if (comm && comm_cap > 0) {
        snprintf(comm, comm_cap, "%s", src_comm);
    }
    if (cmdline && cmdline_cap > 0) {
        size_t l = src_cmd_len;
        if (!src_cmd || l == 0) {
            size_t sl = strlen(src_comm);
            if (sl > cmdline_cap - 1)
                sl = cmdline_cap - 1;
            memcpy(cmdline, src_comm, sl);
            cmdline[sl] = '\0';
            l = sl + 1;
        } else {
            if (l > cmdline_cap)
                l = cmdline_cap;
            memcpy(cmdline, src_cmd, l);
        }
        if (cmdline_len)
            *cmdline_len = l;
    }
    if (!ctx || ctx->listener_fd < 0 || real_pid <= 0 || !cmdline ||
        cmdline_cap == 0)
        return;
    snprintf(link_path, sizeof(link_path), "/proc/%d/cmdline", (int) real_pid);
    fd = open(link_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    n = read(fd, host_cmd, sizeof(host_cmd));
    close(fd);
    if (n <= 0)
        return;
    {
        size_t l = (size_t) n > cmdline_cap ? cmdline_cap : (size_t) n;
        memcpy(cmdline, host_cmd, l);
        if (cmdline_len)
            *cmdline_len = l;
    }
    if (comm && comm_cap > 0) {
        size_t end = 0;
        const char *slash = NULL;
        const char *base;
        size_t cl;
        while (end < (size_t) n && host_cmd[end] != '\0')
            end++;
        base = host_cmd;
        for (size_t i = 0; i < end; i++) {
            if (host_cmd[i] == '/')
                slash = &host_cmd[i];
        }
        if (slash && slash + 1 < host_cmd + end)
            base = slash + 1;
        cl = (size_t) (host_cmd + end - base);
        if (cl > 15)
            cl = 15;
        if (cl >= comm_cap)
            cl = comm_cap - 1;
        memcpy(comm, base, cl);
        comm[cl] = '\0';
    }
}

static int virtual_proc_maps_content(const struct kbox_supervisor_ctx *ctx,
                                     pid_t real_pid,
                                     char *buf,
                                     size_t cap,
                                     size_t *out_len)
{
    char path[64];
    FILE *f;
    char line[512];
    size_t used = 0;
    unsigned long long first_shadow_ino = 0;
    const char *interp_label =
#if defined(__aarch64__)
        "/lib/ld-musl-aarch64.so.1";
#elif defined(__riscv) && (__riscv_xlen == 64)
        "/lib/ld-musl-riscv64.so.1";
#else
        "/lib/ld-musl-x86_64.so.1";
#endif

    if (!buf || !out_len || cap == 0)
        return -1;
    if (ctx && ctx->listener_fd >= 0 && real_pid > 0)
        snprintf(path, sizeof(path), "/proc/%d/maps", (int) real_pid);
    else
        snprintf(path, sizeof(path), "/proc/self/maps");
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        char out[512];
        char *slash;
        int keep = 1;

        if (l > 0 && line[l - 1] == '\n')
            line[--l] = '\0';
        if (strstr(line, "memfd:lkl") || strstr(line, "kbox-build") ||
            strstr(line, "/home/container") || strstr(line, "/opt/kbox"))
            keep = 0;
        if (keep && !strstr(line, "kbox-shadow")) {
            slash = strchr(line, '/');
            if (slash && strncmp(slash, "/proc/self", 10) != 0 &&
                strncmp(slash, "/lib", 4) != 0 &&
                strncmp(slash, "/etc/", 5) != 0)
                keep = 0;
        }
        if (!keep)
            continue;
        if (strstr(line, "kbox-shadow")) {
            char *q = strstr(line, "kbox-shadow");
            char *path_start = q;
            unsigned long long ino = 0;
            unsigned long map_start = 0, map_end = 0, map_off = 0;
            unsigned int map_maj = 0, map_min = 0;
            char map_perms[8] = {0};
            const char *label = "/proc/self/exe";
            while (path_start > line && path_start[-1] != ' ')
                path_start--;
            size_t prefix = (size_t) (path_start - line);
            if (prefix > sizeof(out) - 64)
                continue;
            if (sscanf(line, "%lx-%lx %7s %lx %x:%x %llx", &map_start,
                       &map_end, map_perms, &map_off, &map_maj, &map_min,
                       &ino) == 7) {
                if (first_shadow_ino == 0)
                    first_shadow_ino = ino;
                if (ino != first_shadow_ino)
                    label = interp_label;
            }
            memcpy(out, line, prefix);
            strcpy(out + prefix, label);
            l = strlen(out);
        } else {
            if (l >= sizeof(out))
                l = sizeof(out) - 1;
            memcpy(out, line, l);
            out[l] = '\0';
        }
        if (used + l + 1 >= cap)
            break;
        memcpy(buf + used, out, l);
        used += l;
        buf[used++] = '\n';
    }
    fclose(f);
    if (used == 0) {
        int n = snprintf(buf, cap,
                         "00400000-00401000 r-xp 00000000 00:00 0 "
                         "/proc/self/exe\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        used = (size_t) n;
    }
    *out_len = used;
    return 0;
}

static int parse_fd_link_path(const char *path, int *is_self, pid_t *num_out,
                              long *fd_out)
{
    const char *p;
    pid_t num = 0;
    long fd = 0;

    if (!path || !fd_out)
        return 0;
    if (strncmp(path, "/dev/fd/", 8) == 0) {
        *is_self = 1;
        p = path + 8;
        goto parse_fd;
    }
    if (strncmp(path, "/proc/", 6) != 0)
        return 0;
    p = path + 6;
    if (strncmp(p, "self/fd/", 8) == 0) {
        *is_self = 1;
        p += 8;
    } else if (strncmp(p, "thread-self/fd/", 15) == 0) {
        *is_self = 1;
        p += 15;
    } else {
        if (*p < '0' || *p > '9')
            return 0;
        while (*p >= '0' && *p <= '9') {
            if (num > 100000000)
                return 0;
            num = num * 10 + (*p - '0');
            p++;
        }
        if (strncmp(p, "/fd/", 4) != 0)
            return 0;
        p += 4;
        *is_self = 0;
        if (num_out)
            *num_out = num;
    }
parse_fd:
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9') {
        if (fd > 100000000)
            return 0;
        fd = fd * 10 + (*p - '0');
        p++;
    }
    if (*p != '\0')
        return 0;
    *fd_out = fd;
    return 1;
}

static int parse_fdinfo_path(const char *path, int *is_self, pid_t *num_out,
                             long *fd_out)
{
    const char *p;
    pid_t num = 0;
    long fd = 0;

    if (!path || !fd_out || strncmp(path, "/proc/", 6) != 0)
        return 0;
    p = path + 6;
    if (strncmp(p, "self/fdinfo/", 12) == 0) {
        *is_self = 1;
        p += 12;
    } else if (strncmp(p, "thread-self/fdinfo/", 19) == 0) {
        *is_self = 1;
        p += 19;
    } else {
        if (*p < '0' || *p > '9')
            return 0;
        while (*p >= '0' && *p <= '9') {
            if (num > 100000000)
                return 0;
            num = num * 10 + (*p - '0');
            p++;
        }
        if (strncmp(p, "/fdinfo/", 8) != 0)
            return 0;
        p += 8;
        *is_self = 0;
        if (num_out)
            *num_out = num;
    }
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9') {
        if (fd > 100000000)
            return 0;
        fd = fd * 10 + (*p - '0');
        p++;
    }
    if (*p != '\0')
        return 0;
    *fd_out = fd;
    return 1;
}

static struct kbox_fd_table *fd_table_for_guest_pid(
    struct kbox_supervisor_ctx *ctx,
    pid_t req_pid,
    int is_self,
    pid_t vpid,
    pid_t *real_out)
{
    pid_t real = req_pid;

    if (!is_self) {
        if (vpid == 1)
            real = ctx->child_pid;
        else
            real = vproc_real_for_vpid(ctx, vpid);
        if (!real || !vproc_guest_member(ctx, real))
            return NULL;
    }
    if (real_out)
        *real_out = real;
    if (real == req_pid && ctx->fd_table)
        return ctx->fd_table;
    struct kbox_fd_table *t = kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), real, ctx->sysnrs);
    if (!t && real == ctx->child_pid)
        t = ctx->fd_table;
    return t;
}

static int vproc_canonicalize_guest_path(const struct kbox_supervisor_ctx *ctx,
                                         const char *in,
                                         char *out,
                                         size_t cap)
{
    char work[KBOX_MAX_PATH * 2];
    char cur[KBOX_MAX_PATH];
    size_t cur_len = 1;
    int links = 0;
    char *p;

    if (!ctx || !in || in[0] != '/' || !out || cap < 2)
        return 0;
    if (strlen(in) >= sizeof(work))
        return 0;
    memcpy(work, in, strlen(in) + 1);
    cur[0] = '/';
    cur[1] = '\0';
    p = work;
    while (*p) {
        while (*p == '/')
            p++;
        if (!*p)
            break;
        char *start = p;
        while (*p && *p != '/')
            p++;
        size_t clen = (size_t) (p - start);
        if (clen == 0 || clen >= 256)
            return 0;
        char comp[256];
        memcpy(comp, start, clen);
        comp[clen] = '\0';
        if (strcmp(comp, ".") == 0)
            continue;
        if (strcmp(comp, "..") == 0) {
            while (cur_len > 1 && cur[cur_len - 1] != '/')
                cur_len--;
            if (cur_len > 1)
                cur_len--;
            cur[cur_len] = '\0';
            continue;
        }
        char cand[KBOX_MAX_PATH];
        int cn = snprintf(cand, sizeof(cand), "%s%s%s", cur,
                          cur_len == 1 ? "" : "/", comp);
        if (cn < 0 || (size_t) cn >= sizeof(cand))
            return 0;
        char linkbuf[KBOX_MAX_PATH];
        long r = kbox_lkl_readlinkat(ctx->sysnrs, AT_FDCWD_LINUX, cand,
                                     linkbuf, (long) (sizeof(linkbuf) - 1));
        if (r >= 0) {
            if ((size_t) r >= sizeof(linkbuf) - 1)
                return 0;
            linkbuf[r] = '\0';
            if (!linkbuf[0])
                return 0;
            if (++links > 40)
                return 0;
            if (linkbuf[0] == '/') {
                cur[0] = '/';
                cur[1] = '\0';
                cur_len = 1;
            }
            char newwork[KBOX_MAX_PATH * 2];
            int wn = snprintf(newwork, sizeof(newwork), "%s%s%s", linkbuf,
                              *p ? "/" : "", p);
            if (wn < 0 || (size_t) wn >= sizeof(newwork))
                return 0;
            memcpy(work, newwork, (size_t) wn + 1);
            p = work;
            continue;
        }
        size_t add = (cur_len == 1 ? 0 : 1) + clen;
        if (cur_len + add + 1 >= sizeof(cur))
            return 0;
        if (cur_len > 1)
            cur[cur_len++] = '/';
        memcpy(cur + cur_len, comp, clen);
        cur_len += clen;
        cur[cur_len] = '\0';
    }
    if (cur_len >= cap)
        return 0;
    memcpy(out, cur, cur_len + 1);
    return 1;
}

void kbox_dispatch_record_exe(struct kbox_supervisor_ctx *ctx,
                              const char *path)
{
    char canon[KBOX_MAX_PATH];
    const char *out = path;

    if (!ctx || !path || !path[0] || !ctx->fd_table)
        return;
    if (vproc_canonicalize_guest_path(ctx, path, canon, sizeof(canon)))
        out = canon;
    snprintf(ctx->fd_table->guest_exe, sizeof(ctx->fd_table->guest_exe),
             "%s", out);
}

static int vproc_fd_link_label(struct kbox_supervisor_ctx *ctx,
                               struct kbox_fd_table *t,
                               long fd,
                               pid_t real_pid,
                               char *out,
                               size_t cap)
{
    const char *gp;
    long lkl;

    if (!t || !out || cap == 0)
        return 0;
    lkl = kbox_fd_table_get_lkl(t, fd);
    if (lkl == -1)
        return 0;
    gp = kbox_fd_table_get_guest_path(t, fd);
    if (gp && gp[0]) {
        if (kbox_fd_table_guest_path_resolved(t, fd) == 0) {
            char canon[KBOX_MAX_PATH];
            if (vproc_canonicalize_guest_path(ctx, gp, canon, sizeof(canon))) {
                if (strcmp(canon, gp) != 0) {
                    if (kbox_fd_table_set_guest_path(t, fd, canon) == 0)
                        kbox_fd_table_set_guest_path_resolved(t, fd, 1);
                }
                kbox_fd_table_set_guest_path_resolved(t, fd, 1);
            } else {
                kbox_fd_table_set_guest_path_resolved(t, fd, 1);
            }
            gp = kbox_fd_table_get_guest_path(t, fd);
        }
        if (gp && gp[0]) {
            snprintf(out, cap, "%s", gp);
            return 1;
        }
    }
    if (lkl == KBOX_LKL_FD_SHADOW_ONLY && real_pid > 0) {
        char host_path[64];
        char tmp[KBOX_MAX_PATH];
        ssize_t n;

        snprintf(host_path, sizeof(host_path), "/proc/%d/fd/%ld",
                 (int) real_pid, fd);
        n = readlink(host_path, tmp, sizeof(tmp) - 1);
        if (n > 0) {
            tmp[n] = '\0';
            if (tmp[0]) {
                struct kbox_lkl_stat pty_lst;
                if (fd <= 2 && host_inherited_pty_path(tmp) &&
                    kbox_lkl_newfstatat(ctx->sysnrs, AT_FDCWD_LINUX, tmp,
                                        &pty_lst, 0) >= 0) {
                    static const char *const std_paths[3] = {
                        "/dev/stdin", "/dev/stdout", "/dev/stderr"};
                    snprintf(out, cap, "%s", std_paths[fd]);
                } else {
                    snprintf(out, cap, "%s", tmp);
                }
                return 1;
            }
        }
    }
    snprintf(out, cap, "anon_inode:[kbox]");
    return 1;
}

static int vproc_fd_link_target(struct kbox_supervisor_ctx *ctx,
                                const struct kbox_syscall_request *req,
                                const char *path,
                                char *target,
                                size_t cap)
{
    int is_self = 0;
    pid_t num = 0;
    long fd = 0;
    pid_t real = 0;
    struct kbox_fd_table *t;

    (void) ctx;
    if (!target || cap == 0)
        return 0;
    if (!kbox_fd_path_enabled())
        return 0;
    if (!parse_fd_link_path(path, &is_self, &num, &fd))
        return 0;
    t = fd_table_for_guest_pid(ctx, kbox_syscall_request_pid(req), is_self,
                               num, &real);
    if (!t)
        return 0;
    return vproc_fd_link_label(ctx, t, fd, real, target, cap);
}

static int vproc_fd_link_lookup_req(struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req,
                                    size_t path_idx,
                                    struct kbox_fd_table **table_out,
                                    long *fd_out,
                                    pid_t *real_out,
                                    const char **path_out)
{
    char raw[KBOX_MAX_PATH];
    int is_self = 0;
    pid_t num = 0;
    long fd = 0;
    pid_t real = 0;
    struct kbox_fd_table *t;
    const char *gp;
    pid_t pid = kbox_syscall_request_pid(req);

    if (read_guest_string(ctx, pid, kbox_syscall_request_arg(req, path_idx),
                          raw, sizeof(raw)) < 0)
        return 0;
    if (!parse_fd_link_path(raw, &is_self, &num, &fd))
        return 0;
    t = fd_table_for_guest_pid(ctx, pid, is_self, num, &real);
    if (!t)
        return 0;
    if (kbox_fd_table_get_lkl(t, fd) == -1) {
        return 0;
    }
    gp = kbox_fd_table_get_guest_path(t, fd);
    if (table_out)
        *table_out = t;
    if (fd_out)
        *fd_out = fd;
    if (real_out)
        *real_out = real;
    if (path_out)
        *path_out = gp;
    return 1;
}

static int vproc_fd_link_target_stat(struct kbox_supervisor_ctx *ctx,
                                     struct kbox_fd_table *t,
                                     long fd,
                                     pid_t real_pid,
                                     struct stat *out)
{
    long lkl;
    int sup;

    if (!ctx || !t || !out)
        return 0;
    lkl = kbox_fd_table_get_lkl(t, fd);
    if (lkl == -1)
        return 0;
    if (lkl >= 0) {
        struct kbox_lkl_stat ks;
        if (kbox_lkl_fstat(ctx->sysnrs, lkl, &ks) == 0) {
            kbox_lkl_stat_to_host(&ks, out);
            return 1;
        }
    }
    sup = kbox_fd_table_get_sup_fd(t, fd);
    if (sup >= 0 && fstat(sup, out) == 0)
        return 1;
    if (lkl == KBOX_LKL_FD_SHADOW_ONLY && real_pid > 0) {
        char host_path[64];
        snprintf(host_path, sizeof(host_path), "/proc/%d/fd/%ld",
                 (int) real_pid, fd);
        if (fstatat(AT_FDCWD, host_path, out, 0) == 0)
            return 1;
    }
    return 0;
}

static int resolve_open_guest_path_after_translate(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    const char *translated,
    int has_dirfd,
    size_t dirfd_idx,
    char *guest_path,
    size_t cap)
{
    int is_self = 0;
    pid_t num = 0;
    long fd = 0;

    if (!guest_path || cap < 2)
        return 0;
    guest_path[0] = '\0';
    if (!kbox_fd_path_enabled() || !translated || !translated[0])
        return 0;
    if (translated[0] == '/' &&
        (strncmp(translated, "/dev/fd/", 8) == 0 ||
         strncmp(translated, "/proc/", 6) == 0) &&
        parse_fd_link_path(translated, &is_self, &num, &fd)) {
        struct kbox_fd_table *t = fd_table_for_guest_pid(
            ctx, kbox_syscall_request_pid(req), is_self, num, NULL);
        if (t) {
            const char *gp = kbox_fd_table_get_guest_path(t, fd);
            if (gp && gp[0]) {
                snprintf(guest_path, cap, "%s", gp);
                return 2;
            }
        }
    }
    return guest_path_resolve_raw(ctx, req, translated, has_dirfd, dirfd_idx,
                                  guest_path, cap);
}

static int parse_dev_std_alias_path(const char *path, long *fd_out)
{
    if (!path || !fd_out)
        return 0;
    if (strcmp(path, "/dev/stdin") == 0) {
        *fd_out = 0;
        return 1;
    }
    if (strcmp(path, "/dev/stdout") == 0) {
        *fd_out = 1;
        return 1;
    }
    if (strcmp(path, "/dev/stderr") == 0) {
        *fd_out = 2;
        return 1;
    }
    return 0;
}

static int vproc_dev_std_lookup_req(struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req,
                                    size_t path_idx,
                                    struct kbox_fd_table **table_out,
                                    long *fd_out,
                                    pid_t *real_out)
{
    char raw[KBOX_MAX_PATH];
    long fd = -1;
    pid_t pid = kbox_syscall_request_pid(req);
    struct kbox_fd_table *t;

    if (read_guest_string(ctx, pid, kbox_syscall_request_arg(req, path_idx),
                          raw, sizeof(raw)) < 0)
        return 0;
    if (!parse_dev_std_alias_path(raw, &fd))
        return 0;
    t = fd_table_for_guest_pid(ctx, pid, 1, 0, real_out);
    if (!t)
        return 0;
    if (table_out)
        *table_out = t;
    if (fd_out)
        *fd_out = fd;
    return 1;
}

static int vproc_dev_std_label(long fd, char *out, size_t cap)
{
    return snprintf(out, cap, "/proc/self/fd/%ld", fd) < (int) cap;
}

static int vproc_fd_link_stat_req(struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_syscall_request *req,
                                  size_t path_idx,
                                  int follow,
                                  struct stat *out)
{
    struct kbox_fd_table *t;
    long fd = 0;
    pid_t real = 0;
    const char *gp = NULL;
    char label[KBOX_MAX_PATH];
    unsigned uid, gid;

    if (!out || !kbox_fd_path_enabled())
        return 0;
    if (!vproc_fd_link_lookup_req(ctx, req, path_idx, &t, &fd, &real, &gp)) {
        if (!vproc_dev_std_lookup_req(ctx, req, path_idx, &t, &fd, &real))
            return 0;
        if (follow)
            return vproc_fd_link_target_stat(ctx, t, fd, real, out);
        if (!vproc_dev_std_label(fd, label, sizeof(label)))
            return 0;
        virtual_proc_ids(ctx, &uid, &gid);
        return kbox_vproc_fill_symlink_stat(label, uid, gid, out) == 0;
    }
    if (follow && vproc_fd_link_target_stat(ctx, t, fd, real, out))
        return 1;
    if (!vproc_fd_link_label(ctx, t, fd, real, label, sizeof(label)))
        return 0;
    virtual_proc_ids(ctx, &uid, &gid);
    return kbox_vproc_fill_symlink_stat(label, uid, gid, out) == 0;
}

static int vproc_fd_link_statx_req(struct kbox_supervisor_ctx *ctx,
                                   const struct kbox_syscall_request *req,
                                   size_t path_idx,
                                   int follow,
                                   uint8_t *buf,
                                   size_t buf_len)
{
    struct kbox_fd_table *t;
    long fd = 0;
    pid_t real = 0;
    const char *gp = NULL;
    char label[KBOX_MAX_PATH];
    unsigned uid, gid;
    struct stat target;

    if (!buf || !kbox_fd_path_enabled())
        return 0;
    if (!vproc_fd_link_lookup_req(ctx, req, path_idx, &t, &fd, &real, &gp)) {
        if (!vproc_dev_std_lookup_req(ctx, req, path_idx, &t, &fd, &real))
            return 0;
        if (follow && vproc_fd_link_target_stat(ctx, t, fd, real, &target))
            return kbox_vproc_fill_statx_from_stat(&target, buf, buf_len) == 0;
        if (follow)
            return 0;
        if (!vproc_dev_std_label(fd, label, sizeof(label)))
            return 0;
        virtual_proc_ids(ctx, &uid, &gid);
        return kbox_vproc_fill_symlink_statx(label, uid, gid, buf,
                                             buf_len) == 0;
    }
    if (follow && vproc_fd_link_target_stat(ctx, t, fd, real, &target))
        return kbox_vproc_fill_statx_from_stat(&target, buf, buf_len) == 0;
    if (!vproc_fd_link_label(ctx, t, fd, real, label, sizeof(label)))
        return 0;
    virtual_proc_ids(ctx, &uid, &gid);
    return kbox_vproc_fill_symlink_statx(label, uid, gid, buf, buf_len) == 0;
}

static int vproc_readlink_dispatch(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx,
                                   size_t path_idx,
                                   size_t buf_idx,
                                   size_t size_idx,
                                   struct kbox_dispatch *out)
{
    char path[KBOX_MAX_PATH];
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_buf;
    int64_t bufsiz_raw;
    char target[KBOX_MAX_PATH];
    size_t tlen;
    int rc;

    if (!ctx || !out)
        return 0;
    rc = read_guest_string(ctx, pid, kbox_syscall_request_arg(req, path_idx),
                           path, sizeof(path));
    if (rc < 0)
        return 0;
    if (vproc_fd_link_target(ctx, req, path, target, sizeof(target)))
        goto emit_target;
    {
        int mkind, mis;
        pid_t mvpid;
        const char *msuf;
        if (!vproc_parse_magic_path(path, &mkind, &mis, &mvpid, &msuf) ||
            msuf[0] != '\0')
            return 0;
        vproc_magic_base(ctx, req, mkind, mis, mvpid, target,
                         sizeof(target));
    }
emit_target:
    tlen = strlen(target);
    remote_buf = kbox_syscall_request_arg(req, buf_idx);
    bufsiz_raw = to_c_long_arg(kbox_syscall_request_arg(req, size_idx));
    if (bufsiz_raw < 0) {
        *out = kbox_dispatch_errno(EINVAL);
        return 1;
    }
    if (remote_buf == 0) {
        *out = kbox_dispatch_errno(EFAULT);
        return 1;
    }
    if (tlen > (size_t) bufsiz_raw)
        tlen = (size_t) bufsiz_raw;
    rc = guest_mem_write(ctx, pid, remote_buf, target, tlen);
    if (rc < 0) {
        *out = kbox_dispatch_errno(-rc);
        return 1;
    }
    *out = kbox_dispatch_value((int64_t) tlen);
    return 1;
}

static int vproc_read_small_file(const char *path,
                                 char *buf,
                                 size_t cap,
                                 size_t *out_len)
{
    int fd;
    ssize_t n;

    if (!buf || cap < 2 || !out_len)
        return -1;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    *out_len = (size_t) n;
    return 0;
}

static int vproc_fdinfo_build(const struct kbox_supervisor_ctx *ctx,
                              const struct kbox_syscall_request *req,
                              const char *path,
                              char *buf,
                              size_t cap,
                              size_t *out_len)
{
    int is_self = 0;
    pid_t num = 0;
    long fd = 0;
    pid_t real = 0;
    struct kbox_fd_table *t;
    long lkl;
    long pos = 0;
    long flags = 0;
    unsigned long long ino = 0;

    if (!buf || cap < 2 || !out_len || !path)
        return 0;
    if (!parse_fdinfo_path(path, &is_self, &num, &fd))
        return 0;
    if (!kbox_fd_path_enabled())
        return 0;
    t = fd_table_for_guest_pid((struct kbox_supervisor_ctx *) ctx,
                               kbox_syscall_request_pid(req), is_self, num,
                               &real);
    if (!t)
        return -1;
    lkl = kbox_fd_table_get_lkl(t, fd);
    if (lkl == -1)
        return -1;
    if (lkl == KBOX_LKL_FD_SHADOW_ONLY && real > 0) {
        char host_path[64];
        snprintf(host_path, sizeof(host_path), "/proc/%d/fdinfo/%ld",
                 (int) real, fd);
        if (vproc_read_small_file(host_path, buf, cap, out_len) == 0)
            return 1;
    }
    if (lkl >= 0) {
        long r = kbox_lkl_lseek(ctx->sysnrs, lkl, 0, SEEK_CUR);
        if (r >= 0)
            pos = r;
        r = kbox_lkl_fcntl(ctx->sysnrs, lkl, F_GETFL, 0);
        if (r >= 0)
            flags = r;
        struct kbox_lkl_stat ks;
        if (kbox_lkl_fstat(ctx->sysnrs, lkl, &ks) == 0) {
            struct stat hs;
            kbox_lkl_stat_to_host(&ks, &hs);
            ino = (unsigned long long) hs.st_ino;
        }
    } else {
        int sup = kbox_fd_table_get_sup_fd(t, fd);
        if (sup >= 0) {
            off_t p = lseek(sup, 0, SEEK_CUR);
            if (p >= 0)
                pos = (long) p;
            int fl = fcntl(sup, F_GETFL, 0);
            if (fl >= 0)
                flags = fl;
            struct stat hs;
            if (fstat(sup, &hs) == 0)
                ino = (unsigned long long) hs.st_ino;
        }
    }
    int n = snprintf(buf, cap,
                     "pos:\t%lld\nflags:\t0%lo\nmnt_id:\t0\nino:\t%llu\n",
                     (long long) pos, (unsigned long) flags, ino);
    if (n < 0 || (size_t) n >= cap)
        return -1;
    *out_len = (size_t) n;
    return 1;
}

static int vproc_emit_memfd_content(struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req,
                                    const char *content,
                                    size_t len,
                                    long host_flags,
                                    struct kbox_dispatch *out)
{
    int mfd;
    uint32_t af;
    int tfd;
    size_t off = 0;

    mfd = memfd_create("kbox-proc", MFD_CLOEXEC);
    if (mfd < 0) {
        *out = kbox_dispatch_errno(errno);
        return 1;
    }
    while (off < len) {
        ssize_t nw = write(mfd, content + off, len - off);
        if (nw < 0) {
            if (errno == EINTR)
                continue;
            *out = kbox_dispatch_errno(errno);
            close(mfd);
            return 1;
        }
        off += (size_t) nw;
    }
    if (lseek(mfd, 0, SEEK_SET) < 0) {
        *out = kbox_dispatch_errno(errno);
        close(mfd);
        return 1;
    }
    af = (host_flags & O_CLOEXEC) ? O_CLOEXEC : 0;
    tfd = request_addfd(ctx, req, mfd, af);
    close(mfd);
    if (tfd < 0) {
        *out = kbox_dispatch_errno(-tfd);
        return 1;
    }
    track_host_passthrough_fd(ctx->fd_table, tfd);
    if (host_flags & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tfd, 1);
    *out = kbox_dispatch_value(tfd);
    return 1;
}

static int vproc_host_stat_content(pid_t real_pid,
                                   unsigned vpid,
                                   unsigned ppid,
                                   const char *comm,
                                   char *buf,
                                   size_t cap,
                                   size_t *out_len)
{
    char path[64];
    char raw[2048];
    size_t n = 0;
    char *rp;
    char *p;
    char *state_start;
    char *pp_start;
    char *rest;
    size_t state_len;
    int used = 0;
    int w;

    if (!buf || cap == 0 || !out_len || real_pid <= 0)
        return -1;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) real_pid);
    if (vproc_read_small_file(path, raw, sizeof(raw), &n) < 0)
        return -1;
    rp = strrchr(raw, ')');
    if (!rp)
        return -1;
    p = rp + 1;
    while (*p == ' ')
        p++;
    state_start = p;
    while (*p && *p != ' ')
        p++;
    state_len = (size_t) (p - state_start);
    while (*p == ' ')
        p++;
    pp_start = p;
    while (*p && *p != ' ')
        p++;
    rest = p;
    if (!*rest)
        rest = " ";
    {
        char ppbuf[32];
        size_t pplen = (size_t) (p - pp_start);
        if (pplen >= sizeof(ppbuf))
            pplen = sizeof(ppbuf) - 1;
        memcpy(ppbuf, pp_start, pplen);
        ppbuf[pplen] = '\0';
        (void) ppbuf;
    }
    w = snprintf(buf, cap, "%u (%s) %.*s %u%s", vpid, comm,
                 (int) state_len, state_start, ppid, rest);
    if (w < 0 || (size_t) w >= cap)
        return -1;
    used = w;
    *out_len = (size_t) used;
    return 0;
}

static int vproc_host_statm_content(pid_t real_pid,
                                    char *buf,
                                    size_t cap,
                                    size_t *out_len)
{
    char path[64];
    char raw[512];
    size_t n = 0;

    if (!buf || cap == 0 || !out_len || real_pid <= 0)
        return -1;
    snprintf(path, sizeof(path), "/proc/%d/statm", (int) real_pid);
    if (vproc_read_small_file(path, raw, sizeof(raw), &n) < 0)
        return -1;
    while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r'))
        n--;
    if (n == 0 || n + 1 >= cap)
        return -1;
    memcpy(buf, raw, n);
    buf[n] = '\n';
    *out_len = n + 1;
    return 0;
}

static int vproc_host_status_content(pid_t real_pid,
                                     unsigned vpid,
                                     unsigned ppid,
                                     const char *comm,
                                     unsigned uid,
                                     unsigned gid,
                                     char *buf,
                                     size_t cap,
                                     size_t *out_len)
{
    char path[64];
    char raw[8192];
    size_t raw_len = 0;
    size_t used = 0;
    char *p;

    if (!buf || cap == 0 || !out_len || real_pid <= 0)
        return -1;
    snprintf(path, sizeof(path), "/proc/%d/status", (int) real_pid);
    if (vproc_read_small_file(path, raw, sizeof(raw), &raw_len) < 0)
        return -1;
    p = raw;
    while (*p) {
        char *eol = strchr(p, '\n');
        size_t linelen = eol ? (size_t) (eol - p + 1) : strlen(p);
        int w = -1;
        if (strncmp(p, "Name:", 5) == 0)
            w = snprintf(buf + used, cap - used, "Name:\t%s\n", comm);
        else if (strncmp(p, "Tgid:", 5) == 0)
            w = snprintf(buf + used, cap - used, "Tgid:\t%u\n", vpid);
        else if (strncmp(p, "Pid:", 4) == 0)
            w = snprintf(buf + used, cap - used, "Pid:\t%u\n", vpid);
        else if (strncmp(p, "PPid:", 5) == 0)
            w = snprintf(buf + used, cap - used, "PPid:\t%u\n", ppid);
        else if (strncmp(p, "TracerPid:", 10) == 0)
            w = snprintf(buf + used, cap - used, "TracerPid:\t0\n");
        else if (strncmp(p, "Uid:", 4) == 0)
            w = snprintf(buf + used, cap - used,
                         "Uid:\t%u\t%u\t%u\t%u\n", uid, uid, uid, uid);
        else if (strncmp(p, "Gid:", 4) == 0)
            w = snprintf(buf + used, cap - used,
                         "Gid:\t%u\t%u\t%u\t%u\n", gid, gid, gid, gid);
        else {
            if (linelen >= cap - used)
                return -1;
            memcpy(buf + used, p, linelen);
            w = (int) linelen;
        }
        if (w < 0 || used + (size_t) w >= cap)
            return -1;
        used += (size_t) w;
        if (!eol)
            break;
        p = eol + 1;
    }
    *out_len = used;
    return 0;
}

static int virtual_proc_content(const struct kbox_supervisor_ctx *ctx,
                                const struct kbox_syscall_request *req,
                                const char *path,
                                int kind,
                                char *buf,
                                size_t cap,
                                size_t *out_len)
{
    unsigned uid, gid;
    char comm[32];
    char cmdline[2048];
    size_t cmdline_len = 0;
    struct vproc_target t;
    int pk = 0;
    int r = vproc_resolve_pid_file(ctx, req, path, &pk, &t);
    pid_t real_for_identity;
    pid_t ppid = 0;

    if (r < 0)
        return -2;
    if (r > 0) {
        kind = pk;
    } else {
        memset(&t, 0, sizeof(t));
        t.real = kbox_syscall_request_pid(req);
        t.vpid = vproc_vpid_for_real(ctx, t.real);
        t.valid = 1;
    }
    real_for_identity = vproc_is_seccomp(ctx) ? t.real : 0;
    virtual_proc_ids(ctx, &uid, &gid);
    virtual_proc_identity(ctx, real_for_identity, comm, sizeof(comm), cmdline,
                          sizeof(cmdline), &cmdline_len);
    if (r > 0)
        ppid = vproc_guest_ppid_vpid(ctx, t.vpid);
    if (kind == KBOX_VPROC_MAPS)
        return virtual_proc_maps_content(ctx, real_for_identity, buf, cap,
                                         out_len);
    if (vproc_is_seccomp(ctx) && r > 0) {
        if (kind == KBOX_VPROC_STATUS &&
            vproc_host_status_content(t.real, (unsigned) t.vpid,
                                      (unsigned) ppid, comm, uid, gid, buf, cap,
                                      out_len) == 0)
            return 0;
        if (kind == KBOX_VPROC_STAT &&
            vproc_host_stat_content(t.real, (unsigned) t.vpid, (unsigned) ppid,
                                    comm, buf, cap, out_len) == 0)
            return 0;
        if (kind == KBOX_VPROC_STATM &&
            vproc_host_statm_content(t.real, buf, cap, out_len) == 0)
            return 0;
    }
    return kbox_vproc_build_content_ex(
        (enum kbox_vproc_kind) kind, comm, cmdline, cmdline_len, uid, gid,
        (unsigned) t.vpid, (unsigned) ppid, buf, cap, out_len);
}

static int virtual_proc_fill_stat(const struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_syscall_request *req,
                                  const char *path,
                                  struct stat *out)
{
    char content[8192];
    size_t len = 0;
    unsigned uid, gid;
    int kind = 0;
    struct vproc_target t;
    int r = vproc_resolve_pid_file(ctx, req, path, &kind, &t);
    int dk;
    pid_t tv;
    int fdinfo_r;

    fdinfo_r = vproc_fdinfo_build(ctx, req, path, content, sizeof(content),
                                  &len);
    if (fdinfo_r < 0)
        return -1;
    if (fdinfo_r > 0) {
        virtual_proc_ids(ctx, &uid, &gid);
        if (kbox_vproc_fill_stat(KBOX_VPROC_FDINFO, len, uid, gid, out) < 0)
            return 0;
        return 1;
    }
    if (r < 0)
        return -1;
    if (r == 0) {
        kind = (int) kbox_vproc_path_kind(path);
        if (kind == 0) {
            int dr = vproc_resolve_pid_dir(ctx, req, path, &dk, &tv);
            if (dr < 0)
                return -1;
            if (dr > 0)
                return kbox_vproc_fill_dir_stat(dk, out) == 0;
            return 0;
        }
    }
    if (virtual_proc_content(ctx, req, path, kind, content, sizeof(content),
                             &len) < 0)
        return -1;
    virtual_proc_ids(ctx, &uid, &gid);
    if (kbox_vproc_fill_stat((enum kbox_vproc_kind) kind, len, uid, gid,
                             out) < 0)
        return 0;
    return 1;
}

static int virtual_proc_fill_statx(const struct kbox_supervisor_ctx *ctx,
                                   const struct kbox_syscall_request *req,
                                   const char *path,
                                   uint8_t *buf,
                                   size_t buf_len)
{
    char content[8192];
    size_t len = 0;
    unsigned uid, gid;
    int kind = 0;
    struct vproc_target t;
    int r = vproc_resolve_pid_file(ctx, req, path, &kind, &t);
    int dk;
    pid_t tv;
    int fdinfo_r;

    fdinfo_r = vproc_fdinfo_build(ctx, req, path, content, sizeof(content),
                                  &len);
    if (fdinfo_r < 0)
        return -1;
    if (fdinfo_r > 0) {
        virtual_proc_ids(ctx, &uid, &gid);
        if (kbox_vproc_fill_statx(KBOX_VPROC_FDINFO, len, uid, gid, buf,
                                  buf_len) < 0)
            return 0;
        return 1;
    }
    if (r < 0)
        return -1;
    if (r == 0) {
        kind = (int) kbox_vproc_path_kind(path);
        if (kind == 0) {
            int dr = vproc_resolve_pid_dir(ctx, req, path, &dk, &tv);
            if (dr < 0)
                return -1;
            if (dr > 0)
                return kbox_vproc_fill_dir_statx(dk, buf, buf_len) == 0;
            return 0;
        }
    }
    if (virtual_proc_content(ctx, req, path, kind, content, sizeof(content),
                             &len) < 0)
        return -1;
    virtual_proc_ids(ctx, &uid, &gid);
    if (kbox_vproc_fill_statx((enum kbox_vproc_kind) kind, len, uid, gid, buf,
                              buf_len) < 0)
        return 0;
    return 1;
}

/* O_PATH|O_NOFOLLOW on a final /proc magic-link component returns an fd for
 * the symlink itself (fstat S_IFLNK, readlinkat(fd,"") = target).  Build a
 * hidden LKL tmpfs symlink with that target, open it O_PATH|O_NOFOLLOW, and
 * unlink it immediately.  O_PATH without NOFOLLOW and paths with a suffix
 * keep the normal target/suffix rewrite. */
static int vproc_try_magic_symlink_opath(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    const char *path,
    long host_flags_raw,
    int has_dirfd,
    struct kbox_dispatch *out)
{
    int kind, is_self;
    pid_t vpid;
    const char *suffix;
    char base[KBOX_MAX_PATH];
    char guest[KBOX_MAX_PATH];
#ifdef O_PATH
    if (!(host_flags_raw & O_PATH) || !(host_flags_raw & O_NOFOLLOW))
        return 0;
#endif
    if (!vproc_parse_magic_path(path, &kind, &is_self, &vpid, &suffix) ||
        suffix[0] != '\0')
        return 0;
    vproc_magic_base(ctx, req, kind, is_self, vpid, base, sizeof(base));
    (void) has_dirfd;
    if (path[0] == '/') {
        snprintf(guest, sizeof(guest), "%s", path);
    } else {
        guest[0] = '\0';
        if (resolve_open_guest_path_after_translate(ctx, req, path, has_dirfd,
                                                    0, guest,
                                                    sizeof(guest)) == 0 ||
            guest[0] == '\0')
            snprintf(guest, sizeof(guest), "%s", path);
    }
    return vproc_emit_lkl_symlink_opath(ctx, req, base, host_flags_raw, guest,
                                        out);
}

static int emulate_virtual_proc_open(struct kbox_supervisor_ctx *ctx,
                                     const struct kbox_syscall_request *req,
                                     const char *path,
                                     long host_flags,
                                     mode_t mode,
                                     struct kbox_dispatch *out)
{
    int kind = 0;
    struct vproc_target t;
    int r = vproc_resolve_pid_file(ctx, req, path, &kind, &t);
    char content[8192];
    size_t len = 0;
    size_t off = 0;
    int mfd;
    uint32_t af;
    int tfd;
    pid_t pid = kbox_syscall_request_pid(req);
    int dk;
    pid_t tv;

    if (!out)
        return 0;
    {
        int fdinfo_r = vproc_fdinfo_build(ctx, req, path, content,
                                          sizeof(content), &len);
        if (fdinfo_r < 0) {
            *out = kbox_dispatch_errno(ENOENT);
            return 1;
        }
        if (fdinfo_r > 0) {
            if ((host_flags & O_ACCMODE) != O_RDONLY ||
                (host_flags & (O_CREAT | O_TRUNC | O_APPEND | O_DIRECTORY))) {
                *out = kbox_dispatch_errno(
                    (host_flags & O_ACCMODE) == O_RDONLY ? EINVAL : EACCES);
                return 1;
            }
#ifdef O_PATH
            if (host_flags & O_PATH)
                return vproc_emit_lkl_regular_opath(
                    ctx, req, content, len, host_flags, path, out);
#endif
            return vproc_emit_memfd_content(ctx, req, content, len, host_flags,
                                            out);
        }
    }
    if (r < 0) {
        *out = kbox_dispatch_errno(ENOENT);
        return 1;
    }
    if (r == 0)
        kind = (int) kbox_vproc_path_kind(path);
    if (kind == 0) {
        int dr = vproc_resolve_pid_dir(ctx, req, path, &dk, &tv);
        if (dr < 0) {
            *out = kbox_dispatch_errno(ENOENT);
            return 1;
        }
        if (dr > 0) {
            if ((host_flags & O_ACCMODE) != O_RDONLY ||
                (host_flags & (O_CREAT | O_TRUNC | O_APPEND))) {
                *out = kbox_dispatch_errno(EACCES);
                return 1;
            }
            int dfd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd < 0) {
                *out = kbox_dispatch_errno(errno);
                return 1;
            }
            af = (host_flags & O_CLOEXEC) ? O_CLOEXEC : 0;
            tfd = request_addfd(ctx, req, dfd, af);
            close(dfd);
            if (tfd < 0) {
                *out = kbox_dispatch_errno(-tfd);
                return 1;
            }
            track_host_passthrough_fd(ctx->fd_table, tfd);
            if (host_flags & O_CLOEXEC)
                kbox_fd_table_set_cloexec(ctx->fd_table, tfd, 1);
#ifdef O_PATH
            if (host_flags & O_PATH) {
                kbox_fd_table_set_opath(ctx->fd_table, tfd, 1);
                if (kbox_fd_table_set_guest_path(ctx->fd_table, tfd, path) == 0)
                    kbox_fd_table_set_guest_path_resolved(ctx->fd_table, tfd,
                                                          1);
            }
#endif
            vproc_dir_track(ctx, pid, tfd, dk, tv);
            *out = kbox_dispatch_value(tfd);
            return 1;
        }
        return 0;
    }
    if ((host_flags & O_ACCMODE) != O_RDONLY ||
        (host_flags & (O_CREAT | O_TRUNC | O_APPEND | O_DIRECTORY))) {
        *out = kbox_dispatch_errno((host_flags & O_ACCMODE) == O_RDONLY
                                       ? EINVAL
                                       : EACCES);
        return 1;
    }
    (void) mode;
    if (virtual_proc_content(ctx, req, path, kind, content, sizeof(content),
                             &len) < 0) {
        *out = kbox_dispatch_errno(EIO);
        return 1;
    }
#ifdef O_PATH
    if (host_flags & O_PATH)
        return vproc_emit_lkl_regular_opath(ctx, req, content, len,
                                            host_flags, path, out);
#endif
    mfd = memfd_create("kbox-proc", MFD_CLOEXEC);
    if (mfd < 0) {
        *out = kbox_dispatch_errno(errno);
        return 1;
    }
    while (off < len) {
        ssize_t nw = write(mfd, content + off, len - off);
        if (nw < 0) {
            if (errno == EINTR)
                continue;
            *out = kbox_dispatch_errno(errno);
            close(mfd);
            return 1;
        }
        off += (size_t) nw;
    }
    if (lseek(mfd, 0, SEEK_SET) < 0) {
        *out = kbox_dispatch_errno(errno);
        close(mfd);
        return 1;
    }
    af = (host_flags & O_CLOEXEC) ? O_CLOEXEC : 0;
    tfd = request_addfd(ctx, req, mfd, af);
    close(mfd);
    if (tfd < 0) {
        *out = kbox_dispatch_errno(-tfd);
        return 1;
    }
    track_host_passthrough_fd(ctx->fd_table, tfd);
    if (host_flags & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tfd, 1);
    *out = kbox_dispatch_value(tfd);
    return 1;
}

/* Emulate an open that would otherwise CONTINUE to the host kernel, tracking
 * the resulting FD as host-passthrough.  The supervisor opens the file in its
 * own namespace, injects the FD into the tracee via ADDFD, and records it in
 * the FD table.  For /proc/self paths, the supervisor translates to
 * /proc/{pid} so the opened file reflects the tracee, not the supervisor.
 *
 * supervisor_dirfd: AT_FDCWD for absolute paths, or a supervisor-owned copy
 *                   of the tracee's dirfd (caller must close after return).
 */
__attribute__((noinline)) static struct kbox_dispatch emulate_host_open_tracked(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    int supervisor_dirfd,
    const char *path,
    int host_flags,
    mode_t mode,
    const char *guest_path)
{
    char sv_path[KBOX_MAX_PATH];
    pid_t pid = kbox_syscall_request_pid(req);
    translate_proc_self(path, pid, sv_path, sizeof(sv_path));

    int host_fd =
        openat(supervisor_dirfd, sv_path, host_flags & ~O_CLOEXEC, mode);
    if (host_fd < 0)
        return kbox_dispatch_errno(errno);

#ifdef O_PATH
    /* seccomp ADDFD rejects O_PATH source fds with EBADF.  Open a normal
     * host fd for the same object and mark the entry opath=1: fstat/readlinkat
     * still see the real inode metadata, while I/O dispatch masks I/O and
     * fcntl F_GETFL reports O_PATH.  trap/rewrite can duplicate a real O_PATH
     * fd and keep using it directly. */
    if ((host_flags & O_PATH) &&
        ctx->fd_inject_ops == &seccomp_fd_inject_ops) {
        struct stat st;
        int norm_fd;
        if (fstat(host_fd, &st) < 0) {
            int saved = errno;
            close(host_fd);
            return kbox_dispatch_errno(saved);
        }
        if (S_ISLNK(st.st_mode)) {
            char target[KBOX_MAX_PATH];
            ssize_t rl = readlinkat(host_fd, "", target,
                                    sizeof(target) - 1);
            close(host_fd);
            if (rl < 0)
                return kbox_dispatch_errno(errno);
            target[rl] = '\0';
            struct kbox_dispatch sym_out;
            if (!vproc_emit_lkl_symlink_opath(ctx, req, target,
                                              host_flags, guest_path,
                                              &sym_out))
                return kbox_dispatch_errno(EIO);
            return sym_out;
        }
        int oflags = O_RDONLY | O_CLOEXEC;
        if (S_ISDIR(st.st_mode))
            oflags |= O_DIRECTORY;
        else if (!S_ISREG(st.st_mode))
            oflags |= O_NONBLOCK | O_NOCTTY;
        norm_fd = openat(supervisor_dirfd, sv_path, oflags, 0);
        close(host_fd);
        if (norm_fd < 0)
            return kbox_dispatch_errno(errno);
        uint32_t af = (host_flags & O_CLOEXEC) ? O_CLOEXEC : 0;
        int tracee_fd = request_addfd(ctx, req, norm_fd, af);
        close(norm_fd);
        if (tracee_fd < 0)
            return kbox_dispatch_errno(-tracee_fd);
        track_host_passthrough_fd(ctx->fd_table, tracee_fd);
        kbox_fd_table_set_opath(ctx->fd_table, tracee_fd, 1);
        if (host_flags & O_CLOEXEC)
            kbox_fd_table_set_cloexec(ctx->fd_table, tracee_fd, 1);
        if (guest_path && guest_path[0])
            (void) kbox_fd_table_set_guest_path(ctx->fd_table, tracee_fd,
                                                guest_path);
        return kbox_dispatch_value(tracee_fd);
    }
#endif
    uint32_t af = (host_flags & O_CLOEXEC) ? O_CLOEXEC : 0;
    int tracee_fd = request_addfd(ctx, req, host_fd, af);
    close(host_fd);
    if (tracee_fd < 0)
        return kbox_dispatch_errno(-tracee_fd);

    track_host_passthrough_fd(ctx->fd_table, tracee_fd);
    if (host_flags & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tracee_fd, 1);
    if (guest_path && guest_path[0])
        (void) kbox_fd_table_set_guest_path(ctx->fd_table, tracee_fd,
                                            guest_path);
    return kbox_dispatch_value(tracee_fd);
}

/* Opening /dev/fd/N or /proc/self/fd/N for an FD the supervisor injected (a
 * shadow memfd) must not go through the LKL path translator: in LKL fd N is
 * an unrelated file, so a shell following a shebang read ELF bytes.  Duplicate
 * the supervisor's memfd into the tracee as a host-passthrough FD. */
static int open_fd_alias_dispatch(struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_syscall_request *req,
                                  const char *path,
                                  long host_flags_raw,
                                  struct kbox_dispatch *out)
{
    const char *p = NULL;
    long n = -1;
    int is_self = 1;
    pid_t vpid = 0;
    pid_t real_pid = kbox_syscall_request_pid(req);
    struct kbox_fd_table *t = ctx->fd_table;
    struct kbox_fd_entry *entry;
    int svfd, hfd, tfd;
    char svpath[64];
    int flags = (int) host_flags_raw;
    const char *gp = NULL;

    if (strcmp(path, "/dev/stdin") == 0)
        n = 0;
    else if (strcmp(path, "/dev/stdout") == 0)
        n = 1;
    else if (strcmp(path, "/dev/stderr") == 0)
        n = 2;
    if (n < 0) {
        static const char *const prefixes[] = {
            "/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/",
        };
        for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
            size_t len = strlen(prefixes[i]);
            if (strncmp(path, prefixes[i], len) == 0) {
                p = path + len;
                break;
            }
        }
        if (!p && strncmp(path, "/proc/", 6) == 0) {
            char *endp = NULL;
            long pidval;
            const char *q = path + 6;
            if (*q >= '0' && *q <= '9') {
                pidval = strtol(q, &endp, 10);
                if (endp && strncmp(endp, "/fd/", 4) == 0 &&
                    pidval > 0 && pidval < 100000000) {
                    is_self = 0;
                    vpid = (pid_t) pidval;
                    p = endp + 4;
                }
            }
        }
        if (!p || !*p)
            return 0;
        n = 0;
        for (; *p; p++) {
            if (*p < '0' || *p > '9' || n > 4096)
                return 0;
            n = n * 10 + (*p - '0');
        }
    }
    if (!is_self) {
        t = fd_table_for_guest_pid(ctx, real_pid, 0, vpid, &real_pid);
        if (!t) {
            *out = kbox_dispatch_errno(ENOENT);
            return 1;
        }
    }
    entry = fd_table_entry(t, (int) n);
    if (!entry || entry->lkl_fd == -1) {
        if (!is_self) {
            *out = kbox_dispatch_errno(ENOENT);
            return 1;
        }
        return 0;
    }
    gp = kbox_fd_table_get_guest_path(t, n);
    svfd = entry->shadow_sp >= 0 ? entry->shadow_sp : (int) entry->host_fd;
    if (svfd >= 0)
        snprintf(svpath, sizeof(svpath), "/proc/self/fd/%d", svfd);
    else
        snprintf(svpath, sizeof(svpath), "/proc/%d/fd/%ld", (int) real_pid,
                 n);
#ifdef O_PATH
    if (flags & O_PATH) {
        if (flags & O_NOFOLLOW) {
            char target[KBOX_MAX_PATH];
            if (strcmp(path, "/dev/stdin") == 0 ||
                strcmp(path, "/dev/stdout") == 0 ||
                strcmp(path, "/dev/stderr") == 0) {
                snprintf(target, sizeof(target), "/proc/self/fd/%ld", n);
            } else if (gp && gp[0]) {
                snprintf(target, sizeof(target), "%s", gp);
            } else {
                ssize_t rl = readlink(svpath, target, sizeof(target) - 1);
                if (rl > 0)
                    target[rl] = '\0';
                else
                    snprintf(target, sizeof(target), "/proc/self/fd/%ld", n);
            }
            (void) vproc_emit_lkl_symlink_opath(ctx, req, target, flags,
                                                path, out);
            return 1;
        }
        if (entry->lkl_fd >= 0 &&
            entry->lkl_fd != KBOX_LKL_FD_SHADOW_ONLY) {
            char lklpath[KBOX_MAX_PATH];
            long lf = host_to_lkl_open_flags((long) (flags & ~O_CLOEXEC));
            const char *openp;
            long lret;
            if (gp && gp[0] && !strstr(gp, " (deleted)"))
                snprintf(lklpath, sizeof(lklpath), "%s", gp);
            else
                snprintf(lklpath, sizeof(lklpath), "/proc/self/fd/%ld",
                         entry->lkl_fd);
            openp = lklpath;
            lret = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, openp, lf, 0);
            if (lret < 0) {
                *out = kbox_dispatch_errno((int) (-lret));
                return 1;
            }
            *out = finish_lkl_opath_fd(ctx, lret, (long) flags,
                                       (gp && gp[0]) ? gp : path);
            return 1;
        }
        {
            int dfd;
            int tfd2;
            if (svfd >= 0)
                dfd = fcntl(svfd, F_DUPFD_CLOEXEC, 0);
            else
                dfd = openat(AT_FDCWD, svpath, O_RDONLY | O_CLOEXEC, 0);
            if (dfd < 0) {
                *out = kbox_dispatch_errno(errno);
                return 1;
            }
            tfd2 = request_addfd(ctx, req, dfd, 0);
            close(dfd);
            if (tfd2 < 0) {
                *out = kbox_dispatch_errno(-tfd2);
                return 1;
            }
            track_host_passthrough_fd(ctx->fd_table, tfd2);
            kbox_fd_table_set_opath(ctx->fd_table, tfd2, 1);
            if (flags & O_CLOEXEC)
                kbox_fd_table_set_cloexec(ctx->fd_table, tfd2, 1);
            (void) kbox_fd_table_copy_guest_path(ctx->fd_table, tfd2, t, n);
            *out = kbox_dispatch_value(tfd2);
            return 1;
        }
    }
#endif
    if (entry->lkl_fd >= 0 && entry->lkl_fd != KBOX_LKL_FD_SHADOW_ONLY) {
        struct kbox_lkl_stat ks;
        long fr = kbox_lkl_fstat(ctx->sysnrs, entry->lkl_fd, &ks);
        if (fr == 0 && (ks.st_mode & 0170000) == 0010000) {
            long lret = kbox_lkl_dup(ctx->sysnrs, entry->lkl_fd);
            if (lret < 0) {
                *out = kbox_dispatch_errno((int) (-lret));
                return 1;
            }
            *out = finish_lkl_alias_fd(ctx, lret, host_flags_raw,
                                       (gp && gp[0]) ? gp : NULL);
            return 1;
        }
        if (fr == 0 && (ks.st_mode & 0170000) == 0140000) {
            *out = kbox_dispatch_errno(ENXIO);
            return 1;
        }
        long lf = host_to_lkl_open_flags((long) (flags & ~O_CLOEXEC));
        char magic[64];
        snprintf(magic, sizeof(magic), "/proc/self/fd/%ld", entry->lkl_fd);
        long lret = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, magic, lf, 0);
        if (lret < 0 && gp && gp[0] && !strstr(gp, " (deleted)"))
            lret = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, gp, lf, 0);
        if (lret < 0) {
            *out = kbox_dispatch_errno((int) (-lret));
            return 1;
        }
        *out = finish_lkl_alias_fd(ctx, lret, host_flags_raw,
                                   (gp && gp[0]) ? gp : NULL);
        return 1;
    }
    if (!is_self) {
        hfd = openat(AT_FDCWD, svpath, (flags & ~O_CLOEXEC) | O_CLOEXEC, 0);
        if (hfd < 0) {
            *out = kbox_dispatch_errno(errno);
            return 1;
        }
        tfd = request_addfd(ctx, req, hfd, 0);
        close(hfd);
        if (tfd < 0) {
            *out = kbox_dispatch_errno(-tfd);
            return 1;
        }
        track_host_passthrough_fd(ctx->fd_table, tfd);
        if (flags & O_CLOEXEC)
            kbox_fd_table_set_cloexec(ctx->fd_table, tfd, 1);
        (void) kbox_fd_table_copy_guest_path(ctx->fd_table, tfd, t, n);
        *out = kbox_dispatch_value(tfd);
        return 1;
    }
    hfd = openat(AT_FDCWD, svpath, (flags & ~O_CLOEXEC) | O_CLOEXEC, 0);
    if (hfd < 0)
        return 0;
    tfd = request_addfd(ctx, req, hfd, 0);
    close(hfd);
    if (tfd < 0) {
        *out = kbox_dispatch_errno(-tfd);
        return 1;
    }
    track_host_passthrough_fd(ctx->fd_table, tfd);
    if (flags & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tfd, 1);
    (void) kbox_fd_table_copy_guest_path(ctx->fd_table, tfd, ctx->fd_table,
                                         n);
    *out = kbox_dispatch_value(tfd);
    return 1;
}

/* /dev/ptmx O_PATH must not go through the host open fallback: opening the
 * host ptmx normally allocates a new pty master.  LKL has its own devtmpfs
 * ptmx node; opening it O_PATH is allocation-free. */
static int vproc_try_ptmx_opath_open(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    const char *path,
    long host_flags_raw,
    long lkl_flags,
    long mode,
    struct kbox_dispatch *out)
{
#ifdef O_PATH
    long ret;
    if (!(host_flags_raw & O_PATH) || strcmp(path, "/dev/ptmx") != 0)
        return 0;
    ret = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, path, lkl_flags, mode);
    if (ret < 0) {
        *out = kbox_dispatch_errno((int) (-ret));
        return 1;
    }
    *out = finish_lkl_opath_fd(ctx, ret, host_flags_raw, path);
    return 1;
#else
    (void) ctx; (void) req; (void) path; (void) host_flags_raw;
    (void) lkl_flags; (void) mode; (void) out;
    return 0;
#endif
}

/* forward_openat. */

__attribute__((noinline)) static struct kbox_dispatch forward_openat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    char guest_path[KBOX_MAX_PATH];
    long lkl_dirfd;
    {
        int vrc = vproc_resolve_relative(ctx, req, 0, 1, translated,
                                         sizeof(translated));
        if (vrc < 0)
            return kbox_dispatch_errno(-vrc);
        if (vrc > 0) {
            lkl_dirfd = AT_FDCWD_LINUX;
        } else {
            int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                               sizeof(translated), &lkl_dirfd);
            if (rc < 0)
                return kbox_dispatch_errno(-rc);
        }
    }
    long host_flags_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long flags = host_to_lkl_open_flags(host_flags_raw);
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    long alias_flags = host_flags_raw;
    {
        if (path_is_proc_self_exe(translated) &&
            ((host_flags_raw & O_ACCMODE) != O_RDONLY ||
             (host_flags_raw & O_TRUNC)) &&
            !(host_flags_raw & O_PATH))
            return kbox_dispatch_errno(ETXTBSY);
    }
    {
        struct kbox_dispatch magic_out;
        if (vproc_try_magic_symlink_opath(ctx, req, translated,
                                          host_flags_raw, 1, &magic_out))
            return magic_out;
    }
    if (path_is_numeric_pid_fd_alias(translated) ||
        path_is_proc_fd_alias(translated)) {
        struct kbox_dispatch numeric_out;
        if (open_fd_alias_dispatch(ctx, req, translated, host_flags_raw, &numeric_out))
            return numeric_out;
        return kbox_dispatch_errno(ENOENT);
    }
    if ((host_flags_raw & O_PATH) && (host_flags_raw & O_NOFOLLOW)) {
        struct kbox_dispatch alias_out;
        if (open_fd_alias_dispatch(ctx, req, translated, host_flags_raw,
                                   &alias_out))
            return alias_out;
        if (path_is_proc_fd_alias(translated))
            return kbox_dispatch_errno(ENOENT);
    }
    if (vproc_rewrite_magic_path(ctx, req, translated, sizeof(translated)))
        lkl_dirfd = AT_FDCWD_LINUX;
    if (resolve_open_guest_path_after_translate(ctx, req, translated, 1, 0,
                                                guest_path,
                                                sizeof(guest_path)) == 2) {
        snprintf(translated, sizeof(translated), "%s", guest_path);
        lkl_dirfd = AT_FDCWD_LINUX;
    }


    {
        struct kbox_dispatch alias_out;

        if (open_fd_alias_dispatch(ctx, req, translated, alias_flags,
                                   &alias_out))
            return alias_out;
        if (path_is_proc_fd_alias(translated))
            return kbox_dispatch_errno(ENOENT);
    }
    if (strncmp(translated, "/dev/fd", 7) == 0 &&
        (translated[7] == '\0' || translated[7] == '/'))
        (void) vproc_rewrite_dev_fd_dir(translated, sizeof(translated));
    {
        struct kbox_dispatch vproc_out;
        if (emulate_virtual_proc_open(ctx, req, translated, host_flags_raw,
                                      (mode_t) mode, &vproc_out))
            return vproc_out;
    }

    {
        struct kbox_dispatch ptmx_out;
        if (vproc_try_ptmx_opath_open(ctx, req, translated, host_flags_raw,
                                      flags, mode, &ptmx_out))
            return ptmx_out;
    }
    if (should_continue_virtual_path(ctx, req, 1, translated) ||
        kbox_is_tty_like_path(translated))
        return emulate_host_open_tracked(ctx, req, AT_FDCWD, translated,
                                         (int) host_flags_raw, (mode_t) mode,
                                         guest_path);

    if (should_continue_for_dirfd(lkl_dirfd)) {
        long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
        int sv_dirfd =
            dup_tracee_fd(kbox_syscall_request_pid(req), (int) raw_dirfd);
        if (sv_dirfd < 0)
            return kbox_dispatch_errno(-sv_dirfd);
        struct kbox_dispatch d =
            emulate_host_open_tracked(ctx, req, sv_dirfd, translated,
                                      (int) host_flags_raw, (mode_t) mode,
                                      guest_path);
        close(sv_dirfd);
        return d;
    }

    {
        struct kbox_dispatch cached_dispatch;
        if (try_cached_shadow_open_dispatch(ctx, req, flags, translated,
            &cached_dispatch) &&
            cached_dispatch.error == 0)
            return track_open_dispatch_path(ctx, cached_dispatch, guest_path);
    }

    long ret = kbox_lkl_openat(ctx->sysnrs, lkl_dirfd, translated, flags, mode);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC))
        invalidate_path_shadow_cache(ctx);
    return finish_open_dispatch(ctx, req, ret, flags, translated, guest_path);
}

/* forward_openat2. */

__attribute__((noinline)) static struct kbox_dispatch forward_openat2(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    char guest_path[KBOX_MAX_PATH];
    long lkl_dirfd;
    int rc;
    {
        int vrc = vproc_resolve_relative(ctx, req, 0, 1, translated,
                                         sizeof(translated));
        if (vrc < 0)
            return kbox_dispatch_errno(-vrc);
        if (vrc > 0) {
            lkl_dirfd = AT_FDCWD_LINUX;
        } else {
            rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                           sizeof(translated), &lkl_dirfd);
            if (rc < 0)
                return kbox_dispatch_errno(-rc);
        }
    }
    struct kbox_open_how how;
    rc = guest_mem_read_open_how(ctx, kbox_syscall_request_pid(req),
                                 kbox_syscall_request_arg(req, 2),
                                 kbox_syscall_request_arg(req, 3), &how);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    long host_flags2_raw = (long) how.flags;
    how.flags = (uint64_t) host_to_lkl_open_flags((long) how.flags);
    {
        struct kbox_dispatch magic_out;
        if (vproc_try_magic_symlink_opath(ctx, req, translated,
                                          host_flags2_raw, 1, &magic_out))
            return magic_out;
    }
    if (path_is_numeric_pid_fd_alias(translated) ||
        path_is_proc_fd_alias(translated)) {
        struct kbox_dispatch numeric_out;
        if (open_fd_alias_dispatch(ctx, req, translated, host_flags2_raw, &numeric_out))
            return numeric_out;
        return kbox_dispatch_errno(ENOENT);
    }
    if ((host_flags2_raw & O_PATH) && (host_flags2_raw & O_NOFOLLOW)) {
        struct kbox_dispatch alias_out;
        if (open_fd_alias_dispatch(ctx, req, translated, host_flags2_raw,
                                   &alias_out))
            return alias_out;
        if (path_is_proc_fd_alias(translated))
            return kbox_dispatch_errno(ENOENT);
    }
    if (vproc_rewrite_magic_path(ctx, req, translated, sizeof(translated)))
        lkl_dirfd = AT_FDCWD_LINUX;
    if (resolve_open_guest_path_after_translate(ctx, req, translated, 1, 0,
                                                guest_path,
                                                sizeof(guest_path)) == 2) {
        snprintf(translated, sizeof(translated), "%s", guest_path);
        lkl_dirfd = AT_FDCWD_LINUX;
    }

    {
        struct kbox_dispatch alias_out;
        if (open_fd_alias_dispatch(ctx, req, translated, host_flags2_raw,
                                   &alias_out))
            return alias_out;
        if (path_is_proc_fd_alias(translated))
            return kbox_dispatch_errno(ENOENT);
    }
    if (strncmp(translated, "/dev/fd", 7) == 0 &&
        (translated[7] == '\0' || translated[7] == '/'))
        (void) vproc_rewrite_dev_fd_dir(translated, sizeof(translated));
    {
        struct kbox_dispatch vproc_out;
        if (emulate_virtual_proc_open(ctx, req, translated, host_flags2_raw,
                                      (mode_t) how.mode, &vproc_out))
            return vproc_out;
    }

    {
        struct kbox_dispatch ptmx_out;
        if (vproc_try_ptmx_opath_open(ctx, req, translated, host_flags2_raw,
                                      (long) how.flags, (long) how.mode,
                                      &ptmx_out))
            return ptmx_out;
    }
    if (should_continue_virtual_path(ctx, req, 1, translated) ||
        kbox_is_tty_like_path(translated))
        return emulate_host_open_tracked(ctx, req, AT_FDCWD, translated,
                                         (int) host_flags2_raw,
                                         (mode_t) how.mode, guest_path);

    if (should_continue_for_dirfd(lkl_dirfd)) {
        long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
        int sv_dirfd =
            dup_tracee_fd(kbox_syscall_request_pid(req), (int) raw_dirfd);
        if (sv_dirfd < 0)
            return kbox_dispatch_errno(-sv_dirfd);
        struct kbox_dispatch d =
            emulate_host_open_tracked(ctx, req, sv_dirfd, translated,
                                      (int) host_flags2_raw, (mode_t) how.mode,
                                      guest_path);
        close(sv_dirfd);
        return d;
    }

    if (((long) how.flags & O_ACCMODE) == O_RDONLY) {
        struct kbox_dispatch cached_dispatch;
        if (try_cached_shadow_open_dispatch(ctx, req, (long) how.flags,
                                            translated, &cached_dispatch)) {
            return track_open_dispatch_path(ctx, cached_dispatch, guest_path);
        }
    }

    long ret = kbox_lkl_openat2(ctx->sysnrs, lkl_dirfd, translated, &how,
                                (long) sizeof(how));
    if (ret == -ENOSYS) {
        if (how.resolve != 0)
            return kbox_dispatch_errno(EOPNOTSUPP);
        ret = kbox_lkl_openat(ctx->sysnrs, lkl_dirfd, translated,
                              (long) how.flags, (long) how.mode);
    }
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    if (((long) how.flags & O_ACCMODE) != O_RDONLY ||
        ((long) how.flags & O_TRUNC)) {
        invalidate_path_shadow_cache(ctx);
    }
    return finish_open_dispatch(ctx, req, ret, (long) how.flags, translated, guest_path);
}

/* forward_open_legacy (x86_64 open(2), nr=2). */

__attribute__((noinline)) static struct kbox_dispatch forward_open_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    char guest_path[KBOX_MAX_PATH];
    {
        int rc = translate_request_path(req, ctx, 0, NULL, translated,
                                        sizeof(translated));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }
    long host_flags_legacy = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long flags = host_to_lkl_open_flags(host_flags_legacy);
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    {
        if (path_is_proc_self_exe(translated) &&
            ((host_flags_legacy & O_ACCMODE) != O_RDONLY ||
             (host_flags_legacy & O_TRUNC)) &&
            !(host_flags_legacy & O_PATH))
            return kbox_dispatch_errno(ETXTBSY);
    }
    {
        struct kbox_dispatch magic_out;
        if (vproc_try_magic_symlink_opath(ctx, req, translated,
                                          host_flags_legacy, 0, &magic_out))
            return magic_out;
    }
    if (path_is_numeric_pid_fd_alias(translated) ||
        path_is_proc_fd_alias(translated)) {
        struct kbox_dispatch numeric_out;
        if (open_fd_alias_dispatch(ctx, req, translated, host_flags_legacy, &numeric_out))
            return numeric_out;
        return kbox_dispatch_errno(ENOENT);
    }
    if ((host_flags_legacy & O_PATH) && (host_flags_legacy & O_NOFOLLOW)) {
        struct kbox_dispatch alias_out;
        if (open_fd_alias_dispatch(ctx, req, translated, host_flags_legacy,
                                   &alias_out))
            return alias_out;
        if (path_is_proc_fd_alias(translated))
            return kbox_dispatch_errno(ENOENT);
    }
    (void) vproc_rewrite_magic_path(ctx, req, translated, sizeof(translated));
    if (resolve_open_guest_path_after_translate(ctx, req, translated, 0, 0,
                                                guest_path,
                                                sizeof(guest_path)) == 2)
        snprintf(translated, sizeof(translated), "%s", guest_path);

    {
        struct kbox_dispatch alias_out;

        if (open_fd_alias_dispatch(ctx, req, translated, host_flags_legacy,
                                   &alias_out))
            return alias_out;
        if (path_is_proc_fd_alias(translated))
            return kbox_dispatch_errno(ENOENT);
    }
    if (strncmp(translated, "/dev/fd", 7) == 0 &&
        (translated[7] == '\0' || translated[7] == '/'))
        (void) vproc_rewrite_dev_fd_dir(translated, sizeof(translated));
    {
        struct kbox_dispatch vproc_out;
        if (emulate_virtual_proc_open(ctx, req, translated, host_flags_legacy,
                                      (mode_t) mode, &vproc_out))
            return vproc_out;
    }

    {
        struct kbox_dispatch ptmx_out;
        if (vproc_try_ptmx_opath_open(ctx, req, translated, host_flags_legacy,
                                      flags, mode, &ptmx_out))
            return ptmx_out;
    }
    if (should_continue_virtual_path(ctx, req, 0, translated) ||
        kbox_is_tty_like_path(translated)) {
        return emulate_host_open_tracked(ctx, req, AT_FDCWD, translated,
                                         (int) host_flags_legacy,
                                         (mode_t) mode, guest_path);
    }

    {
        struct kbox_dispatch cached_dispatch;
        if (try_cached_shadow_open_dispatch(ctx, req, flags, translated,
            &cached_dispatch) &&
            cached_dispatch.error == 0)
            return cached_dispatch;
    }

    long ret =
        kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, translated, flags, mode);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC))
        invalidate_path_shadow_cache(ctx);
    return finish_open_dispatch(ctx, req, ret, flags, translated, guest_path);
}

int sync_shadow_writeback(struct kbox_supervisor_ctx *ctx,
                          struct kbox_fd_entry *entry)
{
    struct stat st;
    uint8_t *buf = NULL;
    off_t off = 0;

    if (!ctx || !entry || !entry->shadow_writeback || entry->shadow_sp < 0 ||
        entry->lkl_fd < 0)
        return 0;

    {
        int drc = kbox_shadow_sync_dirty(ctx->sysnrs, entry->shadow_sp,
                                         entry->lkl_fd);
        if (drc <= 0)
            return drc;
    }
    if (fstat(entry->shadow_sp, &st) < 0)
        return -errno;
    if (kbox_lkl_ftruncate(ctx->sysnrs, entry->lkl_fd, (long) st.st_size) < 0)
        return -EIO;
    if (lseek(entry->shadow_sp, 0, SEEK_SET) < 0)
        return -errno;

    buf = dispatch_scratch;

    while (off < st.st_size) {
        size_t chunk = KBOX_IO_CHUNK_LEN;
        ssize_t rd;
        long wr;

        if ((off_t) chunk > st.st_size - off)
            chunk = (size_t) (st.st_size - off);
        rd = read(entry->shadow_sp, buf, chunk);
        if (rd < 0)
            return -errno;
        if (rd == 0)
            break;
        wr = kbox_lkl_pwrite64(ctx->sysnrs, entry->lkl_fd, buf, (long) rd,
                               (long) off);
        if (wr < 0)
            return (int) wr;
        off += rd;
    }

    return 0;
}

/* forward_close. */

static struct kbox_dispatch forward_close(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    pid_t pid = kbox_syscall_request_pid(req);
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    vproc_dir_untrack(ctx, pid, (int) fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
    int same_fd_shadow = entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW;

    if (lkl_fd >= 0)
        invalidate_stat_cache_fd(ctx, lkl_fd);

    if (entry && entry->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY) {
        /* Host-passthrough FDs: the host kernel tracks per-process FD
         * lifecycle, so close via CONTINUE.  Drop the per-process table entry
         * as well; injected fds (exec/script/SCM) are tracked on insert so
         * /dev/fd/N aliases remain valid until the guest closes them. */
        kbox_fd_table_remove(ctx->fd_table, fd);
        return kbox_dispatch_continue();
    }

    if (lkl_fd >= 0) {
        if (same_fd_shadow) {
            if (entry && entry->shadow_writeback)
                (void) sync_shadow_writeback(ctx, entry);
            note_shadow_writeback_close(ctx, entry);
            lkl_close_and_invalidate(ctx, lkl_fd);
            kbox_fd_table_remove(ctx->fd_table, fd);
            return kbox_dispatch_continue();
        }

        long ret = lkl_close_and_invalidate(ctx, lkl_fd);
        if (ret < 0 && fd >= KBOX_FD_BASE)
            return kbox_dispatch_errno((int) (-ret));
        kbox_fd_table_remove(ctx->fd_table, fd);

        /* Low FD redirect (from dup2): close the LKL side above,
         * then CONTINUE so the host kernel also closes its copy of
         * this FD number.
         */
        if (fd < KBOX_LOW_FD_MAX)
            return kbox_dispatch_continue();

        return kbox_dispatch_value(0);
    }

    /* Not a virtual FD.  Check if this is a host FD that was injected
     * as shadow (the tracee closes it by the host number).  If so,
     * close the LKL side and let the host kernel close the host FD
     * via CONTINUE.
     */
    long vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
    if (vfd >= 0) {
        struct kbox_fd_entry *shadow_entry = fd_table_entry(ctx->fd_table, vfd);
        long lkl = kbox_fd_table_get_lkl(ctx->fd_table, vfd);

        if (shadow_entry && shadow_entry->shadow_writeback)
            (void) sync_shadow_writeback(ctx, shadow_entry);
        note_shadow_writeback_close(ctx, shadow_entry);
        if (lkl >= 0)
            invalidate_stat_cache_fd(ctx, lkl);
        kbox_fd_table_remove(ctx->fd_table, vfd);

        if (lkl >= 0) {
            /* Only close the LKL socket and deregister from the
             * event loop if no other fd_table entry references the
             * same lkl_fd (handles dup'd shadow sockets).
             * kbox_fd_table_remove above already decremented the
             * refcount, so a count of 0 means "we were the last".
             */
            if (kbox_fd_table_lkl_ref_count(ctx->fd_table, lkl) == 0) {
                kbox_net_deregister_socket((int) lkl);
                lkl_close_and_invalidate(ctx, lkl);
            }
        }
        return kbox_dispatch_continue();
    }

    return kbox_dispatch_continue();
}

/* forward_read_like (read and pread64). */




static struct kbox_pending_request *alloc_pending_slot(
    struct kbox_pending_request *arr);
static uint64_t dispatch_now_ms(void);

static int lkl_tty_read_ready(struct kbox_supervisor_ctx *ctx, long lkl_fd)
{
    struct pollfd pfd;
    struct timespec ts = {0, 0};
    pfd.fd = (int) lkl_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    long ret = lkl_syscall6(ctx->sysnrs->ppoll, (long) (uintptr_t) &pfd, 1,
                            (long) (uintptr_t) &ts, 0, 0, 0);
    if (ret < 0)
        return (int) (-ret);
    if (ret == 0)
        return 0;
    return (pfd.revents & (POLLIN | POLLHUP | POLLERR)) ? 1 : 0;
}

static int lkl_tty_write_ready(struct kbox_supervisor_ctx *ctx, long lkl_fd)
{
    struct pollfd pfd;
    struct timespec ts = {0, 0};
    pfd.fd = (int) lkl_fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    long ret = lkl_syscall6(ctx->sysnrs->ppoll, (long) (uintptr_t) &pfd, 1,
                            (long) (uintptr_t) &ts, 0, 0, 0);
    if (ret < 0)
        return (int) (-ret);
    if (ret == 0)
        return 0;
    return (pfd.revents & (POLLOUT | POLLHUP | POLLERR)) ? 1 : 0;
}

static int shadow_lkl_identity(struct kbox_supervisor_ctx *ctx, long lkl_fd,
                               uint64_t *dev, uint64_t *ino)
{
    struct kbox_lkl_stat st;
    if (!ctx || !ctx->sysnrs || lkl_fd < 0)
        return 0;
    long r = kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &st);
    if (r < 0 || !(st.st_mode & 0100000))
        return 0;
    *dev = st.st_dev;
    *ino = st.st_ino;
    return 1;
}

void kbox_shadow_sync_lkl_file(struct kbox_supervisor_ctx *ctx, long lkl_fd)
{
    struct kbox_fd_entry *ents[64];
    uint64_t dev, ino;
    int n;
    if (!ctx || !ctx->fd_table || ctx->active_writeback_shadows <= 0)
        return;
    if (!shadow_lkl_identity(ctx, lkl_fd, &dev, &ino))
        return;
    n = kbox_fd_table_shadow_entries(ctx->fd_table, ents, 64);
    for (int i = 0; i < n; i++) {
        struct kbox_fd_entry *e = ents[i];
        if (e->lkl_fd == lkl_fd)
            continue;
        uint64_t edev, eino;
        if (!shadow_lkl_identity(ctx, e->lkl_fd, &edev, &eino))
            continue;
        if (edev == dev && eino == ino)
            (void) sync_shadow_writeback(ctx, e);
    }
}

void kbox_shadow_mirror_lkl_write(struct kbox_supervisor_ctx *ctx, long lkl_fd,
                                  long offset, const uint8_t *buf, size_t len)
{
    struct kbox_fd_entry *ents[64];
    uint64_t dev, ino;
    int n;
    if (!ctx || !ctx->fd_table || ctx->active_writeback_shadows <= 0 ||
        !buf || len == 0 || offset < 0)
        return;
    if (!shadow_lkl_identity(ctx, lkl_fd, &dev, &ino))
        return;
    n = kbox_fd_table_shadow_entries(ctx->fd_table, ents, 64);
    for (int i = 0; i < n; i++) {
        struct kbox_fd_entry *e = ents[i];
        uint64_t edev, eino;
        if (!shadow_lkl_identity(ctx, e->lkl_fd, &edev, &eino))
            continue;
        if (edev != dev || eino != ino)
            continue;
        size_t done = 0;
        while (done < len) {
            ssize_t pw = pwrite(e->shadow_sp, buf + done, len - done, offset + (long) done);
            if (pw <= 0)
                break;
            done += (size_t) pw;
        }
    }
}

static struct kbox_dispatch forward_read_like_ex(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int is_pread,
    int allow_defer)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);
    /* Same as the write path: a bridged socket's guest FD is a real host FD
     * tracked by host_fd, so hand read() straight to the host. */
    if (lkl_fd < 0 && kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0)
        return kbox_dispatch_continue();

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0) {
        if (untracked_real_fd(req, fd))
            return kbox_dispatch_continue();
        return kbox_dispatch_errno(EBADF);
    }
    {
        struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
        if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
            return kbox_dispatch_continue();
    }
    {
        int shadow_rc = ensure_same_fd_shadow(ctx, req, fd, lkl_fd);
        if (shadow_rc > 0) {
            struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
            if (entry && entry->host_fd == KBOX_FD_LOCAL_ONLY_SHADOW) {
                return forward_local_shadow_read_like(req, ctx, entry, lkl_fd,
                                                      is_pread);
            }
            return kbox_dispatch_continue();
        }
    }

    kbox_shadow_sync_lkl_file(ctx, lkl_fd);

    uint64_t remote_buf = kbox_syscall_request_arg(req, 1);
    int64_t count_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (count_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t count = (size_t) count_raw;

    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);
    if (count == 0)
        return kbox_dispatch_value(0);

    {
        struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
        if (entry && entry->lkl_tty && !is_pread) {
            int ready = lkl_tty_read_ready(ctx, lkl_fd);
            if (ready < 0)
                return kbox_dispatch_errno(ready);
            if (ready == 0) {
                long fl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
                if (fl >= 0 && (fl & O_NONBLOCK))
                    return kbox_dispatch_errno(EAGAIN);
                if (allow_defer) {
                    struct kbox_pending_request *pe =
                        alloc_pending_slot(ctx->pending_reads);
                    if (pe &&
                        kbox_pending_begin(pe, req, -1, dispatch_now_ms()) ==
                            0) {
                        ctx->pending_reads_active++;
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

        long ret;
        if (is_pread) {
            long offset = to_c_long_arg(kbox_syscall_request_arg(req, 3));
            long pread_off;
            if (__builtin_add_overflow(offset, (long) total, &pread_off)) {
                if (total == 0)
                    return kbox_dispatch_errno(EOVERFLOW);
                break;
            }
            ret = kbox_lkl_pread64(ctx->sysnrs, lkl_fd, scratch,
                                   (long) chunk_len, pread_off);
        } else {
            ret = kbox_lkl_read(ctx->sysnrs, lkl_fd, scratch, (long) chunk_len);
        }

        if (ret < 0) {
            if (total == 0)
                return kbox_dispatch_errno((int) (-ret));
            break;
        }

        size_t n = (size_t) ret;
        if (n == 0)
            break;

        uint64_t remote;
        if (__builtin_add_overflow(remote_buf, (uint64_t) total, &remote)) {
            if (total == 0)
                return kbox_dispatch_errno(EFAULT);
            break;
        }
        if (ctx->verbose) {
            fprintf(
                stderr,
                "kbox: %s fd=%ld lkl_fd=%ld remote=0x%llx chunk=%zu ret=%ld\n",
                is_pread ? "pread64" : "read", fd, lkl_fd,
                (unsigned long long) remote, chunk_len, ret);
        }
        int wrc = guest_mem_write(ctx, pid, remote, scratch, n);
        if (wrc < 0) {
            return kbox_dispatch_errno(-wrc);
        }

        total += n;
        if (n < chunk_len)
            break;
    }

    return kbox_dispatch_value((int64_t) total);
}


static struct kbox_dispatch forward_read_like(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int is_pread)
{
    return forward_read_like_ex(req, ctx, is_pread, 1);
}

/* forward_write. */

static struct kbox_dispatch forward_write_ex(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int allow_defer)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);

    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);
    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG write fd=%ld lkl=%ld\n", fd, lkl_fd);

    if (kbox_net_debug_enabled() && fd >= 14)
        fprintf(stderr, "NETDBG read fd=%ld lkl=%ld bridged=%ld\n",
                fd, lkl_fd,
                (long) kbox_fd_table_find_by_host_fd(ctx->fd_table, fd));

    /* A shadow-bridged socket hands the guest a real host FD (ADDFD) that is
     * tracked by host_fd, not by lkl_fd.  Without this the fd looked
     * untracked and every write()/read() on a connected socket failed with
     * EBADF (busybox nslookup: "write to '10.0.2.3': Bad file descriptor"). */
    if (lkl_fd < 0 && kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0)
        return kbox_dispatch_continue();

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        return kbox_dispatch_continue();

    invalidate_stat_cache_fd(ctx, lkl_fd);

    int mirror_host = kbox_fd_table_mirror_tty(ctx->fd_table, fd);

    uint64_t remote_buf = kbox_syscall_request_arg(req, 1);
    int64_t count_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (count_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t count = (size_t) count_raw;

    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);
    if (count == 0)
        return kbox_dispatch_value(0);

    {
        struct kbox_fd_entry *tentry = fd_table_entry(ctx->fd_table, fd);
        if (tentry && tentry->lkl_tty) {
            int ready = lkl_tty_write_ready(ctx, lkl_fd);
            if (ready < 0)
                return kbox_dispatch_errno(ready);
            if (ready == 0) {
                long fl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
                if (fl >= 0 && (fl & O_NONBLOCK))
                    return kbox_dispatch_errno(EAGAIN);
                if (allow_defer) {
                    struct kbox_pending_request *pe =
                        alloc_pending_slot(ctx->pending_writes);
                    if (pe &&
                        kbox_pending_begin(pe, req, -1, dispatch_now_ms()) ==
                            0) {
                        ctx->pending_writes_active++;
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

    pid_t pid = kbox_syscall_request_pid(req);
    size_t max_count = 1024 * 1024;
    if (count > max_count)
        count = max_count;

    size_t total = 0;
    uint8_t *scratch = dispatch_scratch;
    long shadow_wr_off = -1;
    if (ctx->active_writeback_shadows > 0 && !(entry && entry->lkl_tty))
        shadow_wr_off = kbox_lkl_lseek(ctx->sysnrs, lkl_fd, 0, SEEK_CUR);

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

        long tty_saved_fl = -1;
        if (entry && entry->lkl_tty) {
            long fl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
            if (fl >= 0 && !(fl & O_NONBLOCK) &&
                kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL,
                               fl | O_NONBLOCK) == 0)
                tty_saved_fl = fl;
        }
        long ret =
            kbox_lkl_write(ctx->sysnrs, lkl_fd, scratch, (long) chunk_len);
        if (tty_saved_fl >= 0)
            (void) kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_SETFL, tty_saved_fl);
        if (ret < 0) {
            if (total == 0 && ret == -EAGAIN && allow_defer &&
                entry && entry->lkl_tty) {
                struct kbox_pending_request *pe =
                    alloc_pending_slot(ctx->pending_writes);
                if (pe &&
                    kbox_pending_begin(pe, req, -1, dispatch_now_ms()) == 0) {
                    ctx->pending_writes_active++;
                    struct kbox_dispatch def = {
                        .kind = KBOX_DISPATCH_DEFER,
                        .val = 0,
                        .error = 0,
                    };
                    return def;
                }
            }
            if (total == 0)
                return kbox_dispatch_errno((int) (-ret));
            break;
        }

        size_t n = (size_t) ret;

        if (shadow_wr_off >= 0 && n > 0)
            kbox_shadow_mirror_lkl_write(ctx, lkl_fd,
                                         shadow_wr_off + (long) total,
                                         scratch, n);

        /* Mirror to host stdout if this is a TTY fd.  The guest fd
         * is a virtual number (4096+) that does not exist on the
         * host side, so we write to stdout instead.
         */
        if (mirror_host && n > 0) {
            ssize_t written = write(STDOUT_FILENO, scratch, n);
            (void) written;
        }

        total += n;
        if (n < chunk_len)
            break;
    }

    if (total > 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_value((int64_t) total);
}


static struct kbox_dispatch forward_write(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_write_ex(req, ctx, 1);
}

/* forward_sendfile. */

/* Emulate sendfile(out_fd, in_fd, *offset, count).
 *
 * If both FDs are host-visible (shadow memfds, stdio, or other host FDs
 * not in the virtual table), let the host kernel handle it via CONTINUE.
 * Otherwise, emulate via LKL read + host/LKL write.
 *
 * busybox cat uses sendfile and some builds loop on ENOSYS instead of
 * falling back to read+write, so returning ENOSYS is not viable.
 */
static struct kbox_dispatch forward_sendfile(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long out_fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long in_fd = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    uint64_t offset_ptr = kbox_syscall_request_arg(req, 2);
    if (kbox_fd_table_is_opath(ctx->fd_table, in_fd) ||
        kbox_fd_table_is_opath(ctx->fd_table, out_fd))
        return kbox_dispatch_errno(EBADF);
    int64_t count_raw = to_c_long_arg(kbox_syscall_request_arg(req, 3));

    long in_lkl = kbox_fd_table_get_lkl(ctx->fd_table, in_fd);
    long out_lkl = kbox_fd_table_get_lkl(ctx->fd_table, out_fd);

    /* Resolve shadow FDs: if in_fd is a host FD injected via ADDFD (shadow
     * memfd), find_by_host_fd locates the virtual entry that holds the LKL
     * FD for the same file.
     */
    if (in_lkl < 0) {
        long vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, in_fd);
        if (vfd >= 0)
            in_lkl = kbox_fd_table_get_lkl(ctx->fd_table, vfd);
    }
    if (out_lkl < 0) {
        long vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, out_fd);
        if (vfd >= 0)
            out_lkl = kbox_fd_table_get_lkl(ctx->fd_table, vfd);
    }

    if (kbox_net_debug_enabled())
        fprintf(stderr,
                "NETDBG sendfile in=%ld(lkl=%ld) out=%ld(lkl=%ld) count=%lld\n",
                in_fd, in_lkl, out_fd, out_lkl, (long long) count_raw);

    /* Both FDs have no LKL backing: the host kernel handles sendfile
     * if both are known host FDs. Deny if either is in a denied range.
     */
    if (in_lkl < 0 && out_lkl < 0) {
        if (fd_should_deny_io(in_fd, in_lkl) ||
            fd_should_deny_io(out_fd, out_lkl))
            return kbox_dispatch_errno(EBADF);
        return kbox_dispatch_continue();
    }

    /* At least one FD is virtual/LKL-backed: emulate via read + write.
     * Source must have an LKL FD for emulation; host-passthrough sources
     * cannot be read via LKL.
     */
    if (in_lkl < 0)
        return kbox_dispatch_errno(EBADF);

    if (count_raw <= 0)
        return kbox_dispatch_value(0);
    size_t count = (size_t) count_raw;
    if (count > 1024 * 1024)
        count = 1024 * 1024;

    /* Read optional offset from tracee memory. */
    pid_t pid = kbox_syscall_request_pid(req);
    off_t offset = 0;
    int has_offset = (offset_ptr != 0);
    if (has_offset) {
        int rc = guest_mem_read(ctx, pid, offset_ptr, &offset, sizeof(offset));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }

    uint8_t *scratch = dispatch_scratch;

    /* Destination without LKL backing (a guest pipe): the fd number is only
     * valid inside the tracee, so write through a supervisor copy of it. */
    int sv_out_fd = -1;
    if (out_lkl < 0) {
        sv_out_fd = dup_tracee_fd(pid, (int) out_fd);
        if (sv_out_fd < 0)
            return kbox_dispatch_errno(-sv_out_fd);
    }

    size_t total = 0;

    while (total < count) {
        size_t chunk = KBOX_IO_CHUNK_LEN;
        if (chunk > count - total)
            chunk = count - total;

        /* Read from source (LKL fd). */
        long nr;
        if (has_offset) {
            long pread_off;
            if (__builtin_add_overflow(offset, (long) total, &pread_off)) {
                if (total == 0)
                    return kbox_dispatch_errno(EOVERFLOW);
                break;
            }
            nr = kbox_lkl_pread64(ctx->sysnrs, in_lkl, scratch, (long) chunk,
                                  pread_off);
        } else {
            nr = kbox_lkl_read(ctx->sysnrs, in_lkl, scratch, (long) chunk);
        }

        if (nr < 0) {
            if (total == 0)
                return kbox_dispatch_errno((int) (-nr));
            break;
        }
        if (nr == 0)
            break;

        size_t n = (size_t) nr;

        /* Write to destination, looping on short writes. */
        size_t written = 0;
        while (written < n) {
            if (out_lkl >= 0) {
                long wr =
                    kbox_lkl_write(ctx->sysnrs, out_lkl, scratch + written,
                                   (long) (n - written));
                if (wr <= 0) {
                    if (total + written == 0)
                        return kbox_dispatch_errno(wr < 0 ? (int) (-wr) : EIO);
                    total += written;
                    goto done;
                }
                written += (size_t) wr;
            } else {
                ssize_t wr =
                    write(sv_out_fd, scratch + written, n - written);
                if (wr < 0 && errno == EINTR)
                    continue;
                if (wr <= 0) {
                    if (total + written == 0) {
                        int err = wr < 0 ? errno : EIO;

                        close(sv_out_fd);
                        return kbox_dispatch_errno(err);
                    }
                    total += written;
                    goto done;
                }
                written += (size_t) wr;
            }
        }

        total += written;
        if (n < chunk)
            break;
    }

done:
    if (sv_out_fd >= 0)
        close(sv_out_fd);

    /* Update offset in tracee memory if provided.  Best-effort: data has
     * already been transferred, so return the byte count even if the
     * offset writeback fails (avoids data duplication on retry).
     */
    if (has_offset && total > 0) {
        off_t new_off;
        if (!__builtin_add_overflow(offset, (off_t) total, &new_off))
            guest_mem_write(ctx, pid, offset_ptr, &new_off, sizeof(new_off));
    }

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG sendfile done total=%zu\n", total);

    return kbox_dispatch_value((int64_t) total);
}

/* forward_lseek. */

static struct kbox_dispatch forward_lseek(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    {
        struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
        if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
            return kbox_dispatch_continue();
    }
    {
        int shadow_rc = ensure_same_fd_shadow(ctx, req, fd, lkl_fd);
        if (shadow_rc > 0) {
            struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
            if (entry && entry->host_fd == KBOX_FD_LOCAL_ONLY_SHADOW)
                return forward_local_shadow_lseek(req, ctx, entry, lkl_fd);
            return kbox_dispatch_continue();
        }
    }

    long off = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long whence = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long ret = kbox_lkl_lseek(ctx->sysnrs, lkl_fd, off, whence);
    if (ctx->verbose) {
        fprintf(stderr,
                "kbox: lseek fd=%ld lkl_fd=%ld off=%ld whence=%ld ret=%ld\n",
                fd, lkl_fd, off, whence, ret);
    }
    return kbox_dispatch_from_lkl(ret);
}

static int find_available_tracee_fd(pid_t pid, int minfd);
static void cleanup_replaced_fd_tracking(struct kbox_supervisor_ctx *ctx,
                                         long fd);

static struct kbox_dispatch forward_statfs(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    int rc = translate_request_path(req, ctx, 0, NULL, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    if (should_continue_virtual_path(ctx, req, 0, translated) ||
        kbox_is_tty_like_path(translated))
        return kbox_dispatch_continue();
    uint64_t remote = kbox_syscall_request_arg(req, 1);
    if (remote == 0)
        return kbox_dispatch_errno(EFAULT);
    struct statfs sfs;
    memset(&sfs, 0, sizeof(sfs));
    long ret = kbox_lkl_statfs(ctx->sysnrs, translated, &sfs);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    int wrc = guest_mem_write(ctx, kbox_syscall_request_pid(req), remote, &sfs,
                              sizeof(sfs));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    return kbox_dispatch_value(0);
}

/* forward_fstatfs.  Virtual FDs have no host descriptor, so CONTINUE handed the
 * host kernel a number that does not exist there and every fstatfs() came back
 * EBADF (measured with lockprobe on WSL and Altare).  Answer from LKL instead.
 */
static struct kbox_dispatch forward_fstatfs(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t buf_addr = (uint64_t) kbox_syscall_request_arg(req, 1);
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    pid_t pid = kbox_syscall_request_pid(req);
    struct statfs sfs;
    long ret;

    /* Host-passthrough and shadow-socket FDs do have a real descriptor. */
    if (lkl_fd < 0)
        return kbox_dispatch_continue();

    ret = kbox_lkl_fstatfs(ctx->sysnrs, lkl_fd, &sfs);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    if (guest_mem_write(ctx, pid, buf_addr, &sfs, sizeof(sfs)) < 0)
        return kbox_dispatch_errno(EFAULT);
    return kbox_dispatch_value(0);
}

/* forward_fcntl. */

static struct kbox_dispatch forward_fcntl(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (kbox_fd_table_is_opath(ctx->fd_table, fd)) {
        long ocmd = to_c_long_arg(kbox_syscall_request_arg(req, 1));
        if (ocmd == F_GETFL)
            return kbox_dispatch_value(O_PATH);
        if (ocmd == F_SETFL)
            return kbox_dispatch_value(0);
    }
    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY) {
        long pt_cmd = to_c_long_arg(kbox_syscall_request_arg(req, 1));
        if (pt_cmd == F_DUPFD || pt_cmd == F_DUPFD_CLOEXEC) {
            /* Emulate F_DUPFD on host-passthrough FD: get a supervisor copy
             * via pidfd_getfd, inject at the first free tracee FD >= minfd,
             * and track the result.
             */
            long minfd = to_c_long_arg(kbox_syscall_request_arg(req, 2));
            uint32_t af = (pt_cmd == F_DUPFD_CLOEXEC) ? O_CLOEXEC : 0;
            int target_fd;

            if (minfd < 0)
                return kbox_dispatch_errno(EINVAL);
            target_fd = find_available_tracee_fd(kbox_syscall_request_pid(req),
                                                 (int) minfd);
            /* An outer ptracer (proot) refuses pidfd_getfd, so the supervisor
             * cannot probe the tracee's descriptor table.  The FD is real, so let
             * the kernel do the F_DUPFD itself. */
            if (target_fd == -EPERM) {
                /* The kernel allocates the lowest free FD >= minfd, which is
                 * minfd itself here because the caller asked for a high one. */
                track_host_passthrough_fd(ctx->fd_table, (int) minfd);
                return kbox_dispatch_continue();
            }
            if (target_fd < 0)
                return kbox_dispatch_errno(-target_fd);

            int copy = dup_tracee_fd_alt(ctx,
                                         kbox_syscall_request_pid(req),
                                         (int) fd);

            /* Same reason as above: the outer ptracer refuses pidfd_getfd. */
            if (copy == -EPERM) {
                track_host_passthrough_fd(ctx->fd_table, (int) minfd);
                return kbox_dispatch_continue();
            }
            if (copy < 0)
                return kbox_dispatch_errno(-copy);
            int tracee_new = request_addfd_at(ctx, req, copy, target_fd, af);
            close(copy);
            if (tracee_new < 0)
                return kbox_dispatch_errno(-tracee_new);
            track_host_passthrough_fd(ctx->fd_table, tracee_new);
            if (kbox_fd_table_is_opath(ctx->fd_table, fd))
                kbox_fd_table_set_opath(ctx->fd_table, tracee_new, 1);
            if (pt_cmd == F_DUPFD_CLOEXEC)
                kbox_fd_table_set_cloexec(ctx->fd_table, tracee_new, 1);
            return kbox_dispatch_value(tracee_new);
        }
        if (pt_cmd == F_SETFD) {
            long carg = to_c_long_arg(kbox_syscall_request_arg(req, 2));
            kbox_fd_table_set_cloexec(ctx->fd_table, fd,
                                      (carg & FD_CLOEXEC) ? 1 : 0);
        }
        return kbox_dispatch_continue();
    }

    if (lkl_fd < 0) {
        /* Shadow socket: handle F_DUPFD* and F_SETFL. */
        long svfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
        if (svfd >= 0) {
            long scmd = to_c_long_arg(kbox_syscall_request_arg(req, 1));
            if (scmd == F_DUPFD || scmd == F_DUPFD_CLOEXEC) {
                long minfd = to_c_long_arg(kbox_syscall_request_arg(req, 2));
                /* When minfd > 0, skip ADDFD (can't honor the minimum)
                 * and let CONTINUE handle it correctly.  The dup is
                 * untracked but no FD leaks.
                 */
                struct kbox_fd_entry *orig = NULL;
                if (minfd > 0)
                    goto fcntl_shadow_continue;
                orig = fd_table_entry(ctx->fd_table, svfd);
                if (orig && orig->shadow_sp >= 0) {
                    uint32_t af = (scmd == F_DUPFD_CLOEXEC) ? O_CLOEXEC : 0;
                    int nh = kbox_inject_shadow_socket_fd(ctx, req,
                                                          orig->shadow_sp, af);
                    if (nh >= 0) {
                        long nv = kbox_fd_table_insert(ctx->fd_table,
                                                       orig->lkl_fd, 0);
                        if (nv < 0)
                            return kbox_dispatch_errno(EMFILE);
                        kbox_fd_table_set_host_fd(ctx->fd_table, nv, nh);
                        /* Clear stale SHADOW_ONLY at the ADDFD-allocated FD
                         * so resolve_lkl_socket finds the shadow socket.
                         */
                        {
                            struct kbox_fd_entry *stale =
                                fd_table_entry(ctx->fd_table, nh);
                            if (stale && nh != nv &&
                                stale->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
                                kbox_fd_table_remove(ctx->fd_table, nh);
                        }
                        int ns = dup(orig->shadow_sp);
                        if (ns < 0) {
                            int saved_errno = errno;
                            kbox_fd_table_remove(ctx->fd_table, nv);
                            return kbox_dispatch_errno(saved_errno);
                        }
                        struct kbox_fd_entry *ne = NULL;
                        ne = fd_table_entry(ctx->fd_table, nv);
                        if (ne) {
                            ne->shadow_sp = ns;
                            kbox_fd_shadow_transition(ne, orig->shadow_materialization);
                            kbox_fd_entry_sync_lifecycle(ne);
                            if (scmd == F_DUPFD_CLOEXEC)
                                ne->cloexec = 1;
                        } else {
                            close(ns);
                        }
                        return kbox_dispatch_value((int64_t) nh);
                    }
                }
            }
            if (scmd == F_SETFL) {
                long sarg = to_c_long_arg(kbox_syscall_request_arg(req, 2));
                long slkl = kbox_fd_table_get_lkl(ctx->fd_table, svfd);
                if (slkl >= 0)
                    kbox_lkl_fcntl(ctx->sysnrs, slkl, F_SETFL, sarg);
            }
            if (scmd == F_SETFD) {
                /* Keep fd-table cloexec in sync with host kernel. */
                long sarg = to_c_long_arg(kbox_syscall_request_arg(req, 2));
                kbox_fd_table_set_cloexec(ctx->fd_table, svfd,
                                          (sarg & FD_CLOEXEC) ? 1 : 0);
            }
            goto fcntl_shadow_continue;
        }
        if (!fd_should_deny_io(fd, lkl_fd))
            goto fcntl_shadow_continue;
        return kbox_dispatch_errno(EBADF);
    fcntl_shadow_continue:
        return kbox_dispatch_continue();
    }

    long cmd = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long arg = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    if (cmd == F_GETFD) {
        struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
        return kbox_dispatch_value((entry && entry->cloexec) ? FD_CLOEXEC : 0);
    }
    if (cmd == F_SETFD) {
        kbox_fd_table_set_cloexec(ctx->fd_table, fd,
                                  (arg & FD_CLOEXEC) ? 1 : 0);
        return kbox_dispatch_value(0);
    }

    if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
        long ret = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, cmd, arg);
        if (ret < 0)
            return kbox_dispatch_errno((int) (-ret));

        int mirror = kbox_fd_table_mirror_tty(ctx->fd_table, fd);
        long new_vfd = kbox_fd_table_insert(ctx->fd_table, ret, mirror);
        if (new_vfd < 0) {
            lkl_close_and_invalidate(ctx, ret);
            return kbox_dispatch_errno(EMFILE);
        }
        if (cmd == F_DUPFD_CLOEXEC)
            kbox_fd_table_set_cloexec(ctx->fd_table, new_vfd, 1);
        if (kbox_fd_table_is_opath(ctx->fd_table, fd))
            kbox_fd_table_set_opath(ctx->fd_table, new_vfd, 1);
        return kbox_dispatch_value((int64_t) new_vfd);
    }

    /* F_SETFL: translate host open flags to LKL before forwarding. */
    if (cmd == F_SETFL)
        arg = host_to_lkl_open_flags(arg);

    /* Lock commands carry a struct flock pointer.  LKL runs in the supervisor's
     * address space, so a guest pointer passed through unchanged points at kbox's
     * own memory; apk 3.x locks its database with fcntl and got EBADF from that
     * ("Unable to lock database: Bad file descriptor").  Marshal the struct.
     */
    if (cmd == F_SETLK || cmd == F_SETLKW || cmd == F_GETLK
#ifdef F_OFD_SETLK
        || cmd == F_OFD_SETLK || cmd == F_OFD_SETLKW || cmd == F_OFD_GETLK
#endif
    ) {
        struct flock fl;
        pid_t lpid = kbox_syscall_request_pid(req);
        int is_get = (cmd == F_GETLK) || (cmd == F_OFD_GETLK);

        if (arg == 0)
            return kbox_dispatch_errno(EFAULT);
        if (guest_mem_read(ctx, lpid, (uint64_t) arg, &fl, sizeof(fl)) < 0)
            return kbox_dispatch_errno(EFAULT);

        long lret = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, cmd, (long) &fl);

        /* A filesystem with no lock support must not block the guest: the
         * container has a single writer, so report the lock as granted.
         */
        if (lret == -ENOSYS || lret == -ENOLCK || lret == -EINVAL ||
            lret == -EPERM || lret == -EACCES)
            lret = 0;
        if (is_get && lret >= 0)
            guest_mem_write(ctx, lpid, (uint64_t) arg, &fl, sizeof(fl));
        return kbox_dispatch_from_lkl(lret);
    }

    long ret = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, cmd, arg);

    /* F_GETFL: translate LKL open flags back to host before returning. */
    if (cmd == F_GETFL && ret >= 0)
        ret = lkl_to_host_open_flags(ret);

    return kbox_dispatch_from_lkl(ret);
}

/* Obtain a supervisor-side copy of a tracee FD that shares the same file
 * description.  Uses pidfd_getfd (Linux 5.6+) which preserves the file
 * description identity (same position, flags, etc.) -- unlike
 * open(/proc/pid/fd/N) which creates a new description.
 * Returns a supervisor FD on success, -errno on failure.
 */
int dup_tracee_fd(pid_t pid, int tracee_fd)
{
    int pidfd = (int) syscall(__NR_pidfd_open, (int) pid, (unsigned int) 0);
    if (pidfd < 0)
        return -errno;
    int copy = (int) syscall(__NR_pidfd_getfd, pidfd, (unsigned int) tracee_fd,
                             (unsigned int) 0);
    int saved_errno = errno;
    close(pidfd);
    if (copy < 0)
        return -saved_errno;
    return copy;
}

/* Temporary duplicate of a tracee pipe/file fd via /proc for mixed poll.
 * Works where pidfd_getfd is blocked (Altare). The opened mode selects the
 * pipe direction: O_WRONLY only when the caller polls for POLLOUT alone.
 */
static int dup_tracee_fd_proc(pid_t pid, int tracee_fd, short events)
{
    char path[64];
    char fi[64];
    char line[256];
    int flags = O_CLOEXEC;
    int acc = -1;
    int nonblock = 0;
    FILE *f;

    snprintf(fi, sizeof(fi), "/proc/%d/fdinfo/%d", (int) pid, tracee_fd);
    f = fopen(fi, "r");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            unsigned int v;

            if (sscanf(line, "flags: %o", &v) == 1) {
                acc = (int) (v & O_ACCMODE);
                nonblock = (v & O_NONBLOCK) ? 1 : 0;
                break;
            }
        }
        fclose(f);
    }
    if (acc == O_WRONLY)
        flags |= O_WRONLY;
    else if (acc == O_RDWR)
        flags |= O_RDWR;
    else if (acc == O_RDONLY)
        flags |= O_RDONLY;
    else if ((events & POLLOUT) && !(events & POLLIN))
        flags |= O_WRONLY;
    else
        flags |= O_RDONLY;
    if (nonblock)
        flags |= O_NONBLOCK;
    snprintf(path, sizeof(path), "/proc/%d/fd/%d", (int) pid, tracee_fd);
    return open(path, flags);
}

/* Duplicate a tracee host fd without pidfd_getfd (blocked on Altare).
 * Order: pidfd_getfd -> supervisor sup_fd dup -> /proc/<pid>/fd open.
 * Returns a new supervisor fd (caller closes) or negative errno.
 */
static int dup_tracee_fd_alt(struct kbox_supervisor_ctx *ctx, pid_t pid,
                             int tracee_fd)
{
    int copy = dup_tracee_fd(pid, tracee_fd);
    long sup;

    if (copy >= 0)
        return copy;
    sup = kbox_fd_table_get_sup_fd(ctx->fd_table, tracee_fd);
    if (sup >= 0) {
        int d = fcntl((int) sup, F_DUPFD_CLOEXEC, 0);

        if (d >= 0)
            return d;
    }
    copy = dup_tracee_fd_proc(pid, tracee_fd, POLLIN);
    if (copy >= 0)
        return copy;
    return -EPERM;
}

int kbox_dup_tracee_fd_alt(struct kbox_supervisor_ctx *ctx, pid_t pid,
                           int tracee_fd)
{
    return dup_tracee_fd_alt(ctx, pid, tracee_fd);
}

/* pidfd_getfd is refused by proot (EPERM); find a free tracee FD by reading
 * /proc/<pid>/fd instead, so F_DUPFD can still be emulated accurately. */
static int find_available_tracee_fd_proc(pid_t pid, int minfd)
{
    const int limit = 65536;
    char dirp[64];
    unsigned char used[limit / 8];
    DIR *d;
    struct dirent *de;
    int candidate;

    memset(used, 0, sizeof(used));
    snprintf(dirp, sizeof(dirp), "/proc/%d/fd", (int) pid);
    d = opendir(dirp);
    if (!d)
        return -errno;
    while ((de = readdir(d)) != NULL) {
        int n = atoi(de->d_name);
        if (n >= 0 && n < limit)
            used[n >> 3] |= (unsigned char) (1u << (n & 7));
    }
    closedir(d);
    for (candidate = minfd; candidate < limit; candidate++)
        if (!(used[candidate >> 3] & (1u << (candidate & 7))))
            return candidate;
    return -EMFILE;
}

static int find_available_tracee_fd(pid_t pid, int minfd)
{
    const int limit = 65536;
    int pidfd;

    if (minfd < 0)
        return -EINVAL;
    if (minfd >= limit)
        return -EINVAL;

    pidfd = (int) syscall(__NR_pidfd_open, (int) pid, (unsigned int) 0);
    if (pidfd < 0)
        return find_available_tracee_fd_proc(pid, minfd);

    for (int candidate = minfd; candidate < limit; candidate++) {
        int probe = (int) syscall(__NR_pidfd_getfd, pidfd,
                                  (unsigned int) candidate, (unsigned int) 0);
        if (probe >= 0) {
            close(probe);
            continue;
        }
        if (errno == EBADF) {
            close(pidfd);
            return candidate;
        }
        {
            int saved_errno = errno;
            close(pidfd);
            if (saved_errno == EPERM || saved_errno == ENOSYS)
                return find_available_tracee_fd_proc(pid, minfd);
            return -saved_errno;
        }
    }

    close(pidfd);
    return -EMFILE;
}

static void cleanup_replaced_fd_tracking(struct kbox_supervisor_ctx *ctx,
                                         long fd)
{
    long stale_lkl;
    long shadow_vfd;

    if (!ctx || !ctx->fd_table)
        return;

    stale_lkl = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (stale_lkl >= 0) {
        remove_fd_table_entry_with_writeback(ctx, fd);
        lkl_close_and_invalidate(ctx, stale_lkl);
    } else if (stale_lkl == KBOX_LKL_FD_SHADOW_ONLY) {
        remove_fd_table_entry_with_writeback(ctx, fd);
    }

    shadow_vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
    if (shadow_vfd >= 0) {
        struct kbox_fd_entry *se =
            fd_table_entry(ctx->fd_table, shadow_vfd);
        /* A tracked shadow socket can still be open in a forked child under
         * the same FD number after the parent dup2()s over its own copy
         * (busybox wget fork + dup2(pipe, sockfd) + ssl_client child).
         * Dropping the entry here deregistered the bridge and SIGPIPE'd the
         * child on its first TLS write.  Keep the socket bridge alive; it is
         * torn down when kbox exits. */
        if (!se || se->shadow_sp < 0) {
            long shadow_lkl =
                kbox_fd_table_get_lkl(ctx->fd_table, shadow_vfd);
            remove_fd_table_entry_with_writeback(ctx, shadow_vfd);
            if (shadow_lkl >= 0 &&
                kbox_fd_table_lkl_ref_count(ctx->fd_table, shadow_lkl) == 0) {
                kbox_net_deregister_socket((int) shadow_lkl);
                lkl_close_and_invalidate(ctx, shadow_lkl);
            }
        }
    }
}

static int dispatch_owner_dead(pid_t pid)
{
    char path[64], buf[160];
    int fd, n;

    if (pid <= 0)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 1;
    n = (int) read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 1;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ')
        return 1;
    return rp[2] == 'Z' || rp[2] == 'X' || rp[2] == 'x';
}

static void expire_owner_entries(struct kbox_supervisor_ctx *ctx, pid_t pid)
{
    if (!ctx || !ctx->fd_table)
        return;
    size_t n = 0;
    long *fds = kbox_fd_table_live_fds(ctx->fd_table, &n);
    for (size_t i = 0; i < n; i++) {
        struct kbox_fd_entry *e =
            kbox_fd_table_entry(ctx->fd_table, fds[i]);
        if (!e || e->lkl_fd < 0 || e->owner_pid != pid)
            continue;
        long lkl = e->lkl_fd;
        kbox_fd_table_remove(ctx->fd_table, fds[i]);
        if (kbox_fd_table_lkl_ref_count(ctx->fd_table, lkl) == 0) {
            kbox_net_deregister_socket((int) lkl);
            lkl_close_and_invalidate(ctx, lkl);
        }
    }
    free(fds);
}

/* Reap FD-table entries whose owning guest process has exited. */
void kbox_dispatch_expire_dead_owners(struct kbox_supervisor_ctx *ctx)
{
    pid_t seen[256];
    int nseen = 0;

    if (!ctx || !ctx->fd_table)
        return;
    size_t n = 0;
    long *fds = kbox_fd_table_live_fds(ctx->fd_table, &n);
    for (size_t i = 0; i < n && nseen < 256; i++) {
        struct kbox_fd_entry *e =
            kbox_fd_table_entry(ctx->fd_table, fds[i]);
        if (!e || e->lkl_fd < 0)
            continue;
        pid_t p = e->owner_pid;
        if (p <= 0)
            continue;
        int dup = 0;
        for (int j = 0; j < nseen; j++)
            if (seen[j] == p) {
                dup = 1;
                break;
            }
        if (!dup)
            seen[nseen++] = p;
    }
    free(fds);
    for (int j = 0; j < nseen; j++) {
        pid_t opid = seen[j];
        enum kbox_owner_liveness liveness =
            opid <= 0 ? KBOX_OWNER_UNKNOWN
                      : (dispatch_owner_dead(opid) ? KBOX_OWNER_DEAD
                                                   : KBOX_OWNER_ALIVE);
        if (liveness == KBOX_OWNER_DEAD)
            expire_owner_entries(ctx, opid);
    }
}

/* forward_dup. */

static struct kbox_dispatch forward_dup(const struct kbox_syscall_request *req,
                                        struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG dup fd=%ld lkl=%ld bridged=%ld\n",
                fd, lkl_fd,
                (long) kbox_fd_table_find_by_host_fd(ctx->fd_table, fd));

    /* A bridged socket's FD is a real host FD, so duplicate it in the
     * supervisor and hand the copy to the guest.  Merely letting the kernel
     * dup it left the new FD untracked, so later recvmsg()/recvfrom() calls on
     * it resolved to the LKL socket and raced the pump again (busybox wget
     * duplicates its resolver socket before reading: "bad address"). */
    if (kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0) {
        int copy = dup_tracee_fd(kbox_syscall_request_pid(req), (int) fd);
        int new_host;

        if (copy < 0)
            copy = dup((int) fd);
        if (copy < 0)
            return kbox_dispatch_errno(errno);

        new_host = kbox_inject_shadow_socket_fd(ctx, req, copy, 0);
        close(copy);
        if (new_host < 0)
            return kbox_dispatch_errno(-new_host);

        track_host_passthrough_fd(ctx->fd_table, new_host);
        return kbox_dispatch_value((int64_t) new_host);
    }

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY) {
        /* Emulate dup on a host-passthrough FD (pipe, stdio, eventfd, etc.)
         * by obtaining a supervisor copy via pidfd_getfd, injecting it into
         * the tracee via ADDFD, and tracking the result.  When pidfd_getfd
         * is blocked, fall back to a sup_fd dup or /proc open.
         */
        int copy = dup_tracee_fd_alt(ctx, kbox_syscall_request_pid(req),
                                     (int) fd);
        if (copy < 0) {
            if (copy == -EPERM)
                return kbox_dispatch_continue();
            return kbox_dispatch_errno(-copy);
        }
        int is_shadow_sock =
            kbox_fd_table_get_sup_fd(ctx->fd_table, fd) >= 0;
        int tracee_fd = is_shadow_sock
                            ? kbox_inject_shadow_socket_fd(ctx, req, copy, 0)
                            : request_addfd(ctx, req, copy, 0);
        close(copy);
        if (tracee_fd < 0)
            return kbox_dispatch_errno(-tracee_fd);
        track_host_passthrough_fd(ctx->fd_table, tracee_fd);
        return kbox_dispatch_value(tracee_fd);
    }

    if (lkl_fd < 0) {
        /* Check for shadow socket (tracee holds host_fd from ADDFD). */
        long orig_vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
        if (orig_vfd < 0) {
            if (!fd_should_deny_io(fd, lkl_fd))
                return kbox_dispatch_continue();
            return kbox_dispatch_errno(EBADF);
        }

        /* Shadow socket dup: inject a new copy of the socketpair end into
         * the tracee and track the new host_fd.
         */
        struct kbox_fd_entry *orig = NULL;
        orig = fd_table_entry(ctx->fd_table, orig_vfd);
        if (!orig || orig->shadow_sp < 0)
            return kbox_dispatch_continue();

        long orig_lkl = orig->lkl_fd;
        int new_host =
            kbox_inject_shadow_socket_fd(ctx, req, orig->shadow_sp, 0);
        if (new_host < 0)
            return kbox_dispatch_errno(-new_host);

        long new_vfd = kbox_fd_table_insert(ctx->fd_table, orig_lkl, 0);
        if (new_vfd < 0) {
            /* Can't track the FD; return error.  The tracee already has
             * the FD via ADDFD which we can't revoke, but returning
             * EMFILE tells the caller dup failed so it won't use it.
             */
            return kbox_dispatch_errno(EMFILE);
        }
        kbox_fd_table_set_host_fd(ctx->fd_table, new_vfd, new_host);
        {
            struct kbox_fd_entry *stale =
                fd_table_entry(ctx->fd_table, new_host);
            if (stale && new_host != new_vfd &&
                stale->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
                kbox_fd_table_remove(ctx->fd_table, new_host);
        }

        /* Propagate shadow_sp so chained dups work. */
        int new_sp = dup(orig->shadow_sp);
        if (new_sp >= 0) {
            struct kbox_fd_entry *ne = fd_table_entry(ctx->fd_table, new_vfd);
            if (ne) {
                ne->shadow_sp = new_sp;
                kbox_fd_shadow_transition(ne, orig->shadow_materialization);
                kbox_fd_entry_sync_lifecycle(ne);
            }
            else
                close(new_sp);
        }
        return kbox_dispatch_value((int64_t) new_host);
    }

    long ret = kbox_lkl_dup(ctx->sysnrs, lkl_fd);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    int mirror = kbox_fd_table_mirror_tty(ctx->fd_table, fd);
    long new_vfd = kbox_fd_table_insert(ctx->fd_table, ret, mirror);
    if (new_vfd < 0) {
        lkl_close_and_invalidate(ctx, ret);
        return kbox_dispatch_errno(EMFILE);
    }
    return kbox_dispatch_value((int64_t) new_vfd);
}

/* forward_dup2. */

static struct kbox_dispatch forward_dup2(const struct kbox_syscall_request *req,
                                         struct kbox_supervisor_ctx *ctx)
{
    long oldfd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long newfd = to_c_long_arg(kbox_syscall_request_arg(req, 1));

    long lkl_old = kbox_fd_table_get_lkl(ctx->fd_table, oldfd);

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG dup2 old=%ld new=%ld lkl_old=%ld bridged=%ld\n",
                oldfd, newfd, lkl_old,
                (long) kbox_fd_table_find_by_host_fd(ctx->fd_table, oldfd));

    /* Bridged sockets are real host FDs, except tracked shadow sockets
     * (shadow_sp >= 0): those need a shadow entry for the new FD too --
     * busybox wget dups the socket for its ssl_client TLS helper
     * (dup2(sock, 3)) and the helper then writes on fd 3.  Prefer the
     * shadow entry even if the low slot carries a SHADOW_ONLY marker from
     * another process's dup2 (kbox's FD table is global across forks). */
    long old_host_vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, oldfd);
    if (old_host_vfd >= 0) {
        struct kbox_fd_entry *old_ent =
            fd_table_entry(ctx->fd_table, old_host_vfd);
        if (!old_ent || old_ent->shadow_sp < 0)
            return kbox_dispatch_continue();
        lkl_old = -1; /* force the shadow-socket bookkeeping path below */
    }

    if (lkl_old == KBOX_LKL_FD_SHADOW_ONLY) {
        /* Emulate dup2 on a host-passthrough FD. Use pidfd_getfd to get
         * a supervisor copy sharing the same file description, then inject
         * at the target FD via ADDFD_AT.
         */
        if (oldfd == newfd)
            return kbox_dispatch_value((int64_t) newfd);
        int src_sup = (int) kbox_fd_table_get_sup_fd(ctx->fd_table, oldfd);
        int copy = dup_tracee_fd_alt(ctx, kbox_syscall_request_pid(req),
                                     (int) oldfd);

        /* proot refuses pidfd_getfd; both FDs are real, so the kernel can do the
         * dup and kbox records the target as a passthrough. */
        if (copy == -EPERM) {
            cleanup_replaced_fd_tracking(ctx, newfd);
            track_host_passthrough_fd(ctx->fd_table, newfd);
            if (src_sup >= 0) {
                int ns = dup(src_sup);
                if (ns >= 0)
                    kbox_fd_table_set_sup_fd(ctx->fd_table, newfd, ns);
            }
            return kbox_dispatch_continue();
        }
        if (copy < 0)
            return kbox_dispatch_errno(-copy);
        int injected = request_addfd_at(ctx, req, copy, (int) newfd, 0);
        close(copy);
        if (injected < 0)
            return kbox_dispatch_errno(-injected);
        cleanup_replaced_fd_tracking(ctx, newfd);
        track_host_passthrough_fd(ctx->fd_table, newfd);
        if (src_sup >= 0) {
            int ns = dup(src_sup);
            if (ns >= 0)
                kbox_fd_table_set_sup_fd(ctx->fd_table, newfd, ns);
        }
        return kbox_dispatch_value((int64_t) newfd);
    }

    if (lkl_old < 0) {
        /* Shadow socket dup2: dup2(fd, fd) must return fd unchanged. */
        if (oldfd == newfd)
            return kbox_dispatch_value((int64_t) newfd);

        long orig_vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, oldfd);
        if (orig_vfd >= 0) {
            struct kbox_fd_entry *orig =
                fd_table_entry(ctx->fd_table, orig_vfd);
            if (orig && orig->shadow_sp >= 0) {
                int new_host =
                    request_addfd_at(ctx, req, orig->shadow_sp, (int) newfd, 0);
                if (new_host >= 0) {
                    /* Remove any stale mapping at newfd (virtual or shadow). */
                    long stale = kbox_fd_table_get_lkl(ctx->fd_table, newfd);
                    if (stale >= 0) {
                        remove_fd_table_entry_with_writeback(ctx, newfd);
                        lkl_close_and_invalidate(ctx, stale);
                    } else {
                        long sv =
                            kbox_fd_table_find_by_host_fd(ctx->fd_table, newfd);
                        if (sv >= 0) {
                            long sl = kbox_fd_table_get_lkl(ctx->fd_table, sv);
                            remove_fd_table_entry_with_writeback(ctx, sv);
                            if (sl >= 0 &&
                                    kbox_fd_table_lkl_ref_count(ctx->fd_table, sl) == 0) {
                                    kbox_net_deregister_socket((int) sl);
                                    lkl_close_and_invalidate(ctx, sl);
                                }
                        }
                    }
                    long nv =
                        kbox_fd_table_insert(ctx->fd_table, orig->lkl_fd, 0);
                    if (nv < 0)
                        return kbox_dispatch_errno(EMFILE);
                    kbox_fd_table_set_host_fd(ctx->fd_table, nv, new_host);
                    int ns = dup(orig->shadow_sp);
                    if (ns < 0) {
                        int saved_errno = errno;
                        kbox_fd_table_remove(ctx->fd_table, nv);
                        return kbox_dispatch_errno(saved_errno);
                    }
                    struct kbox_fd_entry *ne2 = NULL;
                    ne2 = fd_table_entry(ctx->fd_table, nv);
                    if (ne2) {
                        ne2->shadow_sp = ns;
                        kbox_fd_shadow_transition(ne2, orig->shadow_materialization);
                        kbox_fd_entry_sync_lifecycle(ne2);
                    }
                    else
                        close(ns);
                    return kbox_dispatch_value((int64_t) newfd);
                }
            }
        }
        /* An FD that kbox never tracked is still a real descriptor in the
         * tracee (socketpair ends are handed straight to the guest, and wget
         * dups one for its TLS helper).  Let the kernel duplicate it instead of
         * failing with EBADF. */
        if (request_uses_trap_signals(req) && fcntl((int) oldfd, F_GETFD) >= 0) {
            cleanup_replaced_fd_tracking(ctx, newfd);
            return kbox_dispatch_continue();
        }
        if (!fd_should_deny_io(oldfd, lkl_old)) {
            cleanup_replaced_fd_tracking(ctx, newfd);
            return kbox_dispatch_continue();
        }
        return kbox_dispatch_errno(EBADF);
    }

    if (oldfd == newfd)
        return kbox_dispatch_value((int64_t) newfd);

    /* Dup first, then close the old mapping.  This preserves the old newfd
     * if the dup fails (e.g. EMFILE), matching dup2 atomicity semantics.
     */
    long ret = kbox_lkl_dup(ctx->sysnrs, lkl_old);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    long existing = remove_fd_table_entry_with_writeback(ctx, newfd);
    if (existing >= 0)
        lkl_close_and_invalidate(ctx, existing);

    int mirror = kbox_fd_table_mirror_tty(ctx->fd_table, oldfd);
    if (kbox_fd_table_insert_at(ctx->fd_table, newfd, ret, mirror) < 0) {
        lkl_close_and_invalidate(ctx, ret);
        return kbox_dispatch_errno(EBADF);
    }
    return kbox_dispatch_value((int64_t) newfd);
}

/* forward_dup3. */

static struct kbox_dispatch forward_dup3(const struct kbox_syscall_request *req,
                                         struct kbox_supervisor_ctx *ctx)
{
    long oldfd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long newfd = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    /* dup3 only accepts O_CLOEXEC; reject anything else per POSIX. */
    if (flags & ~((long) O_CLOEXEC))
        return kbox_dispatch_errno(EINVAL);

    long lkl_old = kbox_fd_table_get_lkl(ctx->fd_table, oldfd);

    if (lkl_old == KBOX_LKL_FD_SHADOW_ONLY) {
        if (oldfd == newfd)
            return kbox_dispatch_errno(EINVAL);
        uint32_t af = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;
        int src_sup = (int) kbox_fd_table_get_sup_fd(ctx->fd_table, oldfd);
        int copy = dup_tracee_fd_alt(ctx, kbox_syscall_request_pid(req),
                                     (int) oldfd);

        /* proot refuses pidfd_getfd; the kernel can duplicate the real FDs. */
        if (copy == -EPERM) {
            cleanup_replaced_fd_tracking(ctx, newfd);
            track_host_passthrough_fd(ctx->fd_table, newfd);
            if (src_sup >= 0) {
                int ns = dup(src_sup);
                if (ns >= 0)
                    kbox_fd_table_set_sup_fd(ctx->fd_table, newfd, ns);
            }
            return kbox_dispatch_continue();
        }
        if (copy < 0)
            return kbox_dispatch_errno(-copy);
        int injected = request_addfd_at(ctx, req, copy, (int) newfd, af);
        close(copy);
        if (injected < 0)
            return kbox_dispatch_errno(-injected);
        cleanup_replaced_fd_tracking(ctx, newfd);
        track_host_passthrough_fd(ctx->fd_table, newfd);
        if (src_sup >= 0) {
            int ns = dup(src_sup);
            if (ns >= 0)
                kbox_fd_table_set_sup_fd(ctx->fd_table, newfd, ns);
        }
        if (flags & O_CLOEXEC)
            kbox_fd_table_set_cloexec(ctx->fd_table, newfd, 1);
        return kbox_dispatch_value((int64_t) newfd);
    }

    if (lkl_old < 0) {
        /* Shadow socket dup3: dup3(fd, fd, ...) must return EINVAL. */
        if (oldfd == newfd) {
            if (kbox_fd_table_find_by_host_fd(ctx->fd_table, oldfd) >= 0)
                return kbox_dispatch_errno(EINVAL);
        }

        long orig_vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, oldfd);
        if (orig_vfd >= 0) {
            struct kbox_fd_entry *orig =
                fd_table_entry(ctx->fd_table, orig_vfd);
            if (orig && orig->shadow_sp >= 0) {
                uint32_t af = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;
                int new_host = request_addfd_at(ctx, req, orig->shadow_sp,
                                                (int) newfd, af);
                if (new_host >= 0) {
                    /* Remove stale mapping at newfd (virtual or shadow). */
                    long stale3 = kbox_fd_table_get_lkl(ctx->fd_table, newfd);
                    if (stale3 >= 0) {
                        remove_fd_table_entry_with_writeback(ctx, newfd);
                        lkl_close_and_invalidate(ctx, stale3);
                    } else {
                        long sv3 =
                            kbox_fd_table_find_by_host_fd(ctx->fd_table, newfd);
                        if (sv3 >= 0) {
                            long sl3 =
                                kbox_fd_table_get_lkl(ctx->fd_table, sv3);
                            remove_fd_table_entry_with_writeback(ctx, sv3);
                            if (sl3 >= 0 &&
                                kbox_fd_table_lkl_ref_count(ctx->fd_table, sl3) == 0) {
                                kbox_net_deregister_socket((int) sl3);
                                lkl_close_and_invalidate(ctx, sl3);
                            }
                        }
                    }
                    long nv =
                        kbox_fd_table_insert(ctx->fd_table, orig->lkl_fd, 0);
                    if (nv < 0)
                        return kbox_dispatch_errno(EMFILE);
                    kbox_fd_table_set_host_fd(ctx->fd_table, nv, new_host);
                    int ns3 = dup(orig->shadow_sp);
                    if (ns3 < 0) {
                        int saved_errno = errno;
                        kbox_fd_table_remove(ctx->fd_table, nv);
                        return kbox_dispatch_errno(saved_errno);
                    }
                    struct kbox_fd_entry *ne3 = NULL;
                    ne3 = fd_table_entry(ctx->fd_table, nv);
                    if (ne3) {
                        ne3->shadow_sp = ns3;
                        kbox_fd_shadow_transition(ne3, orig->shadow_materialization);
                        kbox_fd_entry_sync_lifecycle(ne3);
                        if (flags & O_CLOEXEC)
                            ne3->cloexec = 1;
                    } else {
                        close(ns3);
                    }
                    return kbox_dispatch_value((int64_t) newfd);
                }
            }
        }
        if (!fd_should_deny_io(oldfd, lkl_old)) {
            cleanup_replaced_fd_tracking(ctx, newfd);
            return kbox_dispatch_continue();
        }
        return kbox_dispatch_errno(EBADF);
    }

    if (oldfd == newfd)
        return kbox_dispatch_errno(EINVAL);

    long ret = kbox_lkl_dup(ctx->sysnrs, lkl_old);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    long existing = remove_fd_table_entry_with_writeback(ctx, newfd);
    if (existing >= 0)
        lkl_close_and_invalidate(ctx, existing);

    int mirror = kbox_fd_table_mirror_tty(ctx->fd_table, oldfd);
    if (kbox_fd_table_insert_at(ctx->fd_table, newfd, ret, mirror) < 0) {
        lkl_close_and_invalidate(ctx, ret);
        return kbox_dispatch_errno(EBADF);
    }
    if (flags & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, newfd, 1);
    return kbox_dispatch_value((int64_t) newfd);
}

/* forward_fstat. */

static struct kbox_dispatch forward_fstat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    /* If a shadow already exists (from a prior mmap), let the host handle
     * fstat against the memfd.  Do NOT create a shadow here; fstat is a
     * metadata query that LKL answers directly without the expensive
     * memfd_create + pread loop.
     */
    {
        struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
        if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
            return kbox_dispatch_continue();
        if (entry && entry->host_fd == KBOX_FD_LOCAL_ONLY_SHADOW)
            return forward_local_shadow_fstat(req, ctx, entry);
    }

    uint64_t remote_stat = kbox_syscall_request_arg(req, 1);
    if (remote_stat == 0)
        return kbox_dispatch_errno(EFAULT);

    /* Check the stat cache first to avoid an LKL round-trip. */
#if KBOX_STAT_CACHE_ENABLED
    for (int ci = 0; ci < KBOX_STAT_CACHE_MAX; ci++) {
        if (kbox_stat_cache_entry_valid(&ctx->stat_cache[ci]) &&
            ctx->stat_cache[ci].lkl_fd == lkl_fd) {
            int wrc = guest_mem_write_small_metadata(
                ctx, kbox_syscall_request_pid(req), remote_stat,
                &ctx->stat_cache[ci].st, sizeof(ctx->stat_cache[ci].st));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            return kbox_dispatch_value(0);
        }
    }
#endif

    struct kbox_lkl_stat kst;
    memset(&kst, 0, sizeof(kst));
    long ret = kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &kst);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    struct stat host_stat;
    kbox_lkl_stat_to_host(&kst, &host_stat);

    /* Insert into stat cache (overwrite oldest slot via round-robin). */
#if KBOX_STAT_CACHE_ENABLED
    {
        static unsigned stat_cache_rr;
        unsigned slot = stat_cache_rr % KBOX_STAT_CACHE_MAX;
        stat_cache_rr++;
        kbox_stat_cache_entry_set(&ctx->stat_cache[slot], lkl_fd, &host_stat);
    }
#endif

    int wrc = guest_mem_write_small_metadata(ctx, kbox_syscall_request_pid(req),
                                             remote_stat, &host_stat,
                                             sizeof(host_stat));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

/* forward_newfstatat. */

__attribute__((noinline)) static struct kbox_dispatch forward_newfstatat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    pid_t pid = kbox_syscall_request_pid(req);
    {
        uint64_t remote_stat = kbox_syscall_request_arg(req, 2);
        long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
        struct stat vst;
        if (remote_stat != 0 &&
            vproc_fd_link_stat_req(ctx, req, 1,
                                   !(flags & AT_SYMLINK_NOFOLLOW), &vst)) {
            int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat,
                                                     &vst, sizeof(vst));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            return kbox_dispatch_value(0);
        }
    }
    int vrc = vproc_resolve_relative(ctx, req, 0, 1, translated,
                                     sizeof(translated));
    if (vrc < 0)
        return kbox_dispatch_errno(-vrc);
    if (vrc > 0) {
        lkl_dirfd = AT_FDCWD_LINUX;
    } else {
        int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                           sizeof(translated), &lkl_dirfd);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }

    uint64_t remote_stat = kbox_syscall_request_arg(req, 2);
    if (remote_stat == 0)
        return kbox_dispatch_errno(EFAULT);

    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));

    (void) vproc_rewrite_dev_follow_alias(
        translated, sizeof(translated), !(flags & AT_SYMLINK_NOFOLLOW));
    if (!(flags & AT_SYMLINK_NOFOLLOW))
        (void) vproc_rewrite_magic_path(ctx, req, translated, sizeof(translated));
    {
        struct stat vst;
        int vr = virtual_proc_fill_stat(ctx, req, translated, &vst);
        if (vr < 0)
            return kbox_dispatch_errno(ENOENT);
        if (vr > 0) {
            int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat,
                                                     &vst, sizeof(vst));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            return kbox_dispatch_value(0);
        }
    }

    /* Host dirfd or virtual path: call host fstatat with a local path copy
     * to eliminate the TOCTOU window where a sibling thread could swap the
     * path between validation and the kernel re-read.
     */
    if (should_continue_for_dirfd(lkl_dirfd) ||
        should_continue_virtual_path(ctx, req, 1, translated)) {
        char sv_path[KBOX_MAX_PATH];
        int sv_dirfd = AT_FDCWD;
        translate_proc_self(translated, pid, sv_path, sizeof(sv_path));
        if (should_continue_for_dirfd(lkl_dirfd)) {
            long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
            sv_dirfd = dup_tracee_fd(pid, (int) raw_dirfd);
            if (sv_dirfd < 0)
                return kbox_dispatch_errno(-sv_dirfd);
        }
        struct stat host_stat;
        int host_rc = fstatat(sv_dirfd, sv_path, &host_stat, (int) flags);
        int saved = errno;
        if (sv_dirfd != AT_FDCWD)
            close(sv_dirfd);
        if (host_rc < 0)
            return kbox_dispatch_errno(saved);
        normalize_host_stat_if_needed(ctx, translated, &host_stat);
        int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat,
                                                 &host_stat, sizeof(host_stat));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
        return kbox_dispatch_value(0);
    }

    if (translated[0] != '\0' &&
        try_cached_shadow_stat_dispatch(ctx, translated, remote_stat, pid)) {
        return kbox_dispatch_value(0);
    }

    struct kbox_lkl_stat kst;
    memset(&kst, 0, sizeof(kst));

    long ret;
    if (translated[0] == '\0' && (flags & AT_EMPTY_PATH))
        ret = kbox_lkl_fstat(ctx->sysnrs, lkl_dirfd, &kst);
    else
        ret = kbox_lkl_newfstatat(ctx->sysnrs, lkl_dirfd, translated, &kst,
                                  flags);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    struct stat host_stat;
    kbox_lkl_stat_to_host(&kst, &host_stat);
    normalize_host_stat_if_needed(ctx, translated, &host_stat);

    int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat, &host_stat,
                                             sizeof(host_stat));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

/* Guest-thread local fast-path.  Handles syscalls that never touch LKL and
 * can be resolved on the calling thread without a service-thread round-trip.
 * Returns 1 if handled (result in *out), 0 if the caller must use the service
 * thread.  Safe to call from the SIGSYS handler or rewrite trampoline context.
 *
 * Three tiers:
 *   1. Pure emulation: cached constant values (getpid, getppid, gettid).
 *   2. Always-CONTINUE: host kernel handles the syscall unmodified.
 *   3. Conditional emulation: e.g. arch_prctl(SET_FS) in trap/rewrite.
 *
 * LKL-touching syscalls (stat, openat, read on LKL FDs, etc.) are NOT
 * handled here; they MUST go through the service thread.
 */
int kbox_dispatch_try_local_fast_path(const struct kbox_host_nrs *h,
                                      int nr,
                                      struct kbox_dispatch *out)
{
    if (!h || !out)
        return 0;

    /* Tier 1: pure emulation. */
    if (nr == h->getpid) {
        *out = kbox_dispatch_value(1);
        return 1;
    }
    if (nr == h->getppid) {
        *out = kbox_dispatch_value(0);
        return 1;
    }
    if (nr == h->gettid) {
        *out = kbox_dispatch_value(1);
        return 1;
    }

    /* Tier 2: always-CONTINUE; host kernel handles these directly. */
    if (nr == h->brk || nr == h->futex || nr == h->rseq ||
        nr == h->set_tid_address || nr == h->set_robust_list ||
        nr == h->mremap || nr == h->membarrier ||
        nr == h->madvise || nr == h->wait4 || nr == h->waitid ||
        nr == h->rt_sigreturn || nr == h->setitimer || nr == h->getitimer ||
        nr == h->setpgid || nr == h->getpgid || nr == h->getsid ||
        nr == h->setsid ||
        nr == h->sched_yield || nr == h->sched_setparam ||
        nr == h->sched_getparam || nr == h->sched_setscheduler ||
        nr == h->sched_getscheduler || nr == h->sched_get_priority_max ||
        nr == h->sched_get_priority_min || nr == h->getrlimit ||
        nr == h->getrusage || nr == h->nanosleep ||
        nr == h->clock_nanosleep ||
        nr == h->sysinfo) {
        *out = kbox_dispatch_continue();
        return 1;
    }

    return 0;
}

/* forward_statx. */

__attribute__((noinline)) static struct kbox_dispatch forward_statx(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    pid_t pid = kbox_syscall_request_pid(req);
    {
        int flags = (int) to_c_long_arg(kbox_syscall_request_arg(req, 2));
        uint64_t remote_statx = kbox_syscall_request_arg(req, 4);
        uint8_t vbuf[STATX_BUF_SIZE];
        if (remote_statx != 0 &&
            vproc_fd_link_statx_req(ctx, req, 1,
                                    !(flags & AT_SYMLINK_NOFOLLOW), vbuf,
                                    sizeof(vbuf))) {
            int wrc = guest_mem_write(ctx, pid, remote_statx, vbuf,
                                      sizeof(vbuf));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            return kbox_dispatch_value(0);
        }
    }
    int vrc = vproc_resolve_relative(ctx, req, 0, 1, translated,
                                     sizeof(translated));
    if (vrc < 0)
        return kbox_dispatch_errno(-vrc);
    if (vrc > 0) {
        lkl_dirfd = AT_FDCWD_LINUX;
    } else {
        int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                           sizeof(translated), &lkl_dirfd);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }

    int flags = (int) to_c_long_arg(kbox_syscall_request_arg(req, 2));
    unsigned mask = (unsigned) to_c_long_arg(kbox_syscall_request_arg(req, 3));
    uint64_t remote_statx = kbox_syscall_request_arg(req, 4);
    if (remote_statx == 0)
        return kbox_dispatch_errno(EFAULT);

    (void) vproc_rewrite_dev_follow_alias(
        translated, sizeof(translated), !(flags & AT_SYMLINK_NOFOLLOW));
    if (!(flags & AT_SYMLINK_NOFOLLOW))
        (void) vproc_rewrite_magic_path(ctx, req, translated, sizeof(translated));
    {
        uint8_t vbuf[STATX_BUF_SIZE];
        int vr = virtual_proc_fill_statx(ctx, req, translated, vbuf,
                                         sizeof(vbuf));
        if (vr < 0)
            return kbox_dispatch_errno(ENOENT);
        if (vr > 0) {
            int wrc = guest_mem_write(ctx, pid, remote_statx, vbuf,
                                      sizeof(vbuf));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            return kbox_dispatch_value(0);
        }
    }

    /* Host dirfd or virtual path: call host statx with a local path copy. */
    if (should_continue_for_dirfd(lkl_dirfd) ||
        should_continue_virtual_path(ctx, req, 1, translated)) {
        char sv_path[KBOX_MAX_PATH];
        int sv_dirfd = AT_FDCWD;
        translate_proc_self(translated, pid, sv_path, sizeof(sv_path));
        if (should_continue_for_dirfd(lkl_dirfd)) {
            long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
            sv_dirfd = dup_tracee_fd(pid, (int) raw_dirfd);
            if (sv_dirfd < 0)
                return kbox_dispatch_errno(-sv_dirfd);
        }
        uint8_t statx_buf[STATX_BUF_SIZE];
        memset(statx_buf, 0, sizeof(statx_buf));
        long host_rc = syscall(__NR_statx, sv_dirfd, sv_path, flags,
                               (unsigned int) mask, statx_buf);
        int saved = errno;
        if (sv_dirfd != AT_FDCWD)
            close(sv_dirfd);
        if (host_rc < 0)
            return kbox_dispatch_errno(saved);
        normalize_statx_if_needed(ctx, translated, statx_buf);
        int wrc = guest_mem_write(ctx, pid, remote_statx, statx_buf,
                                  sizeof(statx_buf));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
        return kbox_dispatch_value(0);
    }

    uint8_t statx_buf[STATX_BUF_SIZE];
    memset(statx_buf, 0, sizeof(statx_buf));

    long ret = kbox_lkl_statx(ctx->sysnrs, lkl_dirfd, translated, flags, mask,
                              statx_buf);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    normalize_statx_if_needed(ctx, translated, statx_buf);

    int wrc =
        guest_mem_write(ctx, pid, remote_statx, statx_buf, sizeof(statx_buf));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

/* forward_faccessat / forward_faccessat2. */

__attribute__((noinline)) static struct kbox_dispatch do_faccessat(const struct kbox_syscall_request *req,
                                         struct kbox_supervisor_ctx *ctx,
                                         long flags)
{
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                       sizeof(translated), &lkl_dirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    (void) vproc_rewrite_dev_follow_alias(
        translated, sizeof(translated), !(flags & AT_SYMLINK_NOFOLLOW));
    if (!(flags & AT_SYMLINK_NOFOLLOW))
        (void) vproc_rewrite_magic_path(ctx, req, translated, sizeof(translated));
    {
        int vkind = virtual_proc_path_kind(translated);
        if (vkind) {
            if (mode & (W_OK | X_OK))
                return kbox_dispatch_errno(EACCES);
            return kbox_dispatch_value(0);
        }
    }

    /* Host dirfd or virtual path: call host faccessat with local path copy. */
    if (should_continue_for_dirfd(lkl_dirfd) ||
        should_continue_virtual_path(ctx, req, 1, translated)) {
        char sv_path[KBOX_MAX_PATH];
        int sv_dirfd = AT_FDCWD;
        translate_proc_self(translated, pid, sv_path, sizeof(sv_path));
        if (should_continue_for_dirfd(lkl_dirfd)) {
            long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
            sv_dirfd = dup_tracee_fd(pid, (int) raw_dirfd);
            if (sv_dirfd < 0)
                return kbox_dispatch_errno(-sv_dirfd);
        }
        int host_rc = (int) syscall(__NR_faccessat2, sv_dirfd, sv_path,
                                    (int) mode, (int) flags);
        int saved = errno;
        if (sv_dirfd != AT_FDCWD)
            close(sv_dirfd);
        if (host_rc < 0)
            return kbox_dispatch_errno(saved);
        return kbox_dispatch_value(0);
    }

    long ret =
        kbox_lkl_faccessat2(ctx->sysnrs, lkl_dirfd, translated, mode, flags);
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_faccessat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return do_faccessat(req, ctx, 0);
}

static struct kbox_dispatch forward_faccessat2(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return do_faccessat(req, ctx,
                        to_c_long_arg(kbox_syscall_request_arg(req, 3)));
}

/* forward_getdents64. */

static struct kbox_dispatch forward_getdents64(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_getdents_common(req, ctx, kbox_lkl_getdents64, 1);
}

/* forward_getdents (legacy). */

static struct kbox_dispatch forward_getdents(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_getdents_common(req, ctx, kbox_lkl_getdents, 0);
}

/* forward_chdir. */

__attribute__((noinline)) static struct kbox_dispatch forward_chdir(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    int rc = translate_request_path(req, ctx, 0, NULL, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    long ret = kbox_lkl_chdir(ctx->sysnrs, translated);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    {
        char cw[KBOX_MAX_PATH];
        long gr = kbox_lkl_getcwd(ctx->sysnrs, cw, (long) sizeof(cw));
        if (gr > 0 && ctx->fd_table) {
            snprintf(ctx->fd_table->guest_cwd,
                     sizeof(ctx->fd_table->guest_cwd), "%s", cw);
            snprintf(ctx->lkl_cwd_cache, sizeof(ctx->lkl_cwd_cache), "%s",
                     cw);
        }
    }
    invalidate_translated_path_cache(ctx);
    return kbox_dispatch_value(0);
}

/* forward_fchdir. */

static struct kbox_dispatch forward_fchdir(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);

    long ret = kbox_lkl_fchdir(ctx->sysnrs, lkl_fd);
    if (ret >= 0) {
        char cw[KBOX_MAX_PATH];
        long gr = kbox_lkl_getcwd(ctx->sysnrs, cw, (long) sizeof(cw));
        if (gr > 0 && ctx->fd_table) {
            snprintf(ctx->fd_table->guest_cwd,
                     sizeof(ctx->fd_table->guest_cwd), "%s", cw);
            snprintf(ctx->lkl_cwd_cache, sizeof(ctx->lkl_cwd_cache), "%s",
                     cw);
        }
        invalidate_translated_path_cache(ctx);
    }
    return kbox_dispatch_from_lkl(ret);
}

/* forward_getcwd. */

__attribute__((noinline)) static struct kbox_dispatch forward_getcwd(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t remote_buf = kbox_syscall_request_arg(req, 0);
    int64_t size_raw = to_c_long_arg(kbox_syscall_request_arg(req, 1));

    if (remote_buf == 0)
        return kbox_dispatch_errno(EFAULT);
    if (size_raw <= 0)
        return kbox_dispatch_errno(EINVAL);

    size_t size = (size_t) size_raw;
    if (size > KBOX_MAX_PATH)
        size = KBOX_MAX_PATH;

    char out[KBOX_MAX_PATH];
    size_t n = 0;
    if (ctx->fd_table && ctx->fd_table->guest_cwd[0]) {
        size_t len = strlen(ctx->fd_table->guest_cwd) + 1;
        if (len > size)
            return kbox_dispatch_errno(ERANGE);
        memcpy(out, ctx->fd_table->guest_cwd, len);
        n = len;
    } else {
        long ret = kbox_lkl_getcwd(ctx->sysnrs, out, (long) size);
        if (ret < 0)
            return kbox_dispatch_errno((int) (-ret));
        n = (size_t) ret;
        if (n == 0 || n > size)
            return kbox_dispatch_errno(EIO);
    }

    int wrc = guest_mem_write(ctx, pid, remote_buf, out, n);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value((int64_t) n);
}

/* Shared skeleton for simple *at() syscalls: translate path + resolve dirfd,
 * then delegate to a callback for the actual LKL call.
 */

typedef long (*at_path_invoke_fn)(const struct kbox_syscall_request *req,
                                  struct kbox_supervisor_ctx *ctx,
                                  long lkl_dirfd,
                                  const char *translated);

__attribute__((noinline)) static struct kbox_dispatch forward_at_path_call(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    at_path_invoke_fn invoke,
    at_path_invoke_fn host_invoke,
    int invalidate_on_success)
{
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                       sizeof(translated), &lkl_dirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    /* Host dirfd: call the host syscall with a supervisor-owned copy of the
     * tracee's dirfd to avoid the TOCTOU re-read.
     */
    if (should_continue_for_dirfd(lkl_dirfd)) {
        if (!host_invoke)
            return kbox_dispatch_errno(ENOENT);
        long raw_dirfd = to_dirfd_arg(kbox_syscall_request_arg(req, 0));
        int sv_dirfd = dup_tracee_fd(pid, (int) raw_dirfd);
        if (sv_dirfd < 0)
            return kbox_dispatch_errno(-sv_dirfd);
        long ret = host_invoke(req, ctx, (long) sv_dirfd, translated);
        close(sv_dirfd);
        if (invalidate_on_success && ret >= 0)
            invalidate_path_shadow_cache(ctx);
        if (ret < 0)
            return kbox_dispatch_errno((int) (-ret));
        return kbox_dispatch_value(ret);
    }

    long ret = invoke(req, ctx, lkl_dirfd, translated);
    if (invalidate_on_success && ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

static long invoke_mkdirat(const struct kbox_syscall_request *req,
                           struct kbox_supervisor_ctx *ctx,
                           long lkl_dirfd,
                           const char *translated)
{
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    return kbox_lkl_mkdirat(ctx->sysnrs, lkl_dirfd, translated, mode);
}

static long host_invoke_mkdirat(const struct kbox_syscall_request *req,
                                struct kbox_supervisor_ctx *ctx,
                                long sv_dirfd,
                                const char *path)
{
    (void) ctx;
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (mkdirat((int) sv_dirfd, path, (mode_t) mode) < 0)
        return -errno;
    return 0;
}

__attribute__((noinline)) static struct kbox_dispatch forward_mkdirat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    struct kbox_dispatch d = forward_at_path_call(
        req, ctx, invoke_mkdirat, host_invoke_mkdirat, 1);

    /* The container this runs in is wrapped by an outer proot jail that
     * canonicalizes paths against the host filesystem: a later create inside
     * a directory that exists only inside the image fails with ENOENT before
     * the syscall ever reaches us. Mirror the new directory onto the host so
     * the jail can resolve children of it. Housing the directory on the host
     * is harmless: the guest's data still lives in the image (LKL).
     */
    if (d.error == 0) {
        char translated[KBOX_MAX_PATH];
        long dirfd = AT_FDCWD_LINUX;

        if (translate_request_at_path(req, ctx, 0, 1, translated,
                                      sizeof(translated), &dirfd) == 0 &&
            translated[0] == '/' && dirfd == AT_FDCWD_LINUX)
            (void) mkdir(translated, 0755);
    }
    return d;
}

static long invoke_unlinkat(const struct kbox_syscall_request *req,
                            struct kbox_supervisor_ctx *ctx,
                            long lkl_dirfd,
                            const char *translated)
{
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    return kbox_lkl_unlinkat(ctx->sysnrs, lkl_dirfd, translated, flags);
}

static long host_invoke_unlinkat(const struct kbox_syscall_request *req,
                                 struct kbox_supervisor_ctx *ctx,
                                 long sv_dirfd,
                                 const char *path)
{
    (void) ctx;
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (unlinkat((int) sv_dirfd, path, (int) flags) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_unlinkat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    struct kbox_dispatch d =
        forward_at_path_call(req, ctx, invoke_unlinkat, host_invoke_unlinkat,
                             1);
    if (d.kind == KBOX_DISPATCH_RETURN && d.error == 0)
        vproc_apply_unlink_deleted(ctx, req, 1, 0, 1);
    return d;
}

/* forward_renameat / forward_renameat2. */

__attribute__((noinline)) static struct kbox_dispatch do_renameat(const struct kbox_syscall_request *req,
                                        struct kbox_supervisor_ctx *ctx,
                                        long flags)
{
    char oldtrans[KBOX_MAX_PATH];
    char newtrans[KBOX_MAX_PATH];
    long olddirfd, newdirfd;
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = translate_request_at_path(req, ctx, 0, 1, oldtrans,
                                       sizeof(oldtrans), &olddirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    rc = translate_request_at_path(req, ctx, 2, 3, newtrans, sizeof(newtrans),
                                   &newdirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    struct vproc_rename_state rstate;
    vproc_rename_state_init(ctx, req, oldtrans, newtrans, 1, 0, 2,
                            (flags & RENAME_EXCHANGE) != 0, &rstate);

    /* Host dirfd on either side: call host renameat2 with supervisor-owned
     * copies of the tracee's dirfds.
     */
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
        vproc_rename_preflight_host(ctx, sv_old, oldtrans, sv_new, newtrans,
                                    &rstate);
        int host_rc = (int) syscall(__NR_renameat2, sv_old, oldtrans, sv_new,
                                    newtrans, (unsigned int) flags);
        int saved = errno;
        if (should_continue_for_dirfd(olddirfd))
            close(sv_old);
        if (should_continue_for_dirfd(newdirfd))
            close(sv_new);
        if (host_rc < 0)
            return kbox_dispatch_errno(saved);
        vproc_apply_rename_state(ctx, &rstate);
        invalidate_path_shadow_cache(ctx);
        return kbox_dispatch_value(0);
    }

    vproc_rename_preflight_lkl(ctx, olddirfd, oldtrans, newdirfd, newtrans,
                               &rstate);
    long ret = kbox_lkl_renameat2(ctx->sysnrs, olddirfd, oldtrans, newdirfd,
                                  newtrans, flags);
    if (ret >= 0) {
        vproc_apply_rename_state(ctx, &rstate);
        invalidate_path_shadow_cache(ctx);
    }
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_renameat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return do_renameat(req, ctx, 0);
}

static struct kbox_dispatch forward_renameat2(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return do_renameat(req, ctx,
                       to_c_long_arg(kbox_syscall_request_arg(req, 4)));
}

static long invoke_fchmodat(const struct kbox_syscall_request *req,
                            struct kbox_supervisor_ctx *ctx,
                            long lkl_dirfd,
                            const char *translated)
{
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    return kbox_lkl_fchmodat(ctx->sysnrs, lkl_dirfd, translated, mode, flags);
}

static long host_invoke_fchmodat(const struct kbox_syscall_request *req,
                                 struct kbox_supervisor_ctx *ctx,
                                 long sv_dirfd,
                                 const char *path)
{
    (void) ctx;
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (fchmodat((int) sv_dirfd, path, (mode_t) mode, 0) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_fchmodat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_at_path_call(req, ctx, invoke_fchmodat, host_invoke_fchmodat,
                                0);
}

static long invoke_fchownat(const struct kbox_syscall_request *req,
                            struct kbox_supervisor_ctx *ctx,
                            long lkl_dirfd,
                            const char *translated)
{
    long owner = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long group = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 4));
    return kbox_lkl_fchownat(ctx->sysnrs, lkl_dirfd, translated, owner, group,
                             flags);
}

static long host_invoke_fchownat(const struct kbox_syscall_request *req,
                                 struct kbox_supervisor_ctx *ctx,
                                 long sv_dirfd,
                                 const char *path)
{
    (void) ctx;
    long owner = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long group = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 4));
    if (fchownat((int) sv_dirfd, path, (uid_t) owner, (gid_t) group,
                 (int) flags) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_fchownat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_at_path_call(req, ctx, invoke_fchownat, host_invoke_fchownat,
                                0);
}

/* forward_mount. */

__attribute__((noinline)) static struct kbox_dispatch forward_mount(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    char srcbuf[KBOX_MAX_PATH];
    char tgtbuf[KBOX_MAX_PATH];
    char fsbuf[KBOX_MAX_PATH];
    char databuf[KBOX_MAX_PATH];
    int rc;

    const char *source = NULL;
    if (kbox_syscall_request_arg(req, 0) != 0) {
        rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 0),
                                   srcbuf, sizeof(srcbuf));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        source = srcbuf;
    }

    rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 1),
                               tgtbuf, sizeof(tgtbuf));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    const char *fstype = NULL;
    if (kbox_syscall_request_arg(req, 2) != 0) {
        rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 2),
                                   fsbuf, sizeof(fsbuf));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        fstype = fsbuf;
    }

    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));

    const void *data = NULL;
    if (kbox_syscall_request_arg(req, 4) != 0) {
        rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 4),
                                   databuf, sizeof(databuf));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        data = databuf;
    }

    /* Translate paths through normalization and host-root confinement. */
    char translated_tgt[KBOX_MAX_PATH];
    rc = kbox_translate_path_for_lkl(pid, tgtbuf, ctx->host_root,
                                     translated_tgt, sizeof(translated_tgt));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    /* Translate the source for bind mounts (MS_BIND uses a path, not a
     * device).  Non-bind sources (device names, "none") pass through
     * unmodified.
     */
    char translated_src[KBOX_MAX_PATH];
    const char *effective_src = source;
    if (source && (flags & 0x1000 /* MS_BIND */)) {
        rc =
            kbox_translate_path_for_lkl(pid, srcbuf, ctx->host_root,
                                        translated_src, sizeof(translated_src));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        effective_src = translated_src;
    }

    long ret = kbox_lkl_mount(ctx->sysnrs, effective_src, translated_tgt,
                              fstype, flags, data);
    return kbox_dispatch_from_lkl(ret);
}

/* forward_unshare / forward_setns: act on LKL's own namespaces. */

static struct kbox_dispatch forward_unshare(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long ret = kbox_lkl_unshare(ctx->sysnrs, flags);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    return kbox_dispatch_value(0);
}

static struct kbox_dispatch forward_setns(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long nstype = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long ret = kbox_lkl_setns(ctx->sysnrs, fd, nstype);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));
    return kbox_dispatch_value(0);
}

/* forward_umount2. */

__attribute__((noinline)) static struct kbox_dispatch forward_umount2(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t pid = kbox_syscall_request_pid(req);
    char pathbuf[KBOX_MAX_PATH];
    int rc;

    rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 0),
                               pathbuf, sizeof(pathbuf));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    char translated[KBOX_MAX_PATH];
    rc = kbox_translate_path_for_lkl(pid, pathbuf, ctx->host_root, translated,
                                     sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long ret = kbox_lkl_umount2(ctx->sysnrs, translated, flags);
    return kbox_dispatch_from_lkl(ret);
}

/* Legacy x86_64 syscall forwarders (stat, lstat, access, etc.). */

__attribute__((noinline)) static struct kbox_dispatch forward_stat_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int nofollow)
{
    char translated[KBOX_MAX_PATH];
    pid_t pid = kbox_syscall_request_pid(req);
    {
        uint64_t remote_stat = kbox_syscall_request_arg(req, 1);
        struct stat vst;
        if (remote_stat != 0 &&
            vproc_fd_link_stat_req(ctx, req, 0, !nofollow, &vst)) {
            int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat,
                                                     &vst, sizeof(vst));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            return kbox_dispatch_value(0);
        }
    }
    int rc = translate_request_path(req, ctx, 0, NULL, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    uint64_t remote_stat = kbox_syscall_request_arg(req, 1);
    if (remote_stat == 0)
        return kbox_dispatch_errno(EFAULT);

    (void) vproc_rewrite_dev_follow_alias(translated, sizeof(translated),
                                          !nofollow);
    if (!nofollow)
        (void) vproc_rewrite_magic_path(ctx, req, translated, sizeof(translated));
    {
        struct stat vst;
        int vr = virtual_proc_fill_stat(ctx, req, translated, &vst);
        if (vr < 0)
            return kbox_dispatch_errno(ENOENT);
        if (vr > 0) {
            int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat,
                                                     &vst, sizeof(vst));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            return kbox_dispatch_value(0);
        }
    }

    /* Virtual path: call host fstatat with a local path copy. */
    if (should_continue_virtual_path(ctx, req, 0, translated)) {
        char sv_path[KBOX_MAX_PATH];
        translate_proc_self(translated, pid, sv_path, sizeof(sv_path));
        int stat_flags = nofollow ? AT_SYMLINK_NOFOLLOW : 0;
        struct stat host_stat;
        if (fstatat(AT_FDCWD, sv_path, &host_stat, stat_flags) < 0)
            return kbox_dispatch_errno(errno);
        normalize_host_stat_if_needed(ctx, translated, &host_stat);
        int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat,
                                                 &host_stat, sizeof(host_stat));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
        return kbox_dispatch_value(0);
    }

    if (translated[0] != '\0' &&
        try_cached_shadow_stat_dispatch(ctx, translated, remote_stat, pid)) {
        return kbox_dispatch_value(0);
    }

    long flags = nofollow ? AT_SYMLINK_NOFOLLOW : 0;

    struct kbox_lkl_stat kst;
    memset(&kst, 0, sizeof(kst));
    long ret = kbox_lkl_newfstatat(ctx->sysnrs, AT_FDCWD_LINUX, translated,
                                   &kst, flags);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    struct stat host_stat;
    kbox_lkl_stat_to_host(&kst, &host_stat);
    normalize_host_stat_if_needed(ctx, translated, &host_stat);

    int wrc = guest_mem_write_small_metadata(ctx, pid, remote_stat, &host_stat,
                                             sizeof(host_stat));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

/* Shared skeleton for legacy (non-*at) path syscalls: translate a single
 * path from arg[0], then delegate to a callback for the LKL call.
 */

typedef long (*legacy_path_invoke_fn)(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx,
                                      const char *translated);

__attribute__((noinline)) static struct kbox_dispatch forward_legacy_path_call(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    legacy_path_invoke_fn invoke,
    legacy_path_invoke_fn host_invoke)
{
    char translated[KBOX_MAX_PATH];
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = translate_request_path(req, ctx, 0, NULL, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    /* Virtual path: call host syscall with a local path copy. */
    if (should_continue_virtual_path(ctx, req, 0, translated)) {
        if (!host_invoke)
            return kbox_dispatch_errno(ENOENT);
        char sv_path[KBOX_MAX_PATH];
        translate_proc_self(translated, pid, sv_path, sizeof(sv_path));
        long ret = host_invoke(req, ctx, sv_path);
        if (ret < 0)
            return kbox_dispatch_errno((int) (-ret));
        return kbox_dispatch_value(ret);
    }
    return kbox_dispatch_from_lkl(invoke(req, ctx, translated));
}

static long invoke_access_legacy(const struct kbox_syscall_request *req,
                                 struct kbox_supervisor_ctx *ctx,
                                 const char *translated)
{
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    return kbox_lkl_faccessat2(ctx->sysnrs, AT_FDCWD_LINUX, translated, mode,
                               0);
}

static long host_invoke_access_legacy(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx,
                                      const char *path)
{
    (void) ctx;
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    if (faccessat(AT_FDCWD, path, (int) mode, 0) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_access_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_legacy_path_call(req, ctx, invoke_access_legacy,
                                    host_invoke_access_legacy);
}

static long invoke_mkdir_legacy(const struct kbox_syscall_request *req,
                                struct kbox_supervisor_ctx *ctx,
                                const char *translated)
{
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    return kbox_lkl_mkdir(ctx->sysnrs, translated, (int) mode);
}

static long host_invoke_mkdir_legacy(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx,
                                     const char *path)
{
    (void) ctx;
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    if (mkdir(path, (mode_t) mode) < 0)
        return -errno;
    return 0;
}

__attribute__((noinline)) static struct kbox_dispatch forward_mkdir_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    struct kbox_dispatch d =
        forward_legacy_path_call(req, ctx, invoke_mkdir_legacy,
                                 host_invoke_mkdir_legacy);

    /* Mirror the directory onto the host (see forward_mkdirat): the outer
     * proot jail canonicalizes paths against the host file system, so a
     * create inside a directory that only exists in the image fails with
     * ENOENT before the syscall reaches kbox. */
    if (d.error == 0) {
        char translated[KBOX_MAX_PATH];

        if (translate_request_path(req, ctx, 0, NULL, translated,
                                   sizeof(translated)) == 0 &&
            translated[0] == '/')
            (void) mkdir(translated, 0755);
    }
    return d;
}

static long invoke_unlink_legacy(const struct kbox_syscall_request *req,
                                 struct kbox_supervisor_ctx *ctx,
                                 const char *translated)
{
    (void) req;
    return kbox_lkl_unlinkat(ctx->sysnrs, AT_FDCWD_LINUX, translated, 0);
}

static long host_invoke_unlink_legacy(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx,
                                      const char *path)
{
    (void) req;
    (void) ctx;
    if (unlink(path) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_unlink_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    struct kbox_dispatch d =
        forward_legacy_path_call(req, ctx, invoke_unlink_legacy,
                                 host_invoke_unlink_legacy);
    if (d.kind == KBOX_DISPATCH_RETURN && d.error == 0)
        vproc_apply_unlink_deleted(ctx, req, 0, 0, 0);
    return d;
}

static long invoke_rmdir_legacy(const struct kbox_syscall_request *req,
                                struct kbox_supervisor_ctx *ctx,
                                const char *translated)
{
    (void) req;
    return kbox_lkl_unlinkat(ctx->sysnrs, AT_FDCWD_LINUX, translated,
                             AT_REMOVEDIR);
}

static long host_invoke_rmdir_legacy(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx,
                                     const char *path)
{
    (void) req;
    (void) ctx;
    if (rmdir(path) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_rmdir_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    struct kbox_dispatch d =
        forward_legacy_path_call(req, ctx, invoke_rmdir_legacy,
                                 host_invoke_rmdir_legacy);
    if (d.kind == KBOX_DISPATCH_RETURN && d.error == 0)
        vproc_apply_unlink_deleted(ctx, req, 0, 0, 0);
    return d;
}

__attribute__((noinline)) static struct kbox_dispatch forward_rename_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char oldtrans[KBOX_MAX_PATH];
    char newtrans[KBOX_MAX_PATH];
    int rc = translate_request_path(req, ctx, 0, ctx->host_root, oldtrans,
                                    sizeof(oldtrans));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    rc = translate_request_path(req, ctx, 1, ctx->host_root, newtrans,
                                sizeof(newtrans));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    struct vproc_rename_state rstate;
    vproc_rename_state_init(ctx, req, oldtrans, newtrans, 0, 0, 1, 0,
                            &rstate);
    vproc_rename_preflight_lkl(ctx, AT_FDCWD_LINUX, oldtrans,
                               AT_FDCWD_LINUX, newtrans, &rstate);
    long ret = kbox_lkl_renameat2(ctx->sysnrs, AT_FDCWD_LINUX, oldtrans,
                                  AT_FDCWD_LINUX, newtrans, 0);
    if (ret >= 0)
        vproc_apply_rename_state(ctx, &rstate);
    return kbox_dispatch_from_lkl(ret);
}

static long invoke_chmod_legacy(const struct kbox_syscall_request *req,
                                struct kbox_supervisor_ctx *ctx,
                                const char *translated)
{
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    return kbox_lkl_fchmodat(ctx->sysnrs, AT_FDCWD_LINUX, translated, mode, 0);
}

static long host_invoke_chmod_legacy(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx,
                                     const char *path)
{
    (void) ctx;
    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    if (chmod(path, (mode_t) mode) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_chmod_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_legacy_path_call(req, ctx, invoke_chmod_legacy,
                                    host_invoke_chmod_legacy);
}

static long invoke_chown_legacy(const struct kbox_syscall_request *req,
                                struct kbox_supervisor_ctx *ctx,
                                const char *translated)
{
    long owner = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long group = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    return kbox_lkl_fchownat(ctx->sysnrs, AT_FDCWD_LINUX, translated, owner,
                             group, 0);
}

static long host_invoke_chown_legacy(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx,
                                     const char *path)
{
    (void) ctx;
    long owner = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long group = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (chown(path, (uid_t) owner, (gid_t) group) < 0)
        return -errno;
    return 0;
}

static struct kbox_dispatch forward_chown_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_legacy_path_call(req, ctx, invoke_chown_legacy,
                                    host_invoke_chown_legacy);
}

__attribute__((noinline)) static struct kbox_dispatch forward_readlink_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char path[4096];
    int ret = guest_mem_read_string(ctx, kbox_syscall_request_pid(req),
                                    kbox_syscall_request_arg(req, 0), path,
                                    sizeof(path));
    if (ret < 0)
        return kbox_dispatch_errno(-ret);
    long bufsiz = (long) kbox_syscall_request_arg(req, 2);
    char buf[4096];
    if (bufsiz > (long) sizeof(buf))
        bufsiz = (long) sizeof(buf);
    long lret =
        kbox_lkl_readlinkat(ctx->sysnrs, AT_FDCWD_LINUX, path, buf, bufsiz);
    if (lret < 0)
        return kbox_dispatch_from_lkl(lret);
    ret = guest_mem_write(ctx, kbox_syscall_request_pid(req),
                          kbox_syscall_request_arg(req, 1), buf,
                          (size_t) lret);
    if (ret < 0)
        return kbox_dispatch_errno(-ret);
    return kbox_dispatch_value(lret);
}

/* Syscall dispatch tables.
 *
 * X-macros eliminate the repetitive if-chains for the two most common dispatch
 * patterns. Each _(field, handler) entry expands to
 *   if (nr == h->field) return handler(req, ctx);
 *
 * Complex cases (extra args, guards, inline logic) remain as explicit if-blocks
 * after the table expansions.
 */

static struct kbox_dispatch forward_nanosleep(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    if (!ctx->sysnrs || ctx->listener_fd >= 0)
        return kbox_dispatch_continue();

    return kbox_dispatch_from_lkl(
        kbox_lkl_nanosleep(ctx->sysnrs, (void *) req->args[0],
                           (void *) req->args[1]));
}

static struct kbox_dispatch forward_clock_nanosleep(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    if (!ctx->sysnrs || ctx->listener_fd >= 0)
        return kbox_dispatch_continue();

    return kbox_dispatch_from_lkl(
        kbox_lkl_clock_nanosleep(ctx->sysnrs, (long) req->args[0],
                                 (long) req->args[1],
                                 (void *) req->args[2],
                                 (void *) req->args[3]));
}

/* DISPATCH_FORWARD: forwarded to a handler that takes (req, ctx). */
/* ---- Legacy / auxiliary syscalls (coverage audit) ---------------------- */

__attribute__((noinline)) static struct kbox_dispatch forward_link_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char oldtrans[KBOX_MAX_PATH];
    char newtrans[KBOX_MAX_PATH];
    int rc;

    rc = translate_request_path(req, ctx, 0, ctx->host_root, oldtrans,
                                sizeof(oldtrans));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    rc = translate_request_path(req, ctx, 1, ctx->host_root, newtrans,
                                sizeof(newtrans));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long ret = kbox_lkl_linkat(ctx->sysnrs, AT_FDCWD_LINUX, oldtrans,
                               AT_FDCWD_LINUX, newtrans, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

__attribute__((noinline)) static struct kbox_dispatch forward_lchown_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    int rc = translate_request_path(req, ctx, 0, ctx->host_root, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long uid = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long gid = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long ret = kbox_lkl_fchownat(ctx->sysnrs, AT_FDCWD_LINUX, translated, uid,
                                 gid, 0x100 /* AT_SYMLINK_NOFOLLOW */);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

__attribute__((noinline)) static struct kbox_dispatch forward_mknodat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                       sizeof(translated), &lkl_dirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long dev = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    long ret = lkl_syscall6(ctx->sysnrs->mknodat, lkl_dirfd,
                            (long) (uintptr_t) translated, mode, dev, 0, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

__attribute__((noinline)) static struct kbox_dispatch forward_mknod_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    int rc = translate_request_path(req, ctx, 0, ctx->host_root, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long mode = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long dev = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long ret = lkl_syscall6(ctx->sysnrs->mknodat, AT_FDCWD_LINUX,
                            (long) (uintptr_t) translated, mode, dev, 0, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

/* struct timeval[2] (16 bytes each on x86_64/generic 64-bit) -> timespec[2]. */
static int legacy_read_timevals(struct kbox_supervisor_ctx *ctx,
                                pid_t pid,
                                uint64_t remote,
                                long ts[4],
                                int *have)
{
    long tv[4];
    int rc;

    if (remote == 0) {
        *have = 0;
        return 0;
    }
    rc = guest_mem_read(ctx, pid, remote, tv, sizeof(tv));
    if (rc < 0)
        return rc;
    ts[0] = tv[0];
    ts[1] = tv[1] * 1000;
    ts[2] = tv[2];
    ts[3] = tv[3] * 1000;
    *have = 1;
    return 0;
}

__attribute__((noinline)) static struct kbox_dispatch forward_utimes_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    int rc = translate_request_path(req, ctx, 0, ctx->host_root, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long ts[4];
    int have = 0;

    rc = legacy_read_timevals(ctx, kbox_syscall_request_pid(req),
                              kbox_syscall_request_arg(req, 1), ts, &have);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long ret = kbox_lkl_utimensat(ctx->sysnrs, AT_FDCWD_LINUX, translated,
                                  have ? (const void *) ts : NULL, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

__attribute__((noinline)) static struct kbox_dispatch forward_futimesat(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    long lkl_dirfd;
    int rc = translate_request_at_path(req, ctx, 0, 1, translated,
                                       sizeof(translated), &lkl_dirfd);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long ts[4];
    int have = 0;

    rc = legacy_read_timevals(ctx, kbox_syscall_request_pid(req),
                              kbox_syscall_request_arg(req, 2), ts, &have);
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long ret = kbox_lkl_utimensat(ctx->sysnrs, lkl_dirfd, translated,
                                  have ? (const void *) ts : NULL, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch legacy_fd_syscall(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    long nr,
    long a1,
    long a2,
    long a3)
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
    return kbox_dispatch_from_lkl(lkl_syscall6(nr, lkl_fd, a1, a2, a3, 0, 0));
}

static struct kbox_dispatch forward_fchmod_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return legacy_fd_syscall(req, ctx, ctx->sysnrs->fchmod,
                             to_c_long_arg(kbox_syscall_request_arg(req, 1)), 0,
                             0);
}

static struct kbox_dispatch forward_fchown_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return legacy_fd_syscall(req, ctx, ctx->sysnrs->fchown,
                             to_c_long_arg(kbox_syscall_request_arg(req, 1)),
                             to_c_long_arg(kbox_syscall_request_arg(req, 2)), 0);
}

__attribute__((noinline)) static struct kbox_dispatch forward_truncate_legacy(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    int rc = translate_request_path(req, ctx, 0, ctx->host_root, translated,
                                    sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long len = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long ret = lkl_syscall6(ctx->sysnrs->truncate,
                            (long) (uintptr_t) translated, len, 0, 0, 0, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_setrlimit(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    uint64_t rl[2];
    uint64_t remote = kbox_syscall_request_arg(req, 1);
    long resource = to_c_long_arg(kbox_syscall_request_arg(req, 0));

    if (remote == 0)
        return kbox_dispatch_errno(EFAULT);
    int rc = guest_mem_read(ctx, kbox_syscall_request_pid(req), remote, rl,
                            sizeof(rl));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    return kbox_dispatch_from_lkl(
        lkl_syscall6(ctx->sysnrs->prlimit64, 0, resource,
                     (long) (uintptr_t) rl, 0, 0, 0));
}

static struct kbox_dispatch forward_getpriority(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return kbox_dispatch_from_lkl(
        lkl_syscall6(ctx->sysnrs->getpriority,
                     to_c_long_arg(kbox_syscall_request_arg(req, 0)),
                     to_c_long_arg(kbox_syscall_request_arg(req, 1)), 0, 0, 0,
                     0));
}

static struct kbox_dispatch forward_setpriority(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return kbox_dispatch_from_lkl(
        lkl_syscall6(ctx->sysnrs->setpriority,
                     to_c_long_arg(kbox_syscall_request_arg(req, 0)),
                     to_c_long_arg(kbox_syscall_request_arg(req, 1)),
                     to_c_long_arg(kbox_syscall_request_arg(req, 2)), 0, 0, 0));
}

static struct kbox_dispatch forward_times(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long tms[4] = {0, 0, 0, 0};
    uint64_t remote = kbox_syscall_request_arg(req, 0);

    long ret = lkl_syscall6(ctx->sysnrs->times, (long) (uintptr_t) tms, 0, 0, 0,
                            0, 0);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    if (remote != 0) {
        int rc = guest_mem_write(ctx, kbox_syscall_request_pid(req), remote, tms,
                                 sizeof(tms));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_readahead(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return legacy_fd_syscall(
        req, ctx, ctx->sysnrs->readahead,
        to_c_long_arg(kbox_syscall_request_arg(req, 1)),
        to_c_long_arg(kbox_syscall_request_arg(req, 2)), 0);
}

static struct kbox_dispatch forward_sync_file_range(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return legacy_fd_syscall(
        req, ctx, ctx->sysnrs->sync_file_range,
        to_c_long_arg(kbox_syscall_request_arg(req, 1)),
        to_c_long_arg(kbox_syscall_request_arg(req, 2)),
        to_c_long_arg(kbox_syscall_request_arg(req, 3)));
}

static struct kbox_dispatch forward_fadvise64(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return legacy_fd_syscall(
        req, ctx, ctx->sysnrs->fadvise64,
        to_c_long_arg(kbox_syscall_request_arg(req, 1)),
        to_c_long_arg(kbox_syscall_request_arg(req, 2)),
        to_c_long_arg(kbox_syscall_request_arg(req, 3)));
}

static struct kbox_dispatch forward_syncfs(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return legacy_fd_syscall(req, ctx, ctx->sysnrs->syncfs, 0, 0, 0);
}

static struct kbox_dispatch forward_sched_rr_get_interval(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long ts[2] = {0, 0};
    uint64_t remote = kbox_syscall_request_arg(req, 1);

    long ret = lkl_syscall6(
        ctx->sysnrs->sched_rr_get_interval,
        to_c_long_arg(kbox_syscall_request_arg(req, 0)),
        (long) (uintptr_t) ts, 0, 0, 0, 0);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    if (remote != 0) {
        int rc = guest_mem_write(ctx, kbox_syscall_request_pid(req), remote, ts,
                                 sizeof(ts));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_memfd_create(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char name[256];
    int rc = guest_mem_read_string(ctx, kbox_syscall_request_pid(req),
                                   kbox_syscall_request_arg(req, 0), name,
                                   sizeof(name));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    uint64_t flags = kbox_syscall_request_arg(req, 1);
    int host_fd = memfd_create(name, (unsigned) (flags & ~(uint64_t) 1));
    if (host_fd < 0)
        return kbox_dispatch_errno(errno);

    uint32_t addfd_flags = (flags & 1) ? O_CLOEXEC : 0;
    int tracee_fd = request_addfd(ctx, req, host_fd, addfd_flags);
    if (tracee_fd < 0) {
        close(host_fd);
        return kbox_dispatch_errno(-tracee_fd);
    }

    track_host_passthrough_fd_sup(ctx->fd_table, tracee_fd, host_fd);
    if (flags & 1)
        kbox_fd_table_set_cloexec(ctx->fd_table, tracee_fd, 1);
    return kbox_dispatch_value(tracee_fd);
}

static struct kbox_dispatch forward_getcpu(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    uint32_t zero = 0;
    uint64_t cpu = kbox_syscall_request_arg(req, 0);
    uint64_t node = kbox_syscall_request_arg(req, 1);
    pid_t pid = kbox_syscall_request_pid(req);

    if (cpu != 0 && guest_mem_write(ctx, pid, cpu, &zero, sizeof(zero)) < 0)
        return kbox_dispatch_errno(EFAULT);
    if (node != 0 && guest_mem_write(ctx, pid, node, &zero, sizeof(zero)) < 0)
        return kbox_dispatch_errno(EFAULT);
    return kbox_dispatch_value(0);
}

static int sched_affinity_pid_valid(const struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req,
                                    pid_t pid)
{
    if (pid == 0)
        return 1;
    if (pid < 0)
        return 0;
    if (pid == 1 || pid == ctx->child_pid ||
        pid == (pid_t) kbox_syscall_request_pid(req))
        return 1;
    if (vproc_is_seccomp(ctx)) {
        if (vproc_real_for_vpid(ctx, pid) > 0)
            return 1;
    }
    return vproc_guest_member(ctx, pid);
}

/* Report only the CPUs that the LKL kernel actually has online.  Without
 * this, host sched_getaffinity leaks the host CPU mask and tools such as nproc
 * size worker pools for CPUs the guest kernel does not have. */
static unsigned long kbox_guest_cpu_mask(void)
{
    int n = kbox_lkl_nr_cpus();

    if (n >= 64)
        return ~0UL;
    return (1UL << n) - 1;
}

static struct kbox_dispatch forward_sched_getaffinity(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t target = (pid_t) to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t len = kbox_syscall_request_arg(req, 1);
    uint64_t remote = kbox_syscall_request_arg(req, 2);
    unsigned long mask = kbox_guest_cpu_mask();

    if (!sched_affinity_pid_valid(ctx, req, target))
        return kbox_dispatch_errno(ESRCH);
    if (len < sizeof(mask))
        return kbox_dispatch_errno(EINVAL);
    if (remote == 0)
        return kbox_dispatch_errno(EFAULT);
    int rc = guest_mem_write(ctx, kbox_syscall_request_pid(req), remote,
                             &mask, sizeof(mask));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    return kbox_dispatch_value((int64_t) sizeof(mask));
}

static struct kbox_dispatch forward_sched_setaffinity(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    pid_t target = (pid_t) to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t len = kbox_syscall_request_arg(req, 1);
    uint64_t remote = kbox_syscall_request_arg(req, 2);
    unsigned long mask = 0;

    if (!sched_affinity_pid_valid(ctx, req, target))
        return kbox_dispatch_errno(ESRCH);
    if (len < sizeof(mask))
        return kbox_dispatch_errno(EINVAL);
    if (remote == 0)
        return kbox_dispatch_errno(EFAULT);
    int rc = guest_mem_read(ctx, kbox_syscall_request_pid(req), remote,
                            &mask, sizeof(mask));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    {
        unsigned long allowed = kbox_guest_cpu_mask();
        if (!mask || (mask & ~allowed))
            return kbox_dispatch_errno(EINVAL);
    }
    return kbox_dispatch_value(0);
}

/* ---- poll / ppoll forwarding ------------------------------------------ */

struct kbox_pollfd_k {
    int fd;
    short events;
    short revents;
};

static int kbox_fd_is_listening(struct kbox_supervisor_ctx *ctx, long fd)
{
    if (fd < 0)
        return 0;
    struct kbox_fd_entry *e = fd_table_entry(ctx->fd_table, fd);
    if (e && e->lkl_fd != -1 && e->listening)
        return 1;
    long vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
    if (vfd >= 0) {
        e = fd_table_entry(ctx->fd_table, vfd);
        if (e && e->listening)
            return 1;
    }
    return 0;
}

static int kbox_fd_is_lkl_virtual(struct kbox_supervisor_ctx *ctx,
                                  long fd,
                                  long *out_lkl)
{
    long lkl_fd;
    struct kbox_fd_entry *entry;

    if (fd < 0)
        return 0;
    lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    entry = fd_table_entry(ctx->fd_table, fd);
    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
        return 0; /* host-passthrough: the host kernel sees this fd */
    if (lkl_fd < 0) {
        /* Listening shadow socket: host fd is an ADDFD bridge, but poll()
         * must observe the LKL listening socket. */
        long vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
        if (vfd >= 0) {
            struct kbox_fd_entry *se = fd_table_entry(ctx->fd_table, vfd);
            if (se && se->listening && se->lkl_fd >= 0) {
                *out_lkl = se->lkl_fd;
                return 1;
            }
        }
        return 0; /* untracked host fd */
    }
    if (entry && entry->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        return 0; /* shadow memfd injected at the guest fd number */
    *out_lkl = lkl_fd;
    return 1;
}

/* socketpair(): create the pair in the supervisor, inject both ends into the
 * tracee and keep the supervisor copies as sup_fd, so a mixed poll() set can
 * watch them without pidfd_getfd (blocked on sandboxed hosts). */
static struct kbox_dispatch forward_socketpair(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    int domain = (int) to_c_long_arg(kbox_syscall_request_arg(req, 0));
    int type = (int) to_c_long_arg(kbox_syscall_request_arg(req, 1));
    int protocol = (int) to_c_long_arg(kbox_syscall_request_arg(req, 2));
    uint64_t sv_addr = kbox_syscall_request_arg(req, 3);
    int sp[2];
    int cloexec = (type & SOCK_CLOEXEC) ? O_CLOEXEC : 0;
    int t0, t1;
    int guest_fds[2];
    int wrc;

    if (sv_addr == 0)
        return kbox_dispatch_errno(EFAULT);
    if (socketpair(domain, type, protocol, sp) < 0)
        return kbox_dispatch_errno(errno);
    t0 = kbox_inject_shadow_socket_fd(ctx, req, sp[0], (uint32_t) cloexec);
    if (t0 < 0) {
        close(sp[0]);
        close(sp[1]);
        return kbox_dispatch_errno(-t0);
    }
    t1 = kbox_inject_shadow_socket_fd(ctx, req, sp[1], (uint32_t) cloexec);
    if (t1 < 0) {
        close(sp[0]);
        close(sp[1]);
        return kbox_dispatch_errno(-t1);
    }
    track_host_passthrough_fd_sup(ctx->fd_table, t0, sp[0]);
    track_host_passthrough_fd_sup(ctx->fd_table, t1, sp[1]);
    if (cloexec) {
        kbox_fd_table_set_cloexec(ctx->fd_table, t0, 1);
        kbox_fd_table_set_cloexec(ctx->fd_table, t1, 1);
    }
    guest_fds[0] = t0;
    guest_fds[1] = t1;
    wrc = guest_mem_write(ctx, kbox_syscall_request_pid(req), sv_addr,
                          guest_fds, sizeof(guest_fds));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    return kbox_dispatch_value(0);
}

static struct kbox_dispatch forward_poll_mixed(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pollfd_k *tfds,
    long nfds,
    long timeout_ms)
{
    static struct kbox_pollfd_k hfds[1024];
    static struct kbox_pollfd_k lfds[1024];
    static short map_h[1024];
    static short map_l[1024];
    static unsigned char need_close[1024];
    pid_t pid = kbox_syscall_request_pid(req);
    long nh = 0;
    long nl = 0;
    long i;
    long bad = 0;

    for (i = 0; i < nfds; i++) {
        long lkl = 0;

        map_h[i] = -1;
        map_l[i] = -1;
        tfds[i].revents = 0;
        if (tfds[i].fd < 0)
            continue;
        if (kbox_fd_is_lkl_virtual(ctx, tfds[i].fd, &lkl)) {
            lfds[nl].fd = (int) lkl;
            lfds[nl].events = tfds[i].events;
            lfds[nl].revents = 0;
            map_l[i] = (short) nl;
            nl++;
        } else {
            long sup = kbox_fd_table_get_sup_fd(ctx->fd_table, tfds[i].fd);
            int hf;

            if (sup < 0) {
                struct kbox_fd_entry *e =
                    fd_table_entry(ctx->fd_table, tfds[i].fd);
                if (e && e->shadow_sp >= 0)
                    sup = e->shadow_sp;
            }
            if (sup >= 0) {
                hf = (int) sup;
                need_close[nh] = 0;
            } else {
                hf = dup_tracee_fd(pid, (int) tfds[i].fd);
                if (hf < 0) {
                    int pf = dup_tracee_fd_proc(pid, (int) tfds[i].fd,
                                                tfds[i].events);
                    if (pf >= 0)
                        hf = pf;
                }
                if (hf < 0) {
                    if (hf == -EBADF) {
                        tfds[i].revents = POLLNVAL;
                        bad++;
                        continue;
                    }
                    long j;
                    for (j = 0; j < nh; j++) {
                        if (need_close[j])
                            close(hfds[j].fd);
                    }
                    return kbox_dispatch_continue();
                }
                need_close[nh] = 1;
            }
            hfds[nh].fd = hf;
            hfds[nh].events = tfds[i].events;
            hfds[nh].revents = 0;
            map_h[i] = (short) nh;
            nh++;
        }
    }

    long result = 0;
    if (bad == 0) {
        struct timespec t0, tn;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (;;) {
            int wait_ms = 0;

            if (timeout_ms != 0) {
                wait_ms = (nh > 0) ? 1 : 10;
                if (timeout_ms > 0) {
                    clock_gettime(CLOCK_MONOTONIC, &tn);
                    long elapsed = (tn.tv_sec - t0.tv_sec) * 1000 +
                                   (tn.tv_nsec - t0.tv_nsec) / 1000000;
                    long rem = timeout_ms - elapsed;
                    if (rem <= 0) {
                        result = 0;
                        break;
                    }
                    if (rem < wait_ms)
                        wait_ms = (int) rem;
                }
            }
            /* When host fds are present, block on them (short slice) instead
             * of blocking in LKL ppoll.  Otherwise a host fd becoming ready
             * (agent protocol frame, shadow socket, pipe) is not noticed
             * until the LKL slice expires — previously up to 10ms. */
            if (nh > 0) {
                long r = poll((struct pollfd *) hfds, (nfds_t) nh, wait_ms);
                if (r > 0) {
                    for (i = 0; i < nfds; i++) {
                        if (map_h[i] >= 0)
                            tfds[i].revents = hfds[map_h[i]].revents;
                    }
                }
            }
            if (nl > 0) {
                struct timespec ts;

                if (nh > 0) {
                    ts.tv_sec = 0;
                    ts.tv_nsec = 0;
                } else {
                    ts.tv_sec = wait_ms / 1000;
                    ts.tv_nsec = (long) (wait_ms % 1000) * 1000000;
                }
                long r = lkl_syscall6(ctx->sysnrs->ppoll,
                                      (long) (uintptr_t) lfds, nl,
                                      (long) (uintptr_t) &ts, 0, 0, 0);
                if (r < 0) {
                    result = r;
                    break;
                }
                if (r > 0) {
                    for (i = 0; i < nfds; i++) {
                        if (map_l[i] >= 0)
                            tfds[i].revents = lfds[map_l[i]].revents;
                    }
                }
            }
            long cnt = 0;
            for (i = 0; i < nfds; i++) {
                if (tfds[i].revents)
                    cnt++;
            }
            if (cnt > 0) {
                result = cnt;
                break;
            }
            if (timeout_ms == 0) {
                result = 0;
                break;
            }
            if (timeout_ms > 0) {
                clock_gettime(CLOCK_MONOTONIC, &tn);
                long elapsed = (tn.tv_sec - t0.tv_sec) * 1000 +
                               (tn.tv_nsec - t0.tv_nsec) / 1000000;
                if (elapsed >= timeout_ms) {
                    result = 0;
                    break;
                }
            }
        }
    } else {
        result = bad;
    }

    for (i = 0; i < nh; i++) {
        if (need_close[i])
            close(hfds[i].fd);
    }
    if (result < 0)
        return kbox_dispatch_errno((int) (-result));
    int rc = guest_mem_write(ctx, kbox_syscall_request_pid(req),
                             kbox_syscall_request_arg(req, 0), tfds,
                             (size_t) nfds * sizeof(tfds[0]));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    return kbox_dispatch_value(result);
}

static uint64_t dispatch_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000u + (uint64_t) (ts.tv_nsec / 1000000);
}

static struct kbox_pending_request *alloc_pending_slot(
    struct kbox_pending_request *arr)
{
    for (int i = 0; i < KBOX_PENDING_MAX; i++)
        if (!kbox_pending_is_active(&arr[i]))
            return &arr[i];
    return NULL;
}

static struct kbox_dispatch forward_poll_lkl_ex(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    uint64_t remote,
    long nfds,
    long timeout_ms,
    int allow_defer)
{
    static struct kbox_pollfd_k tfds[1024];
    static struct kbox_pollfd_k lfds[1024];
    pid_t pid = kbox_syscall_request_pid(req);
    int nvirt = 0;
    int nhost = 0;
    long i;

    if (nfds < 0 || nfds > 1024)
        return kbox_dispatch_errno(EINVAL);
    if (nfds == 0)
        return kbox_dispatch_continue();

    int rc = guest_mem_read(ctx, pid, remote, tfds,
                            (size_t) nfds * sizeof(tfds[0]));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    int has_listening = 0;
    int tty_present = 0;
    for (i = 0; i < nfds; i++) {
        long lkl = 0;
        if (tfds[i].fd < 0)
            continue;
        if (kbox_fd_is_listening(ctx, tfds[i].fd))
            has_listening = 1;
        if (kbox_fd_is_lkl_virtual(ctx, tfds[i].fd, &lkl)) {
            nvirt++;
            struct kbox_fd_entry *pe = fd_table_entry(ctx->fd_table,
                                                      tfds[i].fd);
            if (pe && pe->lkl_tty)
                tty_present = 1;
        } else {
            nhost++;
        }
    }

    long orig_timeout = timeout_ms;
    int defer_candidate = (has_listening || tty_present) && timeout_ms != 0;
    if (has_listening || tty_present)
        timeout_ms = 0;

    if (nvirt == 0)
        return kbox_dispatch_continue();
    if (nhost != 0) {
        struct kbox_dispatch md =
            forward_poll_mixed(req, ctx, tfds, nfds, timeout_ms);
        if (defer_candidate && allow_defer &&
            md.kind == KBOX_DISPATCH_RETURN && md.error == 0 && md.val == 0) {
            struct kbox_pending_request *pe =
                alloc_pending_slot(ctx->pending_polls);
            if (pe &&
                kbox_pending_begin(pe, req, orig_timeout,
                                   dispatch_now_ms()) == 0) {
                ctx->pending_polls_active++;
                if (orig_timeout >= 0)
                    ctx->pending_polls_timed++;
                struct kbox_dispatch def = {
                    .kind = KBOX_DISPATCH_DEFER,
                    .val = 0,
                    .error = 0,
                };
                return def;
            }
        }
        return md;
    }

    for (i = 0; i < nfds; i++) {
        long lkl = 0;
        if (tfds[i].fd < 0) {
            lfds[i].fd = -1;
            lfds[i].events = 0;
        } else {
            (void) kbox_fd_is_lkl_virtual(ctx, tfds[i].fd, &lkl);
            lfds[i].fd = (int) lkl;
            lfds[i].events = tfds[i].events;
        }
        lfds[i].revents = 0;
    }

    /* LKL's generic arch has no legacy poll(); call ppoll() with a timespec. */
    long tsv[2] = {0, 0};
    long tsp = 0;
    if (timeout_ms >= 0) {
        tsv[0] = timeout_ms / 1000;
        tsv[1] = (timeout_ms % 1000) * 1000000;
        tsp = (long) (uintptr_t) tsv;
    }
    long ret = lkl_syscall6(ctx->sysnrs->ppoll, (long) (uintptr_t) lfds, nfds,
                            tsp, 0, 0, 0);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);

    for (i = 0; i < nfds; i++)
        tfds[i].revents = lfds[i].revents;
    rc = guest_mem_write(ctx, pid, remote, tfds,
                         (size_t) nfds * sizeof(tfds[0]));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    if (ret == 0 && defer_candidate && allow_defer) {
        struct kbox_pending_request *pe =
            alloc_pending_slot(ctx->pending_polls);
        if (pe &&
            kbox_pending_begin(pe, req, orig_timeout,
                               dispatch_now_ms()) == 0) {
            ctx->pending_polls_active++;
            if (orig_timeout >= 0)
                ctx->pending_polls_timed++;
            struct kbox_dispatch def = {
                .kind = KBOX_DISPATCH_DEFER,
                .val = 0,
                .error = 0,
            };
            return def;
        }
    }
    return kbox_dispatch_value(ret);
}

static struct kbox_dispatch forward_poll_lkl(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    uint64_t remote,
    long nfds,
    long timeout_ms)
{
    return forward_poll_lkl_ex(req, ctx, remote, nfds, timeout_ms, 1);
}

struct kbox_dispatch kbox_dispatch_complete_pending_poll(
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
            return kbox_dispatch_errno(ENOMEM);
        ctx->fd_table = pt;
    }
    kbox_dispatch_save_guest_mem_ctx(ctx, &saved);
    kbox_dispatch_bind_guest_mem(ctx, &r.guest_mem, r.pid);
    struct kbox_dispatch d = forward_poll_lkl_ex(
        &r, ctx, kbox_syscall_request_arg(&r, 0),
        to_c_long_arg(kbox_syscall_request_arg(&r, 1)), 0, 0);
    kbox_dispatch_restore_guest_mem_ctx(ctx, &saved);
    if (d.kind == KBOX_DISPATCH_RETURN && d.error == 0 && d.val == 0) {
        long tmo = pe->timeout_ms;
        uint64_t now = dispatch_now_ms();
        if (tmo < 0 || (now - pe->start_ms) < (uint64_t) tmo)
            *still_waiting = 1;
    }
    return d;
}


struct kbox_dispatch kbox_dispatch_complete_pending_read(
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

    long fd = to_c_long_arg(kbox_syscall_request_arg(&r, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
    struct kbox_dispatch d;
    if (lkl_fd < 0 || !entry || !entry->lkl_tty) {
        d = kbox_dispatch_errno(EBADF);
    } else {
        int ready = lkl_tty_read_ready(ctx, lkl_fd);
        if (ready < 0) {
            d = kbox_dispatch_errno(ready);
        } else if (ready == 0) {
            *still_waiting = 1;
            d = kbox_dispatch_errno(EAGAIN);
        } else {
            d = forward_read_like_ex(&r, ctx, 0, 0);
        }
    }
    kbox_dispatch_restore_guest_mem_ctx(ctx, &saved);
    return d;
}


struct kbox_dispatch kbox_dispatch_complete_pending_write(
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

    long fd = to_c_long_arg(kbox_syscall_request_arg(&r, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
    struct kbox_dispatch d;
    if (lkl_fd < 0 || !entry || !entry->lkl_tty) {
        d = kbox_dispatch_errno(EBADF);
    } else {
        int ready = lkl_tty_write_ready(ctx, lkl_fd);
        if (ready < 0) {
            d = kbox_dispatch_errno(ready);
        } else if (ready == 0) {
            *still_waiting = 1;
            d = kbox_dispatch_errno(EAGAIN);
        } else {
            d = forward_write_ex(&r, ctx, 0);
            if (d.kind == KBOX_DISPATCH_RETURN && d.error == EAGAIN)
                *still_waiting = 1;
        }
    }
    kbox_dispatch_restore_guest_mem_ctx(ctx, &saved);
    return d;
}

static struct kbox_dispatch forward_poll(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long nfds = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long timeout_ms = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    return forward_poll_lkl(req, ctx, kbox_syscall_request_arg(req, 0), nfds,
                            timeout_ms);
}

static struct kbox_dispatch forward_ppoll(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long nfds = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    uint64_t tptr = kbox_syscall_request_arg(req, 2);
    long timeout_ms = -1;

    if (tptr != 0) {
        long ts[2];
        int rc = guest_mem_read(ctx, kbox_syscall_request_pid(req), tptr, ts,
                                sizeof(ts));
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
        timeout_ms = ts[0] * 1000 + (ts[1] + 999999) / 1000000;
    }
    return forward_poll_lkl(req, ctx, kbox_syscall_request_arg(req, 0), nfds,
                            timeout_ms);
}

/* ---- gap batch A: inotify, xattr, splice/tee, signalfd4 ---------------- */

static struct kbox_dispatch forward_inotify_init1(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long ret = lkl_syscall6(ctx->sysnrs->inotify_init1, flags, 0, 0, 0, 0, 0);

    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    long vfd = kbox_fd_table_insert(ctx->fd_table, ret, 0);
    if (vfd < 0) {
        lkl_close_and_invalidate(ctx, ret);
        return kbox_dispatch_errno(EMFILE);
    }
    if (flags & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, vfd, 1);
    return kbox_dispatch_value(vfd);
}

__attribute__((noinline)) static struct kbox_dispatch forward_inotify_add_watch(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    char translated[KBOX_MAX_PATH];
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    int rc;

    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    rc = translate_request_path(req, ctx, 1, ctx->host_root, translated,
                                sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    long mask = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    return kbox_dispatch_from_lkl(lkl_syscall6(
        ctx->sysnrs->inotify_add_watch, lkl_fd, (long) (uintptr_t) translated,
        mask, 0, 0, 0));
}

static struct kbox_dispatch forward_inotify_rm_watch(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    long wd = to_c_long_arg(kbox_syscall_request_arg(req, 1));

    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    return kbox_dispatch_from_lkl(
        lkl_syscall6(ctx->sysnrs->inotify_rm_watch, lkl_fd, wd, 0, 0, 0, 0));
}

/* xattr: kind 0 = path (follow), 1 = lpath (no follow), 2 = fd */
static int xattr_target(const struct kbox_syscall_request *req,
                        struct kbox_supervisor_ctx *ctx,
                        int kind,
                        long *lkl_fd,
                        char *translated,
                        size_t tlen)
{
    if (kind == 2) {
        long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
        long lf = kbox_fd_table_get_lkl(ctx->fd_table, fd);
        if (lf < 0)
            return -EBADF;
        *lkl_fd = lf;
        return 0;
    }
    int rc = translate_request_path(req, ctx, 0, ctx->host_root, translated,
                                    tlen);
    if (rc < 0)
        return rc;
    *lkl_fd = AT_FDCWD_LINUX;
    return 0;
}

__attribute__((noinline)) static struct kbox_dispatch forward_getxattr_common(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int kind)
{
    static char value[65536];
    char translated[KBOX_MAX_PATH];
    char name[256];
    long lkl_fd = -1;
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = xattr_target(req, ctx, kind, &lkl_fd, translated,
                          sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 1),
                               name, sizeof(name));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long size = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    uint64_t remote = kbox_syscall_request_arg(req, 2);
    if (size < 0 || size > (long) sizeof(value))
        return kbox_dispatch_errno(EINVAL);

    long nr = kind == 0 ? ctx->sysnrs->getxattr
                        : (kind == 1 ? ctx->sysnrs->lgetxattr
                                     : ctx->sysnrs->fgetxattr);
    long ret = kind == 2
                   ? lkl_syscall6(nr, lkl_fd, (long) (uintptr_t) name,
                                  (long) (uintptr_t) value, size, 0, 0)
                   : lkl_syscall6(nr, (long) (uintptr_t) translated,
                                  (long) (uintptr_t) name,
                                  (long) (uintptr_t) value, size, 0, 0);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    if (ret > 0 && remote != 0) {
        if (guest_mem_write(ctx, pid, remote, value, (size_t) ret) < 0)
            return kbox_dispatch_errno(EFAULT);
    }
    return kbox_dispatch_value(ret);
}

static struct kbox_dispatch forward_getxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_getxattr_common(req, ctx, 0);
}

static struct kbox_dispatch forward_lgetxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_getxattr_common(req, ctx, 1);
}

static struct kbox_dispatch forward_fgetxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_getxattr_common(req, ctx, 2);
}

__attribute__((noinline)) static struct kbox_dispatch forward_setxattr_common(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int kind)
{
    static char value[65536];
    char translated[KBOX_MAX_PATH];
    char name[256];
    long lkl_fd = -1;
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = xattr_target(req, ctx, kind, &lkl_fd, translated,
                          sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 1),
                               name, sizeof(name));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long size = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    uint64_t remote = kbox_syscall_request_arg(req, 2);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 4));
    if (size < 0 || size > (long) sizeof(value))
        return kbox_dispatch_errno(EINVAL);
    if (size > 0) {
        if (guest_mem_read(ctx, pid, remote, value, (size_t) size) < 0)
            return kbox_dispatch_errno(EFAULT);
    }

    long nr = kind == 0 ? ctx->sysnrs->setxattr
                        : (kind == 1 ? ctx->sysnrs->lsetxattr
                                     : ctx->sysnrs->fsetxattr);
    long ret = kind == 2
                   ? lkl_syscall6(nr, lkl_fd, (long) (uintptr_t) name,
                                  (long) (uintptr_t) value, size, flags, 0)
                   : lkl_syscall6(nr, (long) (uintptr_t) translated,
                                  (long) (uintptr_t) name,
                                  (long) (uintptr_t) value, size, flags, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_setxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_setxattr_common(req, ctx, 0);
}

static struct kbox_dispatch forward_lsetxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_setxattr_common(req, ctx, 1);
}

static struct kbox_dispatch forward_fsetxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_setxattr_common(req, ctx, 2);
}

__attribute__((noinline)) static struct kbox_dispatch forward_listxattr_common(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int kind)
{
    static char list[65536];
    char translated[KBOX_MAX_PATH];
    long lkl_fd = -1;
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = xattr_target(req, ctx, kind, &lkl_fd, translated,
                          sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long size = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    uint64_t remote = kbox_syscall_request_arg(req, 1);
    if (size < 0 || size > (long) sizeof(list))
        return kbox_dispatch_errno(EINVAL);

    long nr = kind == 0 ? ctx->sysnrs->listxattr
                        : (kind == 1 ? ctx->sysnrs->llistxattr
                                     : ctx->sysnrs->flistxattr);
    long ret = kind == 2
                   ? lkl_syscall6(nr, lkl_fd, (long) (uintptr_t) list, size, 0,
                                  0, 0)
                   : lkl_syscall6(nr, (long) (uintptr_t) translated,
                                  (long) (uintptr_t) list, size, 0, 0, 0);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    if (ret > 0 && remote != 0) {
        if (guest_mem_write(ctx, pid, remote, list, (size_t) ret) < 0)
            return kbox_dispatch_errno(EFAULT);
    }
    return kbox_dispatch_value(ret);
}

static struct kbox_dispatch forward_listxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_listxattr_common(req, ctx, 0);
}

static struct kbox_dispatch forward_llistxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_listxattr_common(req, ctx, 1);
}

static struct kbox_dispatch forward_flistxattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_listxattr_common(req, ctx, 2);
}

__attribute__((noinline)) static struct kbox_dispatch forward_removexattr_common(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int kind)
{
    char translated[KBOX_MAX_PATH];
    char name[256];
    long lkl_fd = -1;
    pid_t pid = kbox_syscall_request_pid(req);
    int rc = xattr_target(req, ctx, kind, &lkl_fd, translated,
                          sizeof(translated));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);
    rc = guest_mem_read_string(ctx, pid, kbox_syscall_request_arg(req, 1),
                               name, sizeof(name));
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    long nr = kind == 0 ? ctx->sysnrs->removexattr
                        : (kind == 1 ? ctx->sysnrs->lremovexattr
                                     : ctx->sysnrs->fremovexattr);
    long ret = kind == 2
                   ? lkl_syscall6(nr, lkl_fd, (long) (uintptr_t) name, 0, 0, 0,
                                  0)
                   : lkl_syscall6(nr, (long) (uintptr_t) translated,
                                  (long) (uintptr_t) name, 0, 0, 0, 0);
    if (ret >= 0)
        invalidate_path_shadow_cache(ctx);
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_removexattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_removexattr_common(req, ctx, 0);
}

static struct kbox_dispatch forward_lremovexattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_removexattr_common(req, ctx, 1);
}

static struct kbox_dispatch forward_fremovexattr(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    return forward_removexattr_common(req, ctx, 2);
}

static int kbox_fd_lkl_only(const struct kbox_supervisor_ctx *ctx, long fd,
                            long *lkl_fd)
{
    long lf = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (lf == KBOX_LKL_FD_SHADOW_ONLY || lf < 0)
        return 0;
    *lkl_fd = lf;
    return 1;
}

static struct kbox_dispatch forward_splice(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long in_fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long out_fd = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long lkl_in, lkl_out;

    if (kbox_fd_table_is_opath(ctx->fd_table, in_fd) ||
        kbox_fd_table_is_opath(ctx->fd_table, out_fd))
        return kbox_dispatch_errno(EBADF);
    if (!kbox_fd_lkl_only(ctx, in_fd, &lkl_in) ||
        !kbox_fd_lkl_only(ctx, out_fd, &lkl_out))
        return kbox_dispatch_continue();

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t off_in_p = kbox_syscall_request_arg(req, 1);
    uint64_t off_out_p = kbox_syscall_request_arg(req, 3);
    long len = to_c_long_arg(kbox_syscall_request_arg(req, 4));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 5));
    long off_in = -1, off_out = -1;
    int have_in = off_in_p != 0, have_out = off_out_p != 0;

    if (have_in && guest_mem_read(ctx, pid, off_in_p, &off_in,
                                  sizeof(off_in)) < 0)
        return kbox_dispatch_errno(EFAULT);
    if (have_out && guest_mem_read(ctx, pid, off_out_p, &off_out,
                                   sizeof(off_out)) < 0)
        return kbox_dispatch_errno(EFAULT);

    long ret = lkl_syscall6(ctx->sysnrs->splice, lkl_in,
                            have_in ? (long) (uintptr_t) &off_in : 0, lkl_out,
                            have_out ? (long) (uintptr_t) &off_out : 0, len,
                            flags);
    if (ret >= 0) {
        if (have_in)
            (void) guest_mem_write(ctx, pid, off_in_p, &off_in, sizeof(off_in));
        if (have_out)
            (void) guest_mem_write(ctx, pid, off_out_p, &off_out,
                                   sizeof(off_out));
    }
    return kbox_dispatch_from_lkl(ret);
}

static struct kbox_dispatch forward_tee(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long in_fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long out_fd = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long lkl_in, lkl_out;

    if (kbox_fd_table_is_opath(ctx->fd_table, in_fd) ||
        kbox_fd_table_is_opath(ctx->fd_table, out_fd))
        return kbox_dispatch_errno(EBADF);
    if (!kbox_fd_lkl_only(ctx, in_fd, &lkl_in) ||
        !kbox_fd_lkl_only(ctx, out_fd, &lkl_out))
        return kbox_dispatch_continue();
    long len = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    return kbox_dispatch_from_lkl(lkl_syscall6(ctx->sysnrs->tee, lkl_in,
                                               lkl_out, len, flags, 0, 0));
}

static struct kbox_dispatch forward_signalfd4(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long sfd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t maskp = kbox_syscall_request_arg(req, 1);
    long sizemask = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    uint8_t mask[128];

    if (sfd != -1) {
        long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, sfd);
        if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
            (lkl_fd < 0 && !fd_should_deny_io(sfd, lkl_fd)))
            return kbox_dispatch_continue();
        return kbox_dispatch_errno(EINVAL);
    }
    if (sizemask < 8 || sizemask > (long) sizeof(mask))
        return kbox_dispatch_errno(EINVAL);
    memset(mask, 0, sizeof(mask));
    if (maskp != 0) {
        int rc = guest_mem_read(ctx, kbox_syscall_request_pid(req), maskp,
                                mask, (size_t) sizemask);
        if (rc < 0)
            return kbox_dispatch_errno(-rc);
    }

    long create_flags = (flags & O_NONBLOCK) | O_CLOEXEC;
    int host_fd = (int) syscall(SYS_signalfd4, -1, mask, (size_t) sizemask,
                                (int) create_flags);
    if (host_fd < 0)
        return kbox_dispatch_errno(errno);

    uint32_t addfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;
    int tf = request_addfd(ctx, req, host_fd, addfd_flags);
    if (tf < 0) {
        close(host_fd);
        return kbox_dispatch_errno(-tf);
    }
    track_host_passthrough_fd_sup(ctx->fd_table, tf, host_fd);
    if (flags & O_CLOEXEC)
        kbox_fd_table_set_cloexec(ctx->fd_table, tf, 1);
    return kbox_dispatch_value(tf);
}

#define DISPATCH_FORWARD_TABLE(_)                                             \
    /* Legacy x86_64 syscalls. */                                             \
    _(access, forward_access_legacy)                                          \
    _(mkdir, forward_mkdir_legacy)                                            \
    _(rmdir, forward_rmdir_legacy)                                            \
    _(unlink, forward_unlink_legacy)                                          \
    _(rename, forward_rename_legacy)                                          \
    _(chmod, forward_chmod_legacy)                                            \
    _(chown, forward_chown_legacy)                                            \
    _(open, forward_open_legacy)                                              \
    /* File open/create, metadata, sleep. */                                  \
    _(openat, forward_openat)                                                                         \
    _(openat2, forward_openat2)                                                                         \
    _(fstat, forward_fstat)                                                                         \
    _(newfstatat, forward_newfstatat)                                                                         \
    _(statx, forward_statx)                                                                         \
    _(nanosleep, forward_nanosleep)                                                                         \
    _(clock_nanosleep, forward_clock_nanosleep)                                                                         \
    _(faccessat2, forward_faccessat2)                                         \
    /* Directories. */                                                        \
    _(getdents64, forward_getdents64)                                         \
    _(getdents, forward_getdents)                                             \
    _(mkdirat, forward_mkdirat)                                               \
    _(unlinkat, forward_unlinkat)                                             \
    _(renameat2, forward_renameat2)                                           \
    _(fchmodat, forward_fchmodat)                                             \
    _(fchownat, forward_fchownat)                                             \
    /* Navigation. */                                                         \
    _(chdir, forward_chdir)                                                   \
    _(fchdir, forward_fchdir)                                                 \
    _(getcwd, forward_getcwd)                                                 \
    /* Mount. */                                                              \
    _(mount, forward_mount)                                                   \
    _(umount2, forward_umount2)                                               \
    _(unshare, forward_unshare)                                               \
    _(setns, forward_setns)                                                   \
    /* FD operations. */                                                      \
    _(close, forward_close)                                                   \
    _(fcntl, forward_fcntl)                                                   \
    _(dup, forward_dup)                                                       \
    _(dup2, forward_dup2)                                                     \
    _(dup3, forward_dup3)                                                     \
    /* I/O. */                                                                \
    _(write, forward_write)                                                   \
    _(lseek, forward_lseek)                                                   \
    /* Networking. */                                                         \
    _(socket, forward_socket)                                                 \
    _(bind, forward_bind)                                                     \
    _(listen, forward_listen)                                                 \
    _(accept, forward_accept)                                                 \
    _(accept4, forward_accept4)                                               \
    _(connect, forward_connect)                                               \
    _(sendto, forward_sendto)                                                 \
    _(sendmsg, forward_sendmsg)                                               \
    _(recvfrom, forward_recvfrom)                                             \
    _(recvmsg, forward_recvmsg)                                               \
    _(getsockopt, forward_getsockopt)                                         \
    _(setsockopt, forward_setsockopt)                                         \
    _(getsockname, forward_getsockname)                                       \
    _(getpeername, forward_getpeername)                                       \
    _(shutdown, forward_shutdown)                                             \
    /* I/O extended. */                                                       \
    _(pwrite64, forward_pwrite64)                                             \
    _(writev, forward_writev)                                                 \
    _(readv, forward_readv)                                                   \
    _(preadv, forward_preadv)                                                 \
    _(pwritev, forward_pwritev)                                               \
    _(preadv2, forward_preadv2)                                               \
    _(pwritev2, forward_pwritev2)                                             \
    _(vmsplice, forward_vmsplice)                                             \
    _(ftruncate, forward_ftruncate)                                           \
    _(fallocate, forward_fallocate)                                           \
    _(flock, forward_flock)                                                   \
    _(fsync, forward_fsync)                                                   \
    _(fdatasync, forward_fdatasync)                                           \
    _(sync, forward_sync)                                                     \
    _(ioctl, forward_ioctl)                                                   \
    /* File operations. */                                                    \
    _(readlinkat, forward_readlinkat)                                         \
    _(pipe2, forward_pipe2)                                                   \
    _(symlink, forward_symlink_legacy)                                       \
    _(link, forward_link_legacy)                                              \
    _(lchown, forward_lchown_legacy)                                          \
    _(mknod, forward_mknod_legacy)                                            \
    _(mknodat, forward_mknodat)                                               \
    _(utimes, forward_utimes_legacy)                                          \
    _(futimesat, forward_futimesat)                                           \
    _(fchmod, forward_fchmod_legacy)                                          \
    _(fchown, forward_fchown_legacy)                                          \
    _(truncate, forward_truncate_legacy)                                      \
    _(setrlimit, forward_setrlimit)                                           \
    _(getpriority, forward_getpriority)                                       \
    _(setpriority, forward_setpriority)                                       \
    _(times, forward_times)                                                   \
    _(readahead, forward_readahead)                                           \
    _(sync_file_range, forward_sync_file_range)                               \
    _(fadvise64, forward_fadvise64)                                           \
    _(syncfs, forward_syncfs)                                                 \
    _(sched_rr_get_interval, forward_sched_rr_get_interval)                   \
    _(memfd_create, forward_memfd_create)                                     \
    _(getcpu, forward_getcpu)                                                 \
    _(sched_getaffinity, forward_sched_getaffinity)                           \
    _(sched_setaffinity, forward_sched_setaffinity)                           \
    _(poll, forward_poll)                                                     \
    _(ppoll, forward_ppoll)                                                   \
    _(inotify_init1, forward_inotify_init1)                                           \
    _(inotify_add_watch, forward_inotify_add_watch)                                       \
    _(inotify_rm_watch, forward_inotify_rm_watch)                                        \
    _(getxattr, forward_getxattr)                                                \
    _(lgetxattr, forward_lgetxattr)                                               \
    _(fgetxattr, forward_fgetxattr)                                               \
    _(setxattr, forward_setxattr)                                                \
    _(lsetxattr, forward_lsetxattr)                                               \
    _(fsetxattr, forward_fsetxattr)                                               \
    _(listxattr, forward_listxattr)                                               \
    _(llistxattr, forward_llistxattr)                                              \
    _(flistxattr, forward_flistxattr)                                              \
    _(removexattr, forward_removexattr)                                             \
    _(lremovexattr, forward_lremovexattr)                                            \
    _(fremovexattr, forward_fremovexattr)                                            \
    _(splice, forward_splice)                                                  \
    _(tee, forward_tee)                                                     \
    _(signalfd4, forward_signalfd4)                                               \
    _(symlinkat, forward_symlinkat)                                           \
    _(linkat, forward_linkat)                                                 \
    _(utimensat, forward_utimensat)                                           \
    _(sendfile, forward_sendfile)                                             \
    /* Time. */                                                               \
    _(clock_gettime, forward_clock_gettime)                                   \
    _(clock_getres, forward_clock_getres)                                     \
    _(gettimeofday, forward_gettimeofday)                                     \
    /* Process lifecycle. */                                                  \
    _(umask, forward_umask)                                                   \
    _(uname, forward_uname)                                                   \
    _(getrandom, forward_getrandom)                                           \
    _(syslog, forward_syslog)                                                 \
    _(prctl, forward_prctl)                                                   \
    /* Threading. */                                                          \
    _(clone3, forward_clone3)                                                 \
    /* FD-creating syscalls tracked as host-passthrough. */                   \
    _(eventfd2, forward_eventfd)                                              \
    _(timerfd_create, forward_timerfd_create)                                 \
    _(epoll_create1, forward_epoll_create1)                                   \
    /* FD-consuming syscalls gated by deny check (were in CONTINUE table). */ \
    _(epoll_ctl, forward_epoll_ctl_gated)                                     \
    _(epoll_wait, forward_fd_gated_continue)                                  \
    _(epoll_pwait, forward_fd_gated_continue)                                 \
    _(timerfd_settime, forward_fd_gated_continue)                             \
    _(timerfd_gettime, forward_fd_gated_continue)                             \
    _(statfs, forward_statfs)                                                 \
    _(fstatfs, forward_fstatfs)

/* DISPATCH_CONTINUE: host kernel handles directly, no LKL involvement.
 * Only non-FD syscalls remain here; FD-based syscalls are in the handler
 * table so their FD arguments can be validated.
 */
/* clang-format off */
#define DISPATCH_CONTINUE_TABLE(_)                                             \
    _(setpgid) _(getpgid) _(getsid) _(setsid) _(brk) _(wait4) _(waitid)        \
    _(exit) _(exit_group) _(rt_sigreturn) _(setitimer)       \
    _(getitimer) _(set_tid_address) _(set_robust_list) _(futex) _(rseq)        \
    _(membarrier) _(madvise) _(getrlimit) _(getrusage)        \
    /* Scheduling. */                                                          \
    _(sched_yield) _(sched_setparam) _(sched_getparam) _(sched_setscheduler)   \
    _(sched_getscheduler) _(sched_get_priority_max) _(sched_get_priority_min)  \
    /* I/O multiplexing (non-FD-creating multiplexers only). */                \
    /* Sleep is handled by LKL so that the guest actually blocks and the
     * timer IRQ path is exercised; the host CONTINUE re-issue returned
     * EPERM inside the SIGSYS handler. */                                     \
    /* Filesystem info (path-based statfs stays; FD-based fstatfs moved). */   \
    _(mincore) _(mlock) _(munlock) _(mlockall) _(munlockall)         \
    _(pselect6)                                                              \
    _(rt_sigsuspend) _(rt_sigtimedwait)                                      \
    _(sysinfo)
/* clang-format on */


/* True when a request from the in-process runtimes (trap/rewrite) is handled in
 * a process other than the one that booted LKL - i.e. a guest child forked from
 * a trap/rewrite guest.  Supervisor requests carry source=SECCOMP and are
 * handled by the supervisor, which owns the kernel, so they never match. */
static enum kbox_guest_process_role dispatch_process_role(
    const struct kbox_supervisor_ctx *ctx)
{
    if (!kbox_lkl_shared_active() && ctx && ctx->orphan_child_pid > 0 &&
        ctx->orphan_child_pid == getpid())
        return KBOX_GUEST_ROLE_ORPHAN;
    return KBOX_GUEST_ROLE_PRIMARY;
}

static int dispatch_is_orphan_child(const struct kbox_supervisor_ctx *ctx,
                                    const struct kbox_syscall_request *req)
{
    (void) req;
    if (dispatch_process_role(ctx) == KBOX_GUEST_ROLE_ORPHAN) {
        kbox_exec_mode_transition((struct kbox_supervisor_ctx *) ctx,
                                  KBOX_EXEC_MODE_ORPHAN_DIRECT);
        return 1;
    }
    return 0;
}

/* One line to stderr through a raw host syscall: the child still runs with the
 * guest FS base, so libc write() (cancellation reads TLS) is not safe here. */
static void dispatch_child_unsupported_notice(void)
{
    static int warned;
    static const char msg[] =
        "kbox: guest child forked from the in-process runtime has no LKL "
        "kernel; failing the syscall with ENOSYS. "
        "Use --syscall-mode seccomp for fork-capable runs.\n";
    extern int64_t kbox_syscall_trap_host_syscall6(long nr, uint64_t a1,
                                                   uint64_t a2, uint64_t a3,
                                                   uint64_t a4, uint64_t a5,
                                                   uint64_t a6);

    if (__atomic_exchange_n(&warned, 1, __ATOMIC_RELAXED))
        return;
    (void) kbox_syscall_trap_host_syscall6(__NR_write, 2,
                                           (uint64_t) (uintptr_t) msg,
                                           sizeof(msg) - 1, 0, 0, 0);
}

static struct kbox_dispatch kbox_dispatch_request_inner(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req);

/* Validate a guest-installed seccomp filter.  kbox's own USER_NOTIF filter is
 * already installed and keeps higher failure precedence than ALLOW, so a guest
 * filter may only add TRAP rules (the vpid SIGSYS handler) and must not create
 * a listener or affect other threads.  Returns 0 when the filter is allowed. */
static struct kbox_dispatch forward_seccomp(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx)
{
    long op;
    long flags;
    uint64_t prog_ptr;
    struct kbox_sock_fprog prog;
    struct kbox_sock_filter insns[128];
    pid_t pid;

    if (!ctx || ctx->listener_fd < 0)
        return kbox_dispatch_errno(EPERM);
    op = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    flags = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    prog_ptr = kbox_syscall_request_arg(req, 2);
    if (op != KBOX_SECCOMP_SET_MODE_FILTER || flags != 0 || prog_ptr == 0)
        return kbox_dispatch_errno(EPERM);
    pid = kbox_syscall_request_pid(req);
    if (guest_mem_read(ctx, pid, prog_ptr, &prog, sizeof(prog)) < 0)
        return kbox_dispatch_errno(EFAULT);
    if (prog.len == 0 || prog.len > sizeof(insns) / sizeof(insns[0]) ||
        prog.filter == NULL)
        return kbox_dispatch_errno(EINVAL);
    if (guest_mem_read(ctx, pid, (uint64_t) (uintptr_t) prog.filter, insns,
                       (size_t) prog.len * sizeof(insns[0])) < 0)
        return kbox_dispatch_errno(EFAULT);
    for (unsigned i = 0; i < prog.len; i++) {
        uint16_t code = insns[i].code;
        uint32_t action;
        if ((code & 0x0007u) != KBOX_BPF_RET)
            continue;
        action = insns[i].k & 0xffff0000U;
        if (action != KBOX_SECCOMP_RET_ALLOW &&
            action != KBOX_SECCOMP_RET_TRAP)
            return kbox_dispatch_errno(EPERM);
    }
    return kbox_dispatch_continue();
}

static int dispatch_request_may_mutate_fs(const struct kbox_host_nrs *h,
                                          const struct kbox_syscall_request *req)
{
    int nr;
    if (!h || !req)
        return 0;
    nr = req->nr;
    if (nr == h->open || nr == h->openat) {
        long flags = (long) (nr == h->open ? kbox_syscall_request_arg(req, 1)
                                           : kbox_syscall_request_arg(req, 2));
        if ((flags & O_ACCMODE) == O_RDONLY &&
            !(flags & (O_CREAT | O_TRUNC | O_APPEND
#ifdef O_TMPFILE
                       | O_TMPFILE
#endif
                       )))
            return 0;
        return 1;
    }
    if (nr == h->mmap) {
        long prot = (long) kbox_syscall_request_arg(req, 2);
        long flags = (long) kbox_syscall_request_arg(req, 3);
        return (flags & MAP_SHARED) && (prot & PROT_WRITE);
    }
    return nr == h->openat2 ||
           nr == h->write || nr == h->writev || nr == h->pwrite64 ||
           nr == h->pwritev || nr == h->pwritev2 || nr == h->sendfile ||
           nr == h->copy_file_range || nr == h->splice || nr == h->tee ||
           nr == h->truncate || nr == h->ftruncate || nr == h->fallocate ||
           nr == h->rename || nr == h->renameat || nr == h->renameat2 ||
           nr == h->mkdir || nr == h->mkdirat || nr == h->rmdir ||
           nr == h->unlink || nr == h->unlinkat || nr == h->chmod ||
           nr == h->fchmod || nr == h->fchmodat || nr == h->chown ||
           nr == h->fchown || nr == h->lchown || nr == h->fchownat ||
           nr == h->symlink || nr == h->symlinkat || nr == h->link ||
           nr == h->linkat || nr == h->mknod || nr == h->mknodat ||
           nr == h->utimes || nr == h->futimesat || nr == h->utimensat ||
           nr == h->setxattr || nr == h->lsetxattr || nr == h->fsetxattr ||
           nr == h->removexattr || nr == h->lremovexattr ||
           nr == h->fremovexattr || nr == h->mount || nr == h->umount2 ||
           nr == h->ioctl;
}

struct kbox_dispatch kbox_dispatch_request(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req)
{
    /* Callers that run on the guest thread (trap handler, rewrite trampoline)
     * or on the IPC service thread already run with kbox's host FS base. */
    struct kbox_dispatch d;
    kbox_dispatch_lock_enter();
    d = kbox_dispatch_request_inner(ctx, req);
    if (ctx && req && dispatch_request_may_mutate_fs(ctx->host_nrs, req))
        ctx->lkl_fs_dirty = 1;
    kbox_dispatch_lock_exit();
    return d;
}

__attribute__((noinline)) static struct kbox_dispatch kbox_dispatch_request_inner(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req)
{
    const struct kbox_host_nrs *h;
    int nr;

    if (!ctx || !req)
        return kbox_dispatch_errno(EINVAL);
    h = ctx->host_nrs;

    if (kbox_dispatch_prepare_request_ctx(ctx, req) < 0)
        return kbox_dispatch_errno(ENOMEM);
    nr = req->nr;

    static int mode_debug_cached = -1;
    static int exec_debug_trap_cached = -1;
    static int exec_debug_cached = -1;
    if (mode_debug_cached < 0) {
        mode_debug_cached = getenv("KBOX_MODE_DEBUG") != NULL;
        exec_debug_trap_cached = getenv("KBOX_EXEC_DEBUG_TRAP") != NULL;
        exec_debug_cached = getenv("KBOX_EXEC_DEBUG") != NULL;
    }

    if (mode_debug_cached) {
        static int seen_src;

        if (seen_src < 40) {
            seen_src++;
            fprintf(stderr, "MODEDBG dispatch source=%d nr=%d reqpid=%d selfpid=%d\n",
                    (int) req->source, nr,
                    (int) kbox_syscall_request_pid(req), (int) getpid());
        }
    }

    if (exec_debug_trap_cached) {
        static int seen;

        if (seen < 300) {
            seen++;
            fprintf(stderr, "EXECDBG dispatch pid=%d nr=%d\n",
                    (int) kbox_syscall_request_pid(req), nr);
        }
    }

    if (exec_debug_cached && (nr == 63 || nr == 157 || nr == 221))
        fprintf(stderr, "EXECDBG dispatch pid=%d nr=%d\n",
                (int) kbox_syscall_request_pid(req), nr);

    if ((nr == 41 || nr == 42 || nr == 44 || nr == 45 || nr == 46 ||
         nr == 47 || nr == 49 || nr == 299 || nr == 307) &&
        kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG dispatch nr=%d fd=%ld\n",
                (int) nr, (long) req->args[0]);

    /* Guest seccomp filters: only validated TRAP-only filters (vpid shim) may
     * pass.  kbox's own USER_NOTIF filter remains the sandbox boundary. */
#if defined(__x86_64__)
    if (nr == 317) /* seccomp */
        return forward_seccomp(req, ctx);
#elif defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
    if (nr == 277) /* seccomp */
        return forward_seccomp(req, ctx);
#endif

    /* socketpair: created in the supervisor and injected into the tracee so
     * the supervisor keeps a copy (sup_fd) it can poll. */
#if defined(__x86_64__)
    if (nr == 53)  /* socketpair */
        return forward_socketpair(req, ctx);
    if (nr == 23)  /* select: not modelled; the guest FDs are real */
        return kbox_dispatch_continue();
    if (nr == 307)  /* sendmmsg: no LKL support, loop over sendto */
        return forward_sendmmsg(req, ctx);
    if (nr == 299)  /* recvmmsg: likewise over recvfrom */
        return forward_recvmmsg(req, ctx);
#elif defined(__aarch64__)
    if (nr == 199)  /* socketpair */
        return forward_socketpair(req, ctx);
    if (nr == 269 || nr == 243)  /* sendmmsg / recvmmsg */
        return kbox_dispatch_continue();
#endif


    /* Flush the guest file system before the process goes away. Trap and
     * rewrite launches end with a raw exit_group, so the sync in image.c
     * never runs and every write stayed in LKL's page cache. This dispatch
     * runs on the LKL service thread, which is the thread that may touch
     * LKL, so it is the right place to flush. */
    if (ctx->host_nrs && ctx->sysnrs &&
        !dispatch_is_orphan_child(ctx, req) &&
        (nr == ctx->host_nrs->exit || nr == ctx->host_nrs->exit_group)) {
        if (kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx)) &&
            req->source == KBOX_SYSCALL_SOURCE_SECCOMP && ctx->fd_table) {
            pid_t exit_tgid = ctx->fd_table->tgid;
            if (exit_tgid > 0)
                (void) kbox_proc_fd_preexit(KBOX_CTX_PROC_FD(ctx), exit_tgid,
                                            ctx->sysnrs);
        }
        /* Only flush when some dispatched syscall could have modified the
         * guest filesystem.  A fork+wait loop with read-only/no-write
         * children otherwise pays a full LKL sync on every child exit. */
        if (ctx->lkl_fs_dirty &&
            !kbox_lkl_shared_keeper_active() &&
            !(kbox_lkl_shared_active() && getpid() != ctx->child_pid)) {
            if (kbox_lkl_sync(ctx->sysnrs) == 0)
                ctx->lkl_fs_dirty = 0;
        }
        kbox_exec_tmp_cleanup_pid(ctx, kbox_syscall_request_pid(req));
        kbox_shadow_cleanup_hostfiles();
    }

    if (ctx->verbose) {
        const char *name = syscall_name_from_nr(h, nr);
        fprintf(stderr, "%s syscall: pid=%u nr=%d (%s)\n",
                req->source == KBOX_SYSCALL_SOURCE_SECCOMP ? "seccomp notify"
                                                           : "in-process",
                kbox_syscall_request_pid(req), nr, name ? name : "unknown");
    }

    /* Process info: constant return values; keep ahead of the if-chains. */

    if (nr == h->getpid) {
        if (vproc_is_seccomp(ctx))
            return kbox_dispatch_value(
                (int64_t) vproc_vpid_for_real(
                    ctx, kbox_syscall_request_pid(req)));
        return kbox_dispatch_value(1);
    }
    if (nr == h->getppid) {
        if (vproc_is_seccomp(ctx)) {
            pid_t vp = vproc_vpid_for_real(
                ctx, kbox_syscall_request_pid(req));
            return kbox_dispatch_value(
                (int64_t) vproc_guest_ppid_vpid(ctx, vp));
        }
        return kbox_dispatch_value(0);
    }
    if (nr == h->gettid) {
        if (vproc_is_seccomp(ctx))
            return kbox_dispatch_value(
                (int64_t) vproc_vpid_for_real(
                    ctx, kbox_syscall_request_pid(req)));
        return kbox_dispatch_value(1);
    }

    /* Virtual readlink for /proc/self/{exe,root,cwd} (guest-visible link
     * targets while opens still use host magic-link passthrough). */
    if (nr == h->readlinkat) {
        struct kbox_dispatch d;
        if (vproc_readlink_dispatch(req, ctx, 1, 2, 3, &d))
            return d;
    }
    if (nr == h->readlink && h->readlink > 0) {
        struct kbox_dispatch d;
        if (vproc_readlink_dispatch(req, ctx, 0, 1, 2, &d))
            return d;
    }

    /* Table-driven dispatch: forward to handler. */

    if (nr == 42 && kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG table: nr=%d h->connect=%ld\n", nr,
                (long) h->connect);

#define _(field, handler)                                                     \
    if (nr == h->field) {                                                     \
        struct kbox_dispatch d = handler(req, ctx);                           \
        if (kbox_fd_path_enabled() && d.kind == KBOX_DISPATCH_RETURN &&       \
            d.error == 0 && d.val >= 0) {                                     \
            long src_fd = -1;                                                 \
            if (nr == h->dup || nr == h->dup2 || nr == h->dup3)               \
                src_fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));     \
            else if (nr == h->fcntl) {                                        \
                long cmd = to_c_long_arg(kbox_syscall_request_arg(req, 1));   \
                if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC)                 \
                    src_fd = to_c_long_arg(kbox_syscall_request_arg(req, 0)); \
            }                                                                 \
            if (src_fd >= 0)                                                  \
                (void) kbox_fd_table_copy_guest_path(ctx->fd_table,           \
                                                     (long) d.val,            \
                                                     ctx->fd_table, src_fd);  \
        }                                                                     \
        return d;                                                             \
    }
    DISPATCH_FORWARD_TABLE(_)
#undef _

    /* Fork in the in-process runtimes: refuse it.  A child forked from a
     * trap/rewrite guest inherits kbox's address space but none of LKL's
     * kernel threads, so its first LKL call blocks in
     * arch/lkl/kernel/threads.c __switch_to -> sem_down.  Measured: such a
     * child either hangs or answers filesystem calls from a stale copy of the
     * kernel, non-deterministically.  Failing the fork keeps the guest in
     * control and is deterministic.  clone/clone3 are handled below. */
    if (request_uses_trap_signals(req) &&
        (nr == h->fork || nr == h->vfork)) {
        if (kbox_lkl_shared_active()) {
            struct kbox_dispatch d = kbox_dispatch_continue();
            d.creates_process = 1;
            return d;
        }
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: fork denied in trap/rewrite mode (pid=%u, use "
                    "--syscall-mode seccomp)\n",
                    kbox_syscall_request_pid(req));
        return kbox_dispatch_errno(EPERM);
    }
    if (nr == h->fork || nr == h->vfork) {
        struct kbox_dispatch d = kbox_dispatch_continue();
        d.creates_process = 1;
        return d;
    }

    /* Table-driven dispatch: CONTINUE to host kernel. */

#define _(field)        \
    if (nr == h->field) \
        return kbox_dispatch_continue();
    DISPATCH_CONTINUE_TABLE(_)
#undef _

    if (nr == h->rt_sigaltstack) {
        if (request_uses_trap_signals(req))
            return emulate_trap_rt_sigaltstack(req, ctx);
        return kbox_dispatch_continue();
    }

    /* If the host kernel ever re-enters the tracee via restart_syscall (for
     * example after an interrupted CONTINUE syscall), fail with EINTR rather
     * than the default unknown-syscall ENOSYS.  LKL-originated ERESTART*
     * returns are converted to EINTR in the supervisor response path. */
#ifdef __NR_restart_syscall
    if (nr == __NR_restart_syscall)
        return kbox_dispatch_errno(EINTR);
#endif

    /* A guest forked from an in-process runtime (trap/rewrite) inherits kbox's
     * address space but none of its LKL kernel threads, so every LKL call from
     * here would block in arch/lkl/kernel/threads.c
     * __switch_to -> sem_down and hang the child forever.  Fail the syscall.
     * The CONTINUE table above has already run, so the child can still exit,
     * poll and futex. */
    if (dispatch_is_orphan_child(ctx, req)) {
        dispatch_child_unsupported_notice();
        return kbox_dispatch_errno(ENOSYS);
    }

    /* Entries with extra arguments or guards. */

    if (nr == h->stat)
        return forward_stat_legacy(req, ctx, 0);
    if (nr == h->lstat)
        return forward_stat_legacy(req, ctx, 1);
    if (nr == h->read)
        return forward_read_like(req, ctx, 0);
    if (nr == h->pread64)
        return forward_read_like(req, ctx, 1);
    if (nr == h->faccessat && h->faccessat > 0)
        return forward_faccessat(req, ctx);
    if (nr == h->renameat && h->renameat > 0)
        return forward_renameat(req, ctx);
    if (nr == h->copy_file_range)
        return kbox_dispatch_errno(ENOSYS);
    if (nr == h->execve)
        return forward_execve(req, ctx, 0);
    if (nr == h->execveat)
        return forward_execve(req, ctx, 1);

    /* Identity: UID. */

    if (nr == h->getuid)
        return dispatch_get_uid(kbox_lkl_getuid, ctx);
    if (nr == h->geteuid)
        return dispatch_get_uid(kbox_lkl_geteuid, ctx);
    if (nr == h->getresuid) {
        if (ctx->host_root) {
            if (ctx->root_identity)
                return forward_getresuid_override(req, ctx, 0);
            if (ctx->override_uid != (uid_t) -1)
                return forward_getresuid_override(req, ctx, ctx->override_uid);
            return kbox_dispatch_continue();
        }
        return forward_getresuid(req, ctx);
    }

    /* Identity: GID. */

    if (nr == h->getgid)
        return dispatch_get_gid(kbox_lkl_getgid, ctx);
    if (nr == h->getegid)
        return dispatch_get_gid(kbox_lkl_getegid, ctx);
    if (nr == h->getresgid) {
        if (ctx->host_root) {
            if (ctx->root_identity)
                return forward_getresgid_override(req, ctx, 0);
            if (ctx->override_gid != (gid_t) -1)
                return forward_getresgid_override(req, ctx, ctx->override_gid);
            return kbox_dispatch_continue();
        }
        return forward_getresgid(req, ctx);
    }

    /* Identity: groups. */

    if (nr == h->getgroups) {
        if (ctx->host_root) {
            if (ctx->root_identity)
                return forward_getgroups_override(req, ctx, 0);
            if (ctx->override_gid != (gid_t) -1)
                return forward_getgroups_override(req, ctx, ctx->override_gid);
            return kbox_dispatch_continue();
        }
        return forward_getgroups(req, ctx);
    }

    /* Identity: set*. */

    if (nr == h->setuid)
        return dispatch_set_id(req, ctx, forward_setuid);
    if (nr == h->setreuid)
        return dispatch_set_id(req, ctx, forward_setreuid);
    if (nr == h->setresuid)
        return dispatch_set_id(req, ctx, forward_setresuid);
    if (nr == h->setgid)
        return dispatch_set_id(req, ctx, forward_setgid);
    if (nr == h->setregid)
        return dispatch_set_id(req, ctx, forward_setregid);
    if (nr == h->setresgid)
        return dispatch_set_id(req, ctx, forward_setresgid);
    if (nr == h->setgroups)
        return dispatch_set_id(req, ctx, forward_setgroups);
    if (nr == h->setfsgid)
        return dispatch_set_id(req, ctx, forward_setfsgid);

    /* Legacy eventfd syscall (one arg, no flags). eventfd2 is in the handler
     * table; the raw eventfd(2) syscall does not take a flags argument.
     */
    if (nr == h->eventfd) {
        unsigned int initval = (unsigned int) kbox_syscall_request_arg(req, 0);
        int host_fd = eventfd(initval, 0);
        if (host_fd < 0)
            return kbox_dispatch_errno(errno);
        int tfd = request_addfd(ctx, req, host_fd, 0);
        if (tfd < 0) {
            close(host_fd);
            return kbox_dispatch_errno(-tfd);
        }
        track_host_passthrough_fd_sup(ctx->fd_table, tfd, host_fd);
        return kbox_dispatch_value(tfd);
    }

    /* Legacy pipe syscall: one arg, create host pipe2 and inject via ADDFD. */

    if (nr == h->pipe) {
        pid_t ppid = kbox_syscall_request_pid(req);
        uint64_t remote_pfd = kbox_syscall_request_arg(req, 0);
        if (remote_pfd == 0)
            return kbox_dispatch_errno(EFAULT);

        int host_pfds[2];
        if (pipe(host_pfds) < 0)
            return kbox_dispatch_errno(errno);

        int tfd0 = request_addfd(ctx, req, host_pfds[0], 0);
        if (tfd0 < 0) {
            close(host_pfds[0]);
            close(host_pfds[1]);
            return kbox_dispatch_errno(-tfd0);
        }
        int tfd1 = request_addfd(ctx, req, host_pfds[1], 0);
        if (tfd1 < 0) {
            close(host_pfds[0]);
            close(host_pfds[1]);
            return kbox_dispatch_errno(-tfd1);
        }
        close(host_pfds[0]);
        close(host_pfds[1]);
        track_host_passthrough_fd(ctx->fd_table, tfd0);
        track_host_passthrough_fd(ctx->fd_table, tfd1);

        int gfds[2] = {tfd0, tfd1};
        int pwrc = guest_mem_write(ctx, ppid, remote_pfd, gfds, sizeof(gfds));
        if (pwrc < 0)
            return kbox_dispatch_errno(-pwrc);
        return kbox_dispatch_value(0);
    }

    /* Signals.
     *
     * rt_sigaction: only SIGSYS is denied (reserved for trap mode).
     * All other signals -- including SIGURG (Go async preemption),
     * SIGUSR1/2, SIGALRM, etc. -- pass through to the host kernel
     * via CONTINUE.  SIGSEGV/SIGBUS changes bump the fault handler
     * generation counter so procmem.c reinstalls its handler.
     *
     * rt_sigprocmask: in trap/rewrite mode, emulated to keep the
     * supervisor's SIGSYS unblocked.  In seccomp mode, CONTINUE.
     */

    if (nr == h->rt_sigaction) {
        /* In seccomp mode the vpid interp relies on its SIGSYS handler plus a
         * TRAP-only filter.  Letting a guest replace SIGSYS with SIG_IGN or
         * SIG_DFL leaves that filter alive with no handler, so the next vpid
         * trap kills the process with SIGSYS.  Keep the host handler intact
         * (trap/rewrite mode already reserves SIGSYS and denies the change). */
        if (req->source == KBOX_SYSCALL_SOURCE_SECCOMP &&
            to_c_long_arg(kbox_syscall_request_arg(req, 0)) == SIGSYS) {
            uint64_t actp = kbox_syscall_request_arg(req, 1);
            if (actp != 0) {
                uint64_t handler = ~(uint64_t) 0;
                if (guest_mem_read(ctx, kbox_syscall_request_pid(req), actp,
                                   &handler, sizeof(handler)) < 0)
                    return kbox_dispatch_errno(EFAULT);
                if (handler == 0 || handler == 1) {
                    if (ctx->verbose)
                        fprintf(stderr,
                                "kbox: reserved SIGSYS handler change denied "
                                "(pid=%u source=%d)\n",
                                kbox_syscall_request_pid(req), req->source);
                    return kbox_dispatch_errno(EPERM);
                }
            }
        }
        if (request_uses_trap_signals(req)) {
            struct kbox_dispatch sd;
            if (emulate_trap_rt_sigaction(req, ctx, &sd)) {
                int signo = (int) to_c_long_arg(
                    kbox_syscall_request_arg(req, 0));
                if (signo == 11 /* SIGSEGV */ || signo == 7 /* SIGBUS */)
                    kbox_procmem_signal_changed();
                return sd;
            }
        }
        if (request_uses_trap_signals(req) &&
            kbox_syscall_trap_signal_is_reserved(
                (int) to_c_long_arg(kbox_syscall_request_arg(req, 0)))) {
            if (ctx->verbose) {
                fprintf(stderr,
                        "kbox: reserved SIGSYS handler change denied "
                        "(pid=%u source=%d)\n",
                        kbox_syscall_request_pid(req), req->source);
            }
            return kbox_dispatch_errno(EPERM);
        }
        {
            int signo = (int) to_c_long_arg(kbox_syscall_request_arg(req, 0));
            if (signo == 11 /* SIGSEGV */ || signo == 7 /* SIGBUS */)
                kbox_procmem_signal_changed();
        }
        return kbox_dispatch_continue();
    }
    if (nr == h->rt_sigprocmask) {
        if (request_uses_trap_signals(req))
            return emulate_trap_rt_sigprocmask(req, ctx);
        return kbox_dispatch_continue();
    }
    if (nr == h->rt_sigpending) {
        if (request_uses_trap_signals(req))
            return emulate_trap_rt_sigpending(req, ctx);
        return kbox_dispatch_continue();
    }
    if (h->alarm >= 0 && nr == h->alarm)
        return kbox_dispatch_continue();

    /* Signal delivery: PID validation + virtual-to-real translation.
     *
     * kill/tgkill/tkill share PID validation (guest process tree only), virtual
     * PID 1 -> real PID translation, and trap-mode pending signal bookkeeping.
     * The helper below covers the common tail.
     */

    /* Signal delivery: map guest PID to the real guest process. In seccomp
     * mode the root guest is virtual PID 1 (host ctx->child_pid) and forked
     * children use their host-assigned PIDs, matching fork() return values,
     * wait4(), /proc entries, and ps. */
    {
        if (nr == h->kill) {
            pid_t target = (pid_t) kbox_syscall_request_arg(req, 0);
            int sig = (int) kbox_syscall_request_arg(req, 1);
            pid_t real = 0;
            if (target == 0) {
                real = vproc_is_seccomp(ctx)
                           ? kbox_syscall_request_pid(req)
                           : ctx->child_pid;
            } else if (!vproc_is_seccomp(ctx)) {
                if (target == 1 || target == ctx->child_pid ||
                    target == (pid_t) kbox_syscall_request_pid(req))
                    real = ctx->child_pid;
            } else if (target == 1) {
                real = ctx->child_pid;
            } else {
                real = vproc_real_for_vpid(ctx, target);
                if (!real && vproc_guest_member(ctx, target))
                    real = target;
            }
            if (!real) {
                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: kill(%d) denied: not guest PID\n",
                            (int) target);
                return kbox_dispatch_errno(EPERM);
            }
            if (sig == SIGKILL && kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx)) && ctx->sysnrs) {
                pid_t tgid = kbox_proc_fd_host_tgid(real);
                if (tgid > 0)
                    (void) kbox_proc_fd_preexit(KBOX_CTX_PROC_FD(ctx), tgid,
                                                ctx->sysnrs);
            }
            if (request_uses_trap_signals(req) && sig > 0 && sig <= 64 &&
                real == (pid_t) kbox_syscall_request_pid(req)) {
                if (req->source == KBOX_SYSCALL_SOURCE_REWRITE) {
                    if (trap_sigmask_contains_signal(sig))
                        (void) kbox_syscall_trap_add_pending_signal(sig);
                    kbox_syscall_trap_queue_self_signal(1, real, 0, sig);
                    return kbox_dispatch_value(0);
                }
                if (req->source == KBOX_SYSCALL_SOURCE_TRAP) {
                    uint64_t oldmask = 0;
                    int blocked =
                        self_signal_block_for_defer(sig, &oldmask);
                    long ret = syscall(SYS_tgkill, real,
                                        (pid_t) kbox_syscall_request_pid(req),
                                        sig);
                    if (ret < 0) {
                        int err = errno;

                        if (blocked)
                            self_signal_restore_mask(oldmask);
                        return kbox_dispatch_errno(err);
                    }
                    if (trap_sigmask_contains_signal(sig))
                        (void) kbox_syscall_trap_add_pending_signal(sig);
                    return kbox_dispatch_value(0);
                }
            }
            long ret = syscall(SYS_kill, real, sig);
            if (ret < 0)
                return kbox_dispatch_errno(errno);
            if (request_uses_trap_signals(req) &&
                trap_sigmask_contains_signal(sig))
                (void) kbox_syscall_trap_add_pending_signal(sig);
            return kbox_dispatch_value(0);
        }
        if (nr == h->tgkill) {
            pid_t tgid = (pid_t) kbox_syscall_request_arg(req, 0);
            pid_t tid = (pid_t) kbox_syscall_request_arg(req, 1);
            int sig = (int) kbox_syscall_request_arg(req, 2);
            pid_t real_tgid = 0;
            pid_t real_tid;
            if (!vproc_is_seccomp(ctx)) {
                if (tgid == 1 || tgid == ctx->child_pid ||
                    tgid == (pid_t) kbox_syscall_request_pid(req))
                    real_tgid = ctx->child_pid;
            } else if (tgid == 1) {
                real_tgid = ctx->child_pid;
            } else {
                real_tgid = vproc_real_for_vpid(ctx, tgid);
                if (!real_tgid && vproc_guest_member(ctx, tgid))
                    real_tgid = tgid;
            }
            if (!real_tgid) {
                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: tgkill(%d) denied: not guest PID\n",
                            (int) tgid);
                return kbox_dispatch_errno(EPERM);
            }
            if (tid == 1) {
                real_tid = real_tgid;
            } else if (!vproc_is_seccomp(ctx)) {
                real_tid = kbox_syscall_request_pid(req);
            } else {
                real_tid = vproc_real_for_vpid(ctx, tid);
                if (!real_tid && vproc_guest_member(ctx, tid))
                    real_tid = tid;
                if (!real_tid && tid == (pid_t) kbox_syscall_request_pid(req))
                    real_tid = tid;
                if (!real_tid) {
                    if (ctx->verbose)
                        fprintf(stderr,
                                "kbox: tgkill(tid=%d) denied: not guest TID\n",
                                (int) tid);
                    return kbox_dispatch_errno(EPERM);
                }
            }
            if (sig == SIGKILL && kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx)) && ctx->sysnrs &&
                real_tgid > 0)
                (void) kbox_proc_fd_preexit(KBOX_CTX_PROC_FD(ctx), real_tgid,
                                            ctx->sysnrs);
            if (request_uses_trap_signals(req) && sig > 0 && sig <= 64 &&
                real_tid == (pid_t) kbox_syscall_request_pid(req)) {
                if (req->source == KBOX_SYSCALL_SOURCE_REWRITE) {
                    if (trap_sigmask_contains_signal(sig))
                        (void) kbox_syscall_trap_add_pending_signal(sig);
                    kbox_syscall_trap_queue_self_signal(2, real_tgid, real_tid,
                                                        sig);
                    return kbox_dispatch_value(0);
                }
                if (req->source == KBOX_SYSCALL_SOURCE_TRAP) {
                    uint64_t oldmask = 0;
                    int blocked =
                        self_signal_block_for_defer(sig, &oldmask);
                    long ret = syscall(SYS_tgkill, real_tgid, real_tid, sig);
                    if (ret < 0) {
                        int err = errno;

                        if (blocked)
                            self_signal_restore_mask(oldmask);
                        return kbox_dispatch_errno(err);
                    }
                    if (trap_sigmask_contains_signal(sig))
                        (void) kbox_syscall_trap_add_pending_signal(sig);
                    return kbox_dispatch_value(0);
                }
            }
            long ret = syscall(SYS_tgkill, real_tgid, real_tid, sig);
            if (ret < 0)
                return kbox_dispatch_errno(errno);
            if (request_uses_trap_signals(req) &&
                real_tid == kbox_syscall_request_pid(req) &&
                trap_sigmask_contains_signal(sig))
                (void) kbox_syscall_trap_add_pending_signal(sig);
            return kbox_dispatch_value(0);
        }
        if (nr == h->tkill) {
            pid_t target = (pid_t) kbox_syscall_request_arg(req, 0);
            int sig = (int) kbox_syscall_request_arg(req, 1);
            pid_t real_tid = 0;
            if (!vproc_is_seccomp(ctx)) {
                if (target == 1 || target == ctx->child_pid ||
                    target == (pid_t) kbox_syscall_request_pid(req))
                    real_tid = (target == 1)
                                   ? kbox_syscall_request_pid(req)
                                   : target;
            } else if (target == 1) {
                real_tid = ctx->child_pid;
            } else {
                real_tid = vproc_real_for_vpid(ctx, target);
                if (!real_tid && vproc_guest_member(ctx, target))
                    real_tid = target;
                if (!real_tid &&
                    target == (pid_t) kbox_syscall_request_pid(req))
                    real_tid = target;
            }
            if (!real_tid) {
                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: tkill(%d) denied: not guest TID\n",
                            (int) target);
                return kbox_dispatch_errno(EPERM);
            }
            if (sig == SIGKILL && kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx)) && ctx->sysnrs &&
                real_tid > 0) {
                pid_t tgid = kbox_proc_fd_host_tgid(real_tid);
                if (tgid > 0)
                    (void) kbox_proc_fd_preexit(KBOX_CTX_PROC_FD(ctx), tgid,
                                                ctx->sysnrs);
            }
            if (request_uses_trap_signals(req) && sig > 0 && sig <= 64 &&
                real_tid == (pid_t) kbox_syscall_request_pid(req)) {
                if (req->source == KBOX_SYSCALL_SOURCE_REWRITE) {
                    if (trap_sigmask_contains_signal(sig))
                        (void) kbox_syscall_trap_add_pending_signal(sig);
                    kbox_syscall_trap_queue_self_signal(3, 0, real_tid, sig);
                    return kbox_dispatch_value(0);
                }
                if (req->source == KBOX_SYSCALL_SOURCE_TRAP) {
                    uint64_t oldmask = 0;
                    int blocked =
                        self_signal_block_for_defer(sig, &oldmask);
                    long ret = syscall(SYS_tkill, real_tid, sig);
                    if (ret < 0) {
                        int err = errno;

                        if (blocked)
                            self_signal_restore_mask(oldmask);
                        return kbox_dispatch_errno(err);
                    }
                    if (trap_sigmask_contains_signal(sig))
                        (void) kbox_syscall_trap_add_pending_signal(sig);
                    return kbox_dispatch_value(0);
                }
            }
            long ret = syscall(SYS_tkill, real_tid, sig);
            if (ret < 0)
                return kbox_dispatch_errno(errno);
            if (request_uses_trap_signals(req) &&
                real_tid == kbox_syscall_request_pid(req) &&
                trap_sigmask_contains_signal(sig))
                (void) kbox_syscall_trap_add_pending_signal(sig);
            return kbox_dispatch_value(0);
        }
    }
    if (nr == h->pidfd_send_signal)
        return kbox_dispatch_errno(EPERM);

    /* arch_prctl: intercept SET_FS/GET_FS in trap/rewrite mode. */

    if (nr == h->arch_prctl) {
        ap_trace('a');
        if (request_uses_trap_signals(req)) {
            long subcmd = to_c_long_arg(kbox_syscall_request_arg(req, 0));

            ap_trace('b');
            if (subcmd == 0x1002 /* ARCH_SET_FS */) {
                ap_trace('s');
                kbox_syscall_trap_set_guest_fs(
                    kbox_syscall_request_arg(req, 1));
                ap_trace('S');
                return kbox_dispatch_value(0);
            }
            if (subcmd == 0x1003 /* ARCH_GET_FS */) {
                uint64_t out_ptr = kbox_syscall_request_arg(req, 1);
                uint64_t fs = kbox_syscall_trap_get_guest_fs();
                int wrc;

                ap_trace('g');
                if (out_ptr == 0)
                    return kbox_dispatch_errno(EFAULT);
                wrc = guest_mem_write(ctx, kbox_syscall_request_pid(req),
                                      out_ptr, &fs, sizeof(fs));
                ap_trace('W');
                if (wrc < 0)
                    return kbox_dispatch_errno(-wrc);
                return kbox_dispatch_value(0);
            }
        }
        ap_trace('c');
        return kbox_dispatch_continue();
    }

    /* clone: validate namespace and thread flags. */

    if (nr == h->clone) {
        uint64_t cflags = kbox_syscall_request_arg(req, 0);
        if (cflags & CLONE_NEW_MASK) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: clone denied: namespace flags 0x%llx "
                        "(pid=%u)\n",
                        (unsigned long long) (cflags & CLONE_NEW_MASK),
                        kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EPERM);
        }
        /* CLONE_THREAD is allowed in in-process trap/rewrite mode now:
         * guest threads enter dispatch on their own host threads. */
        /* A process clone is a fork: the in-process runtimes cannot host the
         * child (see the fork denial above). */
        if (request_uses_trap_signals(req) && !kbox_lkl_shared_active() &&
            !(cflags & CLONE_THREAD)) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: clone denied: fork is unsupported in "
                        "trap/rewrite mode (pid=%u, use --syscall-mode="
                        "seccomp)\n",
                        kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EPERM);
        }
#if defined(__x86_64__)
        /* vfork-style clone(CLONE_VM | CLONE_VFORK): emulate with fork+suspend
         * on the guest thread instead of letting the host kernel share kbox's
         * address space with a guest child. */
        if (request_uses_trap_signals(req) && kbox_lkl_shared_active() &&
            (cflags & CLONE_VFORK) && !(cflags & CLONE_THREAD)) {
            uint64_t child_stack = kbox_syscall_request_arg(req, 1);
            int64_t vf = kbox_syscall_trap_host_vfork_suspended_now(child_stack, 0);
            struct kbox_dispatch d;

            if (vf < 0)
                return kbox_dispatch_errno((int) -vf);
            d = kbox_dispatch_value(vf);
            if (vf == 0)
                d.child_stack = child_stack;
            return d;
        }
#endif
        if (cflags & CLONE_THREAD)
            kbox_syscall_trap_note_thread_created();
        struct kbox_dispatch d = kbox_dispatch_continue();
        if ((cflags & CLONE_THREAD) &&
            (req->source == KBOX_SYSCALL_SOURCE_TRAP ||
             req->source == KBOX_SYSCALL_SOURCE_REWRITE))
            d.thread_clone = 1;
        if (!(cflags & CLONE_THREAD))
            d.creates_process = 1;
        return d;
    }

    /* Memory mapping: invalidate path cache, then forward/CONTINUE. */

    if (nr == h->mmap) {
        invalidate_translated_path_cache(ctx);
        return forward_mmap(req, ctx);
    }
    if (nr == h->munmap) {
        invalidate_translated_path_cache(ctx);
        return forward_munmap(req, ctx);
    }
    if (nr == h->msync)
        return forward_msync(req, ctx);
    if (nr == h->mprotect) {
        invalidate_translated_path_cache(ctx);
        return forward_mprotect(req, ctx);
    }
    if (nr == h->mremap) {
        invalidate_translated_path_cache(ctx);
        return kbox_dispatch_continue();
    }

    /* prlimit64: GET is safe, SET is restricted. */

    if (nr == h->prlimit64) {
        uint64_t new_limit_ptr = kbox_syscall_request_arg(req, 2);
        if (new_limit_ptr == 0)
            return kbox_dispatch_continue();
        int resource = (int) kbox_syscall_request_arg(req, 1);
        if (resource == 4 /* RLIMIT_CORE */ || resource == 9 /* RLIMIT_AS */)
            return kbox_dispatch_continue();
        if (ctx->verbose)
            fprintf(stderr, "kbox: prlimit64 SET resource=%d denied\n",
                    resource);
        return kbox_dispatch_errno(EPERM);
    }

    /* readlink: TOCTOU risk, forward to LKL via readlinkat. */

    if (nr == h->readlink)
        return forward_readlink_legacy(req, ctx);

    /* Default: deny unknown syscalls. */
    if (ctx->verbose)
        fprintf(stderr, "kbox: DENY unknown syscall nr=%d (pid=%u)\n", nr,
                kbox_syscall_request_pid(req));
    return kbox_dispatch_errno(ENOSYS);
}

struct kbox_dispatch kbox_dispatch_syscall(struct kbox_supervisor_ctx *ctx,
                                           const void *notif_ptr)
{
    struct kbox_syscall_request req;

    if (kbox_syscall_request_from_notif(notif_ptr, &req) < 0)
        return kbox_dispatch_errno(EINVAL);
    return kbox_dispatch_request(ctx, &req);
}
