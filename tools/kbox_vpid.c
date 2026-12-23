/* SPDX-License-Identifier: MIT */
/* libkbox_vpid.so - guest-side virtual PID shim for kbox seccomp supervisor.
 *
 * Loaded through LD_PRELOAD by the supervisor when KBOX_VPID is enabled.  The
 * supervisor owns the authoritative real<->virtual PID table; this shim
 * allocates/registers identities through the private KBOX_PRCTL_VPID_* prctl
 * commands and only translates the libc-visible return values of process
 * creation and wait syscalls.  getpid() is cached locally; kill/tgkill and
 * /proc remain supervisor-handled.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "vpid.h"

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef P_PID
#define P_PID 1
#endif

#define KBOX_VPID_LIB_PATH "/usr/lib/libkbox_vpid.so"
#define KBOX_VPID_TRAMP_ADDR 0x6a0000000000UL
#define KBOX_VPID_TRAMP_PAGE 4096UL
#define KBOX_GUEST_VFD_BASE 32768L
#ifndef KBOX_VPID_SA_RESTORER
#define KBOX_VPID_SA_RESTORER 0x04000000UL
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x00004000
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif

static long kbox_trap_vfork_like(void);
static int vpid_enabled(void);
static int g_vfork_child;

typedef long (*kbox_tramp_fn)(long nr, long a1, long a2, long a3, long a4,
                              long a5, long a6);

struct kbox_trap_ksigaction {
    void (*handler)(int, void *, void *);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long long mask;
};

static kbox_tramp_fn g_trap_tramp;
static int sendmsg_has_virtual_fd(const struct msghdr *m);
static int native_vfork_enabled(void);
static void native_vfork_redirect(ucontext_t *uc, long nr);

static const unsigned char g_trap_code[] = {
    0x48, 0x89, 0xf8, 0x48, 0x89, 0xf7, 0x48, 0x89, 0xd6, 0x48, 0x89, 0xca,
    0x4d, 0x89, 0xc2, 0x4d, 0x89, 0xc8, 0x4c, 0x8b, 0x4c, 0x24, 0x08, 0x0f,
    0x05, 0xc3,
};
/* Raw `syscall; jmp *0(%rip); target` trampoline for native vfork-style
 * CLONE_VM, matching the static vpid interpreter.  The handler redirects
 * rt_sigreturn here so no C handler frame is left on the shared stack. */
static const unsigned char g_native_tramp_code[] = {
    0x0f, 0x05,                         /* syscall */
    0xff, 0x25, 0x00, 0x00, 0x00, 0x00, /* jmp *0(%rip) */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* return RIP slot */
};
#define KBOX_VPID_NATIVE_TRAMP_OFF 0x100UL
#define KBOX_VPID_NATIVE_TRAMP_TARGET \
    (KBOX_VPID_TRAMP_ADDR + KBOX_VPID_NATIVE_TRAMP_OFF + 8UL)
#define KBOX_VPID_NATIVE_TRAMP_NEXT \
    (KBOX_VPID_TRAMP_ADDR + KBOX_VPID_NATIVE_TRAMP_OFF + 16UL)
#define KBOX_VPID_CACHE_BASE_SLOT (KBOX_VPID_TRAMP_ADDR + 0x200UL)
#define KBOX_VPID_CACHE_NEXT_SLOT (KBOX_VPID_TRAMP_ADDR + 0x208UL)
#define KBOX_VPID_PRCTL_TRAMP_OFF 0x120UL
static const unsigned char g_prctl_tramp_code[] = {
    0x0f, 0x05,                   /* syscall */
    0xc3,                         /* ret */
};
static unsigned long long g_child_cache[64];
static unsigned g_child_cache_next;
static void kbox_native_vfork_return_stub(void);

__attribute__((naked)) static void kbox_trap_restorer(void)
{
    __asm__ volatile("mov $15, %rax\n\t"
                     "syscall\n\t");
}

/* Native CLONE_VFORK returns the real child pid to the parent without a
 * REVERSE round trip.  Translate it (and fill the local child cache) before
 * jumping back to the guest, matching the static vpid interpreter.  Child
 * (rax == 0) and error paths only read the fixed page. */
__attribute__((naked, used)) static void kbox_native_vfork_return_stub(void)
{
    __asm__ volatile(
        "test %rax, %rax\n\t"
        "jle 1f\n\t"
        "push %rdi\n\t"
        "push %rsi\n\t"
        "push %rdx\n\t"
        "push %r10\n\t"
        "push %r8\n\t"
        "push %r9\n\t"
        "push %rax\n\t"
        "mov %rax, %rsi\n\t"
        "mov $157, %eax\n\t"
        "mov $0x4b424407, %edi\n\t"
        "xor %edx, %edx\n\t"
        "xor %r10d, %r10d\n\t"
        "xor %r8d, %r8d\n\t"
        "xor %r9d, %r9d\n\t"
        "movabs $0x6a0000000120, %r11\n\t"
        "call *%r11\n\t"
        "cmp $1, %rax\n\t"
        "jg 2f\n\t"
        "mov (%rsp), %rax\n\t"
        "jmp 3f\n\t"
        "2:\n\t"
        "mov (%rsp), %edx\n\t"
        "mov %rax, %rcx\n\t"
        "shl $32, %rcx\n\t"
        "or %rdx, %rcx\n\t"
        "movabs $0x6a0000000208, %r11\n\t"
        "mov (%r11), %r11\n\t"
        "mov $1, %r9d\n\t"
        "lock xadd %r9d, (%r11)\n\t"
        "mov %r9d, %r8d\n\t"
        "and $63, %r8d\n\t"
        "shl $3, %r8\n\t"
        "movabs $0x6a0000000200, %r11\n\t"
        "mov (%r11), %r11\n\t"
        "mov %rcx, (%r11,%r8,1)\n\t"
        "3:\n\t"
        "add $8, %rsp\n\t"
        "pop %r9\n\t"
        "pop %r8\n\t"
        "pop %r10\n\t"
        "pop %rdx\n\t"
        "pop %rsi\n\t"
        "pop %rdi\n\t"
        "1:\n\t"
        "movabs $0x6a0000000110, %r11\n\t"
        "jmp *(%r11)\n\t");
}

/* Redirect rt_sigreturn to the fixed raw-syscall trampoline.  The next
 * instruction pointer is stored in the page's return slot; the trampoline
 * then executes `syscall` with the original guest RSP/registers. */
static void native_vfork_redirect(ucontext_t *uc, long nr)
{
#if defined(__x86_64__)
    unsigned long next = (unsigned long) uc->uc_mcontext.gregs[REG_RIP];
    *(volatile unsigned long *) (uintptr_t) KBOX_VPID_NATIVE_TRAMP_TARGET =
        (unsigned long) (uintptr_t) &kbox_native_vfork_return_stub;
    *(volatile unsigned long *) (uintptr_t) KBOX_VPID_NATIVE_TRAMP_NEXT = next;
    uc->uc_mcontext.gregs[REG_RAX] = nr;
    uc->uc_mcontext.gregs[REG_RIP] =
        (greg_t) (KBOX_VPID_TRAMP_ADDR + KBOX_VPID_NATIVE_TRAMP_OFF);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#else
    (void) uc;
    (void) nr;
#endif
}

/* A static sibling may have left its vpid TRAP filter installed across
 * execve().  The dynamic shim installs this passthrough handler so inherited
 * traps are re-executed through the fixed trampoline page (which the old
 * filter allows); the libc wrappers above still own vPID translation. */
static void kbox_trap_sigsys(int sig, siginfo_t *info, void *uctx)
{
    ucontext_t *uc = (ucontext_t *) uctx;
    long nr;
    long a1, a2, a3, a4, a5, a6;
    long ret;

    (void) sig;
    if (!info || info->si_code != 1 || !g_trap_tramp)
        return;
    nr = info->si_syscall;
#if defined(__x86_64__)
    a1 = (long) uc->uc_mcontext.gregs[REG_RDI];
    a2 = (long) uc->uc_mcontext.gregs[REG_RSI];
    a3 = (long) uc->uc_mcontext.gregs[REG_RDX];
    a4 = (long) uc->uc_mcontext.gregs[REG_R10];
    a5 = (long) uc->uc_mcontext.gregs[REG_R8];
    a6 = (long) uc->uc_mcontext.gregs[REG_R9];
#else
    a1 = (long) uc->uc_mcontext.regs[0];
    a2 = (long) uc->uc_mcontext.regs[1];
    a3 = (long) uc->uc_mcontext.regs[2];
    a4 = (long) uc->uc_mcontext.regs[3];
    a5 = (long) uc->uc_mcontext.regs[4];
    a6 = (long) uc->uc_mcontext.regs[5];
#endif
    if (nr == SYS_rt_sigprocmask) {
        unsigned long bit = 1UL << (SIGSYS - 1);
        unsigned long *ucmask =
            (unsigned long *) (void *) &uc->uc_sigmask;
        unsigned long cur = *ucmask;
        unsigned long *set = (unsigned long *) (uintptr_t) a2;
        unsigned long *oldset = (unsigned long *) (uintptr_t) a3;
        long how = a1;
        long sz = a4;
        if (how < 0 || how > 2 || sz < 8) {
            ret = -EINVAL;
            goto done;
        }
        if (oldset)
            *oldset = cur;
        if (!set) {
            ret = 0;
            goto done;
        }
        unsigned long m = *set & ~bit;
        unsigned long next;
        if (how == 0)
            next = cur | m;
        else if (how == 1)
            next = cur & ~m;
        else
            next = m;
        *ucmask = next & ~bit;
        ret = 0;
        goto done;
    }
#ifdef SYS_sendmsg
    if (nr == SYS_sendmsg) {
        if (a1 < KBOX_GUEST_VFD_BASE &&
            sendmsg_has_virtual_fd((const struct msghdr *) (uintptr_t) a2))
            ret = g_trap_tramp(SYS_prctl, KBOX_PRCTL_SCM_SEND, a1, a2, a3, 0,
                               0);
        else
            ret = g_trap_tramp(SYS_sendmsg, a1, a2, a3, a4, a5, a6);
        goto done;
    }
#endif
#ifdef SYS_vfork
    if (nr == SYS_vfork) {
        if (native_vfork_enabled() && g_trap_tramp) {
            native_vfork_redirect(uc, nr);
            return;
        }
        ret = kbox_trap_vfork_like();
        goto done;
    }
#endif
    if (nr == SYS_clone && (a1 & CLONE_VFORK)) {
        /* A raw clone(..., child_stack=0) trap lands inside the caller's C
         * syscall wrapper on the shared stack.  Only a separate child stack
         * is safe for native CLONE_VM; stack=0 keeps the COW emulation. */
        if (native_vfork_enabled() && g_trap_tramp && a2) {
            native_vfork_redirect(uc, nr);
            return;
        }
        ret = kbox_trap_vfork_like();
#if defined(__x86_64__)
        if (ret == 0 && a2)
            uc->uc_mcontext.gregs[REG_RSP] = (greg_t) a2;
#endif
        goto done;
    }
#ifdef SYS_clone3
    if (nr == SYS_clone3) {
        const uint64_t *ca = (const uint64_t *) (uintptr_t) a1;
        uint64_t flags = ca[0];
        if (flags & CLONE_VFORK) {
            if (native_vfork_enabled() && g_trap_tramp && ca[5] && ca[6]) {
#if defined(__x86_64__)
                uint64_t cflags = flags | (ca[4] & 0xffULL);
                uint64_t stack_top = ca[5] + ca[6];
                uc->uc_mcontext.gregs[REG_RDI] = (greg_t) cflags;
                uc->uc_mcontext.gregs[REG_RSI] = (greg_t) stack_top;
                uc->uc_mcontext.gregs[REG_RDX] = (greg_t) ca[3];
                uc->uc_mcontext.gregs[REG_R10] = (greg_t) ca[2];
                uc->uc_mcontext.gregs[REG_R8] = (greg_t) ca[7];
                native_vfork_redirect(uc, SYS_clone);
                return;
#endif
            }
            ret = kbox_trap_vfork_like();
#if defined(__x86_64__)
            if (ret == 0 && ca[5] && ca[6])
                uc->uc_mcontext.gregs[REG_RSP] = (greg_t) (ca[5] + ca[6]);
#endif
        } else {
            ret = g_trap_tramp(nr, a1, a2, a3, a4, a5, a6);
        }
        goto done;
    }
#endif
    ret = g_trap_tramp(nr, a1, a2, a3, a4, a5, a6);
done:
#if defined(__x86_64__)
    uc->uc_mcontext.gregs[REG_RAX] = ret;
#else
    uc->uc_mcontext.regs[0] = (uint64_t) ret;
#endif
}

static void kbox_install_trap_passthrough(void)
{
    void *p;
    struct kbox_trap_ksigaction act;
    unsigned long unblock = 1UL << (SIGSYS - 1);

    if (g_trap_tramp)
        return;
    p = mmap((void *) (uintptr_t) KBOX_VPID_TRAMP_ADDR, KBOX_VPID_TRAMP_PAGE,
             PROT_READ | PROT_WRITE | PROT_EXEC,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != (void *) (uintptr_t) KBOX_VPID_TRAMP_ADDR)
        return;
    memcpy(p, g_trap_code, sizeof(g_trap_code));
    memcpy((char *) p + KBOX_VPID_NATIVE_TRAMP_OFF, g_native_tramp_code,
           sizeof(g_native_tramp_code));
    memcpy((char *) p + KBOX_VPID_PRCTL_TRAMP_OFF, g_prctl_tramp_code,
           sizeof(g_prctl_tramp_code));
    *(volatile unsigned long *) (uintptr_t) KBOX_VPID_CACHE_BASE_SLOT =
        (unsigned long) (uintptr_t) g_child_cache;
    *(volatile unsigned long *) (uintptr_t) KBOX_VPID_CACHE_NEXT_SLOT =
        (unsigned long) (uintptr_t) &g_child_cache_next;
    __builtin___clear_cache((char *) p, (char *) p + KBOX_VPID_TRAMP_PAGE);
    g_trap_tramp = (kbox_tramp_fn) p;
    act.handler = (void (*)(int, void *, void *)) kbox_trap_sigsys;
    act.flags = SA_SIGINFO | KBOX_VPID_SA_RESTORER;
    act.restorer = kbox_trap_restorer;
    act.mask = 0;
    (void) syscall(SYS_rt_sigaction, SIGSYS, &act, 0, 8);
    (void) g_trap_tramp(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */,
                        (long) &unblock, 0, 8, 0, 0);
}

/* Install a TRAP-only sendmsg filter for this dynamic process.  The filter
 * allows syscalls issued from the fixed trampoline page, traps SYS_sendmsg
 * into kbox_trap_sigsys (which forwards virtual-fd cmsg to the supervisor),
 * and leaves every other syscall untouched (ALLOW). */
struct sc_filter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};
struct sc_fprog {
    uint16_t len;
    struct sc_filter *filter;
};

static void install_sendmsg_filter(void)
{
    enum {
        F_LD_W_ABS = 0x20,
        F_JMP_JEQ_K = 0x15,
        F_JMP_JGE_K = 0x35,
        F_RET_K = 0x06,
        R_ALLOW = 0x7fff0000U,
        R_TRAP = 0x00030000U,
    };
    struct sc_filter f[] = {
        {F_LD_W_ABS, 0, 0, 4},               /* arch */
        {F_JMP_JEQ_K, 1, 0, 0xc000003eU},    /* x86_64 -> next; else ALLOW */
        {F_RET_K, 0, 0, R_ALLOW},
        {F_LD_W_ABS, 0, 0, 12},              /* IP high */
        {F_JMP_JEQ_K, 0, 3, 0x6a00U},        /* not trampoline -> nr */
        {F_LD_W_ABS, 0, 0, 8},               /* IP low */
        {F_JMP_JGE_K, 1, 0, 0x1000U},        /* in page -> ALLOW; else nr */
        {F_RET_K, 0, 0, R_ALLOW},
        {F_LD_W_ABS, 0, 0, 0},               /* syscall nr */
        {F_JMP_JEQ_K, 0, 1, SYS_sendmsg},    /* sendmsg -> TRAP; else ALLOW */
        {F_RET_K, 0, 0, R_TRAP},
        {F_RET_K, 0, 0, R_ALLOW},
    };
    struct sc_fprog prog = { (uint16_t) (sizeof(f) / sizeof(f[0])), f };
    (void) syscall(SYS_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, 0, &prog, 0,
                   0);
}

static int g_inited;
static int g_enabled;
static pid_t g_vpid;

#define KBOX_VPID_CACHE 64
static unsigned long long g_child_cache[KBOX_VPID_CACHE];
static unsigned g_child_cache_next;

static unsigned long long vpid_cache_pack(pid_t vpid, pid_t real)
{
    return ((unsigned long long) (unsigned int) vpid << 32) |
           (unsigned int) real;
}

static void vpid_cache_add(pid_t vpid, pid_t real)
{
    unsigned long long v;
    unsigned idx;

    if (vpid <= 1 || real <= 0)
        return;
    v = vpid_cache_pack(vpid, real);
    for (unsigned i = 0; i < KBOX_VPID_CACHE; i++) {
        unsigned long long cur =
            __atomic_load_n(&g_child_cache[i], __ATOMIC_ACQUIRE);
        if ((pid_t) (cur >> 32) == vpid) {
            __atomic_store_n(&g_child_cache[i], v, __ATOMIC_RELEASE);
            return;
        }
    }
    idx = __atomic_fetch_add(&g_child_cache_next, 1, __ATOMIC_RELAXED) %
          KBOX_VPID_CACHE;
    __atomic_store_n(&g_child_cache[idx], v, __ATOMIC_RELEASE);
}

static pid_t vpid_cache_real(pid_t vpid)
{
    if (vpid <= 0)
        return 0;
    for (unsigned i = 0; i < KBOX_VPID_CACHE; i++) {
        unsigned long long cur =
            __atomic_load_n(&g_child_cache[i], __ATOMIC_ACQUIRE);
        if ((pid_t) (cur >> 32) == vpid)
            return (pid_t) (unsigned int) cur;
    }
    return 0;
}

static void vpid_cache_remove_real(pid_t real)
{
    if (real <= 0)
        return;
    for (unsigned i = 0; i < KBOX_VPID_CACHE; i++) {
        unsigned long long cur =
            __atomic_load_n(&g_child_cache[i], __ATOMIC_ACQUIRE);
        if (cur && (pid_t) (unsigned int) cur == real)
            __atomic_store_n(&g_child_cache[i], 0, __ATOMIC_RELEASE);
    }
}

static long kbox_vpid_prctl(long cmd, long a1, long a2)
{
    long r;
    do {
        r = syscall(SYS_prctl, cmd, a1, a2, 0, 0);
    } while (r < 0 && errno == EINTR);
    return r;
}

static pid_t kbox_get_self(void)
{
    return (pid_t) kbox_vpid_prctl(KBOX_PRCTL_VPID_GET_SELF, 0, 0);
}

static pid_t kbox_alloc_vpid(void)
{
    return (pid_t) kbox_vpid_prctl(KBOX_PRCTL_VPID_ALLOC, 0, 0);
}

static int kbox_set_self(pid_t vpid, pid_t parent_vpid)
{
    long r = kbox_vpid_prctl(KBOX_PRCTL_VPID_SET_SELF, vpid, parent_vpid);
    return r == 0 ? 0 : -1;
}

static int kbox_register_child(pid_t real_child, pid_t vpid)
{
    long r = kbox_vpid_prctl(KBOX_PRCTL_VPID_REGISTER, real_child, vpid);
    return r == 0 ? 0 : -1;
}

static pid_t kbox_translate(pid_t vpid)
{
    long r;
    pid_t real;
    if (vpid <= 0)
        return vpid;
    real = vpid_cache_real(vpid);
    if (real > 0)
        return real;
    r = kbox_vpid_prctl(KBOX_PRCTL_VPID_TRANSLATE, vpid, 0);
    if (r > 0)
        return (pid_t) r;
    return vpid;
}

static pid_t kbox_reverse(pid_t real)
{
    long r;
    if (real <= 0)
        return real;
    r = kbox_vpid_prctl(KBOX_PRCTL_VPID_REVERSE, real, 0);
    if (r > 0)
        return (pid_t) r;
    return real;
}

static pid_t kbox_fork_result_vpid(pid_t real_child)
{
    long vp;

    if (real_child <= 0)
        return real_child;
    /* The supervisor assigns the child vPID from its fork watch before it
     * handles this prctl; this is a single read-only round trip. */
    vp = kbox_vpid_prctl(KBOX_PRCTL_VPID_REVERSE, real_child, 0);
    if (vp > 1) {
        vpid_cache_add((pid_t) vp, real_child);
        return (pid_t) vp;
    }
    /* Fallback for supervisors/paths without fork-watch registration. */
    {
        pid_t assigned = kbox_alloc_vpid();
        if (assigned > 1 &&
            kbox_register_child(real_child, assigned) == 0) {
            vpid_cache_add(assigned, real_child);
            return assigned;
        }
    }
    return real_child;
}

/* True when an SCM_RIGHTS cmsg carries a guest virtual FD (>= KBOX_FD_BASE). */
static int sendmsg_has_virtual_fd(const struct msghdr *m)
{
    if (!m || !m->msg_control || m->msg_controllen < sizeof(struct cmsghdr))
        return 0;
    size_t len = m->msg_controllen;
    if (len > 8192)
        len = 8192;
    const unsigned char *p = (const unsigned char *) m->msg_control;
    while (len >= sizeof(struct cmsghdr)) {
        const struct cmsghdr *cm = (const struct cmsghdr *) p;
        size_t clen = cm->cmsg_len;
        if (clen < sizeof(struct cmsghdr) || clen > len)
            break;
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            size_t nfds = (clen - CMSG_LEN(0)) / sizeof(int);
            const int *fds = (const int *) CMSG_DATA(cm);
            for (size_t i = 0; i < nfds; i++)
                if (fds[i] >= KBOX_GUEST_VFD_BASE)
                    return 1;
        }
        size_t step = (clen + sizeof(long) - 1) & ~(sizeof(long) - 1);
        if (step == 0 || step > len)
            break;
        p += step;
        len -= step;
    }
    return 0;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (sendmsg_has_virtual_fd(msg)) {
        long r;
        if (g_trap_tramp) {
            do {
                r = g_trap_tramp(SYS_prctl, KBOX_PRCTL_SCM_SEND, fd,
                                 (long) msg, flags, 0, 0);
            } while (r == -EINTR);
            if (r >= 0)
                return (ssize_t) r;
            if (r == -EINVAL || r == -ENOSYS) {
                /* older supervisor: fall through to raw host path */
            } else {
                errno = (int) (-r);
                return -1;
            }
        } else {
            do {
                r = syscall(SYS_prctl, KBOX_PRCTL_SCM_SEND, fd, msg, flags, 0);
            } while (r < 0 && errno == EINTR);
            if (r >= 0)
                return (ssize_t) r;
            if (errno != EINVAL && errno != ENOSYS)
                return -1;
            errno = 0;
        }
    }
    if (g_trap_tramp) {
        long r = g_trap_tramp(SYS_sendmsg, fd, (long) msg, flags, 0, 0, 0);
        if (r < 0) {
            errno = (int) (-r);
            return -1;
        }
        return (ssize_t) r;
    }
    return (ssize_t) syscall(SYS_sendmsg, fd, msg, flags);
}

static int parse_assign_env(const char *s, pid_t *parent_vpid, pid_t *vpid)
{
    long a = 0;
    long b = 0;
    const char *p = s;

    if (!p || !*p)
        return 0;
    while (*p >= '0' && *p <= '9') {
        a = a * 10 + (*p - '0');
        if (a > 0x7fffffffL)
            return 0;
        p++;
    }
    if (*p != ':')
        return 0;
    p++;
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9') {
        b = b * 10 + (*p - '0');
        if (b > 0x7fffffffL)
            return 0;
        p++;
    }
    if (*p != '\0' || a <= 0 || b <= 0)
        return 0;
    *parent_vpid = (pid_t) a;
    *vpid = (pid_t) b;
    return 1;
}

static void vpid_shim_init(void)
{
    const char *env;
    pid_t self;

    if (g_inited)
        return;
    g_inited = 1;
    errno = 0;
    env = getenv("KBOX_VPID");
    if (env && strcmp(env, "0") == 0) {
        g_enabled = 0;
        return;
    }
    self = kbox_get_self();
    if (self <= 0) {
        g_enabled = 0;
        return;
    }
    g_enabled = 1;
    g_vpid = self;
    kbox_install_trap_passthrough();

    env = getenv("KBOX_VPID_ASSIGN");
    if (env && self != 1) {
        pid_t parent_vpid = 0;
        pid_t assigned = 0;
        if (parse_assign_env(env, &parent_vpid, &assigned) &&
            assigned != 1 && assigned != self) {
            if (kbox_set_self(assigned, parent_vpid) == 0)
                g_vpid = assigned;
        }
    }
}

__attribute__((constructor)) static void kbox_vpid_ctor(void)
{
    kbox_install_trap_passthrough();
    if (g_trap_tramp)
        install_sendmsg_filter();
    vpid_shim_init();
}

static int vpid_enabled(void)
{
    if (!g_inited)
        vpid_shim_init();
    return g_enabled;
}

pid_t getpid(void)
{
    if (!vpid_enabled())
        return (pid_t) syscall(SYS_getpid);
    if (g_vpid <= 0)
        vpid_shim_init();
    if (g_vpid <= 0)
        g_vpid = kbox_get_self();
    return g_vpid;
}

/* Wait-family translation uses raw syscalls: the host wait4/waitid stay
 * fast-allowed in kbox, and the returned real PID is translated back to the
 * child's vPID before returning to the caller. */
static pid_t raw_wait4(pid_t pid, int *status, int options,
                       struct rusage *rusage)
{
    return (pid_t) syscall(SYS_wait4, pid, status, options, rusage);
}

static void kbox_unregister_vpid(pid_t vpid)
{
    if (vpid <= 1)
        return;
    (void) kbox_vpid_prctl(KBOX_PRCTL_VPID_UNREGISTER, vpid, 0);
}

static pid_t kbox_reap_vpid(pid_t real)
{
    long r;

    if (real <= 0)
        return real;
    /* The supervisor keeps a recent-reap tombstone, so retrying REAP after
     * EINTR (or repeating it) still returns the same vpid. */
    r = kbox_vpid_prctl(KBOX_PRCTL_VPID_REAP, real, 0);
    if (r > 1)
        return (pid_t) r;
    if (errno == ESRCH) {
        pid_t vpid = kbox_reverse(real);
        if (vpid > 1) {
            (void) kbox_vpid_prctl(KBOX_PRCTL_VPID_REAP, real, 0);
            return vpid;
        }
        if (vpid > 0)
            return vpid;
    }
    if (errno == ENOSYS || errno == EINVAL) {
        pid_t vpid = kbox_reverse(real);
        if (vpid > 1)
            kbox_unregister_vpid(vpid);
        return vpid;
    }
    return real;
}

static pid_t translate_wait_result(pid_t real, int reaped)
{
    pid_t vpid;
    if (!vpid_enabled() || real <= 0)
        return real;
    if (!reaped)
        return kbox_reverse(real);
    vpid_cache_remove_real(real);
    vpid = kbox_reap_vpid(real);
    return vpid > 0 ? vpid : real;
}

pid_t waitpid(pid_t pid, int *status, int options)
{
    pid_t real = pid;
    pid_t ret;

    if (vpid_enabled() && pid > 0)
        real = kbox_translate(pid);
    ret = raw_wait4(real, status, options, NULL);
    if (ret > 0)
        return translate_wait_result(ret, 1);
    return ret;
}

pid_t wait(int *status)
{
    return waitpid(-1, status, 0);
}

pid_t wait4(pid_t pid, int *status, int options, struct rusage *rusage)
{
    pid_t real = pid;
    pid_t ret;

    if (vpid_enabled() && pid > 0)
        real = kbox_translate(pid);
    ret = raw_wait4(real, status, options, rusage);
    if (ret > 0)
        return translate_wait_result(ret, 1);
    return ret;
}

pid_t wait3(int *status, int options, struct rusage *rusage)
{
    pid_t ret = raw_wait4(-1, status, options, rusage);
    if (ret > 0)
        return translate_wait_result(ret, 1);
    return ret;
}

int waitid(idtype_t idtype, id_t id, siginfo_t *infop, int options)
{
    long id_arg = (long) id;
    long ret;

    if (vpid_enabled() && idtype == P_PID && (pid_t) id > 0)
        id_arg = (long) kbox_translate((pid_t) id);
#ifdef SYS_waitid
    ret = syscall(SYS_waitid, (int) idtype, id_arg, infop, options, NULL);
#else
    errno = ENOSYS;
    return -1;
#endif
    if (ret < 0)
        return -1;
    if (vpid_enabled() && infop && infop->si_pid > 0) {
        pid_t real_pid = infop->si_pid;
        pid_t vp;
        if (options & WNOWAIT) {
            vp = kbox_reverse(real_pid);
        } else {
            vpid_cache_remove_real(real_pid);
            vp = kbox_reap_vpid(real_pid);
        }
        if (vp > 0)
            infop->si_pid = vp;
    }
    return 0;
}

static pid_t real_fork_call(void)
{
    static pid_t (*real_fork)(void);
    if (!real_fork)
        real_fork = (pid_t (*)(void)) dlsym(RTLD_NEXT, "fork");
    if (real_fork)
        return real_fork();
#if defined(SYS_fork)
    return (pid_t) syscall(SYS_fork);
#else
    return (pid_t) syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
#endif
}

pid_t fork(void)
{
    pid_t r;
    pid_t vp;
    int saved_err;

    if (!vpid_enabled())
        return real_fork_call();
    r = real_fork_call();
    saved_err = errno;
    if (r > 0) {
        vp = kbox_fork_result_vpid(r);
        errno = saved_err;
        return vp;
    }
    if (r == 0) {
        /* The supervisor's fork watch already registered this child.  Leave
         * g_vpid unknown so the first getpid() resolves it lazily. */
        g_vpid = 0;
        errno = saved_err;
        return 0;
    }
    errno = saved_err;
    return r;
}

pid_t _Fork(void)
{
    static pid_t (*real_Fork)(void);
    pid_t r;
    pid_t vp;
    int saved_err;

    if (!vpid_enabled())
        return real_fork_call();
    if (!real_Fork)
        real_Fork = (pid_t (*)(void)) dlsym(RTLD_NEXT, "_Fork");
    if (!real_Fork)
        return fork();
    r = real_Fork();
    saved_err = errno;
    if (r > 0) {
        vp = kbox_fork_result_vpid(r);
        errno = saved_err;
        return vp;
    }
    if (r == 0) {
        g_vpid = 0;
        errno = saved_err;
        return 0;
    }
    errno = saved_err;
    return r;
}

/* Keep the inherited vpid TRAP filter's SIGSYS handler alive when a child
 * resets signal dispositions before exec (CPython subprocess restore_signals
 * resets every handler, then immediately execs while the inherited filter
 * still traps execve; default SIGSYS would kill the child). */
typedef int (*kbox_real_sigaction_fn)(int, const struct sigaction *,
                                      struct sigaction *);
static kbox_real_sigaction_fn kbox_real_sigaction(void)
{
    static kbox_real_sigaction_fn fn;
    if (!fn)
        fn = (kbox_real_sigaction_fn) dlsym(RTLD_NEXT, "sigaction");
    return fn;
}

int sigaction(int sig, const struct sigaction *act, struct sigaction *oldact)
{
    kbox_real_sigaction_fn real = kbox_real_sigaction();

    if (!real)
        return (int) syscall(SYS_rt_sigaction, sig, act, oldact, 8);
    if (sig == SIGSYS && act && g_trap_tramp && vpid_enabled() &&
        g_vfork_child &&
        (act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN)) {
        if (oldact)
            (void) real(sig, NULL, oldact);
        return 0;
    }
    return real(sig, act, oldact);
}

void (*signal(int sig, void (*func)(int)))(int)
{
    struct sigaction old;

    if (sig == SIGSYS && g_trap_tramp && vpid_enabled() && g_vfork_child &&
        (func == SIG_DFL || func == SIG_IGN)) {
        if (kbox_real_sigaction() &&
            sigaction(SIGSYS, NULL, &old) == 0)
            return old.sa_handler;
        return (void (*)(int)) 0;
    }
    static void (*(*real_signal)(int, void (*)(int)))(int);
    if (!real_signal)
        real_signal = (void (*(*)(int, void (*)(int)))(int))
            dlsym(RTLD_NEXT, "signal");
    if (real_signal)
        return real_signal(sig, func);
    return SIG_ERR;
}

int system(const char *cmd)
{
    static int (*real_system)(const char *);
    pid_t p;
    int st;

    if (!vpid_enabled()) {
        if (!real_system)
            real_system = (int (*)(const char *)) dlsym(RTLD_NEXT, "system");
        if (real_system)
            return real_system(cmd);
    }
    if (!cmd)
        return 1;
    p = fork();
    if (p < 0)
        return -1;
    if (p == 0) {
        execl("/bin/sh", "sh", "-c", cmd, (char *) 0);
        _exit(127);
    }
    for (;;) {
        pid_t r = waitpid(p, &st, 0);
        if (r == p)
            return st;
        if (r < 0 && errno == EINTR)
            continue;
        return -1;
    }
}

static long kbox_trap_vfork_like(void)
{
#if defined(SYS_fork) && defined(SYS_pipe2)
    int p[2];
    char b;
    long r;

    if (!g_trap_tramp)
        return syscall(SYS_fork);
    if (g_trap_tramp(SYS_pipe2, (long) (uintptr_t) p, O_CLOEXEC, 0, 0, 0,
                     0) < 0) {
        r = g_trap_tramp(SYS_fork, 0, 0, 0, 0, 0, 0);
        if (r > 0)
            return kbox_fork_result_vpid((pid_t) r);
        if (r == 0) {
            g_vpid = 0;
            g_vfork_child = 1;
        }
        return r;
    }
    r = g_trap_tramp(SYS_fork, 0, 0, 0, 0, 0, 0);
    if (r < 0) {
        (void) g_trap_tramp(SYS_close, (long) p[0], 0, 0, 0, 0, 0);
        (void) g_trap_tramp(SYS_close, (long) p[1], 0, 0, 0, 0, 0);
        return r;
    }
    if (r == 0) {
        (void) g_trap_tramp(SYS_close, (long) p[0], 0, 0, 0, 0, 0);
        g_vpid = 0;
        g_vfork_child = 1;
        return 0;
    }
    (void) g_trap_tramp(SYS_close, (long) p[1], 0, 0, 0, 0, 0);
    for (;;) {
        long rr = g_trap_tramp(SYS_read, (long) p[0], (long) (uintptr_t) &b,
                               1, 0, 0, 0);
        if (rr == -EINTR)
            continue;
        break;
    }
    (void) g_trap_tramp(SYS_close, (long) p[0], 0, 0, 0, 0, 0);
    return kbox_fork_result_vpid((pid_t) r);
#else
    return syscall(SYS_fork);
#endif
}

#if defined(__x86_64__) && defined(SYS_vfork)
__attribute__((naked)) static pid_t native_vfork_asm(void)
{
    /* No C frame below the caller RSP: pop the return address before the
     * syscall so the suspended parent resumes at the caller's RSP, matching
     * musl's vfork wrapper. */
    __asm__ volatile("pop %rdx\n\t"
                     "mov $58, %rax\n\t"
                     "syscall\n\t"
                     "push %rdx\n\t"
                     "ret\n\t");
}
#endif

pid_t vfork(void)
{
    /* Under KBOX_SUPERVISOR_VM, executed guest code has no kbox host runtime
     * and the supervisor handles exec via a stack-safe handoff, so native
     * kernel vfork is safe.  Otherwise keep the legacy COW emulation: the
     * supervisor's in-place exec pathname rewrite would corrupt a shared
     * parent address space. */
#if defined(__x86_64__) && defined(SYS_vfork)
    if (native_vfork_enabled())
        return native_vfork_asm();
#endif
    return (pid_t) kbox_trap_vfork_like();
}

/* -------- environment-sticky exec wrappers ------------------------------- */

static char **exec_env_prepare(char *const envp[], const char *assign_value,
                               char **stack_env, size_t stack_cap,
                               char *preload_buf, size_t preload_cap_str)
{
    extern char **environ;
    char *const *src = envp ? envp : environ;
    size_t n = 0;
    size_t out = 0;
    const char *existing = NULL;
    char *const *p;

    while (src && src[n])
        n++;
    if (n + 4 > stack_cap)
        return NULL;
    p = src;
    for (size_t i = 0; i < n; i++) {
        if (strncmp(p[i], "LD_PRELOAD=", 11) == 0) {
            existing = p[i] + 11;
            continue;
        }
        if (strncmp(p[i], "KBOX_VPID_ASSIGN=", 17) == 0)
            continue;
        stack_env[out++] = p[i];
    }
    if (existing && existing[0]) {
        (void) snprintf(preload_buf, preload_cap_str, "LD_PRELOAD=%s:%s",
                        KBOX_VPID_LIB_PATH, existing);
    } else {
        (void) snprintf(preload_buf, preload_cap_str, "LD_PRELOAD=%s",
                        KBOX_VPID_LIB_PATH);
    }
    stack_env[out++] = preload_buf;
    if (assign_value && assign_value[0]) {
        /* The caller owns assign_value storage; it lives on the caller's
         * stack during the exec syscall. */
        stack_env[out++] = (char *) assign_value;
    }
    stack_env[out] = NULL;
    return stack_env;
}

static int native_vfork_enabled(void)
{
    const char *v = getenv("KBOX_SUPERVISOR_VM");
    return v && *v && strcmp(v, "0") != 0 && strcmp(v, "off") != 0;
}

static long exec_handoff_retry(long ret, char *const argv[], char **envp)
{
    if (ret <= -KBOX_EXEC_HANDOFF_BASE &&
        ret > -(KBOX_EXEC_HANDOFF_BASE + 65535)) {
        long fd = -ret - KBOX_EXEC_HANDOFF_BASE;
        static const char empty_path[] = "";
#ifdef SYS_execveat
        return g_trap_tramp(SYS_execveat, fd,
                            (long) (uintptr_t) empty_path, (long) argv,
                            (long) envp, AT_EMPTY_PATH, 0);
#else
        return -ENOSYS;
#endif
    }
    return ret;
}

static int execve_common(const char *path, char *const argv[],
                         char *const envp[], const char *assign_value)
{
    char *stack_env[512];
    char preload_buf[4096];
    char **use_env = NULL;
    char *const *env = envp;

    if (vpid_enabled()) {
        use_env = exec_env_prepare(envp, assign_value, stack_env, 512,
                                   preload_buf, sizeof(preload_buf));
        if (use_env)
            env = (char *const *) use_env;
    }
    if (native_vfork_enabled() && g_trap_tramp) {
        long r = g_trap_tramp(SYS_execve, (long) path, (long) argv,
                              (long) env, 0, 0, 0);
        r = exec_handoff_retry(r, argv, (char **) env);
        if (r < 0) {
            errno = (int) -r;
            return -1;
        }
        return (int) r;
    }
    return (int) syscall(SYS_execve, path, argv, env);
}

int execve(const char *path, char *const argv[], char *const envp[])
{
    return execve_common(path, argv, envp, NULL);
}

int execv(const char *path, char *const argv[])
{
    extern char **environ;
    return execve_common(path, argv, environ, NULL);
}

int execvp(const char *file, char *const argv[])
{
    extern char **environ;
    char buf[1024];
    const char *path = getenv("PATH");
    const char *p = path ? path : "/bin:/usr/bin:/sbin:/usr/sbin";

    if (!file)
        return -1;
    if (strchr(file, '/'))
        return execve_common(file, argv, environ, NULL);
    while (*p) {
        const char *end = p;
        size_t dlen, flen;
        while (*end && *end != ':')
            end++;
        dlen = (size_t) (end - p);
        flen = strlen(file);
        if (dlen + 1 + flen + 1 <= sizeof(buf)) {
            memcpy(buf, p, dlen);
            buf[dlen] = '/';
            memcpy(buf + dlen + 1, file, flen + 1);
            execve_common(buf, argv, environ, NULL);
            if (errno != ENOENT && errno != ENOTDIR)
                return -1;
        }
        p = *end ? end + 1 : end;
    }
    errno = ENOENT;
    return -1;
}

int execvpe(const char *file, char *const argv[], char *const envp[])
{
    char buf[1024];
    const char *path = getenv("PATH");
    const char *p = path ? path : "/bin:/usr/bin:/sbin:/usr/sbin";

    if (!file)
        return -1;
    if (strchr(file, '/'))
        return execve_common(file, argv, envp, NULL);
    while (*p) {
        const char *end = p;
        size_t dlen, flen;
        while (*end && *end != ':')
            end++;
        dlen = (size_t) (end - p);
        flen = strlen(file);
        if (dlen + 1 + flen + 1 <= sizeof(buf)) {
            memcpy(buf, p, dlen);
            buf[dlen] = '/';
            memcpy(buf + dlen + 1, file, flen + 1);
            execve_common(buf, argv, envp, NULL);
            if (errno != ENOENT && errno != ENOTDIR)
                return -1;
        }
        p = *end ? end + 1 : end;
    }
    errno = ENOENT;
    return -1;
}

int fexecve(int fd, char *const argv[], char *const envp[])
{
    char *stack_env[512];
    char preload_buf[4096];
    char **use_env = NULL;

    if (vpid_enabled()) {
        use_env = exec_env_prepare(envp, NULL, stack_env, 512, preload_buf,
                                   sizeof(preload_buf));
    }
    return (int) syscall(SYS_execveat, fd, "", argv,
                         use_env ? use_env : envp, AT_EMPTY_PATH);
}

/* -------- posix_spawn ----------------------------------------------------- */

/* musl's posix_spawn_file_actions_t stores a doubly-linked list of variable
 * sized nodes (allocated by posix_spawn_file_actions_add*): two pointers
 * followed by the action payload (op, fd, args, inline path).  Decode and
 * replay them in the spawned child, in the order they were added. */
static void apply_spawn_file_actions(
    const posix_spawn_file_actions_t *file_actions)
{
    struct fa_node {
        struct fa_node *older;
        struct fa_node *newer;
        unsigned char payload[];
    };
    const struct fa_node *n;
    const struct fa_node *rev[256];
    int nrev = 0;

    if (!file_actions || !file_actions->__actions)
        return;
    /* musl stores the list newest-first: __actions is the newest node and
     * offset 0 links to the previously added action.  Collect then replay in
     * original (oldest-first) order. */
    for (n = (const struct fa_node *) file_actions->__actions;
         n && nrev < 256; n = n->older)
        rev[nrev++] = n;
    for (int i = nrev - 1; i >= 0; i--) {
        const unsigned char *p = rev[i]->payload;
        int op = *(const int *) (p + 0);
        int a = *(const int *) (p + 4);
        int b = *(const int *) (p + 8);
        int oflag = *(const int *) (p + 12);
        mode_t mode = *(const mode_t *) (p + 16);
        const char *path = (const char *) (p + 20);

        if (op == 1) { /* addclose: a = fd */
            (void) close(a);
        } else if (op == 2) { /* adddup2: a = newfd, b = oldfd */
            (void) dup2(b, a);
        } else if (op == 3) { /* addopen: a = fd, oflag, mode, path */
            int f = open(path, oflag, mode);
            if (f >= 0) {
                if (f != a) {
                    (void) dup2(f, a);
                    if (f > 2)
                        (void) close(f);
                }
            }
        } else if (op == 4) { /* chdir / fchdir: a = fd (-1 => path) */
            if (a >= 0)
                (void) fchdir(a);
            else
                (void) chdir(path);
        }
    }
}

static int spawn_common(
    int (*real_fn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                   const posix_spawnattr_t *, char *const[], char *const[]),
    int search_path,
    pid_t *pid, const char *path,
    const posix_spawn_file_actions_t *file_actions,
    const posix_spawnattr_t *attrp,
    char *const argv[], char *const envp[])
{
    char *stack_env[512];
    char preload_buf[4096];
    char **use_env = (char **) envp;
    pid_t local_pid = 0;
    int r;
    int saved_err;

    if (vpid_enabled()) {
        use_env = exec_env_prepare(envp, NULL, stack_env, 512, preload_buf,
                                   sizeof(preload_buf));
        if (!use_env)
            use_env = (char **) envp;
        local_pid = fork();
        if (local_pid < 0) {
            saved_err = errno;
            return saved_err;
        }
        if (local_pid == 0) {
            if (file_actions)
                apply_spawn_file_actions(file_actions);
            if (attrp) {
                int fl = attrp->__flags;
                if (fl & POSIX_SPAWN_SETSID)
                    (void) setsid();
                if (fl & POSIX_SPAWN_SETPGROUP)
                    (void) setpgid(0, attrp->__pgrp);
                if (fl & POSIX_SPAWN_SETSIGMASK)
                    (void) sigprocmask(SIG_SETMASK, &attrp->__mask, NULL);
                if (fl & POSIX_SPAWN_SETSIGDEF) {
                    int s;
                    for (s = 1; s < 65; s++) {
                        if (sigismember(&attrp->__def, s)) {
                            struct sigaction sa;
                            memset(&sa, 0, sizeof(sa));
                            sa.sa_handler = SIG_DFL;
                            (void) sigaction(s, &sa, NULL);
                        }
                    }
                }
            }
            if (search_path && !strchr(path, '/')) {
                const char *path_env = getenv("PATH");
                const char *p = path_env ? path_env :
                    "/bin:/usr/bin:/sbin:/usr/sbin";
                char buf[1024];
                while (*p) {
                    const char *end = p;
                    size_t dlen, flen;
                    while (*end && *end != ':')
                        end++;
                    dlen = (size_t) (end - p);
                    flen = strlen(path);
                    if (dlen + 1 + flen + 1 <= sizeof(buf)) {
                        memcpy(buf, p, dlen);
                        buf[dlen] = '/';
                        memcpy(buf + dlen + 1, path, flen + 1);
                        (void) syscall(SYS_execve, buf, argv, use_env);
                        if (errno != ENOENT && errno != ENOTDIR)
                            break;
                    }
                    p = *end ? end + 1 : end;
                }
            } else {
                (void) syscall(SYS_execve, path, argv, use_env);
            }
            _exit(127);
        }
        if (pid)
            *pid = local_pid;
        return 0;
    }
    if (vpid_enabled()) {
        use_env = exec_env_prepare(envp, NULL, stack_env, 512, preload_buf,
                                   sizeof(preload_buf));
        if (!use_env)
            use_env = (char **) envp;
    }
    r = real_fn(&local_pid, path, file_actions, attrp, argv, use_env);
    saved_err = errno;
    if (r == 0 && pid) {
        pid_t vp = local_pid > 0 ? kbox_fork_result_vpid(local_pid) : 0;
        *pid = vp > 0 ? vp : local_pid;
    }
    errno = saved_err;
    return r;
}

int posix_spawn(pid_t *pid, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[])
{
    static int (*real_ps)(pid_t *, const char *,
                          const posix_spawn_file_actions_t *,
                          const posix_spawnattr_t *, char *const[],
                          char *const[]);
    if (!real_ps)
        real_ps = (int (*)(pid_t *, const char *,
                           const posix_spawn_file_actions_t *,
                           const posix_spawnattr_t *, char *const[],
                           char *const[])) dlsym(RTLD_NEXT, "posix_spawn");
    if (!real_ps) {
        errno = ENOSYS;
        return ENOSYS;
    }
    return spawn_common(real_ps, 0, pid, path, file_actions, attrp, argv,
                        envp);
}

int posix_spawnp(pid_t *pid, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[])
{
    static int (*real_psp)(pid_t *, const char *,
                           const posix_spawn_file_actions_t *,
                           const posix_spawnattr_t *, char *const[],
                           char *const[]);
    if (!real_psp)
        real_psp = (int (*)(pid_t *, const char *,
                            const posix_spawn_file_actions_t *,
                            const posix_spawnattr_t *, char *const[],
                            char *const[])) dlsym(RTLD_NEXT, "posix_spawnp");
    if (!real_psp) {
        errno = ENOSYS;
        return ENOSYS;
    }
    return spawn_common(real_psp, 1, pid, file, file_actions, attrp, argv,
                        envp);
}
