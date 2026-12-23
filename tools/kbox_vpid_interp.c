/* SPDX-License-Identifier: MIT */
/* libkbox_vpid_interp: a tiny static-PIE ELF interpreter injected via PT_INTERP
 * into static guest binaries.  It maps a fixed raw-syscall trampoline page,
 * installs a SIGSYS handler, installs a TRAP-only seccomp filter (through the
 * kbox supervisor's validated seccomp gateway), and jumps to the original
 * entry point.  The handler translates fork-like clone/fork and wait4/waitid
 * results using the KBOX_PRCTL_VPID_* commands; all other syscalls keep going
 * to the kbox supervisor unchanged. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <ucontext.h>

#include "vpid.h"

#if !defined(__x86_64__)
#error "kbox vpid interpreter currently supports x86_64"
#endif

#define KBOX_VPID_TRAMP_ADDR 0x6a0000000000UL
#define KBOX_VPID_TRAMP_PAGE 4096UL
#define KBOX_GUEST_VFD_BASE 32768L
#define KBOX_VPID_SA_RESTORER 0x04000000UL
#define KBOX_VPID_SYS_SECCOMP 1
#define KBOX_VPID_RET_ALLOW 0x7fff0000U
#define KBOX_VPID_RET_TRAP 0x00030000U
#define KBOX_VPID_AUDIT_X86_64 0xc000003eU
#define KBOX_VPID_AT_ENTRY 9

#define KBOX_VPID_BPF_LD_W_ABS 0x20
#define KBOX_VPID_BPF_JMP_JEQ 0x15
#define KBOX_VPID_BPF_JMP_JGE 0x35
#define KBOX_VPID_BPF_JMP_JSET 0x45
#define KBOX_VPID_BPF_RET_K 0x06

#ifndef SA_RESTORER
#define SA_RESTORER KBOX_VPID_SA_RESTORER
#endif
#ifndef WNOWAIT
#define WNOWAIT 0x01000000
#endif
#ifndef CLONE_VM
#define CLONE_VM 0x00000100
#endif
#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x00004000
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif

struct kbox_bpf_filter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};

struct kbox_bpf_fprog {
    uint16_t len;
    struct kbox_bpf_filter *filter;
};

struct kbox_ksigaction {
    void (*handler)(int, void *, void *);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long long mask;
};

struct kbox_vpid_auxv {
    unsigned long type;
    unsigned long val;
};

typedef long (*kbox_tramp_fn)(long nr, long a1, long a2, long a3, long a4,
                              long a5, long a6);

static kbox_tramp_fn g_tramp;
static int g_vpid_active;
static int g_native_vfork;
static const unsigned char g_native_tramp_code[] = {
    0x0f, 0x05,                   /* syscall */
    0xff, 0x25, 0x00, 0x00, 0x00, 0x00, /* jmp *0(%rip) */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* target qword */
};
#define KBOX_VPID_NATIVE_TRAMP_OFF 0x100UL
#define KBOX_VPID_NATIVE_TRAMP_TARGET (KBOX_VPID_TRAMP_ADDR + KBOX_VPID_NATIVE_TRAMP_OFF + 8UL)
#define KBOX_VPID_NATIVE_TRAMP_NEXT (KBOX_VPID_TRAMP_ADDR + KBOX_VPID_NATIVE_TRAMP_OFF + 16UL)
#define KBOX_VPID_CACHE_BASE_SLOT (KBOX_VPID_TRAMP_ADDR + 0x200UL)
#define KBOX_VPID_CACHE_NEXT_SLOT (KBOX_VPID_TRAMP_ADDR + 0x208UL)
#define KBOX_VPID_PRCTL_TRAMP_OFF 0x120UL
static const unsigned char g_prctl_tramp_code[] = {
    0x0f, 0x05,                   /* syscall */
    0xc3,                         /* ret */
};
static unsigned long g_app_mask_addr;
static unsigned long g_all_mask_addr;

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
static char *g_exec_envp[512];
static char g_exec_preload[4096];
#define KBOX_VPID_PRELOAD_LITERAL "LD_PRELOAD=/usr/lib/libkbox_vpid.so"
#define KBOX_VPID_PRELOAD_PATH "/usr/lib/libkbox_vpid.so"

static long raw6(long nr, long a1, long a2, long a3, long a4, long a5, long a6)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;

    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10),
                       "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static void copy_bytes(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    for (size_t i = 0; i < n; i++)
        d[i] = s[i];
}

struct kbox_elf64_phdr {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
};

/* musl's fork() calls __block_app_sigs() (app_mask) and _Fork() calls
 * __block_all_sigs() (all_mask); both masks contain SIGSYS, so trapping those
 * rt_sigprocmask calls costs two signal round trips per fork.  Find the
 * unique musl app_mask constant in a read-only PT_LOAD, clear its SIGSYS bit
 * and (when the adjacent all-ones all_mask word is present) clear that one
 * too, so the filter can allow those two rt_sigprocmask pointers without
 * trapping.  Returns the app_mask address, or 0 to keep trapping all mask
 * calls. */
static unsigned long patch_app_mask(unsigned long phdr_addr,
                                    unsigned long phent,
                                    unsigned long phnum)
{
    unsigned long page;
    unsigned long ehdr = 0;
    unsigned long e_phoff;
    unsigned short e_type;
    unsigned long bias;
    const struct kbox_elf64_phdr *ph;
    unsigned long found = 0;
    unsigned matches = 0;

    if (!phdr_addr || phent < sizeof(struct kbox_elf64_phdr) || phnum == 0 ||
        phnum > 64)
        return 0;
    page = phdr_addr & ~0xFFFUL;
    for (unsigned long a = page; a < phdr_addr; a++) {
        const volatile unsigned char *q = (const volatile unsigned char *) a;
        if (q[0] == 0x7f && q[1] == 'E' && q[2] == 'L' && q[3] == 'F') {
            ehdr = a;
            break;
        }
    }
    if (!ehdr)
        return 0;
    e_type = *(const volatile unsigned short *) (ehdr + 16);
    e_phoff = *(const volatile unsigned long *) (ehdr + 32);
    if (ehdr + e_phoff != phdr_addr)
        return 0;
    bias = (e_type == 3) ? ehdr : 0;
    ph = (const struct kbox_elf64_phdr *) phdr_addr;
    for (unsigned long i = 0; i < phnum; i++) {
        unsigned long start;
        unsigned long len;
        if (ph[i].type != 1) /* PT_LOAD */
            continue;
        if ((ph[i].flags & 4) == 0 || (ph[i].flags & 3) != 0)
            continue; /* read-only, non-executable segment */
        start = bias + ph[i].vaddr;
        len = ph[i].filesz;
        for (unsigned long off = 0; off + 8 <= len; off += 8) {
            const volatile unsigned long *w =
                (const volatile unsigned long *) (start + off);
            if (w[0] == 0xfffffffc7fffffffUL) {
                found = start + off;
                matches++;
            }
        }
    }
    if (matches != 1 || !found)
        return 0;
    {
        unsigned long pg = found & ~0xFFFUL;
        unsigned long all = 0;
        if ((long) raw6(SYS_mprotect, (long) pg, 4096, 3, 0, 0, 0) < 0)
            return 0;
        {
            volatile unsigned long *w =
                (volatile unsigned long *) found;
            w[0] &= ~0x40000000UL; /* clear SIGSYS (31) bit */
            if ((found & 0xFFFUL) <= 4096 - 16 && w[1] == ~0UL) {
                /* musl places all_mask immediately after app_mask in block.o */
                w[1] &= ~0x40000000UL;
                all = found + 8;
            }
        }
        (void) raw6(SYS_mprotect, (long) pg, 4096, 1, 0, 0, 0);
        g_all_mask_addr = all;
    }
    return found;
}

__attribute__((naked)) static void sigreturn_restorer(void)
{
    __asm__ volatile("mov $15, %rax\n\t"
                     "syscall\n\t");
}

/* The raw syscall trampoline bytes are copied into the fixed page.  It maps
 * the C signature (nr, a1..a6) onto the Linux x86_64 syscall ABI. */
static const unsigned char g_tramp_code[] = {
    0x48, 0x89, 0xf8,             /* mov %rdi,%rax */
    0x48, 0x89, 0xf7,             /* mov %rsi,%rdi */
    0x48, 0x89, 0xd6,             /* mov %rdx,%rsi */
    0x48, 0x89, 0xca,             /* mov %rcx,%rdx */
    0x4d, 0x89, 0xc2,             /* mov %r8,%r10 */
    0x4d, 0x89, 0xc8,             /* mov %r9,%r8 */
    0x4c, 0x8b, 0x4c, 0x24, 0x08, /* mov 0x8(%rsp),%r9 */
    0x0f, 0x05,                   /* syscall */
    0xc3,                         /* ret */
};

static long magic(long cmd, long a1, long a2)
{
    long r;
    do {
        r = g_tramp(SYS_prctl, cmd, a1, a2, 0, 0, 0);
    } while (r == -EINTR);
    return r;
}

static long magic3(long cmd, long a1, long a2, long a3)
{
    long r;
    do {
        r = g_tramp(SYS_prctl, cmd, a1, a2, a3, 0, 0);
    } while (r == -EINTR);
    return r;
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

static long translate_vpid(long vpid)
{
    long r;
    pid_t real;

    if (vpid <= 0)
        return vpid;
    real = vpid_cache_real((pid_t) vpid);
    if (real > 0)
        return (long) real;
    r = magic(KBOX_PRCTL_VPID_TRANSLATE, vpid, 0);
    return r > 0 ? r : vpid;
}

static long reverse_real(long real)
{
    long r;
    if (real <= 0)
        return real;
    r = magic(KBOX_PRCTL_VPID_REVERSE, real, 0);
    return r > 0 ? r : real;
}

/* Translate and remove a reaped child's mapping.  The supervisor keeps a
 * recent-reap tombstone, so REAP is safe to retry after EINTR.  Fall back to
 * the old REVERSE+UNREGISTER pair when paired with an older supervisor. */
static long reap_vpid(long real)
{
    long r;
    long vp;

    if (real <= 0)
        return 0;
    vpid_cache_remove_real((pid_t) real);
    r = magic(KBOX_PRCTL_VPID_REAP, real, 0);
    if (r > 1)
        return r;
    if (r == -EINVAL || r == -ENOSYS) {
        vp = reverse_real(real);
        if (vp > 1)
            (void) magic(KBOX_PRCTL_VPID_UNREGISTER, vp, 0);
        return vp;
    }
    if (r == -ESRCH) {
        vp = magic(KBOX_PRCTL_VPID_REVERSE, real, 0);
        if (vp > 1)
            return vp;
    }
    return 0;
}

static int prefix_eq(const char *s, const char *prefix)
{
    while (*prefix) {
        if (*s++ != *prefix++)
            return 0;
    }
    return 1;
}

static size_t cstr_len(const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

static char *const *build_exec_env(char *const envp[])
{
    int n = 0;
    int out = 0;
    const char *existing = NULL;
    const char *preload = KBOX_VPID_PRELOAD_LITERAL;

    if (!envp)
        return (char *const *) envp;
    while (envp[n] && n < 510)
        n++;
    if (n >= 510)
        return (char *const *) envp;
    for (int i = 0; i < n; i++) {
        if (prefix_eq(envp[i], "LD_PRELOAD=")) {
            existing = envp[i] + 11;
            continue;
        }
        if (prefix_eq(envp[i], "KBOX_VPID_ASSIGN="))
            continue;
        g_exec_envp[out++] = envp[i];
    }
    if (existing && *existing) {
        size_t plen = cstr_len(KBOX_VPID_PRELOAD_PATH);
        size_t elen = cstr_len(existing);
        if (11 + plen + 1 + elen + 1 <= sizeof(g_exec_preload)) {
            size_t o = 0;
            const char *p = "LD_PRELOAD=";
            while (*p)
                g_exec_preload[o++] = *p++;
            for (size_t i = 0; i < plen; i++)
                g_exec_preload[o++] = KBOX_VPID_PRELOAD_PATH[i];
            g_exec_preload[o++] = ':';
            for (size_t i = 0; i < elen; i++)
                g_exec_preload[o++] = existing[i];
            g_exec_preload[o] = '\0';
            preload = g_exec_preload;
        }
    }
    g_exec_envp[out++] = (char *) preload;
    g_exec_envp[out] = NULL;
    return g_exec_envp;
}

static long do_fork_like(long nr, long a1, long a2, long a3, long a4, long a5,
                         long a6)
{
    long r;
    long vp;

    r = g_tramp(nr, a1, a2, a3, a4, a5, a6);
    if (r > 0) {
        /* The supervisor's fork watch has already registered the new child. */
        vp = magic(KBOX_PRCTL_VPID_REVERSE, r, 0);
        if (vp > 1) {
            vpid_cache_add((pid_t) vp, (pid_t) r);
            return vp;
        }
        /* Legacy path when fork-watch registration is unavailable. */
        vp = magic(KBOX_PRCTL_VPID_ALLOC, 0, 0);
        if (vp > 1 && magic(KBOX_PRCTL_VPID_REGISTER, r, vp) == 0) {
            vpid_cache_add((pid_t) vp, (pid_t) r);
            return vp;
        }
        return r;
    }
    /* In the child, no prctl is needed: the supervisor assigned the vPID and
     * getpid()/getppid() notifications are answered from that mapping. */
    return r;
}

/* vfork/clone(CLONE_VFORK): use a COW fork plus a CLOEXEC pipe so the parent
 * stays blocked until the child execs or exits.  A real vfork child shares the
 * parent's address space, which kbox's in-place exec pathname rewrite corrupts. */
static long do_vfork_like(void)
{
    int p[2];
    char b;
    long r;
    long vp;

    if (g_tramp(SYS_pipe2, (long) (uintptr_t) p, O_CLOEXEC, 0, 0, 0, 0) < 0)
        return do_fork_like(SYS_fork, 0, 0, 0, 0, 0, 0);
    r = g_tramp(SYS_fork, 0, 0, 0, 0, 0, 0);
    if (r < 0) {
        (void) g_tramp(SYS_close, (long) p[0], 0, 0, 0, 0, 0);
        (void) g_tramp(SYS_close, (long) p[1], 0, 0, 0, 0, 0);
        return r;
    }
    if (r == 0) {
        (void) g_tramp(SYS_close, (long) p[0], 0, 0, 0, 0, 0);
        /* The CLOEXEC write end stays open until execve succeeds or exit. */
        return 0;
    }
    (void) g_tramp(SYS_close, (long) p[1], 0, 0, 0, 0, 0);
    for (;;) {
        long rr = g_tramp(SYS_read, (long) p[0], (long) (uintptr_t) &b, 1, 0,
                          0, 0);
        if (rr == -EINTR)
            continue;
        break;
    }
    (void) g_tramp(SYS_close, (long) p[0], 0, 0, 0, 0, 0);
    vp = magic(KBOX_PRCTL_VPID_REVERSE, r, 0);
    if (vp > 1) {
        vpid_cache_add((pid_t) vp, (pid_t) r);
        return vp;
    }
    vp = magic(KBOX_PRCTL_VPID_ALLOC, 0, 0);
    if (vp > 1 && magic(KBOX_PRCTL_VPID_REGISTER, r, vp) == 0) {
        vpid_cache_add((pid_t) vp, (pid_t) r);
        return vp;
    }
    return r;
}

/* Native CLONE_VFORK returns the real child pid to the parent without
 * going through do_fork_like().  Translate that return value to the vpid
 * assigned by the supervisor, and populate the same child cache used by
 * do_fork_like(), before jumping back to the guest's return RIP.  The child
 * (rax == 0) and error paths only read the fixed page and never touch the
 * shared stack, which keeps real vfork() stack sharing safe. */
__attribute__((naked, used)) static void native_vfork_return_stub(void)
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

static void native_vfork_redirect(ucontext_t *uc, long nr)
{
    unsigned long next = (unsigned long) uc->uc_mcontext.gregs[REG_RIP];
    *(volatile unsigned long *) (uintptr_t) KBOX_VPID_NATIVE_TRAMP_TARGET =
        (unsigned long) (uintptr_t) &native_vfork_return_stub;
    *(volatile unsigned long *) (uintptr_t) KBOX_VPID_NATIVE_TRAMP_NEXT = next;
    uc->uc_mcontext.gregs[REG_RAX] = nr;
    uc->uc_mcontext.gregs[REG_RIP] =
        (greg_t) (KBOX_VPID_TRAMP_ADDR + KBOX_VPID_NATIVE_TRAMP_OFF);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

static long exec_handoff_retry(long ret, long argv, char **envp)
{
    if (ret <= -KBOX_EXEC_HANDOFF_BASE &&
        ret > -(KBOX_EXEC_HANDOFF_BASE + 65535)) {
        long fd = -ret - KBOX_EXEC_HANDOFF_BASE;
        static const char empty_path[] = "";
#ifdef SYS_execveat
        return g_tramp(SYS_execveat, fd, (long) (uintptr_t) empty_path, argv,
                       (long) envp, 0x1000L /* AT_EMPTY_PATH */, 0);
#else
        return -ENOSYS;
#endif
    }
    return ret;
}

static void sigsys_handler(int sig, siginfo_t *info, void *uctx)
{
    ucontext_t *uc = (ucontext_t *) uctx;
    long nr;
    long a1;
    long a2;
    long a3;
    long a4;
    long a5;
    long a6;
    long ret;

    (void) sig;
    if (!info || info->si_code != 1)
        return;
    nr = info->si_syscall;
    a1 = (long) uc->uc_mcontext.gregs[REG_RDI];
    a2 = (long) uc->uc_mcontext.gregs[REG_RSI];
    a3 = (long) uc->uc_mcontext.gregs[REG_RDX];
    a4 = (long) uc->uc_mcontext.gregs[REG_R10];
    a5 = (long) uc->uc_mcontext.gregs[REG_R8];
    a6 = (long) uc->uc_mcontext.gregs[REG_R9];

    switch (nr) {
    case SYS_rt_sigprocmask: {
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
            break;
        }
        if (oldset)
            *oldset = cur;
        if (!set) {
            ret = 0;
            break;
        }
        unsigned long m = *set & ~bit;
        unsigned long next;
        if (how == 0) /* SIG_BLOCK */
            next = cur | m;
        else if (how == 1) /* SIG_UNBLOCK */
            next = cur & ~m;
        else /* SIG_SETMASK */
            next = m;
        *ucmask = next & ~bit;
        ret = 0;
        break;
    }
#ifdef SYS_execve
    case SYS_execve: {
        char *const *ne = build_exec_env((char *const *) (uintptr_t) a3);
        ret = g_tramp(SYS_execve, a1, a2, (long) ne, a4, a5, a6);
        ret = exec_handoff_retry(ret, a2, ne);
        break;
    }
#endif
#ifdef SYS_execveat
    case SYS_execveat: {
        char *const *ne = build_exec_env((char *const *) (uintptr_t) a4);
        ret = g_tramp(SYS_execveat, a1, a2, a3, (long) ne, a5, a6);
        ret = exec_handoff_retry(ret, a3, ne);
        break;
    }
#endif
    case SYS_wait4: {
        long real_pid = translate_vpid(a1);
        ret = g_tramp(SYS_wait4, real_pid, a2, a3, a4, 0, 0);
        if (ret > 0) {
            long vp = reap_vpid(ret);
            if (vp > 0)
                ret = vp;
        }
        break;
    }
#ifdef SYS_waitid
    case SYS_waitid: {
        long id = a2;
        if (a1 == P_PID && a2 > 0)
            id = translate_vpid(a2);
        ret = g_tramp(SYS_waitid, a1, id, a3, a4, a5, 0);
        if (ret == 0 && a3 != 0) {
            siginfo_t *si = (siginfo_t *) (uintptr_t) a3;
            if (si->si_pid > 0) {
                long vp = (a4 & WNOWAIT) ? reverse_real(si->si_pid)
                                         : reap_vpid(si->si_pid);
                if (vp > 0)
                    si->si_pid = (pid_t) vp;
            }
        }
        break;
    }
#endif
#ifdef SYS_sendmsg
    case SYS_sendmsg: {
        if (a1 < KBOX_GUEST_VFD_BASE &&
            sendmsg_has_virtual_fd((const struct msghdr *) (uintptr_t) a2))
            ret = magic3(KBOX_PRCTL_SCM_SEND, a1, a2, a3);
        else
            ret = g_tramp(SYS_sendmsg, a1, a2, a3, a4, a5, a6);
        break;
    }
#endif
#ifdef SYS_fork
    case SYS_fork:
        ret = do_fork_like(nr, a1, a2, a3, a4, a5, a6);
        break;
#endif
#ifdef SYS_vfork
    case SYS_vfork:
        if (g_native_vfork) {
            native_vfork_redirect(uc, nr);
            return;
        }
        ret = do_vfork_like();
        break;
#endif
    case SYS_clone:
        if (a1 & CLONE_VFORK) {
            /* A raw clone(..., child_stack=0) trap lands inside the caller's C
             * syscall wrapper on the shared stack; returning there lets the
             * child pop/reuse the frame the suspended parent must resume on.
             * Keep COW emulation for that form; separate child stacks are
             * stack-safe for native CLONE_VM. */
            if (g_native_vfork && a2) {
                native_vfork_redirect(uc, nr);
                return;
            }
            ret = do_vfork_like();
            if (ret == 0 && a2)
                uc->uc_mcontext.gregs[REG_RSP] = (greg_t) a2;
        } else {
            ret = do_fork_like(nr, a1, a2, a3, a4, a5, a6);
        }
        break;
#ifdef SYS_clone3
    case SYS_clone3: {
        uint64_t flags = *(const uint64_t *) (uintptr_t) a1;
        if (flags & CLONE_VFORK) {
            const uint64_t *ca0 = (const uint64_t *) (uintptr_t) a1;
            if (g_native_vfork && ca0[5] && ca0[6]) {
                /* Some older kernels reject clone3 under a seccomp filter
                 * (returns ENOSYS even for USER_NOTIF/ALLOW).  Translate the
                 * vfork-style clone3 into the equivalent raw clone so the
                 * path works on both 6.6- and 6.18-class hosts. */
                uint64_t cflags = ca0[0] | (ca0[4] & 0xffULL);
                uint64_t stack_top = ca0[5] + ca0[6];
                uc->uc_mcontext.gregs[REG_RDI] = (greg_t) cflags;
                uc->uc_mcontext.gregs[REG_RSI] = (greg_t) stack_top;
                uc->uc_mcontext.gregs[REG_RDX] = (greg_t) ca0[3];
                uc->uc_mcontext.gregs[REG_R10] = (greg_t) ca0[2];
                uc->uc_mcontext.gregs[REG_R8] = (greg_t) ca0[7];
                native_vfork_redirect(uc, SYS_clone);
                return;
            }
            ret = do_vfork_like();
            if (ret == 0) {
                const uint64_t *ca = (const uint64_t *) (uintptr_t) a1;
                if (ca[5] && ca[6])
                    uc->uc_mcontext.gregs[REG_RSP] =
                        (greg_t) (ca[5] + ca[6]);
            }
        } else {
            ret = g_tramp(nr, a1, a2, a3, a4, a5, a6);
        }
        break;
    }
#endif
    default:
        ret = g_tramp(nr, a1, a2, a3, a4, a5, a6);
        break;
    }
    uc->uc_mcontext.gregs[REG_RAX] = ret;
}

/* --- tiny BPF builder ---------------------------------------------------- */

enum {
    L_IP = 0,
    L_IPLO,
    L_NR,
    L_RTSIG,
    L_CLONE,
    L_CLONE_HI,
    L_CLONE_FLAGS,
    L_TRAP,
    L_ALLOW,
    L_COUNT,
};

struct bpf_fix {
    int at;
    int field; /* 0 = jt, 1 = jf */
    int label;
};

struct bpf_builder {
    struct kbox_bpf_filter f[256];
    int n;
    int labels[L_COUNT];
    int nfix;
    struct bpf_fix fix[128];
};

static void b_stmt(struct bpf_builder *b, uint16_t code, uint32_t k)
{
    b->f[b->n].code = code;
    b->f[b->n].jt = 0;
    b->f[b->n].jf = 0;
    b->f[b->n].k = k;
    b->n++;
}

static void b_jump(struct bpf_builder *b, uint16_t code, uint32_t k,
                   int jt_label, int jf_label)
{
    int at = b->n++;
    b->f[at].code = code;
    b->f[at].jt = 0;
    b->f[at].jf = 0;
    b->f[at].k = k;
    if (jt_label >= 0) {
        b->fix[b->nfix].at = at;
        b->fix[b->nfix].field = 0;
        b->fix[b->nfix].label = jt_label;
        b->nfix++;
    }
    if (jf_label >= 0) {
        b->fix[b->nfix].at = at;
        b->fix[b->nfix].field = 1;
        b->fix[b->nfix].label = jf_label;
        b->nfix++;
    }
}

static void b_mark(struct bpf_builder *b, int label)
{
    b->labels[label] = b->n;
}

static int b_resolve(struct bpf_builder *b)
{
    for (int i = 0; i < b->nfix; i++) {
        int at = b->fix[i].at;
        int target = b->labels[b->fix[i].label];
        int off = target - at - 1;
        if (off < 0 || off > 255)
            return -1;
        if (b->fix[i].field == 0)
            b->f[at].jt = (uint8_t) off;
        else
            b->f[at].jf = (uint8_t) off;
    }
    return 0;
}

static int build_filter(struct bpf_builder *b)
{
    for (int i = 0; i < (int) sizeof(b->f) / (int) sizeof(b->f[0]); i++) {
        b->f[i].code = 0;
        b->f[i].jt = 0;
        b->f[i].jf = 0;
        b->f[i].k = 0;
    }
    b->n = 0;
    b->nfix = 0;
    for (int i = 0; i < L_COUNT; i++)
        b->labels[i] = 0;

    /* arch check */
    b_stmt(b, KBOX_VPID_BPF_LD_W_ABS, 4);
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, KBOX_VPID_AUDIT_X86_64, L_IP, L_ALLOW);
    b_mark(b, L_IP);
    /* fixed trampoline page: 0x6a0000000000 .. +0x1000 */
    b_stmt(b, KBOX_VPID_BPF_LD_W_ABS, 12);
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, 0x6a00, L_IPLO, L_NR);
    b_mark(b, L_IPLO);
    b_stmt(b, KBOX_VPID_BPF_LD_W_ABS, 8);
    b_jump(b, KBOX_VPID_BPF_JMP_JGE, 0x1000, L_NR, L_ALLOW);
    b_mark(b, L_NR);
    b_stmt(b, KBOX_VPID_BPF_LD_W_ABS, 0);
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_rt_sigprocmask, L_RTSIG, -1);
#ifdef SYS_execve
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_execve, L_TRAP, -1);
#endif
#ifdef SYS_execveat
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_execveat, L_TRAP, -1);
#endif
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_wait4, L_TRAP, -1);
#ifdef SYS_waitid
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_waitid, L_TRAP, -1);
#endif
#ifdef SYS_sendmsg
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_sendmsg, L_TRAP, -1);
#endif
#ifdef SYS_fork
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_fork, L_TRAP, -1);
#endif
#ifdef SYS_vfork
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_vfork, L_TRAP, -1);
#endif
#ifdef SYS_clone3
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_clone3, L_TRAP, -1);
#endif
    b_jump(b, KBOX_VPID_BPF_JMP_JEQ, SYS_clone, L_CLONE, L_ALLOW);
    b_mark(b, L_CLONE);
    b_stmt(b, KBOX_VPID_BPF_LD_W_ABS, 16); /* clone args[0] flags low */
    b_jump(b, KBOX_VPID_BPF_JMP_JSET, CLONE_VFORK, L_TRAP, -1);
    b_jump(b, KBOX_VPID_BPF_JMP_JSET, (CLONE_VM | CLONE_THREAD), L_ALLOW,
           L_TRAP);
    b_mark(b, L_RTSIG);
    if (g_app_mask_addr) {
        /* args[1] (set pointer) == patched musl app_mask/all_mask: their
         * SIGSYS bits were cleared, so the kernel can block the remaining
         * signals without hiding SIGSYS from our TRAP handler. */
        b_stmt(b, KBOX_VPID_BPF_LD_W_ABS, 28);
        b_jump(b, KBOX_VPID_BPF_JMP_JEQ,
               (uint32_t) (g_app_mask_addr >> 32), -1, L_TRAP);
        b_stmt(b, KBOX_VPID_BPF_LD_W_ABS, 24);
        b_jump(b, KBOX_VPID_BPF_JMP_JEQ, (uint32_t) g_app_mask_addr, L_ALLOW,
               -1);
        if (g_all_mask_addr) {
            b_jump(b, KBOX_VPID_BPF_JMP_JEQ, (uint32_t) g_all_mask_addr,
                   L_ALLOW, L_TRAP);
        } else {
            b_jump(b, KBOX_VPID_BPF_JMP_JEQ, (uint32_t) g_app_mask_addr,
                   L_ALLOW, L_TRAP);
        }
    } else {
        b_stmt(b, KBOX_VPID_BPF_RET_K, KBOX_VPID_RET_TRAP);
    }
    b_mark(b, L_TRAP);
    b_stmt(b, KBOX_VPID_BPF_RET_K, KBOX_VPID_RET_TRAP);
    b_mark(b, L_ALLOW);
    b_stmt(b, KBOX_VPID_BPF_RET_K, KBOX_VPID_RET_ALLOW);
    if (b->n >= 240)
        return -1;
    return b_resolve(b);
}

static int install_handler(void)
{
    struct kbox_ksigaction act;

    act.handler = (void (*)(int, void *, void *)) sigsys_handler;
    act.flags = SA_SIGINFO | KBOX_VPID_SA_RESTORER;
    act.restorer = sigreturn_restorer;
    act.mask = 0;
    return (int) raw6(SYS_rt_sigaction, SIGSYS, (long) &act, 0, 8, 0, 0);
}

static int install_vpid_filter(void)
{
    struct bpf_builder b;
    struct kbox_bpf_fprog prog;

    if (build_filter(&b) != 0)
        return -1;
    prog.len = (uint16_t) b.n;
    prog.filter = b.f;
    return (int) raw6(SYS_seccomp, KBOX_VPID_SYS_SECCOMP, 0, (long) &prog, 0,
                      0, 0);
}

__attribute__((naked)) static void jump_to(unsigned long entry, unsigned long *sp)
{
    (void) entry;
    (void) sp;
    __asm__ volatile("mov %rsi, %rsp\n\t"
                     "xor %rdx, %rdx\n\t"
                     "xor %rbp, %rbp\n\t"
                     "jmp *%rdi\n\t");
}

__attribute__((used)) void interp_start(unsigned long *sp)
{
    unsigned long argc = sp[0];
    unsigned long *p = sp + 1 + argc + 1;
    char **envp = (char **) (sp + 1 + argc + 1);
    struct kbox_vpid_auxv *av;
    unsigned long entry = 0;
    unsigned long at_phdr = 0;
    unsigned long at_phent = 0;
    unsigned long at_phnum = 0;
    long self;

    while (*p)
        p++;
    p++;
    av = (struct kbox_vpid_auxv *) p;
    for (; av->type != 0; av++) {
        if (av->type == KBOX_VPID_AT_ENTRY)
            entry = av->val;
        else if (av->type == 3) /* AT_PHDR */
            at_phdr = av->val;
        else if (av->type == 4) /* AT_PHENT */
            at_phent = av->val;
        else if (av->type == 5) /* AT_PHNUM */
            at_phnum = av->val;
    }
    if (!entry)
        raw6(SYS_exit, 111, 0, 0, 0, 0, 0);
    if (envp) {
        for (; *envp; envp++) {
            const char *e = *envp;
            if (e[0] == 'K' && e[1] == 'B' && e[2] == 'O' && e[3] == 'X' &&
                e[4] == '_' && e[5] == 'S' && e[6] == 'U' && e[7] == 'P' &&
                e[8] == 'E' && e[9] == 'R' && e[10] == 'V' && e[11] == 'I' &&
                e[12] == 'S' && e[13] == 'O' && e[14] == 'R' && e[15] == '_' &&
                e[16] == 'V' && e[17] == 'M' && e[18] == '=' &&
                e[19] && e[19] != '0' && e[19] != 'o') {
                g_native_vfork = 1;
                break;
            }
        }
    }

    /* Disabled explicitly by the supervisor or not running under kbox: jump
     * straight to the guest without touching signal state. */
    self = raw6(SYS_prctl, KBOX_PRCTL_VPID_GET_SELF, 0, 0, 0, 0, 0);
    if (self > 0) {
        unsigned long unblock_sigsys = 1UL << (SIGSYS - 1);
        (void) raw6(SYS_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0);
        long m = raw6(SYS_mmap, (long) KBOX_VPID_TRAMP_ADDR,
                      (long) KBOX_VPID_TRAMP_PAGE, 7,
                      0x22 /* PRIVATE|ANON */ | 0x100000 /* FIXED_NOREPLACE */,
                      -1, 0);
        if (m == (long) KBOX_VPID_TRAMP_ADDR) {
            copy_bytes((void *) (uintptr_t) KBOX_VPID_TRAMP_ADDR,
                       g_tramp_code, sizeof(g_tramp_code));
            copy_bytes((void *) (uintptr_t) (KBOX_VPID_TRAMP_ADDR +
                                             KBOX_VPID_NATIVE_TRAMP_OFF),
                       g_native_tramp_code, sizeof(g_native_tramp_code));
            copy_bytes((void *) (uintptr_t) (KBOX_VPID_TRAMP_ADDR +
                                             KBOX_VPID_PRCTL_TRAMP_OFF),
                       g_prctl_tramp_code, sizeof(g_prctl_tramp_code));
            *(volatile unsigned long *) (uintptr_t) KBOX_VPID_CACHE_BASE_SLOT =
                (unsigned long) (uintptr_t) g_child_cache;
            *(volatile unsigned long *) (uintptr_t) KBOX_VPID_CACHE_NEXT_SLOT =
                (unsigned long) (uintptr_t) &g_child_cache_next;
            g_tramp = (kbox_tramp_fn) (uintptr_t) KBOX_VPID_TRAMP_ADDR;
            g_vpid_active = 1;
            /* Use the fixed trampoline page so an inherited filter from a
             * previous static image allows this rt_sigprocmask call. */
            (void) g_tramp(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */,
                           (long) &unblock_sigsys, 0, 8, 0, 0);
            g_app_mask_addr = patch_app_mask(at_phdr, at_phent, at_phnum);
            if (install_handler() == 0)
                (void) install_vpid_filter();
        } else if (m < 0 && m > -4096) {
            /* best effort: no trap filter when the trampoline page cannot be
             * mapped; static binaries then fall back to legacy hybrid PIDs. */
        }
    }
    jump_to(entry, sp);
}

__attribute__((naked)) void _start(void)
{
    __asm__ volatile("mov %rsp, %rdi\n\t"
                     "and $-16, %rsp\n\t"
                     "call interp_start\n\t"
                     "hlt\n\t");
}
