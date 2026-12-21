/* SPDX-License-Identifier: MIT */

/* Build and install a seccomp-unotify BPF filter.
 *
 * The BPF program has four sections:
 *   1. Arch check: kill on wrong architecture
 *   2. Allow-list: sendmsg, exit, exit_group bypass the supervisor
 *   3. Deny-list:  dangerous syscalls return EPERM without reaching the
 *      supervisor (seccomp manipulation, ptrace, namespaces, io_uring, etc.)
 *   4. Default:    everything else goes to USER_NOTIF
 *
 * The deny list prevents the guest from:
 *   - Installing its own seccomp filters (breaking CONTINUE)
 *   - Tracing/manipulating the supervisor process
 *   - Escaping via io_uring (bypasses seccomp entirely)
 *   - Manipulating namespaces, loading kernel modules, etc.
 *
 * NOT in the deny list (must reach dispatch for validation):
 *   - kill/tgkill/tkill: ash needs these for job control
 *   - mount/umount2: dispatch forwards to LKL
 *   - readlink: dispatch handles TOCTOU safely
 *   - prlimit64: dispatch validates GET vs SET
 */

#include <errno.h>
#include <stdlib.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "kbox/compiler.h"
#include "seccomp.h"
#include "syscall-trap-signal.h"

/* Deny list: arch-specific syscall numbers. */

#if defined(__x86_64__)
static const int deny_nrs[] = {
    /* Seccomp manipulation is validated in dispatch (vpid trap filters are
     * allowed through forward_seccomp); see seccomp-dispatch.c. */

    /* Tracing: supervisor memory/process access attacks */
    101, /* ptrace */
    310, /* process_vm_readv */
    311, /* process_vm_writev */
    440, /* process_madvise */
    448, /* process_mrelease */

    /* Landlock: guest can restrict CONTINUE operations */
    444, /* landlock_create_ruleset */
    445, /* landlock_add_rule */
    446, /* landlock_restrict_self */

    /* System admin: reboot, hostname manipulation */
    169, /* reboot */
    170, /* sethostname */
    171, /* setdomainname */
    163, /* acct */

    /* Kernel modules: code injection */
    175, /* init_module */
    313, /* finit_module */
    176, /* delete_module */
    246, /* kexec_load */
    320, /* kexec_file_load */

    /* BPF/perf: kernel tracing and manipulation */
    321, /* bpf */
    298, /* perf_event_open */

    /* Namespaces: container escape */
    /* 272 unshare: forwarded to LKL */
    /* 308 setns: forwarded to LKL */

    /* Security keys */
    250, /* keyctl */
    248, /* add_key */
    249, /* request_key */

    /* Process personality */
    135, /* personality */
    312, /* kcmp */

    /* io_uring: bypasses seccomp entirely */
    425, /* io_uring_setup */
    426, /* io_uring_enter */
    427, /* io_uring_register */

    /* Dangerous FD operations */
    323, /* userfaultfd */
    434, /* pidfd_open */
    438, /* pidfd_getfd */
    447, /* memfd_secret: breaks process_vm_readv */

    /* New mount API: host namespace manipulation */
    428, /* open_tree */
    429, /* move_mount */
    430, /* fsopen */
    431, /* fsconfig */
    432, /* fsmount */
    433, /* fspick */
    442, /* mount_setattr */
    155, /* pivot_root */

    /* Container escape via file handles */
    304, /* open_by_handle_at */
    303, /* name_to_handle_at */

    /* Filesystem monitoring */
    300, /* fanotify_init */
    301, /* fanotify_mark */

    /* Quota */
    179, /* quotactl */
    443, /* quotactl_fd */

    /* Time manipulation */
    227, /* clock_settime */
    164, /* settimeofday */
    159, /* adjtimex */
    305, /* clock_adjtime */

    /* Privileged I/O (x86_64 only) */
    172, /* iopl */
    173, /* ioperm */
    154, /* modify_ldt */

    /* Swap */
    167, /* swapon */
    168, /* swapoff */

    /* Legacy AIO */
    206, /* io_setup */
    209, /* io_submit */
    208, /* io_getevents */
    210, /* io_cancel */
    207, /* io_destroy */

    /* Misc */
    153, /* vhangup */
};

#elif defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
static const int deny_nrs[] = {
    /* Seccomp manipulation is validated in dispatch (vpid trap filters are
     * allowed through forward_seccomp); see seccomp-dispatch.c. */

    /* Tracing */
    117, /* ptrace */
    270, /* process_vm_readv */
    271, /* process_vm_writev */
    440, /* process_madvise */
    448, /* process_mrelease */

    /* Landlock */
    444, /* landlock_create_ruleset */
    445, /* landlock_add_rule */
    446, /* landlock_restrict_self */

    /* System admin */
    142, /* reboot */
    161, /* sethostname */
    162, /* setdomainname */
    89,  /* acct */

    /* Kernel modules */
    105, /* init_module */
    273, /* finit_module */
    106, /* delete_module */
    -1,  /* kexec_load (not on aarch64) */
    294, /* kexec_file_load */

    /* BPF/perf */
    280, /* bpf */
    241, /* perf_event_open */

    /* Namespaces */
    97,  /* unshare */
    268, /* setns */

    /* Security keys */
    219, /* keyctl */
    217, /* add_key */
    218, /* request_key */

    /* Process */
    92,  /* personality */
    272, /* kcmp */

    /* io_uring */
    425, /* io_uring_setup */
    426, /* io_uring_enter */
    427, /* io_uring_register */

    /* Dangerous FD */
    282, /* userfaultfd */
    434, /* pidfd_open */
    438, /* pidfd_getfd */
    447, /* memfd_secret */

    /* New mount API */
    428, /* open_tree */
    429, /* move_mount */
    430, /* fsopen */
    431, /* fsconfig */
    432, /* fsmount */
    433, /* fspick */
    442, /* mount_setattr */
    41,  /* pivot_root */

    /* Container escape */
    264, /* open_by_handle_at */
    263, /* name_to_handle_at */

    /* Filesystem monitoring */
    262, /* fanotify_init */
    263, /* fanotify_mark: shares NR with name_to_handle_at on some kernels */

    /* Quota */
    -1,  /* quotactl (not on aarch64) */
    443, /* quotactl_fd */

    /* Time manipulation */
    112, /* clock_settime */
    -1,  /* settimeofday (not on aarch64) */
    171, /* adjtimex */
    266, /* clock_adjtime */

    /* Swap */
    224, /* swapon */
    225, /* swapoff */

    /* Legacy AIO */
    0, /* io_setup */
    2, /* io_submit */
    4, /* io_getevents */
    3, /* io_cancel */
    1, /* io_destroy */

    /* Misc */
    58, /* vhangup */
};

#else
#error "unsupported architecture"
#endif

#define DENY_COUNT ((int) (sizeof(deny_nrs) / sizeof(deny_nrs[0])))
#define ALLOW_COUNT 4
/* Must be >= KBOX_LOADER_MAX_MAPPINGS (49) to accept all executable
 * mappings from the loader without truncation.
 */
#define MAX_IP_RANGE_COUNT 64

/* Maximum BPF program length. Each deny entry is 2 instructions (compare +
 * ret_errno), each allow entry is 2 instructions. Trap-mode range checks use
 * 6 instructions per range plus one default-allow before the syscall-number
 * path. The trap-ranges filter also has an early rt_sigreturn allow for the
 * host signal restorer path.
 *
 * Use a generous upper bound for the VLA.
 *
 * Worst-case sizing: ~30 fixed + 8*N allow-ranges + 8 EMIT_ALLOW +
 * 5*5 shadow-allow + 5*8 host-fd-band + 2*DENY_COUNT ≈ 310 instructions
 * for typical inputs.  2048 provides >6x headroom; the post-emission check
 * catches unexpected growth without per-write bounds testing.
 */
#define MAX_PROG_LEN 2048

/* Hot FD syscalls with BPF-level fast-shadow/host-only handling.
 * Match the syscall once, then return either ALLOW (high FD band) or the
 * filter's default action (USER_NOTIF/TRAP).  Exiting on both branches avoids
 * walking the rest of the program for ordinary low-FD reads/writes/closes.
 */
static void emit_fd_fast_or_default(struct kbox_sock_filter *filter,
                                    int *idx,
                                    int nr,
                                    unsigned int min_fd,
                                    unsigned int default_action)
{
    if (nr < 0)
        return;
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, (unsigned int) nr, 0, 4);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS,
        KBOX_SECCOMP_DATA_ARG0_LO_OFFSET);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JGE | KBOX_BPF_K, min_fd, 0, 1);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, default_action);
}

/* Common syscalls whose BPF decision is simply the filter default (no BPF
 * argument rules).  Returning the default before the cacheable allow list and
 * the long deny list keeps the hot dispatcher path short.
 */
static void emit_hot_default_action(struct kbox_sock_filter *filter,
                                    int *idx,
                                    const struct kbox_host_nrs *h,
                                    unsigned int default_action)
{
    const int nrs[] = {
        h->openat,
        h->newfstatat,
        h->open,
        h->getpid,
        h->getppid,
        h->gettid,
        h->statx,
        h->getdents64,
        h->ioctl,
        h->fcntl,
        h->mmap,
        h->munmap,
        h->rt_sigaction,
        h->readv,
        h->writev,
        h->poll,
        h->ppoll,
        h->pipe2,
        h->getrandom,
        h->execve,
    };
    for (int i = 0; i < (int) (sizeof(nrs) / sizeof(nrs[0])); i++) {
        if (nrs[i] < 0)
            continue;
        filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
            KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K,
            (unsigned int) nrs[i], 0, 1);
        filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_RET | KBOX_BPF_K, default_action);
    }
}

static int emit_ip_range_allow(struct kbox_sock_filter *filter,
                               int *idx,
                               const struct kbox_syscall_trap_ip_range *range)
{
    uint64_t start;
    uint64_t end_inclusive;
    uint32_t hi;
    uint32_t lo_start;
    uint32_t lo_end;

    if (!filter || !idx || !range || range->start >= range->end)
        return -1;

    start = (uint64_t) range->start;
    end_inclusive = (uint64_t) range->end - 1;
    if ((start >> 32) != (end_inclusive >> 32))
        return -1;

    hi = (uint32_t) (start >> 32);
    lo_start = (uint32_t) start;
    lo_end = (uint32_t) end_inclusive;

    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS,
        KBOX_SECCOMP_DATA_IP_HI_OFFSET);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, hi, 0, 4);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS,
        KBOX_SECCOMP_DATA_IP_LO_OFFSET);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JGE | KBOX_BPF_K, lo_start, 0, 2);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JGT | KBOX_BPF_K, lo_end, 1, 0);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);
    return 0;
}

static int emit_ip_range_trap_match(
    struct kbox_sock_filter *filter,
    int *idx,
    const struct kbox_syscall_trap_ip_range *range,
    int *jump_index_out)
{
    uint64_t start;
    uint64_t end_inclusive;
    uint32_t hi;
    uint32_t lo_start;
    uint32_t lo_end;

    if (!filter || !idx || !range || !jump_index_out ||
        range->start >= range->end)
        return -1;

    start = (uint64_t) range->start;
    end_inclusive = (uint64_t) range->end - 1;
    if ((start >> 32) != (end_inclusive >> 32))
        return -1;

    hi = (uint32_t) (start >> 32);
    lo_start = (uint32_t) start;
    lo_end = (uint32_t) end_inclusive;

    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS,
        KBOX_SECCOMP_DATA_IP_HI_OFFSET);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, hi, 0, 4);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS,
        KBOX_SECCOMP_DATA_IP_LO_OFFSET);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JGE | KBOX_BPF_K, lo_start, 0, 2);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JGT | KBOX_BPF_K, lo_end, 1, 0);
    *jump_index_out = *idx;
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_K, 0, 0, 0);
    return 0;
}


/* Pure host syscalls that kbox dispatch resolves to an unconditional
 * CONTINUE (no LKL, no guest-memory/FD/PID translation, no supervisor
 * bookkeeping).  Letting the host kernel run them directly in the BPF filter
 * removes a USER_NOTIF/SIGSYS round trip for every futex, sched_yield,
 * madvise, brk, wait4, ... call.  Keep this list restricted to syscalls that
 * are identical in supervisor and in-process runtimes; do NOT add identity,
 * path, fd, mmap/mprotect, signal-mask, or exit syscalls here.
 */
static void emit_host_fast_allow(struct kbox_sock_filter *filter,
                                 int *idx,
                                 int nr)
{
    if (nr < 0)
        return;
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, (unsigned int) nr, 0, 1);
    filter[(*idx)++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);
}

static void emit_host_fast_allow_list(struct kbox_sock_filter *filter,
                                      int *idx,
                                      const struct kbox_host_nrs *h,
                                      int trap_style)
{
    const int nrs[] = {
        h->futex,
        h->rseq,
        h->set_tid_address,
        h->set_robust_list,
        h->membarrier,
        h->sched_yield,
        h->sched_setparam,
        h->sched_getparam,
        h->sched_setscheduler,
        h->sched_getscheduler,
        h->sched_get_priority_max,
        h->sched_get_priority_min,
        h->getrlimit,
        h->getrusage,
        h->brk,
        h->wait4,
        h->waitid,
        h->setitimer,
        h->getitimer,
        h->setpgid,
        h->getpgid,
        h->getsid,
        h->setsid,
        h->sysinfo,
        h->mincore,
        h->mlock,
        h->munlock,
        h->mlockall,
        h->munlockall,
        h->clock_gettime,
        h->clock_getres,
        h->gettimeofday,
    };
    for (int i = 0; i < (int) (sizeof(nrs) / sizeof(nrs[0])); i++)
        emit_host_fast_allow(filter, idx, nrs[i]);
    /* Trap/rewrite dispatch must emulate rt_sigprocmask so the guest cannot
     * block kbox's reserved SIGSYS (musl fork blocks every signal around the
     * raw fork syscall; a blocked SIGSYS is fatal), and must emulate
     * rt_sigaltstack so guest calls cannot replace the per-thread alt stack
     * kbox uses for SIGSYS frames (SA_ONSTACK).  Seccomp mode can keep the
     * native fast paths. */
    if (!trap_style) {
        emit_host_fast_allow(filter, idx, h->rt_sigprocmask);
        emit_host_fast_allow(filter, idx, h->rt_sigaltstack);
    }
}

static int install_seccomp_filter(
    const struct kbox_host_nrs *h,
    unsigned int default_action,
    unsigned int filter_flags,
    const struct kbox_syscall_trap_ip_range *allow_ranges,
    size_t allow_range_count)
{
    struct kbox_sock_filter filter[MAX_PROG_LEN];
    struct kbox_sock_fprog prog;
    int idx = 0;
    int i;
    long ret;

    /* [0] Load architecture from seccomp_data. */
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS, KBOX_SECCOMP_DATA_ARCH_OFFSET);

    /* [1] Arch check: skip kill if correct. */
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, KBOX_AUDIT_ARCH_CURRENT, 1,
        0);

    /* [2] Wrong arch: kill. */
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_KILL_PROCESS);

    if (allow_ranges) {
        struct kbox_syscall_trap_ip_range split_allow[8];
        size_t split_allow_count = 0;
        for (size_t r = 0; r < allow_range_count; r++) {
            uintptr_t start = allow_ranges[r].start;
            uintptr_t end = allow_ranges[r].end;
            if (start >= end)
                return -1;
            while (start < end) {
                uintptr_t boundary =
                    (uintptr_t) ((start & ~(uintptr_t) 0xffffffffULL) +
                                 0x100000000ULL);
                uintptr_t seg_end = end < boundary ? end : boundary;
                if (split_allow_count >= 8) {
                    errno = EINVAL;
                    return -1;
                }
                split_allow[split_allow_count].start = start;
                split_allow[split_allow_count].end = seg_end;
                split_allow_count++;
                start = seg_end;
                if (start == 0)
                    break;
            }
        }
        for (size_t r = 0; r < split_allow_count; r++) {
            if (emit_ip_range_allow(filter, &idx, &split_allow[r]) < 0) {
                errno = EINVAL;
                return -1;
            }
        }
    }

    /* Load syscall number. */
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS, KBOX_SECCOMP_DATA_NR_OFFSET);

    /* Allow-list: sendmsg, exit, exit_group.
     * These bypass the supervisor entirely.
     */
#define EMIT_ALLOW(nr)                                             \
    do {                                                           \
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(   \
            KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, (nr), 0, 1); \
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(   \
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);    \
    } while (0)

    /* sendmsg is mediated after the bootstrap handshake so SCM_RIGHTS can
     * translate LKL virtual FDs.  The pre-exec listener-FD transfer uses the
     * host trampoline (allowed by the IP allow-range above) and is therefore
     * not caught here.  exit/exit_group are NOT allow-listed: the guest must
     * pass through the dispatcher so kbox can flush LKL's page cache before
     * the process dies. */
    EMIT_ALLOW(h->rt_sigreturn);
#undef EMIT_ALLOW

    /* sendmsg selective trap: host/low FDs (< KBOX_FD_BASE) go straight to
     * the host kernel.  SCM_RIGHTS carrying LKL virtual FDs is handled by the
     * guest-side in-process hook (vpid interp SIGSYS for static binaries,
     * LD_PRELOAD shim for dynamic ones) via KBOX_PRCTL_SCM_SEND.  Only LKL
     * virtual socket FDs (>= KBOX_FD_BASE) still need USER_NOTIF here for
     * LKL sendmsg. */
    if (h->sendmsg >= 0) {
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
            KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, (unsigned int) h->sendmsg,
            0, 4);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS,
            KBOX_SECCOMP_DATA_ARG0_LO_OFFSET);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
            KBOX_BPF_JMP | KBOX_BPF_JGE | KBOX_BPF_K,
            KBOX_FD_BASE, 1, 0);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_USER_NOTIF);
    }

    /* FD fast paths first: each exits with ALLOW or USER_NOTIF. */
    emit_fd_fast_or_default(filter, &idx, h->read, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_USER_NOTIF);
    emit_fd_fast_or_default(filter, &idx, h->pread64, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_USER_NOTIF);
    emit_fd_fast_or_default(filter, &idx, h->write, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_USER_NOTIF);
    emit_fd_fast_or_default(filter, &idx, h->lseek, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_USER_NOTIF);
    emit_fd_fast_or_default(filter, &idx, h->fstat, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_USER_NOTIF);
    emit_fd_fast_or_default(filter, &idx, h->close, KBOX_FD_HOSTONLY_BASE,
                            KBOX_SECCOMP_RET_USER_NOTIF);

    /* Hot default syscalls exit before the constant allow/deny lists. */
    emit_hot_default_action(filter, &idx, h, KBOX_SECCOMP_RET_USER_NOTIF);

    /* Pure-host CONTINUE syscalls: nr-only ALLOW, cacheable by Linux 5.11+. */
    emit_host_fast_allow_list(filter, &idx, h, 0);

    /* Deny-list: dangerous syscalls get EPERM without reaching the supervisor.
     * Skip entries with nr == -1 (not available on this architecture).
     */
    for (i = 0; i < DENY_COUNT; i++) {
        if (deny_nrs[i] < 0)
            continue;
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
            KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K,
            (unsigned int) deny_nrs[i], 0, 1);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ERRNO(EPERM));
    }

    /* Default: everything else goes to the supervisor. */
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, default_action);

    if (idx > MAX_PROG_LEN) {
        fprintf(stderr, "kbox: BPF program overflow (%d > %d)\n", idx,
                MAX_PROG_LEN);
        errno = EINVAL;
        return -1;
    }

    prog.len = (unsigned short) idx;
    prog.filter = filter;

    ret = syscall(__NR_seccomp, KBOX_SECCOMP_SET_MODE_FILTER, filter_flags,
                  &prog);
    if (ret < 0) {
        /* On pre-5.19 kernels WAIT_KILLABLE_RECV is unknown (EINVAL); the
         * listener caller retries without it.  Suppress the transient error. */
        if (!(filter_flags & KBOX_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) ||
            errno != EINVAL)
            fprintf(stderr, "kbox: seccomp(SET_MODE_FILTER, 0x%x) failed: %s\n",
                    filter_flags, strerror(errno));
        return -1;
    }

    return (int) ret;
}

int kbox_install_seccomp_listener(const struct kbox_host_nrs *h)
{
    struct kbox_syscall_trap_ip_range allow_range;
    size_t count = 0;
    if (kbox_syscall_trap_host_syscall_range(&allow_range) == 0)
        count = 1;
    int ret = install_seccomp_filter(
        h, KBOX_SECCOMP_RET_USER_NOTIF,
        KBOX_SECCOMP_FILTER_FLAG_NEW_LISTENER |
            KBOX_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
        count ? &allow_range : NULL, count);
    if (ret < 0 && errno == EINVAL)
        ret = install_seccomp_filter(h, KBOX_SECCOMP_RET_USER_NOTIF,
                                     KBOX_SECCOMP_FILTER_FLAG_NEW_LISTENER,
                                     count ? &allow_range : NULL, count);
    return ret;
}

int kbox_install_seccomp_trap(const struct kbox_host_nrs *h)
{
    struct kbox_syscall_trap_ip_range allow_range;

    if (kbox_syscall_trap_host_syscall_range(&allow_range) < 0) {
        errno = EINVAL;
        return -1;
    }
    return install_seccomp_filter(h, KBOX_SECCOMP_RET_TRAP, 0, &allow_range, 1);
}

/* A successful seccomp install returns into userspace with the filter already
 * active. Keep this return path free of sanitizer/runtime syscalls so the
 * launch code can branch straight into the guest.
 */
__attribute__((no_stack_protector))
#if KBOX_HAS_ASAN
__attribute__((no_sanitize("address")))
#endif
__attribute__((no_sanitize("undefined"))) static int
install_seccomp_trap_ranges_ex(
    const struct kbox_host_nrs *h,
    const struct kbox_syscall_trap_ip_range *trap_ranges,
    size_t trap_range_count)
{
    struct kbox_sock_filter filter[MAX_PROG_LEN];
    struct kbox_sock_fprog prog;
    struct kbox_syscall_trap_ip_range split_ranges[MAX_IP_RANGE_COUNT * 2];
    int match_jumps[MAX_IP_RANGE_COUNT * 2];
    struct kbox_syscall_trap_ip_range internal_ranges[32];
    int internal_jumps[64];
    struct kbox_syscall_trap_ip_range split_internal[64];
    size_t split_internal_count = 0;
    size_t split_count = 0;
    size_t internal_count = 0;
    int idx = 0;
    int internal_allow_idx = -1;
    int nr_load_idx;
    int i;
    long ret;

    if (!h || !trap_ranges || trap_range_count == 0 ||
        trap_range_count > MAX_IP_RANGE_COUNT) {
        errno = EINVAL;
        return -1;
    }
    /* Split ranges on 4GiB boundaries: the BPF IP match compares the high
     * 32 bits with one equality and the low 32 bits with bounds, so a range
     * straddling a boundary (e.g. a PIE kbox text mapping under ASLR) must
     * become two ranges. */
    for (size_t ri = 0; ri < trap_range_count; ri++) {
        uintptr_t start = trap_ranges[ri].start;
        uintptr_t end = trap_ranges[ri].end;
        if (start >= end) {
            errno = EINVAL;
            return -1;
        }
        while (start < end) {
            uintptr_t boundary =
                (uintptr_t) ((start & ~(uintptr_t) 0xffffffffULL) +
                             0x100000000ULL);
            uintptr_t seg_end = end < boundary ? end : boundary;
            if (split_count >= MAX_IP_RANGE_COUNT * 2) {
                errno = EINVAL;
                return -1;
            }
            split_ranges[split_count].start = start;
            split_ranges[split_count].end = seg_end;
            split_count++;
            start = seg_end;
            if (start == 0) /* overflow guard at the top of address space */
                break;
        }
    }
    if (kbox_syscall_trap_internal_ip_ranges(
            internal_ranges,
            sizeof(internal_ranges) / sizeof(internal_ranges[0]),
            &internal_count) < 0) {
        errno = EINVAL;
        return -1;
    }
    for (size_t ri = 0; ri < internal_count; ri++) {
        uintptr_t start = internal_ranges[ri].start;
        uintptr_t end = internal_ranges[ri].end;
        if (start >= end) {
            errno = EINVAL;
            return -1;
        }
        while (start < end) {
            uintptr_t boundary =
                (uintptr_t) ((start & ~(uintptr_t) 0xffffffffULL) +
                             0x100000000ULL);
            uintptr_t seg_end = end < boundary ? end : boundary;
            if (split_internal_count >= 64) {
                errno = EINVAL;
                return -1;
            }
            split_internal[split_internal_count].start = start;
            split_internal[split_internal_count].end = seg_end;
            split_internal_count++;
            start = seg_end;
            if (start == 0)
                break;
        }
    }

    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS, KBOX_SECCOMP_DATA_ARCH_OFFSET);
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, KBOX_AUDIT_ARCH_CURRENT, 1,
        0);
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_KILL_PROCESS);

    /* The kernel's signal restorer may live outside guest exec mappings.
     * Allow rt_sigreturn before the IP gate so SIGSYS delivery can unwind
     * without reopening general host-IP syscall execution.
     */
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS, KBOX_SECCOMP_DATA_NR_OFFSET);
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
        KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K,
        (unsigned int) h->rt_sigreturn, 0, 1);
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);

    /* Pure-host fast-allow syscalls need no IP gate: each is safe from any
     * syscall origin and has an nr-only ALLOW path, so place them before the
     * IP checks to keep them cacheable by the kernel.  Identity getters
     * (getuid/geteuid/getgid/getegid) must NOT be allowed here: in trap mode
     * that returns the host uid (1000) instead of the guest's LKL identity,
     * and dynamic busybox then calls setuid(1000)/setgid(1000) (forwarded to
     * LKL in image mode), making later opens of 0600 guest files fail EACCES.
     */
    emit_host_fast_allow_list(filter, &idx, h, 1);

    for (i = 0; i < (int) split_internal_count; i++) {
        if (emit_ip_range_trap_match(filter, &idx, &split_internal[i],
                                     &internal_jumps[i]) < 0) {
            errno = EINVAL;
            return -1;
        }
    }

    for (i = 0; i < (int) split_count; i++) {
        if (emit_ip_range_trap_match(filter, &idx, &split_ranges[i],
                                     &match_jumps[i]) < 0) {
            errno = EINVAL;
            return -1;
        }
    }

    /* Non-guest, non-trampoline IPs must not reach the host kernel.
     *
     * The dedicated host trampoline covers the small set of syscalls kbox
     * executes on the trapped guest thread. Guest executable mappings are
     * matched above and routed into the dispatcher path. Any other IP is
     * outside the permitted syscall origin set and is rejected.
     */
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ERRNO(EPERM));

    internal_allow_idx = idx;
    for (i = 0; i < (int) split_internal_count; i++) {
        int rel = internal_allow_idx - (internal_jumps[i] + 1);

        if (rel < 0) {
            errno = EINVAL;
            return -1;
        }
        filter[internal_jumps[i]].k = (unsigned int) rel;
    }
    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);

    nr_load_idx = idx;
    for (i = 0; i < (int) split_count; i++) {
        int rel = nr_load_idx - (match_jumps[i] + 1);

        if (rel < 0) {
            errno = EINVAL;
            return -1;
        }
        filter[match_jumps[i]].k = (unsigned int) rel;
    }

    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS, KBOX_SECCOMP_DATA_NR_OFFSET);

#define EMIT_ALLOW(nr)                                             \
    do {                                                           \
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(   \
            KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, (nr), 0, 1); \
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(   \
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);    \
    } while (0)

    /* rt_sigreturn was already allowed before the IP gate.  sendmsg must be
     * mediated for shadow sockets (FDs >= KBOX_SHADOW_SOCKET_FD_MIN) so
     * SCM_RIGHTS LKL virtual FDs are translated; ordinary low host FDs stay
     * on the fast ALLOW path. */
    if (h->sendmsg >= 0) {
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
            KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K, (unsigned int) h->sendmsg,
            0, 4);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_LD | KBOX_BPF_W | KBOX_BPF_ABS,
            KBOX_SECCOMP_DATA_ARG0_LO_OFFSET);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
            KBOX_BPF_JMP | KBOX_BPF_JGE | KBOX_BPF_K,
            KBOX_SHADOW_SOCKET_FD_MIN, 1, 0);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ALLOW);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_TRAP);
    }
#undef EMIT_ALLOW

    emit_fd_fast_or_default(filter, &idx, h->read, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_TRAP);
    emit_fd_fast_or_default(filter, &idx, h->pread64, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_TRAP);
    emit_fd_fast_or_default(filter, &idx, h->write, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_TRAP);
    emit_fd_fast_or_default(filter, &idx, h->lseek, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_TRAP);
    emit_fd_fast_or_default(filter, &idx, h->fstat, KBOX_FD_FAST_BASE,
                            KBOX_SECCOMP_RET_TRAP);
    emit_fd_fast_or_default(filter, &idx, h->close, KBOX_FD_HOSTONLY_BASE,
                            KBOX_SECCOMP_RET_TRAP);

    emit_hot_default_action(filter, &idx, h, KBOX_SECCOMP_RET_TRAP);

    for (i = 0; i < DENY_COUNT; i++) {
        if (deny_nrs[i] < 0)
            continue;
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_JUMP(
            KBOX_BPF_JMP | KBOX_BPF_JEQ | KBOX_BPF_K,
            (unsigned int) deny_nrs[i], 0, 1);
        filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
            KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_ERRNO(EPERM));
    }

    filter[idx++] = (struct kbox_sock_filter) KBOX_BPF_STMT(
        KBOX_BPF_RET | KBOX_BPF_K, KBOX_SECCOMP_RET_TRAP);

    if (idx > MAX_PROG_LEN) {
        errno = EINVAL;
        return -1;
    }

    prog.len = (unsigned short) idx;
    prog.filter = filter;

    if (getenv("KBOX_EXEC_DEBUG"))
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG seccomp syscall enter len=%d\\n", (int) prog.len);
    /* Issue the filter install through the syscall-trap host trampoline.
     * A plain syscall() here runs outside the trampoline IP range while the
     * previous filter is still active, so the call traps into the SIGSYS
     * handler recursively and never returns (a shell could not exec). */
    /* SECCOMP_FILTER_FLAG_TSYNC (1): install on every thread of the process.
     * Without it the filter only covers the launching thread, so a child
     * forked from another thread (the guest shells fork constantly) runs
     * untrapped. */
    if (getenv("KBOX_EXEC_DEBUG")) {
        fprintf(stderr, "EXECDBG filter internal=%zu guest=%zu flags=%d\n",
                internal_count, trap_range_count,
                getenv("KBOX_TSYNC") ? 1 : 0);
        for (size_t ri = 0; ri < internal_count; ri++)
            fprintf(stderr, "EXECDBG filter int[%zu]=%#lx-%#lx\n", ri,
                    (unsigned long) internal_ranges[ri].start,
                    (unsigned long) internal_ranges[ri].end);
        for (size_t ri = 0; ri < trap_range_count; ri++)
            fprintf(stderr, "EXECDBG filter guest[%zu]=%#lx-%#lx\n", ri,
                    (unsigned long) trap_ranges[ri].start,
                    (unsigned long) trap_ranges[ri].end);
    }

    ret = (int) kbox_syscall_trap_host_syscall6(
        __NR_seccomp, KBOX_SECCOMP_SET_MODE_FILTER,
        getenv("KBOX_TSYNC") ? 1 : 0, (uint64_t) &prog, 0,
        0, 0);
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG seccomp syscall rc=%ld errno=%d\\n", ret,
                ret < 0 ? errno : 0);
    if (ret < 0) {
        fprintf(stderr,
                "kbox: seccomp(SET_MODE_FILTER, trap ranges) failed: %s\n",
                strerror(errno));
        return -1;
    }

    return (int) ret;
}

int kbox_install_seccomp_trap_ranges(
    const struct kbox_host_nrs *h,
    const struct kbox_syscall_trap_ip_range *trap_ranges,
    size_t trap_range_count)
{
    return install_seccomp_trap_ranges_ex(h, trap_ranges, trap_range_count);
}

int kbox_install_seccomp_rewrite_ranges(
    const struct kbox_host_nrs *h,
    const struct kbox_syscall_trap_ip_range *trap_ranges,
    size_t trap_range_count)
{
    return install_seccomp_trap_ranges_ex(h, trap_ranges, trap_range_count);
}
