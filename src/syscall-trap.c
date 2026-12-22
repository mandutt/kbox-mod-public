/* SPDX-License-Identifier: MIT */

/* Syscall trap runtime: SIGSYS handler installation and dispatch.
 *
 * Signal safety contract
 * ----------------------
 * Signal-visible globals:
 *
 *   trap_threads[]       (supervisor-owned per-tid registry, lock-free)
 *       Read by trap_sigsys_handler / rewrite entry via atomic tid loads
 *       plus guest/host FS-base fast matching (fallback raw gettid).
 *       Bind/unbind happen only on the guest thread during install/uninstall.
 *
 *   have_fsgsbase        (static int)
 *       Written once at startup by probe_fsgsbase().  Read in
 *       read/write_host_fs_base helpers.  One-shot init; never
 *       modified after the first probe.
 *
 * The SIGSYS handler (trap_sigsys_handler) runs on the guest thread.
 * It must avoid:
 *   - Heap allocation (guest may hold glibc malloc locks).
 *     All dispatch buffers are static (dispatch_scratch in
 *     seccomp-dispatch.c).
 *   - Stack protector (guest FS base != kbox FS base on x86_64).
 *     Handler is __attribute__((no_stack_protector)).
 *   - ASAN instrumentation (ASAN runtime syscalls hit the BPF
 *     filter from unregistered IPs).  Handler is
 *     __attribute__((no_sanitize("address"))).
 *
 * The handler restores kbox's FS base before calling into C dispatch
 * code, then restores the guest's FS base before returning.  This
 * swap is safe because the guest is single-threaded (CLONE_THREAD
 * returns ENOSYS in trap/rewrite mode).
 *
 * active runtime + host/guest FS bases are now per-tid (supervisor-owned);
 * multi-threaded guest support still needs per-thread dispatch buffers and
 * service queue state.
 */

#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include "kbox/compiler.h"
#include "lkl-wrap.h"
#include "loader-launch.h"
#include "procmem.h"
#include "state-slot.h"
#include "syscall-trap.h"

/* Supervisor-owned per-tid trap state.  The fixed table lives in kbox's
 * own BSS, outside the guest ELF load windows and stacks, and survives
 * userspace exec without reinstalling the SIGSYS handler/runtime. */
static struct kbox_trap_thread_state trap_threads[KBOX_TRAP_MAX_THREADS];
static struct kbox_supervisor_ctx trap_thread_ctxs[KBOX_TRAP_MAX_THREADS];

static void trap_thread_ctx_setup(struct kbox_trap_thread_state *th,
                                  struct kbox_syscall_trap_runtime *runtime)
{
    struct kbox_supervisor_ctx *c;

    if (!th || !runtime || !runtime->ctx || th->slot_index < 0 ||
        th->slot_index >= KBOX_TRAP_MAX_THREADS) {
        if (th)
            th->wctx = NULL;
        return;
    }
    c = &trap_thread_ctxs[th->slot_index];
    *c = *runtime->ctx;
    /* In-process guest threads share one process fd registry.  Keep
     * proc_fd initialized so /proc/self/fd listings resolve to the shared
     * root table; per-thread cache fields remain private copies. */
    c->fd_table = runtime->ctx->fd_table;
    c->pending_accepts_active = 0;
    c->pending_polls_active = 0;
    c->pending_polls_timed = 0;
    c->pending_recvmsgs_active = 0;
    c->pending_reads_active = 0;
    c->pending_writes_active = 0;
    c->pending_iovs_active = 0;
    c->lkl_fs_dirty = 0;
    c->no_read_shadow = 1;
    th->wctx = c;
}

#define KBOX_TRAP_ALT_STACK_SIZE (512UL * 1024UL)
static void *trap_alt_stacks_mem;
void kbox_syscall_trap_thread_setup_altstack(struct kbox_trap_thread_state *th);
static struct kbox_trap_thread_state *current_dispatch_thread;
#define active_trap_runtime_global (kbox_state_slot_get()->active_trap_runtime)
#define kt_trap_stranded_threads (kbox_state_slot_get()->trap_stranded_threads)
#define kt_trap_dispatch_gate_owner (kbox_state_slot_get()->trap_dispatch_gate_owner)
#define kt_trap_dispatch_gate_depth (kbox_state_slot_get()->trap_dispatch_gate_depth)
#define kt_trap_dispatch_gate_state (kbox_state_slot_get()->trap_dispatch_gate_state)
#define kt_trap_alt_stack_busy (kbox_state_slot_get()->trap_alt_stack_busy)
#define kt_trap_alt_stack_state (kbox_state_slot_get()->trap_alt_stack_state)
#define g_fallback_guest_altstack (kbox_state_slot_get()->fallback_guest_altstack)
#define g_fallback_guest_altstack_valid (kbox_state_slot_get()->fallback_guest_altstack_valid)
#define g_fallback_guest_altstack_on_stack (kbox_state_slot_get()->fallback_guest_altstack_on_stack)
#define g_fallback_guest_altstack_state (kbox_state_slot_get()->fallback_guest_altstack_state)
#define g_vfork_stack_saved (kbox_state_slot_get()->vfork_stack_saved)
#define g_vfork_stack_lo (kbox_state_slot_get()->vfork_stack_lo)
#define g_vfork_stack_len (kbox_state_slot_get()->vfork_stack_len)
#define g_vfork_fd_sock_w (kbox_state_slot_get()->vfork_fd_sock_w)
#define g_vfork_notify_wfd (kbox_state_slot_get()->vfork_notify_wfd)
#define g_vfork_parent_mem_fd (kbox_state_slot_get()->vfork_parent_mem_fd)
#define g_vfork_parent_active (kbox_state_slot_get()->vfork_parent_active)
#define g_vfork_state (kbox_state_slot_get()->vfork_state)
#define g_vfork_cmd_w (kbox_state_slot_get()->vfork_cmd_w)
#define g_vfork_ack_r (kbox_state_slot_get()->vfork_ack_r)
#define g_vfork_softdirty (kbox_state_slot_get()->vfork_softdirty)
volatile int kbox_dispatch_alt_required;
static int trap_inproc_mt_enabled;
void *kbox_dispatch_alt_stack_top_v;

#define KBOX_THREAD_TRAMP_SLOTS KBOX_TRAP_MAX_THREADS
#define KBOX_THREAD_TRAMP_STRIDE 32
static unsigned char *trap_thread_tramp_page;
static struct kbox_trap_thread_state *trap_thread_from_override_or_tid(void);
static __thread struct kbox_trap_thread_state *tls_bound_thread;
static volatile int trap_thread_bind_lock;
static void trap_bind_lock(void)
{
    while (__atomic_exchange_n(&trap_thread_bind_lock, 1, __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__)
        __asm__ volatile("pause");
#endif
    }
}
static void trap_bind_unlock(void)
{
    __atomic_store_n(&trap_thread_bind_lock, 0, __ATOMIC_RELEASE);
}


static void trap_thread_tramp_init(void)
{
    if (trap_thread_tramp_page)
        return;
    void *p = mmap(NULL, KBOX_THREAD_TRAMP_SLOTS * KBOX_THREAD_TRAMP_STRIDE,
                   PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return;
    for (int i = 0; i < KBOX_THREAD_TRAMP_SLOTS; i++) {
        unsigned char *s = (unsigned char *) p + i * KBOX_THREAD_TRAMP_STRIDE;
        /* 0f 05: syscall; ff 25 00 00 00 00: jmp *0(%rip); target qword at +8 */
        s[0] = 0x0f; s[1] = 0x05;
        s[2] = 0xff; s[3] = 0x25;
        s[4] = 0x00; s[5] = 0x00; s[6] = 0x00; s[7] = 0x00;
    }
    trap_thread_tramp_page = p;
}

void *kbox_syscall_trap_thread_clone_trampoline(void)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    if (!th || !trap_thread_tramp_page || th->slot_index < 0 ||
        th->slot_index >= KBOX_THREAD_TRAMP_SLOTS)
        return NULL;
    return trap_thread_tramp_page + th->slot_index * KBOX_THREAD_TRAMP_STRIDE;
}

void kbox_syscall_trap_thread_arm_trampoline(void *tramp, uint64_t target)
{
    if (!tramp)
        return;
    memcpy((unsigned char *) tramp + 8, &target, sizeof(target));
}

__attribute__((no_stack_protector))
void kbox_syscall_trap_note_thread_created(void)
{
    __atomic_store_n(&kt_trap_stranded_threads, 1, __ATOMIC_RELEASE);
}

static pid_t trap_raw_gettid(void);

__attribute__((no_stack_protector))
static long trap_raw_futex(volatile int *uaddr, int op, int val)
{
#if defined(__x86_64__)
    long ret;
    register long a10 __asm__("r10") = 0;
    register long a8 __asm__("r8") = 0;
    register long a9 __asm__("r9") = 0;

    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"((long) SYS_futex), "D"(uaddr), "S"((long) op),
                       "d"((long) val), "r"(a10), "r"(a8), "r"(a9)
                     : "rcx", "r11", "memory");
    return ret;
#else
    (void) uaddr; (void) op; (void) val;
    return 0;
#endif
}

#define KBOX_FUTEX_WAIT_PRIVATE 128
#define KBOX_FUTEX_WAKE_PRIVATE 129

int kbox_syscall_trap_threads_active(void)
{
    return __atomic_load_n(&kt_trap_stranded_threads, __ATOMIC_ACQUIRE) != 0;
}

/* Called in a forked child (shared-LKL fork/vfork) after the host fork
 * returns 0 while the dispatch gate may be owned by the parent's tid and
 * trap_threads contains parent thread slots.  Keep only the calling
 * thread's slot, rebind it to the child tid, and clear the gate. */
void kbox_syscall_trap_child_reset(void)
{
    /* P1: bind the forked child to its own cloned per-process state slot.
     * In the COW fork path this is a private copy; in the future host
     * CLONE_VM bootstrap the same clone gives the shared-mm child an
     * isolated slot instead of mutating the parent's struct fields. */
    {
        struct kbox_state_slot *parent_slot = kbox_state_slot_current();
        struct kbox_state_slot *child_slot =
            kbox_state_slot_clone(parent_slot, trap_raw_gettid());
        if (child_slot)
            kbox_state_slot_set_current(child_slot);
    }
    struct kbox_trap_thread_state *cur =
        current_dispatch_thread;
    struct kbox_syscall_trap_runtime *rt = cur ? cur->runtime : NULL;

    if (!cur && rt)
        cur = rt->thread_state;
    if (!rt)
        rt = __atomic_load_n(&active_trap_runtime_global, __ATOMIC_ACQUIRE);
    if (!cur && rt)
        cur = rt->thread_state;

    __atomic_store_n(&kt_trap_dispatch_gate_depth, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&kt_trap_dispatch_gate_owner, 0, __ATOMIC_RELEASE);
    kt_trap_dispatch_gate_state = KBOX_TRAP_GATE_UNOWNED;
    __atomic_store_n(&kt_trap_stranded_threads, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&kt_trap_alt_stack_busy, 0, __ATOMIC_RELEASE);
    kt_trap_alt_stack_state = KBOX_TRAP_HOST_ALTSTACK_FREE;

    if (!cur || !rt) {
        for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
            __atomic_store_n(&trap_threads[i].tid, 0, __ATOMIC_RELEASE);
            trap_threads[i].runtime = NULL;
            trap_threads[i].wctx = NULL;
            trap_threads[i].guest_altstack_valid = 0;
            trap_threads[i].guest_altstack_on_stack = 0;
            trap_threads[i].pending_self_sig = 0;
            trap_threads[i].pending_self_kind = 0;
            trap_threads[i].pending_self_tgid = 0;
            trap_threads[i].pending_self_tid = 0;
            trap_threads[i].pending_sigmask_apply = 0;
            trap_threads[i].pending_sigmask_apply = 0;
        }
        return;
    }
    struct kbox_trap_thread_state saved = *cur;
    pid_t tid = trap_raw_gettid();

    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        if (&trap_threads[i] == cur)
            continue;
        __atomic_store_n(&trap_threads[i].tid, 0, __ATOMIC_RELEASE);
        trap_threads[i].runtime = NULL;
        trap_threads[i].active_ucontext = NULL;
        trap_threads[i].emulated_pending = (sigset_t) {0};
        trap_threads[i].emulated_sigmask = (sigset_t) {0};
        trap_threads[i].sigmask_state = KBOX_TRAP_SIGMASK_UNTRACKED;
        trap_threads[i].signal_state = KBOX_TRAP_SIGNAL_IDLE;
        trap_threads[i].guest_altstack_valid = 0;
        trap_threads[i].guest_altstack_on_stack = 0;
        trap_threads[i].pending_self_sig = 0;
        trap_threads[i].pending_self_kind = 0;
        trap_threads[i].pending_self_tgid = 0;
        trap_threads[i].pending_self_tid = 0;
            trap_threads[i].pending_sigmask_apply = 0;
    }
    *cur = saved;
    cur->tid = tid;
    cur->slot_state = KBOX_TRAP_THREAD_SLOT_BOUND;
    cur->slot_index = (int) (cur - trap_threads);
    cur->runtime = rt;
    cur->active_ucontext = NULL;
    rt->thread_state = cur;
}

__attribute__((no_stack_protector))
void kbox_trap_dispatch_gate_enter(void)
{
    if (trap_inproc_mt_enabled)
        return;
    if (!__atomic_load_n(&kt_trap_stranded_threads, __ATOMIC_ACQUIRE))
        return;
    pid_t tid = trap_raw_gettid();
    int spin = 0;

    for (;;) {
        int zero = 0;
        if (__atomic_compare_exchange_n(&kt_trap_dispatch_gate_owner, &zero, tid,
                                        0, __ATOMIC_ACQUIRE,
                                        __ATOMIC_RELAXED)) {
            __atomic_store_n(&kt_trap_dispatch_gate_depth, 1, __ATOMIC_RELEASE);
            kt_trap_dispatch_gate_state = KBOX_TRAP_GATE_OWNED;
            return;
        }
        if (__atomic_load_n(&kt_trap_dispatch_gate_owner, __ATOMIC_ACQUIRE) ==
            tid) {
            __atomic_fetch_add(&kt_trap_dispatch_gate_depth, 1,
                               __ATOMIC_ACQ_REL);
            kt_trap_dispatch_gate_state = KBOX_TRAP_GATE_RECURSIVE;
            return;
        }
        spin++;
        if (spin > 2048) {
            int cur = __atomic_load_n(&kt_trap_dispatch_gate_owner,
                                      __ATOMIC_ACQUIRE);
            if (cur != 0) {
                (void) trap_raw_futex(&kt_trap_dispatch_gate_owner,
                                      KBOX_FUTEX_WAIT_PRIVATE, cur);
            }
            spin = 0;
            continue;
        }
#if defined(__x86_64__)
        __asm__ volatile("pause");
#endif
    }
}

__attribute__((no_stack_protector))
void kbox_trap_dispatch_gate_leave(void)
{
    if (trap_inproc_mt_enabled)
        return;
    if (!__atomic_load_n(&kt_trap_stranded_threads, __ATOMIC_ACQUIRE))
        return;
    pid_t tid = trap_raw_gettid();

    if (__atomic_load_n(&kt_trap_dispatch_gate_owner, __ATOMIC_ACQUIRE) != tid)
        return;
    if (__atomic_fetch_sub(&kt_trap_dispatch_gate_depth, 1,
                           __ATOMIC_ACQ_REL) > 1) {
        kt_trap_dispatch_gate_state = KBOX_TRAP_GATE_RECURSIVE;
        return;
    }
    __atomic_store_n(&kt_trap_dispatch_gate_depth, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&kt_trap_dispatch_gate_owner, 0, __ATOMIC_RELEASE);
    kt_trap_dispatch_gate_state = KBOX_TRAP_GATE_UNOWNED;
    (void) trap_raw_futex(&kt_trap_dispatch_gate_owner, KBOX_FUTEX_WAKE_PRIVATE,
                          0x7fffffff);
}

extern int64_t kbox_syscall_trap_host_syscall6(long nr, uint64_t a0,
                                               uint64_t a1, uint64_t a2,
                                               uint64_t a3, uint64_t a4,
                                               uint64_t a5);

__attribute__((no_stack_protector))
static pid_t trap_raw_gettid(void)
{
#if defined(__x86_64__)
    return (pid_t) kbox_syscall_trap_host_syscall6(SYS_gettid, 0, 0, 0, 0, 0,
                                                   0);
#else
    return (pid_t) syscall(SYS_gettid);
#endif
}

static uint64_t read_host_fs_base(void);

static struct kbox_trap_thread_state *trap_thread_lookup_tid(pid_t tid)
{
    if (tid <= 0)
        return NULL;
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        if (__atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE) == tid)
            return &trap_threads[i];
    }
    return NULL;
}

static struct kbox_trap_thread_state *trap_thread_lookup_guest_fs(uint64_t fs)
{
    struct kbox_trap_thread_state *match = NULL;
    unsigned matches = 0;
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        if (__atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE) <= 0)
            continue;
        if (trap_threads[i].guest_fs_base == fs) {
            match = &trap_threads[i];
            matches++;
        }
    }
    return matches == 1 ? match : NULL;
}

static struct kbox_trap_thread_state *trap_thread_lookup_host_fs(uint64_t fs)
{
    struct kbox_trap_thread_state *match = NULL;
    unsigned matches = 0;
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        if (__atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE) <= 0)
            continue;
        if (trap_threads[i].host_fs_base == fs) {
            match = &trap_threads[i];
            matches++;
        }
    }
    return matches == 1 ? match : NULL;
}

static struct kbox_trap_thread_state *trap_thread_from_override_or_tid(void)
{
    struct kbox_trap_thread_state *th;

    /* Resolve by host tid first: multiple in-process guest threads dispatch
     * concurrently, so a process-global "current thread" pointer would cross
     * threads.  Keep the global only as a legacy fallback for bootstrapping. */
    th = trap_thread_lookup_tid(trap_raw_gettid());
    if (th)
        return th;
    return current_dispatch_thread;
}

/* Rewrite dispatch runs with kbox's host FS/TLS base, so the bound thread
 * slot can be cached in host TLS.  Trap/signal paths must keep the gettid
 * lookup because real guest signals may run with the guest FS base. */
struct kbox_trap_thread_state *kbox_syscall_trap_thread_current_rewrite(void)
{
    if (tls_bound_thread)
        return tls_bound_thread;
    return trap_thread_from_override_or_tid();
}

static struct kbox_trap_thread_state *trap_dispatch_override_push(
    struct kbox_trap_thread_state *th)
{
    struct kbox_trap_thread_state *prev = current_dispatch_thread;

    if (th)
        current_dispatch_thread = th;
    return prev;
}

static void trap_dispatch_override_pop(struct kbox_trap_thread_state *prev)
{
    current_dispatch_thread = prev;
}

int kbox_syscall_trap_thread_bind(struct kbox_syscall_trap_runtime *runtime)
{
    pid_t tid = trap_raw_gettid();
    struct kbox_trap_thread_state *slot = NULL;

    if (!runtime || tid <= 0)
        return -1;
    trap_bind_lock();
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        pid_t cur = __atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE);
        if (cur == tid) {
            /* Re-bind of the same runtime/thread is idempotent. */
            trap_bind_unlock();
            if (trap_threads[i].runtime == runtime) {
                tls_bound_thread = &trap_threads[i];
                return 0;
            }
            return -1;
        }
        if (cur == 0 && !slot)
            slot = &trap_threads[i];
    }
    if (!slot) {
        trap_bind_unlock();
        return -1;
    }
    slot->runtime = runtime;
    slot->host_fs_base = 0;
    slot->guest_fs_base = 0;
    slot->slot_index = (int) (slot - trap_threads);
    slot->guest_altstack_valid = 0;
    slot->guest_altstack_state = KBOX_TRAP_ALTSTACK_NONE;
    slot->guest_altstack_on_stack = 0;
    slot->pending_self_sig = 0;
    slot->pending_self_kind = 0;
    slot->pending_self_tgid = 0;
    slot->pending_self_tid = 0;
    slot->pending_sigmask_apply = 0;
    memset(&slot->guest_altstack, 0, sizeof(slot->guest_altstack));
    slot->guest_altstack.ss_flags = SS_DISABLE;
    __atomic_store_n(&slot->tid, tid, __ATOMIC_RELEASE);
    slot->slot_state = KBOX_TRAP_THREAD_SLOT_BOUND;
    runtime->thread_state = slot;
    trap_thread_ctx_setup(slot, runtime);
    tls_bound_thread = slot;
    trap_bind_unlock();
    return 0;
}

int kbox_syscall_trap_thread_bind_lazy(struct kbox_syscall_trap_runtime *runtime,
                                       uint64_t guest_fs)
{
    pid_t tid = trap_raw_gettid();
    struct kbox_trap_thread_state *slot = NULL;
    uint64_t host_fs;

    if (!runtime || !runtime->ctx || tid <= 0)
        return -1;
    trap_bind_lock();
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        pid_t cur = __atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE);
        if (cur == tid) {
            trap_bind_unlock();
            if (trap_threads[i].runtime == runtime) {
                tls_bound_thread = &trap_threads[i];
                return 0;
            }
            return -1;
        }
        if (cur == 0 && !slot)
            slot = &trap_threads[i];
    }
    if (!slot) {
        trap_bind_unlock();
        return -1;
    }
    /* Use the runtime's original guest thread host FS/TLS base; dispatch is
     * serialized by the gate so sharing kbox's host TLS is safe. */
    host_fs = runtime->thread_state ? runtime->thread_state->host_fs_base : 0;
    if (!host_fs)
        host_fs = read_host_fs_base();
    slot->runtime = runtime;
    slot->host_fs_base = host_fs;
    slot->guest_fs_base = guest_fs;
    slot->slot_index = (int) (slot - trap_threads);
    if (runtime->thread_state) {
        slot->guest_altstack = runtime->thread_state->guest_altstack;
        slot->guest_altstack_valid = runtime->thread_state->guest_altstack_valid;
    } else {
        slot->guest_altstack_on_stack = 0;
        slot->pending_self_sig = 0;
        slot->pending_self_kind = 0;
        slot->pending_self_tgid = 0;
        slot->pending_self_tid = 0;
    slot->pending_sigmask_apply = 0;
        memset(&slot->guest_altstack, 0, sizeof(slot->guest_altstack));
        slot->guest_altstack.ss_flags = SS_DISABLE;
    }
    slot->guest_altstack_on_stack = 0;
    slot->guest_altstack_state = slot->guest_altstack_valid
                                    ? KBOX_TRAP_ALTSTACK_INSTALLED
                                    : KBOX_TRAP_ALTSTACK_NONE;
    __atomic_store_n(&slot->tid, tid, __ATOMIC_RELEASE);
    slot->slot_state = KBOX_TRAP_THREAD_SLOT_BOUND;
    if (!runtime->thread_state)
        runtime->thread_state = slot;
    trap_thread_ctx_setup(slot, runtime);
    tls_bound_thread = slot;
    trap_bind_unlock();
    return 0;
}

int kbox_syscall_trap_thread_bind_host(struct kbox_syscall_trap_runtime *runtime,
                                       uint64_t guest_fs, uint64_t host_fs,
                                       void *clear_child_tid)
{
    pid_t tid = trap_raw_gettid();
    struct kbox_trap_thread_state *slot = NULL;

    if (!runtime || !runtime->ctx || tid <= 0)
        return -1;
    trap_bind_lock();
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        pid_t cur = __atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE);
        if (cur == tid) {
            trap_bind_unlock();
            if (trap_threads[i].runtime == runtime) {
                tls_bound_thread = &trap_threads[i];
                return 0;
            }
            return -1;
        }
        if (cur == 0 && !slot)
            slot = &trap_threads[i];
    }
    if (!slot) {
        trap_bind_unlock();
        return -1;
    }
    slot->runtime = runtime;
    slot->host_fs_base = host_fs;
    slot->guest_fs_base = guest_fs;
    slot->slot_index = (int) (slot - trap_threads);
    slot->clear_child_tid = clear_child_tid;
    if (runtime->thread_state) {
        slot->guest_altstack = runtime->thread_state->guest_altstack;
        slot->guest_altstack_valid = runtime->thread_state->guest_altstack_valid;
    } else {
        memset(&slot->guest_altstack, 0, sizeof(slot->guest_altstack));
        slot->guest_altstack.ss_flags = SS_DISABLE;
        slot->guest_altstack_valid = 0;
    }
    slot->guest_altstack_on_stack = 0;
    slot->guest_altstack_state = slot->guest_altstack_valid
                                    ? KBOX_TRAP_ALTSTACK_INSTALLED
                                    : KBOX_TRAP_ALTSTACK_NONE;
    slot->pending_self_sig = 0;
    slot->pending_self_kind = 0;
    slot->pending_self_tgid = 0;
    slot->pending_self_tid = 0;
    slot->pending_self_state = KBOX_TRAP_PENDING_SELF_IDLE;
    slot->pending_sigmask_apply = 0;
    slot->pending_sigmask_state = KBOX_TRAP_SIGMASK_APPLY_CLEAN;
    __atomic_store_n(&slot->tid, tid, __ATOMIC_RELEASE);
    slot->slot_state = KBOX_TRAP_THREAD_SLOT_BOUND;
    trap_thread_ctx_setup(slot, runtime);
    tls_bound_thread = slot;
    trap_bind_unlock();
    return 0;
}

void kbox_syscall_trap_thread_exit_cleanup(pid_t tid)
{
    struct kbox_trap_thread_state *th;
    void *ctid;

    if (tid <= 0)
        return;
    th = trap_thread_lookup_tid(tid);
    if (!th || !th->clear_child_tid)
        return;
    ctid = th->clear_child_tid;
    th->clear_child_tid = NULL;
    *(volatile int *) ctid = 0;
    (void) trap_raw_futex((volatile int *) ctid, 1, 1);
}

void kbox_syscall_trap_thread_unbind(pid_t tid)
{
    if (tid <= 0)
        return;
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        if (__atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE) == tid) {
            struct kbox_syscall_trap_runtime *rt = trap_threads[i].runtime;
            if (rt && rt->thread_state == &trap_threads[i])
                rt->thread_state = NULL;
            if (current_dispatch_thread == &trap_threads[i])
                current_dispatch_thread = NULL;
            if (tls_bound_thread == &trap_threads[i])
                tls_bound_thread = NULL;
            __atomic_store_n(&trap_threads[i].tid, 0, __ATOMIC_RELEASE);
            trap_threads[i].slot_state = KBOX_TRAP_THREAD_SLOT_FREE;
            trap_threads[i].runtime = NULL;
            trap_threads[i].host_fs_base = 0;
            trap_threads[i].guest_fs_base = 0;
            trap_threads[i].clear_child_tid = NULL;
            trap_threads[i].wctx = NULL;
            return;
        }
    }
}

struct kbox_trap_thread_state *kbox_syscall_trap_thread_current(void)
{
    return trap_thread_from_override_or_tid();
}

static inline void trap_service_transition(
    struct kbox_syscall_trap_runtime *runtime,
    enum kbox_trap_service_state next)
{
    if (runtime)
        __atomic_store_n(&runtime->service_state, next, __ATOMIC_RELEASE);
}

/* Cached at install time: getenv() is not reliable inside the handler
 * once the guest owns environ. */
enum kbox_handler_trace_state {
    KBOX_TRACE_UNSET = 0,
    KBOX_TRACE_OFF,
    KBOX_TRACE_ON,
};
static enum kbox_handler_trace_state handler_trace_state = KBOX_TRACE_UNSET;
static int handler_trace_fd = -1;

#ifndef FUTEX_WAIT_PRIVATE
#define FUTEX_WAIT_PRIVATE 128
#endif

#ifndef FUTEX_WAKE_PRIVATE
#define FUTEX_WAKE_PRIVATE 129
#endif

static inline struct kbox_syscall_trap_runtime *load_active_trap_runtime(void)
{
    struct kbox_syscall_trap_runtime *global =
        __atomic_load_n(&active_trap_runtime_global, __ATOMIC_ACQUIRE);
    if (global)
        return global;
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    return th ? th->runtime : NULL;
}

#define STR2(x) #x
#define XSTR(x) STR2(x)

static int wait_for_pending_dispatch(struct kbox_syscall_trap_runtime *runtime);

#if defined(__x86_64__)
#define KBOX_ARCH_SET_FS 0x1002
#define KBOX_ARCH_GET_FS 0x1003

/* FSGSBASE detection.  On kernels 5.9+ with CR4.FSGSBASE set, rdfsbase
 * and wrfsbase are available in userspace.  These take ~2ns vs ~1.5us
 * for arch_prctl via the host trampoline.  Probed once at install time.
 */
enum kbox_fsgsbase_probe_state {
    KBOX_FSGSBASE_UNKNOWN = 0,
    KBOX_FSGSBASE_UNSUPPORTED,
    KBOX_FSGSBASE_SUPPORTED,
};
static enum kbox_fsgsbase_probe_state fsgsbase_state = KBOX_FSGSBASE_UNKNOWN;
static sigjmp_buf fsgsbase_probe_jmpbuf;

static void fsgsbase_probe_sigill(int signo)
{
    (void) signo;
    siglongjmp(fsgsbase_probe_jmpbuf, 1);
}

static void probe_fsgsbase(void)
{
    struct sigaction sa, old;
    uint64_t val;

    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = fsgsbase_probe_sigill;
    sa.sa_flags = 0;

    if (sigaction(SIGILL, &sa, &old) < 0) {
        fsgsbase_state = KBOX_FSGSBASE_UNSUPPORTED;
        return;
    }

    if (sigsetjmp(fsgsbase_probe_jmpbuf, 1) == 0) {
        __asm__ volatile("rdfsbase %0" : "=r"(val));
        fsgsbase_state = KBOX_FSGSBASE_SUPPORTED;
    } else {
        fsgsbase_state = KBOX_FSGSBASE_UNSUPPORTED;
    }

    sigaction(SIGILL, &old, NULL);
}

static uint64_t read_host_fs_base(void)
{
    uint64_t val;

    if (fsgsbase_state == KBOX_FSGSBASE_SUPPORTED) {
        __asm__ volatile("rdfsbase %0" : "=r"(val));
        return val;
    }
    val = 0;
    kbox_syscall_trap_host_arch_prctl_get_fs(&val);
    return val;
}



static void write_host_fs_base(uint64_t val);
static uint64_t read_host_fs_base(void);

static void write_host_fs_base(uint64_t val)
{
    if (fsgsbase_state == KBOX_FSGSBASE_SUPPORTED) {
        __asm__ volatile("wrfsbase %0" : : "r"(val) : "memory");
        return;
    }
    kbox_syscall_trap_host_arch_prctl_set_fs(val);
}

uint64_t kbox_syscall_trap_read_fs_base(void)
{
    return read_host_fs_base();
}

__attribute__((no_stack_protector))
void kbox_syscall_trap_write_fs_base(uint64_t fs)
{
    write_host_fs_base(fs);
}


/* Rewrite entries (x86_64) run C dispatch on the guest thread without a
 * SIGSYS frame.  Swap to kbox's host FS base before dispatch and restore the
 * (possibly arch_prctl(SET_FS)-updated) guest base afterwards.  no stack
 * protector: these run while FS still points at the guest TLS. */
__attribute__((no_stack_protector))
uint64_t kbox_rewrite_fs_enter(void)
{
    uint64_t guest = read_host_fs_base();
    /* Prefer the current host tid: a true CLONE_VM child shares the guest FS
     * base with its suspended parent. */
    struct kbox_trap_thread_state *th = trap_thread_lookup_tid(trap_raw_gettid());

    if (!th)
        th = trap_thread_lookup_guest_fs(guest);
    if (!th) {
        struct kbox_syscall_trap_runtime *active =
            load_active_trap_runtime();

        if (active && active->ctx &&
            kbox_syscall_trap_thread_bind_lazy(active, guest) == 0) {
            th = trap_thread_lookup_tid(trap_raw_gettid());
            if (th)
                kbox_syscall_trap_thread_setup_altstack(th);
        }
    }
    if (th && th->runtime && th->host_fs_base) {
        uint64_t alt_top;

        if (!th->alt_stack_top)
            kbox_syscall_trap_thread_setup_altstack(th);
        alt_top = (uint64_t) (uintptr_t) th->alt_stack_top;
        kbox_trap_dispatch_gate_enter();
        th->guest_fs_base = guest;
        write_host_fs_base(th->host_fs_base);
        (void) trap_dispatch_override_push(th);
        return alt_top;
    }
    return 0;
}

__attribute__((no_stack_protector))
void kbox_rewrite_fs_leave(uint64_t saved)
{
    uint64_t host = read_host_fs_base();
    struct kbox_trap_thread_state *th = trap_thread_lookup_host_fs(host);
    int psig = 0;
    int pkind = 0;
    pid_t ptgid = 0;
    pid_t ptid = 0;
    int papply_set = 0;
    sigset_t papply;

    if (!th)
        th = trap_thread_lookup_tid(trap_raw_gettid());
    if (th && th->runtime && th->host_fs_base) {
        write_host_fs_base(th->guest_fs_base);
        trap_dispatch_override_pop(NULL);
    } else {
        write_host_fs_base(saved);
    }
    if (th && th->pending_self_sig > 0) {
        psig = th->pending_self_sig;
        pkind = th->pending_self_kind;
        ptgid = th->pending_self_tgid;
        ptid = th->pending_self_tid;
        th->pending_self_sig = 0;
        th->pending_self_state = KBOX_TRAP_PENDING_SELF_IDLE;
        th->pending_self_kind = 0;
        th->pending_self_tgid = 0;
        th->pending_self_tid = 0;
    }
    if (th && th->pending_sigmask_apply) {
        papply = th->emulated_sigmask;
        th->pending_sigmask_apply = 0;
        th->pending_sigmask_state = KBOX_TRAP_SIGMASK_APPLY_CLEAN;
        papply_set = 1;
    }
    kbox_trap_dispatch_gate_leave();
    if (papply_set) {
        kbox_syscall_trap_sigset_strip_reserved(&papply, sizeof(papply));
        (void) kbox_syscall_trap_host_syscall6(
            __NR_rt_sigprocmask, SIG_SETMASK, (uint64_t) (uintptr_t) &papply,
            0, 8, 0, 0);
    }
    if (psig > 0) {
        /* Deliver a queued self-signal only after the rewrite runtime has
         * returned to the guest stack/FS.  Delivering it inside dispatch
         * would nest a guest SA_ONSTACK handler while kbox still owns the
         * host alt stack. */
        if (pkind == 1)
            (void) kbox_syscall_trap_host_syscall6(
                __NR_tgkill, (uint64_t) ptgid, (uint64_t) trap_raw_gettid(),
                (uint64_t) psig, 0, 0, 0);
        else if (pkind == 2)
            (void) kbox_syscall_trap_host_syscall6(
                __NR_tgkill, (uint64_t) ptgid, (uint64_t) ptid,
                (uint64_t) psig, 0, 0, 0);
        else if (pkind == 3)
            (void) kbox_syscall_trap_host_syscall6(
                __NR_tkill, (uint64_t) ptid, (uint64_t) psig, 0, 0, 0, 0);
    }
}
#endif

#if defined(__x86_64__)
extern char kbox_syscall_trap_host_syscall_start[];
extern char kbox_syscall_trap_host_syscall_ip_label[];
extern char kbox_syscall_trap_host_syscall_end[];
extern char kbox_syscall_trap_host_futex_wait_start[];
extern char kbox_syscall_trap_host_futex_wait_end[];
extern char kbox_syscall_trap_host_futex_wake_start[];
extern char kbox_syscall_trap_host_futex_wake_end[];
extern char kbox_syscall_trap_host_exit_group_start[];
extern char kbox_syscall_trap_host_exit_group_end[];
extern char kbox_syscall_trap_host_execve_start[];
extern char kbox_syscall_trap_host_execve_end[];
extern char kbox_syscall_trap_host_execveat_start[];
extern char kbox_syscall_trap_host_execveat_end[];
extern char kbox_syscall_trap_host_clone_start[];
extern char kbox_syscall_trap_host_clone_end[];
extern char kbox_syscall_trap_host_clone3_start[];
extern char kbox_syscall_trap_host_clone3_end[];
extern char kbox_syscall_trap_host_fork_start[];
extern char kbox_syscall_trap_host_fork_end[];
extern char kbox_syscall_trap_host_vfork_start[];
extern char kbox_syscall_trap_host_vfork_end[];
extern char kbox_syscall_trap_host_arch_prctl_get_fs_start[];
extern char kbox_syscall_trap_host_arch_prctl_get_fs_end[];
extern char kbox_syscall_trap_host_arch_prctl_set_fs_start[];
extern char kbox_syscall_trap_host_arch_prctl_set_fs_end[];
extern char kbox_syscall_trap_host_rt_sigprocmask_unblock_start[];
extern char kbox_syscall_trap_host_rt_sigprocmask_unblock_end[];

__asm__(
    ".text\n"
    ".globl kbox_syscall_trap_host_syscall6\n"
    ".type kbox_syscall_trap_host_syscall6,@function\n"
    ".globl kbox_syscall_trap_host_syscall_start\n"
    "kbox_syscall_trap_host_syscall_start:\n"
    "kbox_syscall_trap_host_syscall6:\n"
    "mov %rdi, %rax\n"
    "mov %rsi, %rdi\n"
    "mov %rdx, %rsi\n"
    "mov %rcx, %rdx\n"
    "mov %r8, %r10\n"
    "mov %r9, %r8\n"
    "mov 8(%rsp), %r9\n"
    ".globl kbox_syscall_trap_host_syscall_ip_label\n"
    "kbox_syscall_trap_host_syscall_ip_label:\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_syscall_end\n"
    "kbox_syscall_trap_host_syscall_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_syscall6, "
    ".-kbox_syscall_trap_host_syscall6\n"

    ".globl kbox_syscall_trap_host_futex_wait_private\n"
    ".type kbox_syscall_trap_host_futex_wait_private,@function\n"
    ".globl kbox_syscall_trap_host_futex_wait_start\n"
    "kbox_syscall_trap_host_futex_wait_start:\n"
    "kbox_syscall_trap_host_futex_wait_private:\n"
    "mov %rsi, %rdx\n"
    "mov $" XSTR(FUTEX_WAIT_PRIVATE) ", %esi\n"
    "xor %r10d, %r10d\n"
    "xor %r8d, %r8d\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_futex) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_futex_wait_end\n"
    "kbox_syscall_trap_host_futex_wait_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_futex_wait_private, "
    ".-kbox_syscall_trap_host_futex_wait_private\n"

    ".globl kbox_syscall_trap_host_futex_wake_private\n"
    ".type kbox_syscall_trap_host_futex_wake_private,@function\n"
    ".globl kbox_syscall_trap_host_futex_wake_start\n"
    "kbox_syscall_trap_host_futex_wake_start:\n"
    "kbox_syscall_trap_host_futex_wake_private:\n"
    "mov %rsi, %rdx\n"
    "mov $" XSTR(FUTEX_WAKE_PRIVATE) ", %esi\n"
    "xor %r10d, %r10d\n"
    "xor %r8d, %r8d\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_futex) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_futex_wake_end\n"
    "kbox_syscall_trap_host_futex_wake_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_futex_wake_private, "
    ".-kbox_syscall_trap_host_futex_wake_private\n"

    ".globl kbox_syscall_trap_host_exit_group_now\n"
    ".type kbox_syscall_trap_host_exit_group_now,@function\n"
    ".globl kbox_syscall_trap_host_exit_group_start\n"
    "kbox_syscall_trap_host_exit_group_start:\n"
    "kbox_syscall_trap_host_exit_group_now:\n"
    "mov $" XSTR(__NR_exit_group) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_exit_group_end\n"
    "kbox_syscall_trap_host_exit_group_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_exit_group_now, "
    ".-kbox_syscall_trap_host_exit_group_now\n"

    ".globl kbox_syscall_trap_host_execve_now\n"
    ".type kbox_syscall_trap_host_execve_now,@function\n"
    ".globl kbox_syscall_trap_host_execve_start\n"
    "kbox_syscall_trap_host_execve_start:\n"
    "kbox_syscall_trap_host_execve_now:\n"
    "xor %r10d, %r10d\n"
    "xor %r8d, %r8d\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_execve) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_execve_end\n"
    "kbox_syscall_trap_host_execve_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_execve_now, "
    ".-kbox_syscall_trap_host_execve_now\n"

    ".globl kbox_syscall_trap_host_execveat_now\n"
    ".type kbox_syscall_trap_host_execveat_now,@function\n"
    ".globl kbox_syscall_trap_host_execveat_start\n"
    "kbox_syscall_trap_host_execveat_start:\n"
    "kbox_syscall_trap_host_execveat_now:\n"
    "mov %rcx, %r10\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_execveat) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_execveat_end\n"
    "kbox_syscall_trap_host_execveat_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_execveat_now, "
    ".-kbox_syscall_trap_host_execveat_now\n"

    ".globl kbox_syscall_trap_host_clone_now\n"
    ".type kbox_syscall_trap_host_clone_now,@function\n"
    ".globl kbox_syscall_trap_host_clone_start\n"
    "kbox_syscall_trap_host_clone_start:\n"
    "kbox_syscall_trap_host_clone_now:\n"
    "mov %rcx, %r10\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_clone) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_clone_end\n"
    "kbox_syscall_trap_host_clone_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_clone_now, "
    ".-kbox_syscall_trap_host_clone_now\n"

    ".globl kbox_syscall_trap_host_clone3_now\n"
    ".type kbox_syscall_trap_host_clone3_now,@function\n"
    ".globl kbox_syscall_trap_host_clone3_start\n"
    "kbox_syscall_trap_host_clone3_start:\n"
    "kbox_syscall_trap_host_clone3_now:\n"
    "xor %edx, %edx\n"
    "xor %r10d, %r10d\n"
    "xor %r8d, %r8d\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_clone3) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_clone3_end\n"
    "kbox_syscall_trap_host_clone3_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_clone3_now, "
    ".-kbox_syscall_trap_host_clone3_now\n"

    ".globl kbox_syscall_trap_host_fork_now\n"
    ".type kbox_syscall_trap_host_fork_now,@function\n"
    ".globl kbox_syscall_trap_host_fork_start\n"
    "kbox_syscall_trap_host_fork_start:\n"
    "kbox_syscall_trap_host_fork_now:\n"
    "mov $" XSTR(__NR_fork) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_fork_end\n"
    "kbox_syscall_trap_host_fork_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_fork_now, "
    ".-kbox_syscall_trap_host_fork_now\n"

    ".globl kbox_syscall_trap_host_vfork_now\n"
    ".type kbox_syscall_trap_host_vfork_now,@function\n"
    ".globl kbox_syscall_trap_host_vfork_start\n"
    "kbox_syscall_trap_host_vfork_start:\n"
    "kbox_syscall_trap_host_vfork_now:\n"
    "mov $" XSTR(__NR_vfork) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_vfork_end\n"
    "kbox_syscall_trap_host_vfork_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_vfork_now, "
    ".-kbox_syscall_trap_host_vfork_now\n"

    ".globl kbox_syscall_trap_host_arch_prctl_get_fs\n"
    ".type kbox_syscall_trap_host_arch_prctl_get_fs,@function\n"
    ".globl kbox_syscall_trap_host_arch_prctl_get_fs_start\n"
    "kbox_syscall_trap_host_arch_prctl_get_fs_start:\n"
    "kbox_syscall_trap_host_arch_prctl_get_fs:\n"
    "mov %rdi, %rsi\n"
    "mov $" XSTR(KBOX_ARCH_GET_FS) ", %edi\n"
    "xor %edx, %edx\n"
    "xor %r10d, %r10d\n"
    "xor %r8d, %r8d\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_arch_prctl) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_arch_prctl_get_fs_end\n"
    "kbox_syscall_trap_host_arch_prctl_get_fs_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_arch_prctl_get_fs, "
    ".-kbox_syscall_trap_host_arch_prctl_get_fs\n"

    ".globl kbox_syscall_trap_host_arch_prctl_set_fs\n"
    ".type kbox_syscall_trap_host_arch_prctl_set_fs,@function\n"
    ".globl kbox_syscall_trap_host_arch_prctl_set_fs_start\n"
    "kbox_syscall_trap_host_arch_prctl_set_fs_start:\n"
    "kbox_syscall_trap_host_arch_prctl_set_fs:\n"
    "mov %rdi, %rsi\n"
    "mov $" XSTR(KBOX_ARCH_SET_FS) ", %edi\n"
    "xor %edx, %edx\n"
    "xor %r10d, %r10d\n"
    "xor %r8d, %r8d\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(__NR_arch_prctl) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_arch_prctl_set_fs_end\n"
    "kbox_syscall_trap_host_arch_prctl_set_fs_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_arch_prctl_set_fs, "
    ".-kbox_syscall_trap_host_arch_prctl_set_fs\n"

    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock\n"
    ".type kbox_syscall_trap_host_rt_sigprocmask_unblock,@function\n"
    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock_start\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock_start:\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock:\n"
    "mov %rsi, %r10\n"
    "mov %rdi, %rsi\n"
    "xor %edx, %edx\n"
    "xor %r8d, %r8d\n"
    "xor %r9d, %r9d\n"
    "mov $" XSTR(SIG_UNBLOCK) ", %edi\n"
    "mov $" XSTR(__NR_rt_sigprocmask) ", %eax\n"
    "syscall\n"
    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock_end\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_rt_sigprocmask_unblock, "
    ".-kbox_syscall_trap_host_rt_sigprocmask_unblock\n");

extern int64_t kbox_syscall_trap_host_syscall6(long nr,
                                               uint64_t a0,
                                               uint64_t a1,
                                               uint64_t a2,
                                               uint64_t a3,
                                               uint64_t a4,
                                               uint64_t a5);
extern int64_t kbox_syscall_trap_host_futex_wait_private(int *addr,
                                                         int expected);
extern int64_t kbox_syscall_trap_host_futex_wake_private(int *addr, int count);
void kbox_shared_guest_exit_prepare(void);
extern int64_t kbox_syscall_trap_host_exit_group_now(int status);
extern int64_t kbox_syscall_trap_host_execve_now(const char *pathname,
                                                 char *const argv[],
                                                 char *const envp[]);
extern int64_t kbox_syscall_trap_host_execveat_now(int dirfd,
                                                   const char *pathname,
                                                   char *const argv[],
                                                   char *const envp[],
                                                   int flags);
extern int64_t kbox_syscall_trap_host_clone_now(uint64_t a0,
                                                uint64_t a1,
                                                uint64_t a2,
                                                uint64_t a3,
                                                uint64_t a4);
extern int64_t kbox_syscall_trap_host_clone3_now(const void *uargs,
                                                 size_t size);
extern int64_t kbox_syscall_trap_host_fork_now(void);
extern int64_t kbox_syscall_trap_host_vfork_now(void);
extern int64_t kbox_syscall_trap_host_arch_prctl_get_fs(uint64_t *out);
extern int64_t kbox_syscall_trap_host_arch_prctl_set_fs(uint64_t val);
extern int64_t kbox_syscall_trap_host_rt_sigprocmask_unblock(
    const uint64_t *mask,
    size_t sigset_size);
#elif defined(__aarch64__)
__asm__(
    ".text\n"
    ".globl kbox_syscall_trap_host_syscall6\n"
    ".type kbox_syscall_trap_host_syscall6,%function\n"
    ".globl kbox_syscall_trap_host_syscall_start\n"
    "kbox_syscall_trap_host_syscall_start:\n"
    "kbox_syscall_trap_host_syscall6:\n"
    "mov x8, x0\n"
    "mov x0, x1\n"
    "mov x1, x2\n"
    "mov x2, x3\n"
    "mov x3, x4\n"
    "mov x4, x5\n"
    "mov x5, x6\n"
    ".globl kbox_syscall_trap_host_syscall_ip_label\n"
    "kbox_syscall_trap_host_syscall_ip_label:\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_syscall_end\n"
    "kbox_syscall_trap_host_syscall_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_syscall6, "
    ".-kbox_syscall_trap_host_syscall6\n"

    ".globl kbox_syscall_trap_host_futex_wait_private\n"
    ".type kbox_syscall_trap_host_futex_wait_private,%function\n"
    ".globl kbox_syscall_trap_host_futex_wait_start\n"
    "kbox_syscall_trap_host_futex_wait_start:\n"
    "kbox_syscall_trap_host_futex_wait_private:\n"
    "mov x8, #" XSTR(__NR_futex) "\n"
    "mov x2, x1\n"
    "mov x1, #" XSTR(FUTEX_WAIT_PRIVATE) "\n"
    "mov x3, xzr\n"
    "mov x4, xzr\n"
    "mov x5, xzr\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_futex_wait_end\n"
    "kbox_syscall_trap_host_futex_wait_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_futex_wait_private, "
    ".-kbox_syscall_trap_host_futex_wait_private\n"

    ".globl kbox_syscall_trap_host_futex_wake_private\n"
    ".type kbox_syscall_trap_host_futex_wake_private,%function\n"
    ".globl kbox_syscall_trap_host_futex_wake_start\n"
    "kbox_syscall_trap_host_futex_wake_start:\n"
    "kbox_syscall_trap_host_futex_wake_private:\n"
    "mov x8, #" XSTR(__NR_futex) "\n"
    "mov x2, x1\n"
    "mov x1, #" XSTR(FUTEX_WAKE_PRIVATE) "\n"
    "mov x3, xzr\n"
    "mov x4, xzr\n"
    "mov x5, xzr\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_futex_wake_end\n"
    "kbox_syscall_trap_host_futex_wake_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_futex_wake_private, "
    ".-kbox_syscall_trap_host_futex_wake_private\n"

    ".globl kbox_syscall_trap_host_exit_group_now\n"
    ".type kbox_syscall_trap_host_exit_group_now,%function\n"
    ".globl kbox_syscall_trap_host_exit_group_start\n"
    "kbox_syscall_trap_host_exit_group_start:\n"
    "kbox_syscall_trap_host_exit_group_now:\n"
    "mov x8, #" XSTR(__NR_exit_group) "\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_exit_group_end\n"
    "kbox_syscall_trap_host_exit_group_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_exit_group_now, "
    ".-kbox_syscall_trap_host_exit_group_now\n"

    ".globl kbox_syscall_trap_host_execve_now\n"
    ".type kbox_syscall_trap_host_execve_now,%function\n"
    ".globl kbox_syscall_trap_host_execve_start\n"
    "kbox_syscall_trap_host_execve_start:\n"
    "kbox_syscall_trap_host_execve_now:\n"
    "mov x8, #" XSTR(__NR_execve) "\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_execve_end\n"
    "kbox_syscall_trap_host_execve_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_execve_now, "
    ".-kbox_syscall_trap_host_execve_now\n"

    ".globl kbox_syscall_trap_host_execveat_now\n"
    ".type kbox_syscall_trap_host_execveat_now,%function\n"
    ".globl kbox_syscall_trap_host_execveat_start\n"
    "kbox_syscall_trap_host_execveat_start:\n"
    "kbox_syscall_trap_host_execveat_now:\n"
    "mov x8, #" XSTR(__NR_execveat) "\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_execveat_end\n"
    "kbox_syscall_trap_host_execveat_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_execveat_now, "
    ".-kbox_syscall_trap_host_execveat_now\n"

    ".globl kbox_syscall_trap_host_clone_now\n"
    ".type kbox_syscall_trap_host_clone_now,%function\n"
    ".globl kbox_syscall_trap_host_clone_start\n"
    "kbox_syscall_trap_host_clone_start:\n"
    "kbox_syscall_trap_host_clone_now:\n"
    "mov x8, #" XSTR(__NR_clone) "\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_clone_end\n"
    "kbox_syscall_trap_host_clone_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_clone_now, "
    ".-kbox_syscall_trap_host_clone_now\n"

    ".globl kbox_syscall_trap_host_clone3_now\n"
    ".type kbox_syscall_trap_host_clone3_now,%function\n"
    ".globl kbox_syscall_trap_host_clone3_start\n"
    "kbox_syscall_trap_host_clone3_start:\n"
    "kbox_syscall_trap_host_clone3_now:\n"
    "mov x8, #" XSTR(__NR_clone3) "\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_clone3_end\n"
    "kbox_syscall_trap_host_clone3_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_clone3_now, "
    ".-kbox_syscall_trap_host_clone3_now\n"

    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock\n"
    ".type kbox_syscall_trap_host_rt_sigprocmask_unblock,%function\n"
    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock_start\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock_start:\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock:\n"
    "mov x8, #" XSTR(__NR_rt_sigprocmask) "\n"
    "mov x3, x1\n"
    "mov x1, x0\n"
    "mov x0, #" XSTR(SIG_UNBLOCK) "\n"
    "mov x2, xzr\n"
    "mov x4, xzr\n"
    "mov x5, xzr\n"
    "svc #0\n"
    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock_end\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_rt_sigprocmask_unblock, "
    ".-kbox_syscall_trap_host_rt_sigprocmask_unblock\n");
#elif (defined(__riscv) && __riscv_xlen == 64)
__asm__(
    ".text\n"
    ".globl kbox_syscall_trap_host_syscall6\n"
    ".type kbox_syscall_trap_host_syscall6,%function\n"
    ".globl kbox_syscall_trap_host_syscall_start\n"
    "kbox_syscall_trap_host_syscall_start:\n"
    "kbox_syscall_trap_host_syscall6:\n"
    "mv a7, a0\n"
    "mv a0, a1\n"
    "mv a1, a2\n"
    "mv a2, a3\n"
    "mv a3, a4\n"
    "mv a4, a5\n"
    "mv a5, a6\n"
    ".globl kbox_syscall_trap_host_syscall_ip_label\n"
    "kbox_syscall_trap_host_syscall_ip_label:\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_syscall_end\n"
    "kbox_syscall_trap_host_syscall_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_syscall6, "
    ".-kbox_syscall_trap_host_syscall6\n"

    ".globl kbox_syscall_trap_host_futex_wait_private\n"
    ".type kbox_syscall_trap_host_futex_wait_private,%function\n"
    ".globl kbox_syscall_trap_host_futex_wait_start\n"
    "kbox_syscall_trap_host_futex_wait_private:\n"
    "kbox_syscall_trap_host_futex_wait_start:"
    "li a7, " XSTR(__NR_futex) "\n"
    "mv a2, a1\n"
    "li a1, " XSTR(FUTEX_WAIT_PRIVATE) "\n"
    "li a3, 0\n"
    "li a4, 0\n"
    "li a5, 0\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_futex_wait_end\n"
    "kbox_syscall_trap_host_futex_wait_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_futex_wait_private, "
    ".-kbox_syscall_trap_host_futex_wait_private\n"

    ".globl kbox_syscall_trap_host_futex_wake_private\n"
    ".type kbox_syscall_trap_host_futex_wake_private,%function\n"
    ".globl kbox_syscall_trap_host_futex_wake_start\n"
    "kbox_syscall_trap_host_futex_wake_start:\n"
    "kbox_syscall_trap_host_futex_wake_private:\n"
    "li a7, " XSTR(__NR_futex) "\n"
    "mv a2, a1\n"
    "li a1, " XSTR(FUTEX_WAKE_PRIVATE) "\n"
    "li a3, 0\n"
    "li a4, 0\n"
    "li a5, 0\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_futex_wake_end\n"
    "kbox_syscall_trap_host_futex_wake_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_futex_wake_private, "
    ".-kbox_syscall_trap_host_futex_wake_private\n"

    ".globl kbox_syscall_trap_host_exit_group_now\n"
    ".type kbox_syscall_trap_host_exit_group_now,%function\n"
    ".globl kbox_syscall_trap_host_exit_group_start\n"
    "kbox_syscall_trap_host_exit_group_start:\n"
    "kbox_syscall_trap_host_exit_group_now:\n"
    "li a7, " XSTR(__NR_exit_group) "\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_exit_group_end\n"
    "kbox_syscall_trap_host_exit_group_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_exit_group_now, "
    ".-kbox_syscall_trap_host_exit_group_now\n"

    ".globl kbox_syscall_trap_host_execve_now\n"
    ".type kbox_syscall_trap_host_execve_now,%function\n"
    ".globl kbox_syscall_trap_host_execve_start\n"
    "kbox_syscall_trap_host_execve_start:\n"
    "kbox_syscall_trap_host_execve_now:\n"
    "li a7, " XSTR(__NR_execve) "\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_execve_end\n"
    "kbox_syscall_trap_host_execve_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_execve_now, "
    ".-kbox_syscall_trap_host_execve_now\n"

    ".globl kbox_syscall_trap_host_execveat_now\n"
    ".type kbox_syscall_trap_host_execveat_now,%function\n"
    ".globl kbox_syscall_trap_host_execveat_start\n"
    "kbox_syscall_trap_host_execveat_start:\n"
    "kbox_syscall_trap_host_execveat_now:\n"
    "li a7, " XSTR(__NR_execveat) "\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_execveat_end\n"
    "kbox_syscall_trap_host_execveat_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_execveat_now, "
    ".-kbox_syscall_trap_host_execveat_now\n"

    ".globl kbox_syscall_trap_host_clone_now\n"
    ".type kbox_syscall_trap_host_clone_now,%function\n"
    ".globl kbox_syscall_trap_host_clone_start\n"
    "kbox_syscall_trap_host_clone_start:\n"
    "kbox_syscall_trap_host_clone_now:\n"
    "li a7, " XSTR(__NR_clone) "\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_clone_end\n"
    "kbox_syscall_trap_host_clone_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_clone_now, "
    ".-kbox_syscall_trap_host_clone_now\n"

    ".globl kbox_syscall_trap_host_clone3_now\n"
    ".type kbox_syscall_trap_host_clone3_now,%function\n"
    ".globl kbox_syscall_trap_host_clone3_start\n"
    "kbox_syscall_trap_host_clone3_start:\n"
    "kbox_syscall_trap_host_clone3_now:\n"
    "li a7, " XSTR(__NR_clone3) "\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_clone3_end\n"
    "kbox_syscall_trap_host_clone3_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_clone3_now, "
    ".-kbox_syscall_trap_host_clone3_now\n"

    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock\n"
    ".type kbox_syscall_trap_host_rt_sigprocmask_unblock,%function\n"
    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock_start\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock_start:\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock:\n"
    "li a7, " XSTR(__NR_rt_sigprocmask) "\n"
    "mv a3, a1\n"
    "mv a1, a0\n"
    "li a0, " XSTR(SIG_UNBLOCK) "\n"
    "li a2, 0\n"
    "li a4, 0\n"
    "li a5, 0\n"
    "ecall\n"
    ".globl kbox_syscall_trap_host_rt_sigprocmask_unblock_end\n"
    "kbox_syscall_trap_host_rt_sigprocmask_unblock_end:\n"
    "ret\n"
    ".size kbox_syscall_trap_host_rt_sigprocmask_unblock, "
    ".-kbox_syscall_trap_host_rt_sigprocmask_unblock\n");
#endif

#if defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
extern char kbox_syscall_trap_host_syscall_start[];
extern char kbox_syscall_trap_host_syscall_ip_label[];
extern char kbox_syscall_trap_host_syscall_end[];
extern char kbox_syscall_trap_host_futex_wait_start[];
extern char kbox_syscall_trap_host_futex_wait_end[];
extern char kbox_syscall_trap_host_futex_wake_start[];
extern char kbox_syscall_trap_host_futex_wake_end[];
extern char kbox_syscall_trap_host_exit_group_start[];
extern char kbox_syscall_trap_host_exit_group_end[];
extern char kbox_syscall_trap_host_execve_start[];
extern char kbox_syscall_trap_host_execve_end[];
extern char kbox_syscall_trap_host_execveat_start[];
extern char kbox_syscall_trap_host_execveat_end[];
extern char kbox_syscall_trap_host_clone_start[];
extern char kbox_syscall_trap_host_clone_end[];
extern char kbox_syscall_trap_host_clone3_start[];
extern char kbox_syscall_trap_host_clone3_end[];
extern char kbox_syscall_trap_host_rt_sigprocmask_unblock_start[];
extern char kbox_syscall_trap_host_rt_sigprocmask_unblock_end[];


extern int64_t kbox_syscall_trap_host_syscall6(long nr,
                                               uint64_t a0,
                                               uint64_t a1,
                                               uint64_t a2,
                                               uint64_t a3,
                                               uint64_t a4,
                                               uint64_t a5);
extern int64_t kbox_syscall_trap_host_futex_wait_private(int *addr,
                                                         int expected);
extern int64_t kbox_syscall_trap_host_futex_wake_private(int *addr, int count);
extern int64_t kbox_syscall_trap_host_exit_group_now(int status);
extern int64_t kbox_syscall_trap_host_execve_now(const char *pathname,
                                                 char *const argv[],
                                                 char *const envp[]);
extern int64_t kbox_syscall_trap_host_execveat_now(int dirfd,
                                                   const char *pathname,
                                                   char *const argv[],
                                                   char *const envp[],
                                                   int flags);
extern int64_t kbox_syscall_trap_host_clone_now(uint64_t a0,
                                                uint64_t a1,
                                                uint64_t a2,
                                                uint64_t a3,
                                                uint64_t a4);
extern int64_t kbox_syscall_trap_host_clone3_now(const void *uargs,
                                                 size_t size);
extern int64_t kbox_syscall_trap_host_rt_sigprocmask_unblock(
    const uint64_t *mask,
    size_t sigset_size);
#endif

static int direct_trap_execute(struct kbox_syscall_trap_runtime *runtime,
                               const struct kbox_syscall_request *req,
                               struct kbox_dispatch *out)
{
    struct kbox_supervisor_ctx *dctx;

    if (!runtime || !runtime->ctx || !req || !out)
        return -1;
    dctx = runtime->ctx;
    {
        struct kbox_trap_thread_state *th =
            trap_thread_from_override_or_tid();
        if (th && th->wctx)
            dctx = (struct kbox_supervisor_ctx *) th->wctx;
    }

    /* Fast-path: handle LKL-free syscalls directly on the guest thread. */
    if (dctx->host_nrs &&
        kbox_dispatch_try_local_fast_path(dctx->host_nrs, req->nr, out))
        return 0;

    if (kbox_syscall_trap_service_running(runtime)) {
        if (kbox_syscall_trap_runtime_capture(runtime, req) < 0)
            return -1;
        if (wait_for_pending_dispatch(runtime) < 0)
            return -1;
        return kbox_syscall_trap_runtime_take_dispatch(runtime, out);
    }

    *out = kbox_dispatch_request(dctx, req);
    if (dctx->lkl_fs_dirty)
        runtime->ctx->lkl_fs_dirty = 1;
    return 0;
}





static const struct kbox_syscall_trap_ops direct_trap_ops = {
    .execute = direct_trap_execute,
};

static ssize_t trap_host_write(int fd, const void *buf, size_t len)
{
    return (ssize_t) kbox_syscall_trap_host_syscall6(__NR_write, (uint64_t) fd,
                                                     (uint64_t) (uintptr_t) buf,
                                                     (uint64_t) len, 0, 0, 0);
}

static int trap_host_futex_wait(int *addr, int expected)
{
    int64_t rc;

    do {
        rc = kbox_syscall_trap_host_futex_wait_private(addr, expected);
    } while (rc == -EINTR);

    if (rc == 0 || rc == -EAGAIN)
        return 0;
    return -1;
}

static int trap_host_futex_wake(int *addr)
{
    int64_t rc;

    do {
        rc = kbox_syscall_trap_host_futex_wake_private(addr, INT_MAX);
    } while (rc == -EINTR);

    return rc < 0 ? -1 : 0;
}

static int trap_futex_wake(int *addr)
{
    long rc;

    do {
        rc = syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    } while (rc < 0 && errno == EINTR);

    return rc < 0 ? -1 : 0;
}

static int wait_for_pending_dispatch(struct kbox_syscall_trap_runtime *runtime)
{
    enum {
        SPIN_ITERS = 1024,
    };

    if (!runtime)
        return -1;

    if (runtime->sqpoll) {
        /* SQPOLL: busy-poll without futex. */
        while (!__atomic_load_n(&runtime->has_pending_dispatch,
                                __ATOMIC_ACQUIRE)) {
            if (!kbox_syscall_trap_service_running(runtime) ||
                kbox_syscall_trap_service_should_stop(runtime))
                return -1;
#if defined(__x86_64__)
            __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
            __asm__ volatile("yield" ::: "memory");
#endif
        }
        return 0;
    }

    /* Spin briefly before falling back to futex.  1024 iterations is
     * ~1.5-3us on modern hardware -- catches fast LKL cache hits.
     */
    for (int i = 0; i < SPIN_ITERS; i++) {
        if (__atomic_load_n(&runtime->has_pending_dispatch, __ATOMIC_ACQUIRE))
            return 0;
        if (!kbox_syscall_trap_service_running(runtime) ||
            kbox_syscall_trap_service_should_stop(runtime))
            return -1;
#if defined(__x86_64__)
        __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
        __asm__ volatile("yield" ::: "memory");
#endif
    }

    for (;;) {
        if (__atomic_load_n(&runtime->has_pending_dispatch, __ATOMIC_ACQUIRE))
            return 0;
        if (!kbox_syscall_trap_service_running(runtime) ||
            kbox_syscall_trap_service_should_stop(runtime))
            return -1;
        if (trap_host_futex_wait(&runtime->has_pending_dispatch, 0) < 0)
            return -1;
    }
}

__attribute__((noreturn)) static void trap_host_exit_group(int status)
{
    kbox_shared_guest_exit_prepare();
    if (!kbox_syscall_trap_threads_active())
        kbox_lkl_shared_release_stack();
    (void) kbox_syscall_trap_host_exit_group_now(status);
    __builtin_unreachable();
}

void kbox_syscall_trap_enable_handler_trace(int on)
{
    handler_trace_state = on ? KBOX_TRACE_ON : KBOX_TRACE_OFF;
}

int kbox_syscall_trap_reserved_signal(void)
{
    return SIGSYS;
}

int kbox_syscall_trap_signal_is_reserved(int signum)
{
    return signum == kbox_syscall_trap_reserved_signal();
}

int kbox_syscall_trap_sigset_blocks_reserved(const void *mask, size_t len)
{
    const unsigned char *bytes = mask;
    unsigned int signo = (unsigned int) kbox_syscall_trap_reserved_signal();
    unsigned int bit = signo - 1U;
    unsigned int byte_index = bit / 8U;
    unsigned int bit_index = bit % 8U;

    if (!mask || len <= byte_index)
        return 0;
    return (bytes[byte_index] & (1U << bit_index)) != 0;
}

void kbox_syscall_trap_sigset_strip_reserved(void *mask, size_t len)
{
    unsigned char *bytes = mask;
    unsigned int signo = (unsigned int) kbox_syscall_trap_reserved_signal();
    unsigned int bit = signo - 1U;
    unsigned int byte_index = bit / 8U;

    if (!mask || len <= byte_index)
        return;
    bytes[byte_index] &= (unsigned char) ~(1U << (bit % 8U));
}

uintptr_t kbox_syscall_trap_host_syscall_ip(void)
{
#if defined(__x86_64__) || defined(__aarch64__) || \
    (defined(__riscv) && __riscv_xlen == 64)
    return (uintptr_t) kbox_syscall_trap_host_syscall_ip_label;
#else
    return 0;
#endif
}

int kbox_syscall_trap_host_syscall_range(struct kbox_syscall_trap_ip_range *out)
{
#if defined(__x86_64__) || defined(__aarch64__) || \
    (defined(__riscv) && __riscv_xlen == 64)
    uintptr_t start = (uintptr_t) kbox_syscall_trap_host_syscall_start;
    uintptr_t end = (uintptr_t) kbox_syscall_trap_host_syscall_end;

    if (!out || start >= end)
        return -1;
    out->start = start;
    /* seccomp reports a post-syscall instruction pointer. On some x86_64
     * builds that can land slightly past the raw `syscall` instruction,
     * so leave a small tail window after the trampoline body instead of
     * assuming the first byte of `ret` is always enough.
     */
    out->end = end + 16;
    return 0;
#else
    (void) out;
    return -1;
#endif
}

static int append_ip_range(struct kbox_syscall_trap_ip_range *out,
                           size_t cap,
                           size_t *count,
                           uintptr_t start,
                           uintptr_t end)
{
    if (!out || !count || *count >= cap || start >= end)
        return -1;
    out[*count].start = start;
    out[*count].end = end + 16;
    (*count)++;
    return 0;
}


int kbox_syscall_trap_internal_ip_ranges(struct kbox_syscall_trap_ip_range *out,
                                         size_t cap,
                                         size_t *count)
{
    size_t n = 0;

    if (!out || !count)
        return -1;

#if defined(__x86_64__)
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_futex_wait_start,
                        (uintptr_t) kbox_syscall_trap_host_futex_wait_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_futex_wake_start,
                        (uintptr_t) kbox_syscall_trap_host_futex_wake_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_exit_group_start,
                        (uintptr_t) kbox_syscall_trap_host_exit_group_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_execve_start,
                        (uintptr_t) kbox_syscall_trap_host_execve_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_execveat_start,
                        (uintptr_t) kbox_syscall_trap_host_execveat_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_clone_start,
                        (uintptr_t) kbox_syscall_trap_host_clone_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_clone3_start,
                        (uintptr_t) kbox_syscall_trap_host_clone3_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_fork_start,
                        (uintptr_t) kbox_syscall_trap_host_fork_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_vfork_start,
                        (uintptr_t) kbox_syscall_trap_host_vfork_end) < 0)
        return -1;
    if (append_ip_range(
            out, cap, &n,
            (uintptr_t) kbox_syscall_trap_host_arch_prctl_get_fs_start,
            (uintptr_t) kbox_syscall_trap_host_arch_prctl_get_fs_end) < 0)
        return -1;
    if (append_ip_range(
            out, cap, &n,
            (uintptr_t) kbox_syscall_trap_host_arch_prctl_set_fs_start,
            (uintptr_t) kbox_syscall_trap_host_arch_prctl_set_fs_end) < 0)
        return -1;
    if (append_ip_range(
            out, cap, &n,
            (uintptr_t) kbox_syscall_trap_host_rt_sigprocmask_unblock_start,
            (uintptr_t) kbox_syscall_trap_host_rt_sigprocmask_unblock_end) < 0)
        return -1;
    /* The generic re-issue trampoline.  Without this range every CONTINUE
     * syscall executed from the SIGSYS handler (poll, ppoll, pselect6,
     * futex_wait, gettimeofday, ...) lands outside the permitted syscall
     * origin set and the filter answers EPERM. */
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_syscall_start,
                        (uintptr_t) kbox_syscall_trap_host_syscall_end) < 0)
        return -1;
#elif defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_futex_wait_start,
                        (uintptr_t) kbox_syscall_trap_host_futex_wait_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_futex_wake_start,
                        (uintptr_t) kbox_syscall_trap_host_futex_wake_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_exit_group_start,
                        (uintptr_t) kbox_syscall_trap_host_exit_group_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_execve_start,
                        (uintptr_t) kbox_syscall_trap_host_execve_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_execveat_start,
                        (uintptr_t) kbox_syscall_trap_host_execveat_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_clone_start,
                        (uintptr_t) kbox_syscall_trap_host_clone_end) < 0)
        return -1;
    if (append_ip_range(out, cap, &n,
                        (uintptr_t) kbox_syscall_trap_host_clone3_start,
                        (uintptr_t) kbox_syscall_trap_host_clone3_end) < 0)
        return -1;
    if (append_ip_range(
            out, cap, &n,
            (uintptr_t) kbox_syscall_trap_host_rt_sigprocmask_unblock_start,
            (uintptr_t) kbox_syscall_trap_host_rt_sigprocmask_unblock_end) < 0)
        return -1;
#else
    return -1;
#endif

    {
        /* kbox is dynamically linked, so its worker threads issue syscalls
         * from libc/libgcc/vdso mappings.  Those ranges are collected once and
         * cached: this function also runs from inside the SIGSYS handler when
         * an exec installs a new filter, and reading /proc/self/maps there
         * (fopen/malloc) deadlocks against the interrupted thread's locks. */
        static struct kbox_syscall_trap_ip_range cached[24];
        static size_t cached_count;
        enum kbox_maps_cache_state {
            KBOX_MAPS_CACHE_EMPTY = 0,
            KBOX_MAPS_CACHE_READY = 1,
        };
        static enum kbox_maps_cache_state cached_state = KBOX_MAPS_CACHE_EMPTY;

        if (__atomic_load_n(&cached_state, __ATOMIC_ACQUIRE) !=
            KBOX_MAPS_CACHE_READY) {
            FILE *maps = fopen("/proc/self/maps", "r");
            char mline[512];

            if (maps) {
                while (fgets(mline, sizeof(mline), maps) &&
                       cached_count < 24) {
                    unsigned long ms, me;
                    char mperms[8];

                    if (sscanf(mline, "%lx-%lx %7s", &ms, &me, mperms) != 3)
                        continue;
                    if (mperms[2] != 'x')
                        continue;
                    if (!strchr(mline, '/') && !strstr(mline, "[vdso]"))
                        continue;
                    cached[cached_count].start = (uintptr_t) ms;
                    cached[cached_count].end = (uintptr_t) me;
                    cached_count++;
                }
                fclose(maps);
            }
            __atomic_store_n(&cached_state, KBOX_MAPS_CACHE_READY,
                             __ATOMIC_RELEASE);
        }

        for (size_t ci = 0; ci < cached_count; ci++)
            (void) append_ip_range(out, cap, &n, cached[ci].start,
                                   cached[ci].end);
    }

    if (trap_thread_tramp_page)
        (void) append_ip_range(out, cap, &n,
                               (uintptr_t) trap_thread_tramp_page,
                               (uintptr_t) trap_thread_tramp_page +
                                   KBOX_THREAD_TRAMP_SLOTS *
                                       KBOX_THREAD_TRAMP_STRIDE);
    *count = n;
    return 0;
}

int kbox_syscall_regs_from_sigsys(const siginfo_t *info,
                                  const void *ucontext_ptr,
                                  struct kbox_syscall_regs *out)
{
    const ucontext_t *uc = ucontext_ptr;

    if (!info || !ucontext_ptr || !out)
        return -1;
    if (info->si_signo != SIGSYS)
        return -1;

    memset(out, 0, sizeof(*out));


#if defined(__x86_64__)
    out->nr = (info->si_syscall != 0) ? info->si_syscall
                                      : (int) uc->uc_mcontext.gregs[REG_RAX];
    out->instruction_pointer = (uint64_t) uc->uc_mcontext.gregs[REG_RIP];

    if (getenv("KBOX_EXEC_DEBUG") && (out->nr == 63 || out->nr == 83 || out->nr == 59))
        fprintf(stderr, "EXECDBG trap pid=%d nr=%d ip=%llx\n",
                (int) getpid(), out->nr,
                (unsigned long long) out->instruction_pointer);
    out->args[0] = (uint64_t) uc->uc_mcontext.gregs[REG_RDI];


    out->args[1] = (uint64_t) uc->uc_mcontext.gregs[REG_RSI];
    out->args[2] = (uint64_t) uc->uc_mcontext.gregs[REG_RDX];
    out->args[3] = (uint64_t) uc->uc_mcontext.gregs[REG_R10];
    out->args[4] = (uint64_t) uc->uc_mcontext.gregs[REG_R8];
    out->args[5] = (uint64_t) uc->uc_mcontext.gregs[REG_R9];
    return 0;
#elif defined(__aarch64__)
    out->nr = (info->si_syscall != 0) ? info->si_syscall
                                      : (int) uc->uc_mcontext.regs[8];
    out->instruction_pointer = (uint64_t) uc->uc_mcontext.pc;
    out->args[0] = (uint64_t) uc->uc_mcontext.regs[0];
    out->args[1] = (uint64_t) uc->uc_mcontext.regs[1];
    out->args[2] = (uint64_t) uc->uc_mcontext.regs[2];
    out->args[3] = (uint64_t) uc->uc_mcontext.regs[3];
    out->args[4] = (uint64_t) uc->uc_mcontext.regs[4];
    out->args[5] = (uint64_t) uc->uc_mcontext.regs[5];
    return 0;
#elif defined(__riscv) && __riscv_xlen == 64
    out->nr = (info->si_syscall != 0) ? info->si_syscall
                                      : (int) uc->uc_mcontext.__gregs[17];
    out->instruction_pointer = (uint64_t) uc->uc_mcontext.__gregs[0];
    out->args[0] = (uint64_t) uc->uc_mcontext.__gregs[10];
    out->args[1] = (uint64_t) uc->uc_mcontext.__gregs[11];
    out->args[2] = (uint64_t) uc->uc_mcontext.__gregs[12];
    out->args[3] = (uint64_t) uc->uc_mcontext.__gregs[13];
    out->args[4] = (uint64_t) uc->uc_mcontext.__gregs[14];
    out->args[5] = (uint64_t) uc->uc_mcontext.__gregs[15];
    return 0;
#else
    (void) uc;
    return -1;
#endif
}

int kbox_syscall_request_from_sigsys(struct kbox_syscall_request *out,
                                     pid_t pid,
                                     const siginfo_t *info,
                                     const void *ucontext_ptr,
                                     const struct kbox_guest_mem *guest_mem)
{
    struct kbox_syscall_regs regs;
    struct kbox_guest_mem current_guest_mem;

    if (kbox_syscall_regs_from_sigsys(info, ucontext_ptr, &regs) < 0)
        return -1;
    if (!guest_mem) {
        current_guest_mem.ops = &kbox_current_guest_mem_ops;
        current_guest_mem.opaque = 0;
        guest_mem = &current_guest_mem;
    }
    return kbox_syscall_request_init_from_regs(out, KBOX_SYSCALL_SOURCE_TRAP,
                                               pid, 0, &regs, guest_mem);
}

int kbox_syscall_dispatch_sigsys(struct kbox_supervisor_ctx *ctx,
                                 pid_t pid,
                                 const siginfo_t *info,
                                 void *ucontext_ptr)
{
    struct kbox_syscall_trap_runtime runtime;

    if (kbox_syscall_trap_runtime_init(&runtime, ctx, NULL) < 0)
        return -1;
    runtime.pid = pid;
    return kbox_syscall_trap_handle(&runtime, info, ucontext_ptr);
}

int kbox_syscall_trap_runtime_init(struct kbox_syscall_trap_runtime *runtime,
                                   struct kbox_supervisor_ctx *ctx,
                                   const struct kbox_syscall_trap_ops *ops)
{
    if (!runtime || !ctx)
        return -1;

    memset(runtime, 0, sizeof(*runtime));
    trap_service_transition(runtime, KBOX_TRAP_SERVICE_STOPPED);
    kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_UNINSTALLED);
    kbox_trap_signal_transition(runtime, KBOX_TRAP_SIGNAL_IDLE);
    kbox_trap_sigmask_transition(runtime, KBOX_TRAP_SIGMASK_UNTRACKED);
    runtime->ctx = ctx;
    runtime->ops = ops ? ops : &direct_trap_ops;
    runtime->pid = getpid();
    runtime->wake_fd = -1;
    return 0;
}

static int64_t host_syscall_from_request(const struct kbox_syscall_request *req)
{
    long ret;

    if (!req)
        return -EINVAL;

    errno = 0;
    ret = syscall((long) req->nr, (unsigned long) req->args[0],
                  (unsigned long) req->args[1], (unsigned long) req->args[2],
                  (unsigned long) req->args[3], (unsigned long) req->args[4],
                  (unsigned long) req->args[5]);
    if (ret < 0)
        return -errno;
    return (int64_t) ret;
}

static int host_syscall_requires_guest_thread(
    const struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req)
{
    const struct kbox_host_nrs *h;
    int nr;

    if (!ctx || !ctx->host_nrs || !req)
        return 1;

    h = ctx->host_nrs;
    nr = req->nr;

    if (nr == h->execve || nr == h->execveat || nr == h->exit ||
        nr == h->exit_group || nr == h->rt_sigprocmask ||
        nr == h->rt_sigaltstack || nr == h->clone3 || nr == h->clone ||
        nr == h->fork || nr == h->vfork) {
        return 1;
    }

    return 0;
}

void kbox_syscall_trap_runtime_set_wake_fd(
    struct kbox_syscall_trap_runtime *runtime,
    int wake_fd)
{
    if (!runtime)
        return;
    runtime->wake_fd = wake_fd;
    runtime->owns_wake_fd = 0;
}

int kbox_syscall_trap_runtime_capture(struct kbox_syscall_trap_runtime *runtime,
                                      const struct kbox_syscall_request *req)
{
    if (!runtime || !req)
        return -1;
    if (!kbox_trap_ipc_try_transition(runtime, KBOX_TRAP_IPC_IDLE,
                                      KBOX_TRAP_IPC_REQUEST_PENDING))
        return -1;

    runtime->pending_request = *req;
    __atomic_store_n(&runtime->has_pending_request, 1, __ATOMIC_RELEASE);

    if (runtime->wake_fd >= 0) {
        uint64_t wake_value = 1;
        ssize_t wr;

        if (kbox_syscall_trap_service_running(runtime)) {
            wr = trap_host_write(runtime->wake_fd, &wake_value,
                                 sizeof(wake_value));
        } else {
            wr = write(runtime->wake_fd, &wake_value, sizeof(wake_value));
        }
        if (wr >= 0)
            return 0;
        if (kbox_syscall_trap_service_running(runtime)) {
            if (wr == -EAGAIN || wr == -EWOULDBLOCK)
                return 0;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return 0;
        }
        return -1;
    }

    return kbox_syscall_trap_service_running(runtime)
               ? trap_host_futex_wake(&runtime->has_pending_request)
               : 0;
}

int kbox_syscall_trap_runtime_take_pending(
    struct kbox_syscall_trap_runtime *runtime,
    struct kbox_syscall_request *out)
{
    if (!runtime || !out || !kbox_trap_ipc_is(runtime, KBOX_TRAP_IPC_REQUEST_PENDING) ||
        !__atomic_load_n(&runtime->has_pending_request, __ATOMIC_ACQUIRE))
        return -1;

    *out = runtime->pending_request;
    __atomic_store_n(&runtime->has_pending_request, 0, __ATOMIC_RELEASE);
    kbox_trap_ipc_transition(runtime, KBOX_TRAP_IPC_DISPATCHING);
    return 0;
}

int kbox_syscall_trap_runtime_complete(
    struct kbox_syscall_trap_runtime *runtime,
    const struct kbox_dispatch *dispatch)
{
    if (!runtime || !dispatch)
        return -1;
    if (!kbox_trap_ipc_is(runtime, KBOX_TRAP_IPC_DISPATCHING))
        return -1;

    runtime->pending_dispatch = *dispatch;
    runtime->last_dispatch = *dispatch;
    runtime->last_dispatch_state = KBOX_CACHE_VALID;
    /* Publish the state transition before the wake flag.  The waiter's
     * acquire load of has_pending_dispatch synchronizes with the release
     * store below, so by the time it returns, RESPONSE_READY and the
     * pending dispatch are visible.  Publishing the flag first let a
     * preempted service thread expose the flag while ipc_state was still
     * DISPATCHING; under load the waiter then failed take_dispatch and
     * the trap handler exited 127. */
    kbox_trap_ipc_transition(runtime, KBOX_TRAP_IPC_RESPONSE_READY);
    __atomic_store_n(&runtime->has_pending_dispatch, 1, __ATOMIC_RELEASE);
    if (trap_futex_wake(&runtime->has_pending_dispatch) < 0)
        return -1;
    return 0;
}

int kbox_syscall_trap_runtime_take_dispatch(
    struct kbox_syscall_trap_runtime *runtime,
    struct kbox_dispatch *out)
{
    if (!runtime || !out ||
        !kbox_trap_ipc_is(runtime, KBOX_TRAP_IPC_RESPONSE_READY) ||
        !__atomic_load_n(&runtime->has_pending_dispatch, __ATOMIC_ACQUIRE))
        return -1;

    *out = runtime->pending_dispatch;
    __atomic_store_n(&runtime->has_pending_dispatch, 0, __ATOMIC_RELEASE);
    kbox_trap_ipc_transition(runtime, KBOX_TRAP_IPC_IDLE);
    return 0;
}

int kbox_syscall_trap_active_dispatch(const struct kbox_syscall_request *req,
                                      struct kbox_dispatch *out)
{
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();

    if (!runtime || !req || !out || !runtime->ctx || !kbox_syscall_trap_service_running(runtime))
        return -1;
    if (kbox_syscall_trap_runtime_capture(runtime, req) < 0)
        return -1;
    if (wait_for_pending_dispatch(runtime) < 0)
        return -1;
    return kbox_syscall_trap_runtime_take_dispatch(runtime, out);
}

pid_t kbox_syscall_trap_active_pid(void)
{
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();

    if (!runtime)
        return (pid_t) -1;
    return runtime->pid;
}

int kbox_syscall_trap_active_service_running(void)
{
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();

    return kbox_syscall_trap_service_running(runtime);
}

int kbox_syscall_trap_runtime_dispatch_pending(
    struct kbox_syscall_trap_runtime *runtime,
    struct kbox_dispatch *out)
{
    struct kbox_syscall_request req;
    struct kbox_dispatch dispatch;

    if (!runtime || !runtime->ctx)
        return -1;
    if (kbox_syscall_trap_runtime_take_pending(runtime, &req) < 0)
        return -1;

    struct kbox_trap_thread_state *prev_override =
        trap_dispatch_override_push(runtime->thread_state);
    dispatch = kbox_dispatch_request(runtime->ctx, &req);
    trap_dispatch_override_pop(prev_override);
    if (dispatch.kind == KBOX_DISPATCH_CONTINUE &&
        !host_syscall_requires_guest_thread(runtime->ctx, &req)) {
        int64_t ret = host_syscall_from_request(&req);

        if (ret < 0)
            dispatch = kbox_dispatch_errno((int) -ret);
        else
            dispatch = kbox_dispatch_value(ret);
    }
    if (kbox_syscall_trap_runtime_complete(runtime, &dispatch) < 0)
        return -1;
    if (out)
        *out = dispatch;
    return 0;
}

static void *trap_service_thread_main(void *opaque)
{
    struct kbox_syscall_trap_runtime *runtime = opaque;

    while (runtime &&
           !kbox_syscall_trap_service_should_stop(runtime)) {
        if (runtime->wake_fd >= 0) {
            uint64_t wake_value = 0;
            ssize_t rd;

            rd = read(runtime->wake_fd, &wake_value, sizeof(wake_value));
            if (rd < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (rd == 0)
                break;
        } else if (runtime->sqpoll) {
            /* SQPOLL mode (io_uring paradigm): the service thread
             * busy-polls has_pending_request without ever sleeping.
             * Eliminates all futex scheduling latency at the cost of
             * dedicating one CPU core.  Use for latency-critical
             * workloads or benchmarking.
             */
            while (!kbox_syscall_trap_service_should_stop(runtime) &&
                   !__atomic_load_n(&runtime->has_pending_request,
                                    __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__)
                __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
                __asm__ volatile("yield" ::: "memory");
#endif
            }
            if (kbox_syscall_trap_service_should_stop(runtime))
                break;
        } else {
            /* Spin briefly before futex to catch back-to-back requests
             * without a kernel round-trip.
             */
            for (int i = 0; i < 1024; i++) {
                if (__atomic_load_n(&runtime->has_pending_request,
                                    __ATOMIC_ACQUIRE))
                    goto dispatch;
                if (kbox_syscall_trap_service_should_stop(runtime))
                    break;
#if defined(__x86_64__)
                __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
                __asm__ volatile("yield" ::: "memory");
#endif
            }
            while (!kbox_syscall_trap_service_should_stop(runtime) &&
                   !__atomic_load_n(&runtime->has_pending_request,
                                    __ATOMIC_ACQUIRE)) {
                if (syscall(SYS_futex, &runtime->has_pending_request,
                            FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0) < 0 &&
                    errno != EINTR && errno != EAGAIN)
                    break;
            }
            if (kbox_syscall_trap_service_should_stop(runtime))
                break;
        }

    dispatch:
        while (
            __atomic_load_n(&runtime->has_pending_request, __ATOMIC_ACQUIRE)) {
            if (kbox_syscall_trap_runtime_dispatch_pending(runtime, NULL) < 0)
                break;
        }
    }

    return NULL;
}

int kbox_syscall_trap_runtime_service_start(
    struct kbox_syscall_trap_runtime *runtime)
{
    if (!runtime)
        return -1;
    if (kbox_syscall_trap_service_running(runtime))
        return 0;
    {
        enum kbox_trap_service_state st =
            (enum kbox_trap_service_state) __atomic_load_n(
                &runtime->service_state, __ATOMIC_ACQUIRE);
        if (st == KBOX_TRAP_SERVICE_STARTING ||
            st == KBOX_TRAP_SERVICE_STOPPING ||
            st == KBOX_TRAP_SERVICE_ORPHANED)
            return -1;
    }

    trap_service_transition(runtime, KBOX_TRAP_SERVICE_STARTING);
    if (pthread_create(&runtime->service_thread, NULL, trap_service_thread_main,
                       runtime) != 0) {
        trap_service_transition(runtime, KBOX_TRAP_SERVICE_STOPPED);
        return -1;
    }

    trap_service_transition(runtime, KBOX_TRAP_SERVICE_RUNNING);
    return 0;
}

int kbox_syscall_trap_runtime_service_stop(
    struct kbox_syscall_trap_runtime *runtime)
{
    if (!runtime)
        return -1;
    if (!kbox_syscall_trap_service_running(runtime))
        return 0;
    trap_service_transition(runtime, KBOX_TRAP_SERVICE_STOPPING);

    if (runtime->wake_fd >= 0) {
        uint64_t wake_value = 1;
        ssize_t wr = write(runtime->wake_fd, &wake_value, sizeof(wake_value));
        (void) wr;
    } else {
        (void) trap_futex_wake(&runtime->has_pending_request);
    }
    if (pthread_join(runtime->service_thread, NULL) != 0) {
        trap_service_transition(runtime, KBOX_TRAP_SERVICE_RUNNING);
        return -1;
    }

    trap_service_transition(runtime, KBOX_TRAP_SERVICE_STOPPED);
    kbox_trap_ipc_transition(runtime, KBOX_TRAP_IPC_IDLE);
    __atomic_store_n(&runtime->has_pending_request, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&runtime->has_pending_dispatch, 0, __ATOMIC_RELEASE);
    if (runtime->owns_wake_fd && runtime->wake_fd >= 0) {
        close(runtime->wake_fd);
        runtime->wake_fd = -1;
        runtime->owns_wake_fd = 0;
    }
    return 0;
}

int kbox_syscall_trap_handle(struct kbox_syscall_trap_runtime *runtime,
                             const siginfo_t *info,
                             void *ucontext_ptr)
{
    struct kbox_syscall_request req;
    struct kbox_dispatch dispatch;

    if (!runtime || !runtime->ctx || !runtime->ops || !runtime->ops->execute) {
        return -1;
    }

    if (runtime->pid != getpid()) {
        /* A forked child inherits this runtime but none of its threads, so the
         * service thread that would answer requests does not exist here.
         * Rebind the runtime to this process and dispatch inline. */
        runtime->pid = getpid();
        runtime->ops = &direct_trap_ops;
        {
            struct kbox_guest_mem orphan_guest_mem;
            memset(&orphan_guest_mem, 0, sizeof(orphan_guest_mem));
            orphan_guest_mem.ops = &kbox_current_guest_mem_ops;
            orphan_guest_mem.opaque = 0;
            kbox_guest_mem_bind_ctx(runtime->ctx, &orphan_guest_mem,
                                    getpid());
        }

        /* The inherited service thread does not exist in this process, so a
         * request posted to it would never be answered (measured: the child
         * blocks in wait_for_pending_dispatch).  Dispatch inline instead:
         * direct_trap_execute() only takes the capture/wait path while
         * service_running is set. */
        trap_service_transition(runtime, KBOX_TRAP_SERVICE_ORPHANED);
        kbox_trap_ipc_transition(runtime, KBOX_TRAP_IPC_IDLE);
        __atomic_store_n(&runtime->has_pending_request, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&runtime->has_pending_dispatch, 0, __ATOMIC_RELEASE);
        runtime->active_ucontext = NULL;
        kbox_trap_signal_transition(runtime, KBOX_TRAP_SIGNAL_IDLE);
        runtime->sqpoll = 0;
        runtime->wake_fd = -1;
        runtime->owns_wake_fd = 0;

        /* Remember that this process is a forked guest child: it has kbox's
         * address space but none of LKL's kernel threads. */
        runtime->ctx->orphan_child_pid = getpid();
        kbox_exec_mode_transition(runtime->ctx, KBOX_EXEC_MODE_ORPHAN_DIRECT);
    }


    if (kbox_syscall_request_from_sigsys(&req, runtime->pid, info, ucontext_ptr,
                                         NULL) < 0) {
        return -1;
    }

    struct kbox_trap_thread_state *handle_th =
        trap_thread_from_override_or_tid();

    runtime->last_request = req;
    runtime->last_request_state = KBOX_CACHE_VALID;
    runtime->active_ucontext = ucontext_ptr;
    if (handle_th)
        handle_th->active_ucontext = ucontext_ptr;
    kbox_trap_signal_transition(runtime, KBOX_TRAP_SIGNAL_DISPATCHING);
    if (handle_th)
        handle_th->signal_state = KBOX_TRAP_SIGNAL_DISPATCHING;
    if (runtime->ops->execute(runtime, &req, &dispatch) < 0) {
        runtime->active_ucontext = NULL;
        if (handle_th)
            handle_th->active_ucontext = NULL;
        kbox_trap_signal_transition(runtime, KBOX_TRAP_SIGNAL_IDLE);
        if (handle_th)
            handle_th->signal_state = KBOX_TRAP_SIGNAL_IDLE;
        return -1;
    }
    runtime->last_dispatch = dispatch;
    runtime->last_dispatch_state = KBOX_CACHE_VALID;
    /* The kernel clobbers RAX with -ENOSYS when delivering SIGSYS for
     * SECCOMP_RET_TRAP.  Restore the original syscall number so that
     * host_syscall() (called for CONTINUE dispatches) reads the correct nr.
     */
#if defined(__x86_64__)
    ((ucontext_t *) ucontext_ptr)->uc_mcontext.gregs[REG_RAX] = (greg_t) req.nr;
#endif
    if (kbox_syscall_result_to_sigsys(ucontext_ptr, &dispatch) < 0) {
        runtime->active_ucontext = NULL;
        if (handle_th)
            handle_th->active_ucontext = NULL;
        kbox_trap_signal_transition(runtime, KBOX_TRAP_SIGNAL_IDLE);
        if (handle_th)
            handle_th->signal_state = KBOX_TRAP_SIGNAL_IDLE;
        return -1;
    }
    runtime->active_ucontext = NULL;
    if (handle_th)
        handle_th->active_ucontext = NULL;
    kbox_trap_signal_transition(runtime, KBOX_TRAP_SIGNAL_IDLE);
    if (handle_th)
        handle_th->signal_state = KBOX_TRAP_SIGNAL_IDLE;
    return 0;
}

#if defined(__x86_64__)
#define KBOX_GMM_MAX 160
struct kbox_gmm_seg {
    uint64_t start;
    uint64_t end;
    int prot;
    int shared;
    uint64_t offset;
    uint32_t dev_major;
    uint32_t dev_minor;
    uint64_t inode;
};
struct kbox_gmm_cmd {
    uint32_t op;
    uint32_t prot;
    uint32_t shared;
    uint32_t pad;
    uint64_t addr;
    uint64_t len;
    uint64_t offset;
    uint32_t advice;
    uint32_t pad2;
};
#define KBOX_GMM_OP_MMAP 1
#define KBOX_GMM_OP_MPROTECT 2
#define KBOX_GMM_OP_MUNMAP 3
#define KBOX_GMM_OP_BRK 4
#define KBOX_GMM_OP_MMAP_FILE 5
#define KBOX_GMM_OP_MADVISE 6

static struct kbox_gmm_seg g_gmm_rt[KBOX_GMM_MAX];
static int g_gmm_rt_count;
static int g_gmm_rt_ready;
static struct kbox_gmm_seg g_gmm_base[KBOX_GMM_MAX];
static int g_gmm_base_count;
static uint64_t g_gmm_parent_sp;
static uint64_t g_gmm_parent_brk;

static int64_t gmm_host_syscall(long nr, uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5);

#define KBOX_VMA_FD_MAX 128
struct kbox_vma_fd_entry {
    uint64_t start;
    uint64_t end;
    uint64_t offset;
    uint64_t inode;
    uint32_t dev_major;
    uint32_t dev_minor;
    int prot;
    int shared;
    int fd;
};
static struct kbox_vma_fd_entry g_vma_fd[KBOX_VMA_FD_MAX];
static int g_vma_fd_count;
#define KBOX_MADV_MAX 64
struct kbox_madv_entry {
    uint64_t start;
    uint64_t end;
    int advice;
};
static struct kbox_madv_entry g_madv[KBOX_MADV_MAX];
static int g_madv_count;
static int g_madv_next;

static void vma_fd_remove_range(uint64_t addr, uint64_t len)
{
    uint64_t end = addr + len;
    for (int i = 0; i < g_vma_fd_count;) {
        struct kbox_vma_fd_entry *e = &g_vma_fd[i];
        if (e->end <= addr || e->start >= end) {
            i++;
            continue;
        }
        if (addr <= e->start && end >= e->end) {
            g_vma_fd[i] = g_vma_fd[--g_vma_fd_count];
            continue;
        }
        if (addr > e->start && end < e->end) {
            if (g_vma_fd_count < KBOX_VMA_FD_MAX) {
                struct kbox_vma_fd_entry right = *e;
                right.start = end;
                right.offset += end - e->start;
                g_vma_fd[g_vma_fd_count++] = right;
            }
            e->end = addr;
            i++;
            continue;
        }
        if (addr <= e->start) {
            e->offset += end - e->start;
            e->start = end;
            i++;
            continue;
        }
        e->end = addr;
        i++;
    }
}

static int madv_is_persistent(int advice)
{
    switch (advice) {
    case MADV_DONTFORK:
    case MADV_DOFORK:
#ifdef MADV_WIPEONFORK
    case MADV_WIPEONFORK:
#endif
#ifdef MADV_KEEPONFORK
    case MADV_KEEPONFORK:
#endif
    case MADV_HUGEPAGE:
    case MADV_NOHUGEPAGE:
    case MADV_DONTDUMP:
    case MADV_DODUMP:
    case MADV_MERGEABLE:
    case MADV_UNMERGEABLE:
        return 1;
    default:
        return 0;
    }
}

static void vma_madv_record(uint64_t addr, uint64_t len, int advice)
{
    if (!madv_is_persistent(advice) || len == 0)
        return;
    int idx;
    if (g_madv_count < KBOX_MADV_MAX) {
        idx = g_madv_count++;
    } else {
        idx = g_madv_next;
        g_madv_next = (g_madv_next + 1) % KBOX_MADV_MAX;
    }
    g_madv[idx].start = addr;
    g_madv[idx].end = addr + len;
    g_madv[idx].advice = advice;
}

static struct kbox_vma_fd_entry *vma_fd_cover(uint64_t addr)
{
    for (int i = 0; i < g_vma_fd_count; i++) {
        if (g_vma_fd[i].start <= addr && addr < g_vma_fd[i].end)
            return &g_vma_fd[i];
    }
    return NULL;
}

void kbox_vma_registry_on_syscall(long nr, uint64_t a0, uint64_t a1,
                                  uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, int64_t ret)
{
    (void) a5;
#if defined(__x86_64__)
    if (nr == __NR_mmap && ret >= 0) {
        uint64_t start = (uint64_t) ret;
        uint64_t len = a1;
        int64_t dupfd;
        if (len == 0)
            return;
        vma_fd_remove_range(start, len);
        if ((a3 & MAP_ANONYMOUS) != 0 || (int64_t) (int32_t) a4 < 0)
            return;
        if (g_vma_fd_count >= KBOX_VMA_FD_MAX)
            return;
        dupfd = gmm_host_syscall(__NR_fcntl, a4, F_DUPFD_CLOEXEC, 9000, 0, 0,
                                 0);
        if (dupfd < 0)
            dupfd = gmm_host_syscall(__NR_fcntl, a4, F_DUPFD_CLOEXEC, 0, 0, 0,
                                     0);
        if (dupfd < 0)
            return;
        struct stat st;
        memset(&st, 0, sizeof(st));
        if (gmm_host_syscall(__NR_fstat, (uint64_t) dupfd,
                             (uint64_t) (uintptr_t) &st, 0, 0, 0, 0) != 0) {
            (void) gmm_host_syscall(__NR_close, (uint64_t) dupfd, 0, 0, 0, 0,
                                    0);
            return;
        }
        struct kbox_vma_fd_entry *e = &g_vma_fd[g_vma_fd_count++];
        e->start = start;
        e->end = start + len;
        e->offset = a5;
        e->dev_major = (uint32_t) major(st.st_dev);
        e->dev_minor = (uint32_t) minor(st.st_dev);
        e->inode = (uint64_t) st.st_ino;
        e->prot = (int) a2;
        e->shared = (a3 & (MAP_SHARED | MAP_SHARED_VALIDATE)) != 0;
        e->fd = (int) dupfd;
    } else if (nr == __NR_munmap && ret == 0) {
        vma_fd_remove_range(a0, a1);
    } else if (nr == __NR_mprotect && ret == 0) {
        uint64_t end = a0 + a1;
        for (int i = 0; i < g_vma_fd_count; i++) {
            if (g_vma_fd[i].start < end && g_vma_fd[i].end > a0)
                g_vma_fd[i].prot = (int) a2;
        }
    } else if (nr == __NR_mremap && ret >= 0) {
        struct kbox_vma_fd_entry *old = vma_fd_cover(a0);
        struct kbox_vma_fd_entry save;
        int have = 0;
        if (old) {
            save = *old;
            save.offset += a0 - old->start;
            save.start = (uint64_t) ret;
            save.end = (uint64_t) ret + a2;
            have = 1;
        }
        if ((a3 & MREMAP_DONTUNMAP) == 0)
            vma_fd_remove_range(a0, a1);
        if (have && g_vma_fd_count < KBOX_VMA_FD_MAX)
            g_vma_fd[g_vma_fd_count++] = save;
    } else if (nr == __NR_madvise && ret == 0) {
        vma_madv_record(a0, a1, (int) a2);
    }
#else
    (void) nr; (void) a0; (void) a1; (void) a2; (void) a3; (void) a4; (void) ret;
#endif
}

static int64_t gmm_host_syscall(long nr, uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5)
{
    return kbox_syscall_trap_host_syscall6(nr, a0, a1, a2, a3, a4, a5);
}

/* Parse /proc/self/maps into GVMA segments, subtracting runtime mappings.
 * A segment containing parent_sp (the suspended parent's kbox stack) is not
 * guest-visible in the child for sync purposes. */
static int gmm_read_maps(struct kbox_gmm_seg *out, int cap)
{
    static char buf[65536];
    int fd;
    size_t total = 0;
    int count = 0;
    const char *p;
    const char *end;
    uint64_t sp = g_gmm_parent_sp;

    fd = (int) gmm_host_syscall(__NR_openat, (uint64_t) (intptr_t) AT_FDCWD,
                                (uint64_t) (uintptr_t) "/proc/self/maps",
                                (uint64_t) O_RDONLY, 0, 0, 0);
    if (fd < 0)
        return 0;
    while (total + 1 < sizeof(buf)) {
        int64_t n = gmm_host_syscall(__NR_read, (uint64_t) fd,
                                     (uint64_t) (uintptr_t) (buf + total),
                                     (uint64_t) (sizeof(buf) - 1 - total), 0,
                                     0, 0);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            break;
        total += (size_t) n;
    }
    (void) gmm_host_syscall(__NR_close, (uint64_t) fd, 0, 0, 0, 0, 0);
    buf[total] = '\0';
    p = buf;
    end = buf + total;
    while (p < end && *p) {
        uint64_t s = 0, e = 0;
        char perms[5] = {0, 0, 0, 0, 0};
        const char *line_end = p;
        while (line_end < end && *line_end != '\n')
            line_end++;
        {
            const char *q = p;
            int digits = 0;
            while (q < line_end && *q != '-') {
                char c = *q++;
                int v;
                if (c >= '0' && c <= '9') v = c - '0';
                else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                else break;
                s = (s << 4) | (uint64_t) v;
                digits++;
            }
            if (digits == 0 || q >= line_end || *q != '-') {
                p = line_end < end ? line_end + 1 : end;
                continue;
            }
            q++;
            digits = 0;
            while (q < line_end && *q != ' ') {
                char c = *q++;
                int v;
                if (c >= '0' && c <= '9') v = c - '0';
                else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                else break;
                e = (e << 4) | (uint64_t) v;
                digits++;
            }
            if (digits == 0)
                e = s;
            while (q < line_end && *q == ' ')
                q++;
            if (q + 4 <= line_end) {
                for (int i = 0; i < 4; i++)
                    perms[i] = q[i];
            }
        }
        p = line_end < end ? line_end + 1 : end;
        if (e <= s)
            continue;
        {
            int prot = 0;
            if (perms[0] == 'r') prot |= PROT_READ;
            if (perms[1] == 'w') prot |= PROT_WRITE;
            if (perms[2] == 'x') prot |= PROT_EXEC;
            int shared = perms[3] == 's';
            uint64_t off = 0, ino = 0;
            uint32_t dmaj = 0, dmin = 0;
            {
                const char *r = p;
                while (r < line_end && *r != ' ') r++;
                while (r < line_end && *r == ' ') r++;
                if (r + 4 <= line_end) r += 4;
                while (r < line_end && *r == ' ') r++;
                while (r < line_end && *r != ' ') {
                    char c = *r++;
                    int v;
                    if (c >= '0' && c <= '9') v = c - '0';
                    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                    else break;
                    off = (off << 4) | (uint64_t) v;
                }
                while (r < line_end && *r == ' ') r++;
                while (r < line_end && *r != ':' && *r != ' ') {
                    char c = *r++;
                    int v;
                    if (c >= '0' && c <= '9') v = c - '0';
                    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                    else break;
                    dmaj = (dmaj << 4) | (uint32_t) v;
                }
                if (r < line_end && *r == ':') r++;
                while (r < line_end && *r != ' ') {
                    char c = *r++;
                    int v;
                    if (c >= '0' && c <= '9') v = c - '0';
                    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                    else break;
                    dmin = (dmin << 4) | (uint32_t) v;
                }
                while (r < line_end && *r == ' ') r++;
                while (r < line_end && *r >= '0' && *r <= '9') {
                    ino = ino * 10 + (uint64_t) (*r - '0');
                    r++;
                }
            }
            struct kbox_gmm_seg pieces[KBOX_GMM_MAX];
            int np = 0;
            pieces[np++] = (struct kbox_gmm_seg) {s, e, prot, shared, off,
                                                   dmaj, dmin, ino};
            for (int ri = 0; ri < g_gmm_rt_count && np > 0; ri++) {
                uint64_t rs = g_gmm_rt[ri].start;
                uint64_t re = g_gmm_rt[ri].end;
                struct kbox_gmm_seg next[KBOX_GMM_MAX];
                int nn = 0;
                for (int pi = 0; pi < np; pi++) {
                    uint64_t a = pieces[pi].start;
                    uint64_t b = pieces[pi].end;
                    if (re <= a || rs >= b) {
                        if (nn < KBOX_GMM_MAX)
                            next[nn++] = pieces[pi];
                    } else {
                        if (a < rs && nn < KBOX_GMM_MAX)
                            next[nn++] = (struct kbox_gmm_seg) {
                                a, rs, prot, pieces[pi].shared,
                                pieces[pi].offset, pieces[pi].dev_major,
                                pieces[pi].dev_minor, pieces[pi].inode};
                        if (re < b && nn < KBOX_GMM_MAX)
                            next[nn++] = (struct kbox_gmm_seg) {
                                re, b, prot, pieces[pi].shared,
                                pieces[pi].offset + (re - a),
                                pieces[pi].dev_major, pieces[pi].dev_minor,
                                pieces[pi].inode};
                    }
                }
                memcpy(pieces, next, sizeof(pieces[0]) * (size_t) nn);
                np = nn;
            }
            for (int pi = 0; pi < np && count < cap; pi++) {
                uint64_t a = pieces[pi].start;
                uint64_t b = pieces[pi].end;
                if (b <= a)
                    continue;
                if (sp && a <= sp && sp < b)
                    continue; /* parent's active guest/kbox stack */
                out[count] = pieces[pi];
                out[count].start = a;
                out[count].end = b;
                count++;
            }
        }
    }
    return count;
}

void kbox_guest_mm_capture_runtime(void)
{
    struct kbox_gmm_seg tmp[KBOX_GMM_MAX];
    const struct kbox_loader_map_range *lr = NULL;
    size_t ln = 0;
    int n;

    if (g_gmm_rt_ready)
        return;
    ln = kbox_loader_get_all_ranges(&lr);
    g_gmm_rt_count = 0;
    n = gmm_read_maps(tmp, KBOX_GMM_MAX);
    for (int i = 0; i < n; i++) {
        int is_guest = 0;
        for (size_t j = 0; j < ln; j++) {
            uint64_t ls = lr[j].addr;
            uint64_t le = lr[j].addr + lr[j].size;
            if (tmp[i].start < le && tmp[i].end > ls) {
                is_guest = 1;
                break;
            }
        }
        if (is_guest)
            continue;
        if (g_gmm_rt_count < KBOX_GMM_MAX)
            g_gmm_rt[g_gmm_rt_count++] = tmp[i];
    }
    g_gmm_rt_ready = 1;
}

#define GMM_PAGEMAP_SOFT_DIRTY (1ULL << 55)

static volatile unsigned char g_gmm_softdirty_probe_byte;

static int gmm_softdirty_available(void)
{
    const char *v = getenv("KBOX_GMM_SOFTDIRTY");
    long w;
    int fd;
    int pmfd;
    uint64_t ent = 0;
    uint64_t addr;
    int64_t n;

    if (v && strcmp(v, "0") == 0)
        return 0;
    fd = (int) gmm_host_syscall(
        __NR_openat, (uint64_t) (intptr_t) AT_FDCWD,
        (uint64_t) (uintptr_t) "/proc/self/clear_refs",
        (uint64_t) O_WRONLY, 0, 0, 0);
    if (fd < 0)
        return 0;
    w = gmm_host_syscall(__NR_write, (uint64_t) fd,
                         (uint64_t) (uintptr_t) "4\n", 2, 0, 0, 0);
    (void) gmm_host_syscall(__NR_close, (uint64_t) fd, 0, 0, 0, 0, 0);
    if (w != 2)
        return 0;
    g_gmm_softdirty_probe_byte = 1;
    pmfd = (int) gmm_host_syscall(
        __NR_openat, (uint64_t) (intptr_t) AT_FDCWD,
        (uint64_t) (uintptr_t) "/proc/self/pagemap",
        (uint64_t) O_RDONLY, 0, 0, 0);
    if (pmfd < 0)
        return 0;
    addr = (uint64_t) (uintptr_t) &g_gmm_softdirty_probe_byte;
    n = gmm_host_syscall(__NR_pread64, (uint64_t) pmfd,
                         (uint64_t) (uintptr_t) &ent, sizeof(ent),
                         (addr >> 12) * 8ULL, 0, 0);
    (void) gmm_host_syscall(__NR_close, (uint64_t) pmfd, 0, 0, 0, 0, 0);
    return n == (int64_t) sizeof(ent) &&
           (ent & GMM_PAGEMAP_SOFT_DIRTY) != 0;
}

static void gmm_snapshot_baseline(void)
{
    g_vfork_softdirty = gmm_softdirty_available();
    g_gmm_base_count = gmm_read_maps(g_gmm_base, KBOX_GMM_MAX);
}

struct gmm_prof {
    int enabled;
    uint64_t start_ns;
    uint64_t read_ns;
    uint64_t loop_ns;
    uint64_t copy_ns;
    uint64_t copy_bytes;
    uint64_t copy_calls;
    uint64_t max_seg_start;
    uint64_t max_seg_len;
    uint64_t seg_count;
    uint64_t copy_seg_count;
    uint64_t scanned_pages;
    uint64_t dirty_pages;
    int softdirty;
};

static uint64_t gmm_now_ns(void)
{
    struct { long tv_sec; long tv_nsec; } ts;
    (void) gmm_host_syscall(__NR_clock_gettime, 1 /* CLOCK_MONOTONIC */,
                            (uint64_t) (uintptr_t) &ts, 0, 0, 0, 0);
    return (uint64_t) ts.tv_sec * 1000000000ULL + (uint64_t) ts.tv_nsec;
}

static void gmm_prof_append(char *buf, size_t cap, size_t *off,
                            const char *s)
{
    while (*s && *off + 1 < cap)
        buf[(*off)++] = *s++;
}

static void gmm_prof_append_u64(char *buf, size_t cap, size_t *off,
                                uint64_t v)
{
    char tmp[24];
    int n = 0;
    if (v == 0) {
        gmm_prof_append(buf, cap, off, "0");
        return;
    }
    while (v && n < (int) sizeof(tmp)) {
        tmp[n++] = (char) ('0' + (v % 10));
        v /= 10;
    }
    while (n > 0 && *off + 1 < cap)
        buf[(*off)++] = tmp[--n];
}

static void gmm_prof_dump(const struct gmm_prof *pf)
{
    char buf[512];
    size_t off = 0;
    uint64_t total_ns = gmm_now_ns() - pf->start_ns;

    gmm_prof_append(buf, sizeof(buf), &off, "GMMPROF total_us=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, total_ns / 1000);
    gmm_prof_append(buf, sizeof(buf), &off, " read_us=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->read_ns / 1000);
    gmm_prof_append(buf, sizeof(buf), &off, " loop_us=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->loop_ns / 1000);
    gmm_prof_append(buf, sizeof(buf), &off, " copy_us=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->copy_ns / 1000);
    gmm_prof_append(buf, sizeof(buf), &off, " copy_bytes=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->copy_bytes);
    gmm_prof_append(buf, sizeof(buf), &off, " copy_calls=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->copy_calls);
    gmm_prof_append(buf, sizeof(buf), &off, " segs=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->seg_count);
    gmm_prof_append(buf, sizeof(buf), &off, " copy_segs=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->copy_seg_count);
    gmm_prof_append(buf, sizeof(buf), &off, " max_seg=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->max_seg_len);
    gmm_prof_append(buf, sizeof(buf), &off, " max_start=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->max_seg_start);
    gmm_prof_append(buf, sizeof(buf), &off, " softdirty=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, (uint64_t) pf->softdirty);
    gmm_prof_append(buf, sizeof(buf), &off, " scanned=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->scanned_pages);
    gmm_prof_append(buf, sizeof(buf), &off, " dirty=");
    gmm_prof_append_u64(buf, sizeof(buf), &off, pf->dirty_pages);
    gmm_prof_append(buf, sizeof(buf), &off, "\n");
    (void) gmm_host_syscall(__NR_write, 2, (uint64_t) (uintptr_t) buf,
                            (uint64_t) off, 0, 0, 0);
}

static void gmm_pwrite_range(int memfd, uint64_t addr, uint64_t len,
                             struct gmm_prof *pf)
{
    if (pf && pf->enabled) {
        pf->copy_seg_count++;
        if (len > pf->max_seg_len) {
            pf->max_seg_len = len;
            pf->max_seg_start = addr;
        }
    }
    while (len > 0) {
        size_t chunk = len > 65536 ? 65536 : (size_t) len;
        uint64_t t0 = (pf && pf->enabled) ? gmm_now_ns() : 0;
        int64_t n = gmm_host_syscall(__NR_pwrite64, (uint64_t) memfd,
                                     (uint64_t) (uintptr_t) addr,
                                     (uint64_t) chunk, addr, 0, 0);
        if (n == -EINTR)
            continue;
        if (pf && pf->enabled) {
            pf->copy_ns += gmm_now_ns() - t0;
            pf->copy_calls++;
        }
        if (n <= 0)
            break;
        if (pf && pf->enabled)
            pf->copy_bytes += (uint64_t) n;
        addr += (uint64_t) n;
        len -= (uint64_t) n;
    }
}

static int gmm_pagemap_copy(int memfd, uint64_t addr, uint64_t len,
                            struct gmm_prof *pf)
{
    if (pf)
        pf->softdirty = g_vfork_softdirty;
    if (!g_vfork_softdirty)
        return -1;
    int pmfd = (int) gmm_host_syscall(
        __NR_openat, (uint64_t) (intptr_t) AT_FDCWD,
        (uint64_t) (uintptr_t) "/proc/self/pagemap",
        (uint64_t) O_RDONLY, 0, 0, 0);
    if (pmfd < 0)
        return -1;
    uint64_t page_off = addr & 4095ULL;
    uint64_t start = addr & ~4095ULL;
    uint64_t end = addr + len;
    uint64_t total = (end - start + 4095ULL) >> 12;
    uint64_t ents[512];
    uint64_t run_start = 0, run_end = 0;
    int failed = 0;

    for (uint64_t done = 0; done < total && !failed; ) {
        uint64_t chunk = total - done > 512 ? 512 : total - done;
        uint64_t vpn = (start >> 12) + done;
        int64_t n = gmm_host_syscall(__NR_pread64, (uint64_t) pmfd,
                                     (uint64_t) (uintptr_t) ents,
                                     chunk * sizeof(ents[0]), vpn * 8ULL,
                                     0, 0);
        if (n != (int64_t) (chunk * sizeof(ents[0]))) {
            failed = 1;
            break;
        }
        for (uint64_t j = 0; j < chunk; j++) {
            uint64_t pa = addr + ((done + j) << 12);
            if (pa < addr + page_off)
                pa = addr;
            uint64_t pe = pa + 4096;
            if (pe > end)
                pe = end;
            int dirty = (ents[j] & GMM_PAGEMAP_SOFT_DIRTY) != 0;
            if (pf) {
                pf->scanned_pages++;
                if (dirty)
                    pf->dirty_pages++;
            }
            if (dirty) {
                if (run_start == 0) {
                    run_start = pa;
                    run_end = pe;
                } else if (pa == run_end) {
                    run_end = pe;
                } else {
                    gmm_pwrite_range(memfd, run_start, run_end - run_start, pf);
                    run_start = pa;
                    run_end = pe;
                }
            }
        }
        done += chunk;
    }
    if (run_start != 0)
        gmm_pwrite_range(memfd, run_start, run_end - run_start, pf);
    (void) gmm_host_syscall(__NR_close, (uint64_t) pmfd, 0, 0, 0, 0, 0);
    return failed ? -1 : 0;
}

static void gmm_copy_range(int memfd, uint64_t addr, uint64_t len,
                           struct gmm_prof *pf)
{
    if (gmm_pagemap_copy(memfd, addr, len, pf) == 0)
        return;
    gmm_pwrite_range(memfd, addr, len, pf);
}

static int gmm_send_cmd(int cmd_w, int ack_r, const struct kbox_gmm_cmd *c)
{
    const char *p = (const char *) c;
    size_t left = sizeof(*c);
    char ack;

    while (left > 0) {
        int64_t n = gmm_host_syscall(__NR_write, (uint64_t) cmd_w,
                                     (uint64_t) (uintptr_t) p,
                                     (uint64_t) left, 0, 0, 0);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        left -= (size_t) n;
    }
    for (;;) {
        int64_t n = gmm_host_syscall(__NR_read, (uint64_t) ack_r,
                                     (uint64_t) (uintptr_t) &ack, 1, 0, 0,
                                     0);
        if (n == -EINTR)
            continue;
        return n == 1 ? 0 : -1;
    }
}


static int gmm_send_fd(int sock, int fd)
{
    char byte = 'F';
    struct iovec iov;
    struct msghdr msg;
    char cbuf[CMSG_SPACE(sizeof(int))];

    memset(&msg, 0, sizeof(msg));
    memset(cbuf, 0, sizeof(cbuf));
    iov.iov_base = &byte;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
    return gmm_host_syscall(__NR_sendmsg, (uint64_t) sock,
                            (uint64_t) (uintptr_t) &msg, 0, 0, 0, 0) == 1
               ? 0
               : -1;
}

static int gmm_recv_fd(int sock)
{
    char byte;
    struct iovec iov;
    struct msghdr msg;
    char cbuf[CMSG_SPACE(sizeof(int))];

    memset(&msg, 0, sizeof(msg));
    memset(cbuf, 0, sizeof(cbuf));
    iov.iov_base = &byte;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    if (gmm_host_syscall(__NR_recvmsg, (uint64_t) sock,
                         (uint64_t) (uintptr_t) &msg, 0, 0, 0, 0) != 1)
        return -1;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    if (!cm || cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS ||
        cm->cmsg_len < CMSG_LEN(sizeof(int)))
        return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
    return fd;
}

static int gmm_send_file_cmd(int cmd_w, int ack_r, int sock,
                             const struct kbox_gmm_cmd *c, int fd)
{
    const char *p = (const char *) c;
    size_t left = sizeof(*c);
    char ack;

    if (sock < 0 || fd < 0)
        return -1;
    while (left > 0) {
        int64_t n = gmm_host_syscall(__NR_write, (uint64_t) cmd_w,
                                     (uint64_t) (uintptr_t) p,
                                     (uint64_t) left, 0, 0, 0);
        if (n == -EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        left -= (size_t) n;
    }
    if (gmm_send_fd(sock, fd) < 0)
        return -1;
    for (;;) {
        int64_t n = gmm_host_syscall(__NR_read, (uint64_t) ack_r,
                                     (uint64_t) (uintptr_t) &ack, 1, 0, 0,
                                     0);
        if (n == -EINTR)
            continue;
        return n == 1 ? 0 : -1;
    }
}

static int gmm_find_fd_for_seg(const struct kbox_gmm_seg *seg)
{
    if (!seg || (seg->inode == 0 && seg->dev_major == 0 && seg->dev_minor == 0))
        return -1;
    for (int i = 0; i < g_vma_fd_count; i++) {
        struct kbox_vma_fd_entry *e = &g_vma_fd[i];
        if (e->start <= seg->start && e->end >= seg->end &&
            e->inode == seg->inode && e->dev_major == seg->dev_major &&
            e->dev_minor == seg->dev_minor)
            return e->fd;
    }
    for (int fd = 3; fd < 2048; fd++) {
        struct stat st;
        memset(&st, 0, sizeof(st));
        int64_t r = gmm_host_syscall(__NR_fstat, (uint64_t) fd,
                                     (uint64_t) (uintptr_t) &st, 0, 0, 0, 0);
        if (r != 0)
            continue;
        if ((uint32_t) major(st.st_dev) == seg->dev_major &&
            (uint32_t) minor(st.st_dev) == seg->dev_minor &&
            (uint64_t) st.st_ino == seg->inode)
            return fd;
    }
    return -1;
}

static int gmm_apply_parent_cmd(const struct kbox_gmm_cmd *c, int file_fd)
{
    if (c->op == KBOX_GMM_OP_BRK) {
        (void) gmm_host_syscall(__NR_brk, c->addr, 0, 0, 0, 0, 0);
        g_gmm_parent_brk = c->addr;
        return 0;
    }
    if (c->op == KBOX_GMM_OP_MMAP) {
        uint64_t flags = MAP_FIXED | MAP_ANONYMOUS |
                         (c->shared ? (uint64_t) MAP_SHARED
                                    : (uint64_t) MAP_PRIVATE);
        long r = (long) gmm_host_syscall(
            __NR_mmap, c->addr, c->len, (uint64_t) c->prot, flags,
            (uint64_t) -1, 0);
        return (int64_t) r < 0 ? -1 : 0;
    }
    if (c->op == KBOX_GMM_OP_MMAP_FILE && file_fd >= 0) {
        uint64_t flags = MAP_FIXED |
                         (c->shared ? (uint64_t) MAP_SHARED
                                    : (uint64_t) MAP_PRIVATE);
        long r = (long) gmm_host_syscall(
            __NR_mmap, c->addr, c->len, (uint64_t) c->prot, flags,
            (uint64_t) file_fd, c->offset);
        return (int64_t) r < 0 ? -1 : 0;
    }
    if (c->op == KBOX_GMM_OP_MPROTECT) {
        long r = (long) gmm_host_syscall(__NR_mprotect, c->addr, c->len,
                                         (uint64_t) c->prot, 0, 0, 0);
        return r < 0 ? -1 : 0;
    }
    if (c->op == KBOX_GMM_OP_MUNMAP) {
        long r = (long) gmm_host_syscall(__NR_munmap, c->addr, c->len, 0, 0,
                                         0, 0);
        return r < 0 ? -1 : 0;
    }
    if (c->op == KBOX_GMM_OP_MADVISE) {
        long r = (long) gmm_host_syscall(__NR_madvise, c->addr, c->len,
                                         (uint64_t) c->advice, 0, 0, 0);
        if (r == 0)
            vma_madv_record(c->addr, c->len, (int) c->advice);
        return r < 0 ? -1 : 0;
    }
    return -1;
}

static int gmm_find_cover(const struct kbox_gmm_seg *arr, int n, uint64_t x)
{
    for (int i = 0; i < n; i++) {
        if (arr[i].start <= x && x < arr[i].end)
            return i;
    }
    return -1;
}

static int gmm_send_map_cur(int memfd, int cmd_w, int ack_r,
                            const struct kbox_gmm_seg *cs, uint64_t x,
                            uint64_t y, struct gmm_prof *pf)
{
    int copy = 0;
    int is_file = (cs->inode != 0 || cs->dev_major != 0 || cs->dev_minor != 0);
    struct kbox_gmm_cmd c;
    memset(&c, 0, sizeof(c));
    if (is_file) {
        int fd = gmm_find_fd_for_seg(cs);
        if (fd >= 0) {
            c.op = KBOX_GMM_OP_MMAP_FILE;
            c.addr = x;
            c.len = y - x;
            c.prot = (uint32_t) cs->prot;
            c.shared = (uint32_t) cs->shared;
            c.offset = cs->offset + (x - cs->start);
            if (gmm_send_file_cmd(cmd_w, ack_r, g_vfork_fd_sock_w, &c, fd) == 0)
                copy = !cs->shared &&
                       (cs->prot & (PROT_READ | PROT_WRITE)) != 0;
            else {
                c.op = KBOX_GMM_OP_MMAP;
                c.offset = 0;
                if (gmm_send_cmd(cmd_w, ack_r, &c) == 0)
                    copy = (cs->prot & (PROT_READ | PROT_WRITE)) != 0;
            }
            if (copy)
                gmm_copy_range(memfd, x, y - x, pf);
            return 0;
        }
    }
    c.op = KBOX_GMM_OP_MMAP;
    c.addr = x;
    c.len = y - x;
    c.prot = (uint32_t) cs->prot;
    c.shared = (uint32_t) cs->shared;
    if (gmm_send_cmd(cmd_w, ack_r, &c) == 0) {
        copy = cs->prot != 0;
        if (copy)
            gmm_copy_range(memfd, x, y - x, pf);
    }
    return 0;
}

static void gmm_sync_child(int memfd, int cmd_w, int ack_r)
{
    struct kbox_gmm_seg cur[KBOX_GMM_MAX];
    uint64_t bounds[4 * KBOX_GMM_MAX + 2];
    int ncur, nb = 0;
    int64_t child_brk;
    struct gmm_prof pf;
    memset(&pf, 0, sizeof(pf));
    pf.enabled = getenv("KBOX_GMM_PROFILE") != NULL;
    if (pf.enabled)
        pf.start_ns = gmm_now_ns();

    if (memfd < 0 || cmd_w < 0)
        return;
    child_brk = gmm_host_syscall(__NR_brk, 0, 0, 0, 0, 0, 0);
    if (child_brk > 0 && (uint64_t) child_brk != g_gmm_parent_brk) {
        struct kbox_gmm_cmd c;
        memset(&c, 0, sizeof(c));
        c.op = KBOX_GMM_OP_BRK;
        c.addr = (uint64_t) child_brk;
        (void) gmm_send_cmd(cmd_w, ack_r, &c);
    }
    {
        uint64_t t0 = pf.enabled ? gmm_now_ns() : 0;
        ncur = gmm_read_maps(cur, KBOX_GMM_MAX);
        if (pf.enabled)
            pf.read_ns = gmm_now_ns() - t0;
    }
    for (int i = 0; i < g_gmm_base_count && nb + 2 <= (int)(4 * KBOX_GMM_MAX + 2); i++) {
        bounds[nb++] = g_gmm_base[i].start;
        bounds[nb++] = g_gmm_base[i].end;
    }
    for (int i = 0; i < ncur && nb + 2 <= (int)(4 * KBOX_GMM_MAX + 2); i++) {
        bounds[nb++] = cur[i].start;
        bounds[nb++] = cur[i].end;
    }
    for (int i = 1; i < nb; i++) {
        uint64_t v = bounds[i];
        int j = i - 1;
        while (j >= 0 && bounds[j] > v) {
            bounds[j + 1] = bounds[j];
            j--;
        }
        bounds[j + 1] = v;
    }
    {
        int w = 0;
        for (int i = 0; i < nb; i++) {
            if (w == 0 || bounds[i] != bounds[w - 1])
                bounds[w++] = bounds[i];
        }
        nb = w;
    }
    {
    uint64_t loop_t0 = pf.enabled ? gmm_now_ns() : 0;
    for (int bi = 0; bi + 1 < nb; bi++) {
        uint64_t x = bounds[bi];
        uint64_t y = bounds[bi + 1];
        if (y <= x)
            continue;
        int ib = gmm_find_cover(g_gmm_base, g_gmm_base_count, x);
        int ic = gmm_find_cover(cur, ncur, x);
        if (ib < 0 && ic < 0)
            continue;
        if (ib >= 0 && ic < 0) {
            struct kbox_gmm_cmd c;
            memset(&c, 0, sizeof(c));
            c.op = KBOX_GMM_OP_MUNMAP;
            c.addr = x;
            c.len = y - x;
            (void) gmm_send_cmd(cmd_w, ack_r, &c);
            continue;
        }
        if (ib < 0) {
            (void) gmm_send_map_cur(memfd, cmd_w, ack_r, &cur[ic], x, y, &pf);
            continue;
        }
        const struct kbox_gmm_seg *bs = &g_gmm_base[ib];
        const struct kbox_gmm_seg *cs = &cur[ic];
        uint64_t boff = bs->offset + (x - bs->start);
        uint64_t coff = cs->offset + (x - cs->start);
        int same_meta = bs->inode == cs->inode &&
                        bs->dev_major == cs->dev_major &&
                        bs->dev_minor == cs->dev_minor &&
                        bs->shared == cs->shared && boff == coff;
        int same_prot = bs->prot == cs->prot;
        if (same_meta && same_prot) {
            if (!cs->shared && (cs->prot & PROT_WRITE) != 0)
                gmm_copy_range(memfd, x, y - x, &pf);
        } else if (same_meta) {
            struct kbox_gmm_cmd c;
            memset(&c, 0, sizeof(c));
            c.op = KBOX_GMM_OP_MPROTECT;
            c.addr = x;
            c.len = y - x;
            c.prot = (uint32_t) cs->prot;
            (void) gmm_send_cmd(cmd_w, ack_r, &c);
            if (!cs->shared &&
                ((cs->prot | bs->prot) & PROT_WRITE) != 0 &&
                (cs->prot & PROT_READ) != 0)
                gmm_copy_range(memfd, x, y - x, &pf);
        } else {
            (void) gmm_send_map_cur(memfd, cmd_w, ack_r, cs, x, y, &pf);
        }
    }
    if (pf.enabled) {
        pf.seg_count = (uint64_t) ncur;
        pf.loop_ns = gmm_now_ns() - loop_t0;
    }
    }
    for (int mi = 0; mi < g_madv_count; mi++) {
        uint64_t ms = g_madv[mi].start;
        uint64_t me = g_madv[mi].end;
        for (int ci = 0; ci < ncur; ci++) {
            uint64_t xs = ms > cur[ci].start ? ms : cur[ci].start;
            uint64_t xe = me < cur[ci].end ? me : cur[ci].end;
            if (xe <= xs)
                continue;
            struct kbox_gmm_cmd c;
            memset(&c, 0, sizeof(c));
            c.op = KBOX_GMM_OP_MADVISE;
            c.addr = xs;
            c.len = xe - xs;
            c.advice = (uint32_t) g_madv[mi].advice;
            if (gmm_send_cmd(cmd_w, ack_r, &c) != 0)
                break;
        }
    }
    if (pf.enabled)
        gmm_prof_dump(&pf);
}

void kbox_syscall_trap_thread_setup_altstack(struct kbox_trap_thread_state *th)
{
    void *base;
    stack_t ss;

    if (!th || !trap_alt_stacks_mem || th->slot_index < 0 ||
        th->slot_index >= KBOX_TRAP_MAX_THREADS)
        return;
    base = (char *) trap_alt_stacks_mem +
           (size_t) th->slot_index * KBOX_TRAP_ALT_STACK_SIZE;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = base;
    ss.ss_flags = 0;
    ss.ss_size = KBOX_TRAP_ALT_STACK_SIZE;
    {
        int64_t sr = kbox_syscall_trap_host_syscall6(
            __NR_sigaltstack, (uint64_t) (uintptr_t) &ss, 0, 0, 0, 0, 0);
        if (sr == 0) {
            th->alt_stack_base = base;
            th->alt_stack_top = (char *) base + KBOX_TRAP_ALT_STACK_SIZE;
        }
    }
}


static void trap_guest_altstack_disabled(stack_t *ss)
{
    memset(ss, 0, sizeof(*ss));
    ss->ss_flags = SS_DISABLE;
}

int kbox_syscall_trap_get_altstack(void *out)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    stack_t *src = NULL;
    int valid = 0;
    int on_stack = 0;

    if (!out)
        return -1;
    if (th) {
        src = &th->guest_altstack;
        valid = th->guest_altstack_valid;
        on_stack = th->guest_altstack_on_stack;
    } else {
        struct kbox_syscall_trap_runtime *rt = load_active_trap_runtime();
        if (rt && rt->thread_state) {
            src = &rt->thread_state->guest_altstack;
            valid = rt->thread_state->guest_altstack_valid;
            on_stack = rt->thread_state->guest_altstack_on_stack;
        } else {
            src = &g_fallback_guest_altstack;
            valid = g_fallback_guest_altstack_valid;
            on_stack = g_fallback_guest_altstack_on_stack;
        }
    }
    if (valid) {
        memcpy(out, src, sizeof(stack_t));
        if (on_stack)
            ((stack_t *) out)->ss_flags = SS_ONSTACK;
    } else {
        trap_guest_altstack_disabled((stack_t *) out);
    }
    return 0;
}

int kbox_syscall_trap_set_altstack(const void *in)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    if (!in)
        return -1;
    if (th) {
        if (th->guest_altstack_on_stack)
            return -EPERM;
        memcpy(&th->guest_altstack, in, sizeof(th->guest_altstack));
        th->guest_altstack_valid = 1;
        th->guest_altstack_state = KBOX_TRAP_ALTSTACK_INSTALLED;
        return 0;
    }
    {
        struct kbox_syscall_trap_runtime *rt = load_active_trap_runtime();
        if (rt && rt->thread_state) {
            if (rt->thread_state->guest_altstack_on_stack)
                return -EPERM;
            memcpy(&rt->thread_state->guest_altstack, in,
                   sizeof(rt->thread_state->guest_altstack));
            rt->thread_state->guest_altstack_valid = 1;
            rt->thread_state->guest_altstack_state = KBOX_TRAP_ALTSTACK_INSTALLED;
            return 0;
        }
    }
    if (g_fallback_guest_altstack_on_stack)
        return -EPERM;
    memcpy(&g_fallback_guest_altstack, in, sizeof(g_fallback_guest_altstack));
    g_fallback_guest_altstack_valid = 1;
    g_fallback_guest_altstack_state = KBOX_TRAP_ALTSTACK_INSTALLED;
    return 0;
}

int kbox_syscall_trap_altstack_on_stack(void)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    if (th)
        return th->guest_altstack_on_stack;
    {
        struct kbox_syscall_trap_runtime *rt = load_active_trap_runtime();
        if (rt && rt->thread_state)
            return rt->thread_state->guest_altstack_on_stack;
    }
    return g_fallback_guest_altstack_on_stack;
}

void kbox_syscall_trap_set_altstack_on_stack(int on)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    if (th) {
        th->guest_altstack_on_stack = on;
        th->guest_altstack_state = on ? KBOX_TRAP_ALTSTACK_ON_STACK
            : (th->guest_altstack_valid ? KBOX_TRAP_ALTSTACK_INSTALLED
                                        : KBOX_TRAP_ALTSTACK_NONE);
        return;
    }
    {
        struct kbox_syscall_trap_runtime *rt = load_active_trap_runtime();
        if (rt && rt->thread_state) {
            rt->thread_state->guest_altstack_on_stack = on;
            rt->thread_state->guest_altstack_state = on ? KBOX_TRAP_ALTSTACK_ON_STACK
                : (rt->thread_state->guest_altstack_valid ? KBOX_TRAP_ALTSTACK_INSTALLED
                                                          : KBOX_TRAP_ALTSTACK_NONE);
            return;
        }
    }
    g_fallback_guest_altstack_on_stack = on;
    g_fallback_guest_altstack_state = on ? KBOX_TRAP_ALTSTACK_ON_STACK
        : (g_fallback_guest_altstack_valid ? KBOX_TRAP_ALTSTACK_INSTALLED
                                           : KBOX_TRAP_ALTSTACK_NONE);
}

void kbox_syscall_trap_queue_self_signal(int kind, pid_t tgid, pid_t tid,
                                          int sig)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    if (!th)
        return;
    th->pending_self_sig = sig;
    th->pending_self_state = KBOX_TRAP_PENDING_SELF_QUEUED;
    th->pending_self_kind = kind;
    th->pending_self_tgid = tgid;
    th->pending_self_tid = tid;
}

void kbox_syscall_trap_mark_sigmask_apply(void)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    if (th) {
        th->pending_sigmask_apply = 1;
        th->pending_sigmask_state = KBOX_TRAP_SIGMASK_APPLY_PENDING;
    }
}

static int kbox_guest_addr_is_code(uint64_t addr)
{
    const struct kbox_loader_map_range *rs = NULL;
    size_t n = kbox_loader_get_all_ranges(&rs);

    for (size_t i = 0; i < n; i++) {
        if ((rs[i].prot & PROT_EXEC) && addr >= rs[i].addr &&
            addr < rs[i].addr + rs[i].size)
            return 1;
    }
    return 0;
}


static void vfork_save_active_guest_stack(void)
{
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    struct kbox_syscall_trap_runtime *rt = th ? th->runtime : NULL;
    ucontext_t *uc = (ucontext_t *) (th ? th->active_ucontext : NULL);

    if (!th || !rt || !uc)
        return;
#if defined(__x86_64__)
    {
        uint64_t rsp = (uint64_t) uc->uc_mcontext.gregs[REG_RSP];
        uint64_t rbp = (uint64_t) uc->uc_mcontext.gregs[REG_RBP];
        const struct kbox_host_nrs *h = rt->ctx ? rt->ctx->host_nrs : NULL;
        int nr = rt->last_request_state == KBOX_CACHE_VALID
                     ? rt->last_request.nr
                     : -1;
        int need_wrapper =
            h && (nr == h->clone || nr == h->clone3) && rbp > rsp &&
            rbp - rsp <= 1024;
        size_t len = 8;

        if (need_wrapper) {
            uint64_t ret = 0;
            memcpy(&ret, (const void *) (uintptr_t) (rbp + 8), sizeof(ret));
            if (!kbox_guest_addr_is_code(ret))
                need_wrapper = 0;
            else
                len = (size_t) ((rbp + 16) - rsp);
        }
        if (need_wrapper) {
            g_vfork_stack_lo = rsp;
            g_vfork_stack_len = len;
            memcpy(g_vfork_stack_saved, (const void *) (uintptr_t) rsp, len);
        } else if (!h || nr != h->vfork) {
            uint64_t slot = 0;
            memcpy(&slot, (const void *) (uintptr_t) rsp, sizeof(slot));
            if (kbox_guest_addr_is_code(slot)) {
                g_vfork_stack_lo = rsp;
                g_vfork_stack_len = 8;
                memcpy(g_vfork_stack_saved, &slot, sizeof(slot));
            }
        }
    }
#endif
}

static void vfork_restore_active_guest_stack(void)
{
    if (!g_vfork_stack_lo)
        return;
    memcpy((void *) (uintptr_t) g_vfork_stack_lo, g_vfork_stack_saved,
           g_vfork_stack_len);
    g_vfork_stack_lo = 0;
    g_vfork_stack_len = 0;
}


void kbox_syscall_trap_vfork_child_sync(void)
{
    int fd;

    if (!g_vfork_parent_active || g_vfork_parent_mem_fd < 0)
        return;
    fd = g_vfork_parent_mem_fd;
    gmm_sync_child(fd, g_vfork_cmd_w, g_vfork_ack_r);
    if (g_vfork_cmd_w >= 0)
        (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                               (uint64_t) g_vfork_cmd_w, 0, 0,
                                               0, 0, 0);
    if (g_vfork_ack_r >= 0)
        (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                               (uint64_t) g_vfork_ack_r, 0, 0,
                                               0, 0, 0);
    if (g_vfork_fd_sock_w >= 0)
        (void) kbox_syscall_trap_host_syscall6(
            __NR_close, (uint64_t) g_vfork_fd_sock_w, 0, 0, 0, 0, 0);
    g_vfork_fd_sock_w = -1;
    g_vfork_cmd_w = -1;
    g_vfork_ack_r = -1;
    (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) fd, 0, 0,
                                           0, 0, 0);
    g_vfork_parent_mem_fd = -1;
    g_vfork_parent_active = 0;
    g_vfork_state = KBOX_VFORK_CLOSED;
    }

/* Weak fallback for unit builds that link syscall-trap.c without lkl-wrap.c;
 * the real definition in lkl-wrap.c (weak library symbol) overrides it. */
__attribute__((weak)) void kbox_lkl_shared_retire_host_task(void)
{
}

__attribute__((weak)) void kbox_lkl_retire_current_host_task(void)
{
}

__attribute__((weak)) void kbox_lkl_shared_release_stack(void)
{
}

/* Shared keeper guests run LKL on their own host thread; retire that host
 * task before the raw host exit that bypasses TLS destructors. */
void kbox_shared_guest_exit_prepare(void)
{
    extern void kbox_lkl_shared_retire_host_task(void);
    extern int kbox_net_leave_isolated_slot(void) __attribute__((weak));

    if (kbox_lkl_shared_active() &&
        (kbox_lkl_shared_keeper_active() ||
         getenv("KBOX_SHARED_KEEPER_CHILD"))) {
        if (kbox_net_leave_isolated_slot)
            (void) kbox_net_leave_isolated_slot();
        kbox_lkl_shared_retire_host_task();
    }
}

void kbox_syscall_trap_vfork_child_exit_group(int status)
{
    kbox_shared_guest_exit_prepare();
    if (!kbox_syscall_trap_threads_active())
        kbox_lkl_shared_release_stack();
    kbox_syscall_trap_vfork_child_sync();
    (void) kbox_syscall_trap_host_exit_group_now(status);
    __builtin_unreachable();
}

void kbox_syscall_trap_vfork_child_exec(void)
{
    int fd = g_vfork_notify_wfd;

    if (fd < 0)
        return;
    g_vfork_notify_wfd = -1;
    (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) fd, 0, 0, 0,
                                           0, 0);
}


#if defined(__x86_64__) && !defined(KBOX_UNIT_TEST)
/* -------------------------------------------------------------------------
 * P2 true CLONE_VM vfork exit path (trap runtime)
 *
 * Raw host clone(CLONE_VM|CLONE_VFORK|SIGCHLD) shares the kbox address space
 * with the child. The child starts on a dedicated bootstrap stack, installs
 * its own per-process slot/thread state, then jumps directly to the guest
 * return context with the guest FS base and registers restored. The parent
 * stays suspended in the kernel until the child exits (CLONE_VFORK), so the
 * child may safely borrow the host TLS while it bootstraps; parent-side TLS
 * and slot bindings are saved/restored around the clone call.
 * ------------------------------------------------------------------------- */
#ifndef KBOX_CLONE_VM_FLAG
#define KBOX_CLONE_VM_FLAG 0x00000100UL
#endif
#ifndef KBOX_CLONE_VFORK_FLAG
#define KBOX_CLONE_VFORK_FLAG 0x00004000UL
#endif

_Static_assert(offsetof(struct kbox_clone_vm_guest_regs, r8) == 512,
               "clone vm regs layout");
_Static_assert(offsetof(struct kbox_clone_vm_guest_regs, rbx) == 600,
               "clone vm regs layout");
_Static_assert(offsetof(struct kbox_clone_vm_guest_regs, rsp) == 632,
               "clone vm regs layout");
_Static_assert(offsetof(struct kbox_clone_vm_guest_regs, rip) == 640,
               "clone vm regs layout");
_Static_assert(offsetof(struct kbox_clone_vm_guest_regs, fs_base) == 656,
               "clone vm regs layout");

struct kbox_clone_vm_desc {
    struct kbox_clone_vm_guest_regs regs;
    struct kbox_state_slot *parent_slot;
    struct kbox_state_slot *child_slot;
    struct kbox_syscall_trap_runtime *parent_rt;
    struct kbox_syscall_trap_runtime *child_rt;
    struct kbox_trap_thread_state *parent_th;
    struct kbox_trap_thread_state *child_th;
    uint64_t guest_sigmask;
    int set_sigmask;
    int small_stack;
    void *dispatch_stack_base;
    void *dispatch_stack_top;
};

#define KBOX_CLONE_VM_BOOT_STACK_SIZE (512UL * 1024UL)
static unsigned char g_clone_vm_boot_stack[KBOX_CLONE_VM_BOOT_STACK_SIZE]
    __attribute__((aligned(16)));
static struct kbox_syscall_trap_runtime
    g_clone_vm_runtimes[KBOX_STATE_SLOT_MAX];

extern int64_t kbox_clone_vm_bootstrap(int (*fn)(void *), void *arg,
                                       void *stack_top, uint64_t flags);
extern void kbox_clone_vm_jump_guest(struct kbox_clone_vm_guest_regs *regs);

__asm__(
    ".text\n"
    ".globl kbox_clone_vm_bootstrap\n"
    ".type kbox_clone_vm_bootstrap,@function\n"
    "kbox_clone_vm_bootstrap:\n"
    "  push %rbp\n"
    "  mov %rsp, %rbp\n"
    "  push %rbx\n"
    "  push %r12\n"
    "  push %r13\n"
    "  push %r14\n"
    "  mov %rdi, %r12\n"
    "  mov %rsi, %r13\n"
    "  mov %rdx, %r14\n"
    "  mov %rcx, %rdi\n"
    "  mov %r14, %rsi\n"
    "  xor %edx, %edx\n"
    "  xor %r10d, %r10d\n"
    "  xor %r8d, %r8d\n"
    "  mov $56, %eax\n"
    "  syscall\n"
    "  test %rax, %rax\n"
    "  jnz .Lclone_vm_parent\n"
    "  xor %rbp, %rbp\n"
    "  mov %r13, %rdi\n"
    "  call *%r12\n"
    "  mov %eax, %edi\n"
    "  mov $231, %eax\n"
    "  syscall\n"
    "  hlt\n"
    ".Lclone_vm_parent:\n"
    "  pop %r14\n"
    "  pop %r13\n"
    "  pop %r12\n"
    "  pop %rbx\n"
    "  pop %rbp\n"
    "  ret\n"
    ".size kbox_clone_vm_bootstrap, .-kbox_clone_vm_bootstrap\n"
    ".globl kbox_clone_vm_jump_guest\n"
    ".type kbox_clone_vm_jump_guest,@function\n"
    "kbox_clone_vm_jump_guest:\n"
    "  mov %rdi, %rbx\n"
    "  fxrstor (%rbx)\n"
    "  mov 656(%rbx), %rdi\n"
    "  call kbox_syscall_trap_host_arch_prctl_set_fs\n"
    "  mov 648(%rbx), %rax\n"
    "  push %rax\n"
    "  popfq\n"
    "  mov 512(%rbx), %r8\n"
    "  mov 520(%rbx), %r9\n"
    "  mov 528(%rbx), %r10\n"
    "  mov 544(%rbx), %r12\n"
    "  mov 552(%rbx), %r13\n"
    "  mov 560(%rbx), %r14\n"
    "  mov 568(%rbx), %r15\n"
    "  mov 576(%rbx), %rdi\n"
    "  mov 584(%rbx), %rsi\n"
    "  mov 592(%rbx), %rbp\n"
    "  mov 608(%rbx), %rdx\n"
    "  mov 616(%rbx), %rax\n"
    "  mov 624(%rbx), %rcx\n"
    "  mov 640(%rbx), %r11\n"
    "  mov 632(%rbx), %rsp\n"
    "  mov 600(%rbx), %rbx\n"
    "  jmp *%r11\n"
    ".size kbox_clone_vm_jump_guest, .-kbox_clone_vm_jump_guest\n");

static struct kbox_trap_thread_state *clone_vm_child_thread_setup(
    struct kbox_trap_thread_state *parent_th,
    struct kbox_syscall_trap_runtime *child_rt, uint64_t host_fs,
    uint64_t guest_fs)
{
    struct kbox_trap_thread_state *cth = NULL;
    int idx = -1;

    if (!parent_th)
        return NULL;
    for (int i = 0; i < KBOX_TRAP_MAX_THREADS; i++) {
        if (&trap_threads[i] == parent_th)
            continue;
        if (__atomic_load_n(&trap_threads[i].tid, __ATOMIC_ACQUIRE) == 0) {
            idx = i;
            cth = &trap_threads[i];
            break;
        }
    }
    if (!cth)
        return NULL;
    *cth = *parent_th;
    cth->runtime = child_rt;
    cth->tid = trap_raw_gettid();
    cth->slot_state = KBOX_TRAP_THREAD_SLOT_BOUND;
    cth->host_fs_base = host_fs;
    cth->guest_fs_base = guest_fs;
    cth->slot_index = idx;
    cth->active_ucontext = NULL;
    cth->alt_stack_base = NULL;
    cth->alt_stack_top = NULL;
    cth->signal_state = KBOX_TRAP_SIGNAL_IDLE;
    cth->emulated_pending = (sigset_t) {0};
    cth->pending_self_sig = 0;
    cth->pending_self_state = KBOX_TRAP_PENDING_SELF_IDLE;
    cth->pending_self_kind = 0;
    cth->pending_self_tgid = 0;
    cth->pending_self_tid = 0;
    cth->pending_sigmask_apply = 0;
    cth->pending_sigmask_state = KBOX_TRAP_SIGMASK_APPLY_CLEAN;
    cth->guest_altstack_on_stack = 0;
    cth->guest_altstack_state = cth->guest_altstack_valid
                                    ? KBOX_TRAP_ALTSTACK_INSTALLED
                                    : KBOX_TRAP_ALTSTACK_NONE;
    kbox_syscall_trap_thread_setup_altstack(cth);
    __atomic_store_n(&cth->tid, cth->tid, __ATOMIC_RELEASE);
    child_rt->thread_state = cth;
    child_rt->active_ucontext = NULL;
    return cth;
}

static int clone_vm_child_main(void *arg)
{
    struct kbox_clone_vm_desc *d = (struct kbox_clone_vm_desc *) arg;
    struct kbox_state_slot *slot;
    struct kbox_trap_thread_state *cth;
    struct kbox_syscall_trap_runtime *crt;
    uint64_t mask;

    if (!d || !d->child_slot || !d->child_rt || !d->parent_th)
        return 127;
    slot = d->child_slot;
    crt = d->child_rt;
    kbox_state_slot_set_current(slot);
    slot->owner_pid = getpid();
    slot->clone_vm_child = 1;
    slot->trap_stranded_threads = 0;
    slot->trap_dispatch_gate_owner = 0;
    slot->trap_dispatch_gate_depth = 0;
    slot->trap_dispatch_gate_state = KBOX_TRAP_GATE_UNOWNED;
    slot->trap_alt_stack_busy = 0;
    slot->trap_alt_stack_state = KBOX_TRAP_HOST_ALTSTACK_FREE;
    slot->vfork_parent_active = 0;
    slot->vfork_state = KBOX_VFORK_IDLE;
    slot->vfork_parent_mem_fd = -1;
    slot->vfork_cmd_w = -1;
    slot->vfork_ack_r = -1;
    slot->vfork_fd_sock_w = -1;
    slot->vfork_notify_wfd = -1;
    slot->active_trap_runtime = crt;
    crt->pid = getpid();
    crt->active_ucontext = NULL;
    crt->thread_state = NULL;
    crt->has_pending_request = 0;
    crt->has_pending_dispatch = 0;
    trap_service_transition(crt, KBOX_TRAP_SERVICE_ORPHANED);
    kbox_trap_ipc_transition(crt, KBOX_TRAP_IPC_IDLE);
    if (d->dispatch_stack_top) {
        __atomic_store_n(&kbox_dispatch_alt_stack_top_v,
                         d->dispatch_stack_top, __ATOMIC_RELEASE);
        __atomic_store_n(&kbox_dispatch_alt_required, 1, __ATOMIC_RELEASE);
    }
    cth = clone_vm_child_thread_setup(d->parent_th, crt,
                                      d->parent_th->host_fs_base,
                                      d->regs.fs_base);
    if (!cth)
        return 126;
    d->child_th = cth;
    current_dispatch_thread = cth;
    kbox_lkl_shared_clone_vm_child_reset();
    if (d->set_sigmask) {
        mask = d->guest_sigmask & ~(1ULL << (SIGSYS - 1));
        (void) kbox_syscall_trap_host_syscall6(
            __NR_rt_sigprocmask, SIG_SETMASK,
            (uint64_t) (uintptr_t) &mask, 0, 8, 0, 0);
    }
    kbox_clone_vm_jump_guest(&d->regs);
    return 125;
}

static int clone_vm_mode(void)
{
    const char *v = getenv("KBOX_CLONE_VM");

    if (!v || !*v || strcmp(v, "off") == 0)
        return 0;
    /* "auto" must be exec-safe: in-process trap/rewrite true CLONE_VM cannot
     * host-exec (persistent seccomp filter), so auto uses the COW+sync-back
     * vfork path which supports userspace exec.  Explicit "require"/"on"/"1"
     * selects the raw CLONE_VM exit-only path for validation. */
    if (strcmp(v, "auto") == 0)
        return 0;
    if (strcmp(v, "require") == 0)
        return 2;
    return 1;
}
#endif /* __x86_64__ && !KBOX_UNIT_TEST */


#if defined(__x86_64__) && !defined(KBOX_UNIT_TEST)
static void *clone_vm_map_stack(size_t len)
{
    long r = (long) kbox_syscall_trap_host_syscall6(
        __NR_mmap, 0, (uint64_t) len, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t) (int64_t) -1, 0);

    if (r < 0 && r > -4096)
        return NULL;
    return (void *) (uintptr_t) r;
}

static void clone_vm_unmap_stack(void *base, size_t len)
{
    if (!base)
        return;
    (void) kbox_syscall_trap_host_syscall6(
        __NR_munmap, (uint64_t) (uintptr_t) base, (uint64_t) len, 0, 0, 0, 0);
}

static int64_t clone_vm_trap_vfork(uint64_t child_stack, int small_stack,
                                   int is_rewrite)
{
    struct kbox_trap_thread_state *pth = trap_thread_from_override_or_tid();
    struct kbox_syscall_trap_runtime *prt = pth ? pth->runtime : NULL;
    ucontext_t *uc = pth ? (ucontext_t *) pth->active_ucontext : NULL;
    struct kbox_state_slot *parent_slot;
    struct kbox_state_slot *child_slot;
    struct kbox_syscall_trap_runtime *child_rt;
    struct kbox_clone_vm_desc desc;
    struct kbox_lkl_shared_tls_snapshot lkl_snap;
    struct kbox_trap_thread_state *saved_current;
    void *saved_dispatch_top;
    int saved_alt_required;
    int saved_errno;
    void *disp_base;
    void *disp_top;
    void *boot_top;
    int64_t rc;
    uint64_t flags;

    if (!pth || !prt || (!is_rewrite && !uc))
        return -ENODEV;
    parent_slot = kbox_state_slot_current();
    if (!parent_slot)
        return -ENODEV;
    child_slot = kbox_state_slot_clone(parent_slot, 0);
    if (!child_slot)
        return -ENOMEM;
    if (child_slot->index <= 0 || child_slot->index >= KBOX_STATE_SLOT_MAX) {
        kbox_state_slot_release(child_slot);
        return -ENOMEM;
    }
    child_rt = &g_clone_vm_runtimes[child_slot->index];
    *child_rt = *prt;
    child_rt->thread_state = NULL;
    child_rt->active_ucontext = NULL;
    child_rt->pid = 0;
    child_rt->has_pending_request = 0;
    child_rt->has_pending_dispatch = 0;
    if (is_rewrite) {
        struct kbox_rewrite_runtime *crw =
            kbox_rewrite_clone_vm_prepare(child_slot->index);
        if (!crw) {
            kbox_state_slot_release(child_slot);
            return -ENOMEM;
        }
        child_slot->active_rewrite_runtime = crw;
    }

    disp_base = clone_vm_map_stack(KBOX_DISPATCH_ALT_STACK_SIZE);
    if (!disp_base) {
        kbox_state_slot_release(child_slot);
        return -ENOMEM;
    }
    disp_top = (void *) (((uintptr_t) disp_base + KBOX_DISPATCH_ALT_STACK_SIZE) &
                         ~(uintptr_t) 15);
    memset(&desc, 0, sizeof(desc));
    desc.parent_slot = parent_slot;
    desc.child_slot = child_slot;
    desc.parent_rt = prt;
    desc.child_rt = child_rt;
    desc.parent_th = pth;
    desc.small_stack = small_stack;
    desc.dispatch_stack_base = disp_base;
    desc.dispatch_stack_top = disp_top;

    if (is_rewrite) {
        if (kbox_rewrite_clone_vm_capture_guest(&desc.regs) < 0) {
            clone_vm_unmap_stack(disp_base, KBOX_DISPATCH_ALT_STACK_SIZE);
            kbox_state_slot_release(child_slot);
            return -ENODEV;
        }
        desc.regs.rax = 0;
        desc.regs.fs_base = pth->guest_fs_base;
        if (child_stack)
            desc.regs.rsp = child_stack;
        desc.set_sigmask = 0;
    } else {
        desc.regs.r8 = (uint64_t) uc->uc_mcontext.gregs[REG_R8];
        desc.regs.r9 = (uint64_t) uc->uc_mcontext.gregs[REG_R9];
        desc.regs.r10 = (uint64_t) uc->uc_mcontext.gregs[REG_R10];
        desc.regs.r11 = (uint64_t) uc->uc_mcontext.gregs[REG_R11];
        desc.regs.r12 = (uint64_t) uc->uc_mcontext.gregs[REG_R12];
        desc.regs.r13 = (uint64_t) uc->uc_mcontext.gregs[REG_R13];
        desc.regs.r14 = (uint64_t) uc->uc_mcontext.gregs[REG_R14];
        desc.regs.r15 = (uint64_t) uc->uc_mcontext.gregs[REG_R15];
        desc.regs.rdi = (uint64_t) uc->uc_mcontext.gregs[REG_RDI];
        desc.regs.rsi = (uint64_t) uc->uc_mcontext.gregs[REG_RSI];
        desc.regs.rbp = (uint64_t) uc->uc_mcontext.gregs[REG_RBP];
        desc.regs.rbx = (uint64_t) uc->uc_mcontext.gregs[REG_RBX];
        desc.regs.rdx = (uint64_t) uc->uc_mcontext.gregs[REG_RDX];
        desc.regs.rax = 0;
        desc.regs.rcx = (uint64_t) uc->uc_mcontext.gregs[REG_RCX];
        desc.regs.rsp = child_stack
                            ? child_stack
                            : (uint64_t) uc->uc_mcontext.gregs[REG_RSP];
        desc.regs.rip = (uint64_t) uc->uc_mcontext.gregs[REG_RIP];
        desc.regs.eflags = (uint64_t) uc->uc_mcontext.gregs[REG_EFL];
        desc.regs.fs_base = pth->guest_fs_base;
        if (uc->uc_mcontext.fpregs)
            memcpy(desc.regs.fx, uc->uc_mcontext.fpregs, sizeof(desc.regs.fx));
        else
            memset(desc.regs.fx, 0, sizeof(desc.regs.fx));
        memcpy(&desc.guest_sigmask, &uc->uc_sigmask,
               sizeof(desc.guest_sigmask));
        desc.set_sigmask = 1;
    }

    child_slot->active_trap_runtime = child_rt;
    child_slot->trap_stranded_threads = 0;
    child_slot->trap_dispatch_gate_owner = 0;
    child_slot->trap_dispatch_gate_depth = 0;
    child_slot->trap_dispatch_gate_state = KBOX_TRAP_GATE_UNOWNED;
    child_slot->trap_alt_stack_busy = 0;
    child_slot->trap_alt_stack_state = KBOX_TRAP_HOST_ALTSTACK_FREE;
    child_slot->vfork_parent_active = 0;
    child_slot->vfork_state = KBOX_VFORK_IDLE;

    saved_errno = errno;
    saved_current = current_dispatch_thread;
    saved_dispatch_top =
        __atomic_load_n(&kbox_dispatch_alt_stack_top_v, __ATOMIC_ACQUIRE);
    saved_alt_required =
        __atomic_load_n(&kbox_dispatch_alt_required, __ATOMIC_ACQUIRE);
    kbox_lkl_shared_tls_save(&lkl_snap);
    if (is_rewrite)
        kbox_rewrite_vfork_guest_frame_snapshot();
    vfork_save_active_guest_stack();

    boot_top = (void *) (((uintptr_t) g_clone_vm_boot_stack +
                          sizeof(g_clone_vm_boot_stack)) &
                         ~(uintptr_t) 15);
    flags = KBOX_CLONE_VM_FLAG | KBOX_CLONE_VFORK_FLAG | (uint64_t) SIGCHLD;
    rc = kbox_clone_vm_bootstrap(clone_vm_child_main, &desc, boot_top, flags);

    errno = saved_errno;
    kbox_lkl_shared_tls_restore(&lkl_snap);
    kbox_state_slot_set_current(parent_slot);
    current_dispatch_thread = saved_current;
    __atomic_store_n(&kbox_dispatch_alt_stack_top_v, saved_dispatch_top,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&kbox_dispatch_alt_required, saved_alt_required,
                     __ATOMIC_RELEASE);
    if (desc.child_th) {
        __atomic_store_n(&desc.child_th->tid, 0, __ATOMIC_RELEASE);
        desc.child_th->runtime = NULL;
        desc.child_th->active_ucontext = NULL;
        desc.child_th->alt_stack_base = NULL;
        desc.child_th->alt_stack_top = NULL;
    }
    clone_vm_unmap_stack(disp_base, KBOX_DISPATCH_ALT_STACK_SIZE);
    kbox_state_slot_release(child_slot);
    if (is_rewrite)
        kbox_rewrite_vfork_guest_frame_restore();
    vfork_restore_active_guest_stack();
    return rc;
}
#endif

/* vfork with parent suspension, using fork+pipe because the shared-LKL
 * child has its own address space (userspace exec rewrites mappings).  The
 * parent blocks on the pipe until the child exits (kernel closes the write
 * end) or successfully execs (trap_userspace_exec closes it). */
int64_t kbox_syscall_trap_host_vfork_suspended_now(uint64_t child_stack,
                                                   int small_stack)
{
#if defined(__x86_64__) && !defined(KBOX_UNIT_TEST)
    int clone_mode = clone_vm_mode();
    if (clone_mode) {
        struct kbox_trap_thread_state *pth = trap_thread_from_override_or_tid();
        struct kbox_syscall_trap_runtime *prt = pth ? pth->runtime : NULL;
        int is_rewrite =
            kbox_state_slot_get()->active_rewrite_runtime != NULL;
        int is_trap = !is_rewrite && prt &&
                      prt->last_request_state == KBOX_CACHE_VALID &&
                      prt->last_request.source == KBOX_SYSCALL_SOURCE_TRAP;

        if ((is_trap || is_rewrite) && kbox_lkl_shared_active()) {
            int64_t vr = clone_vm_trap_vfork(child_stack, small_stack,
                                             is_rewrite);
            if (vr != -ENODEV)
                return vr;
        }
        if (clone_mode == 2)
            return -ENOTSUP;
        /* auto: fall through to the existing COW+sync-back path */
    }
#else
    (void) child_stack;
    (void) small_stack;
#endif
    int p[2];
    int cp[2] = {-1, -1};
    int ap[2] = {-1, -1};
    int sp[2] = {-1, -1};
    int cmd_r = -1, ack_w = -1;
    int64_t rc;
    char b;
    int memfd;

    memfd = (int) kbox_syscall_trap_host_syscall6(
        __NR_openat, (uint64_t) (intptr_t) AT_FDCWD,
        (uint64_t) (uintptr_t) "/proc/self/mem", (uint64_t) O_RDWR, 0, 0, 0);
    if (memfd < 0)
        memfd = -1;

    if (kbox_syscall_trap_host_syscall6(__NR_pipe2,
                                        (uint64_t) (uintptr_t) p,
                                        O_CLOEXEC, 0, 0, 0, 0) < 0) {
        if (memfd >= 0)
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) memfd, 0, 0, 0,
                                                   0, 0);
        rc = kbox_syscall_trap_host_fork_now();
        if (rc == 0)
            kbox_lkl_shared_child_reset();
        return rc;
    }
    if (kbox_syscall_trap_host_syscall6(__NR_pipe2,
                                        (uint64_t) (uintptr_t) cp,
                                        O_CLOEXEC, 0, 0, 0, 0) < 0) {
        cp[0] = cp[1] = -1;
    }
    if (kbox_syscall_trap_host_syscall6(__NR_pipe2,
                                        (uint64_t) (uintptr_t) ap,
                                        O_CLOEXEC, 0, 0, 0, 0) < 0) {
        ap[0] = ap[1] = -1;
    }
    if (kbox_syscall_trap_host_syscall6(
            __NR_socketpair, (uint64_t) AF_UNIX,
            (uint64_t) (SOCK_STREAM | SOCK_CLOEXEC), 0,
            (uint64_t) (uintptr_t) sp, 0, 0) < 0) {
        sp[0] = sp[1] = -1;
    }
    g_gmm_parent_sp = (uint64_t) (uintptr_t) __builtin_frame_address(0);
    {
        int64_t br = gmm_host_syscall(__NR_brk, 0, 0, 0, 0, 0, 0);
        g_gmm_parent_brk = br > 0 ? (uint64_t) br : 0;
    }
    g_vfork_notify_wfd = p[1];
    g_vfork_parent_mem_fd = memfd;
    g_vfork_parent_active = memfd >= 0 ? 1 : 0;
    g_vfork_state = KBOX_VFORK_ARMED;
    g_vfork_cmd_w = cp[1];
    g_vfork_ack_r = ap[0];
    g_vfork_fd_sock_w = sp[1];
    kbox_rewrite_vfork_guest_frame_snapshot();
    vfork_save_active_guest_stack();
    rc = kbox_syscall_trap_host_fork_now();
    if (rc < 0) {
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) p[0],
                                               0, 0, 0, 0, 0);
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) p[1],
                                               0, 0, 0, 0, 0);
        if (memfd >= 0)
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) memfd, 0, 0, 0,
                                                   0, 0);
        if (cp[0] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) cp[0], 0, 0, 0,
                                                   0, 0);
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) cp[1], 0, 0, 0,
                                                   0, 0);
        }
        if (ap[0] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) ap[0], 0, 0, 0,
                                                   0, 0);
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) ap[1], 0, 0, 0,
                                                   0, 0);
        }
        if (sp[0] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(
                __NR_close, (uint64_t) sp[0], 0, 0, 0, 0, 0);
            (void) kbox_syscall_trap_host_syscall6(
                __NR_close, (uint64_t) sp[1], 0, 0, 0, 0, 0);
        }
        g_vfork_notify_wfd = -1;
        g_vfork_parent_mem_fd = -1;
        g_vfork_parent_active = 0;
        g_vfork_state = KBOX_VFORK_FAILED;
        g_vfork_cmd_w = -1;
        g_vfork_ack_r = -1;
        g_vfork_fd_sock_w = -1;
        return rc;
    }
    if (rc == 0) {
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) p[0],
                                               0, 0, 0, 0, 0);
        if (cp[0] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) cp[0], 0, 0, 0,
                                                   0, 0);
            g_vfork_cmd_w = cp[1];
        } else {
            g_vfork_cmd_w = -1;
        }
        if (ap[1] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) ap[1], 0, 0, 0,
                                                   0, 0);
            g_vfork_ack_r = ap[0];
        } else {
            g_vfork_ack_r = -1;
        }
        if (sp[0] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(
                __NR_close, (uint64_t) sp[0], 0, 0, 0, 0, 0);
            g_vfork_fd_sock_w = sp[1];
        } else {
            g_vfork_fd_sock_w = -1;
        }
        g_vfork_state = KBOX_VFORK_CHILD_SYNC;
        kbox_lkl_shared_child_reset();
        gmm_snapshot_baseline();
        return 0;
    }
    (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) p[1], 0, 0,
                                           0, 0, 0);
    if (memfd >= 0)
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) memfd,
                                               0, 0, 0, 0, 0);
    g_vfork_notify_wfd = -1;
    g_vfork_parent_mem_fd = -1;
    g_vfork_parent_active = 0;
    g_vfork_state = KBOX_VFORK_PARENT_SERVING;
    if (sp[1] >= 0)
        (void) kbox_syscall_trap_host_syscall6(
            __NR_close, (uint64_t) sp[1], 0, 0, 0, 0, 0);
    g_vfork_cmd_w = -1;
    g_vfork_ack_r = -1;
    g_vfork_fd_sock_w = -1;
    if (cp[0] >= 0 && ap[1] >= 0) {
        cmd_r = cp[0];
        ack_w = ap[1];
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) cp[1],
                                               0, 0, 0, 0, 0);
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) ap[0],
                                               0, 0, 0, 0, 0);
        for (;;) {
            struct kbox_gmm_cmd c;
            char *dst = (char *) &c;
            size_t got = 0;
            int eof = 0;
            while (got < sizeof(c)) {
                int64_t n = kbox_syscall_trap_host_syscall6(
                    __NR_read, (uint64_t) cmd_r,
                    (uint64_t) (uintptr_t) (dst + got),
                    (uint64_t) (sizeof(c) - got), 0, 0, 0);
                if (n == -EINTR)
                    continue;
                if (n <= 0) {
                    eof = 1;
                    break;
                }
                got += (size_t) n;
            }
            if (eof || got != sizeof(c))
                break;
            int file_fd = -1;
            if (c.op == KBOX_GMM_OP_MMAP_FILE && sp[0] >= 0)
                file_fd = gmm_recv_fd(sp[0]);
            (void) gmm_apply_parent_cmd(&c, file_fd);
            if (file_fd >= 0)
                (void) kbox_syscall_trap_host_syscall6(
                    __NR_close, (uint64_t) file_fd, 0, 0, 0, 0, 0);
            {
                char ack = 'A';
                (void) kbox_syscall_trap_host_syscall6(
                    __NR_write, (uint64_t) ack_w,
                    (uint64_t) (uintptr_t) &ack, 1, 0, 0, 0);
            }
        }
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) cmd_r,
                                               0, 0, 0, 0, 0);
        (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) ack_w,
                                               0, 0, 0, 0, 0);
        if (sp[0] >= 0)
            (void) kbox_syscall_trap_host_syscall6(
                __NR_close, (uint64_t) sp[0], 0, 0, 0, 0, 0);
    } else {
        if (cp[0] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) cp[0], 0, 0, 0,
                                                   0, 0);
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) cp[1], 0, 0, 0,
                                                   0, 0);
        }
        if (ap[0] >= 0) {
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) ap[0], 0, 0, 0,
                                                   0, 0);
            (void) kbox_syscall_trap_host_syscall6(__NR_close,
                                                   (uint64_t) ap[1], 0, 0, 0,
                                                   0, 0);
        }
        if (sp[0] >= 0)
            (void) kbox_syscall_trap_host_syscall6(
                __NR_close, (uint64_t) sp[0], 0, 0, 0, 0, 0);
    }
    g_vfork_cmd_w = -1;
    g_vfork_ack_r = -1;
    g_vfork_fd_sock_w = -1;
    for (;;) {
        int64_t rr = kbox_syscall_trap_host_syscall6(
            __NR_read, (uint64_t) p[0], (uint64_t) (uintptr_t) &b, 1, 0, 0,
            0);
        if (rr == -EINTR)
            continue;
        break;
    }
    (void) kbox_syscall_trap_host_syscall6(__NR_close, (uint64_t) p[0], 0, 0,
                                           0, 0, 0);
    kbox_rewrite_vfork_guest_frame_restore();
    vfork_restore_active_guest_stack();
    g_vfork_state = KBOX_VFORK_CLOSED;
    return rc;
}
#endif

/* Execute a raw host syscall on behalf of the guest.  Used for CONTINUE in
 * trap mode: the kernel already blocked the original syscall via RET_TRAP,
 * so we must issue it from the handler.  The hook's own syscall instruction
 * is in the ALLOW IP range and will not trigger seccomp again.
 */
static int64_t host_syscall(const ucontext_t *uc)
{
#if defined(__x86_64__)
    long nr = uc->uc_mcontext.gregs[REG_RAX];

    if (nr == __NR_exit_group) {
        kbox_shared_guest_exit_prepare();
        if (g_vfork_parent_active) {
            kbox_syscall_trap_vfork_child_exit_group(
                (int) uc->uc_mcontext.gregs[REG_RDI]);
        }
        if (!kbox_syscall_trap_threads_active())
            kbox_lkl_shared_release_stack();
        return kbox_syscall_trap_host_exit_group_now(
            (int) uc->uc_mcontext.gregs[REG_RDI]);
    }
    if (nr == __NR_exit) {
        kbox_shared_guest_exit_prepare();
        if (g_vfork_parent_active) {
            kbox_syscall_trap_vfork_child_exit_group(
                (int) uc->uc_mcontext.gregs[REG_RDI]);
        }
        if (__atomic_load_n(&kt_trap_stranded_threads, __ATOMIC_ACQUIRE)) {
            /* Multi-threaded guest: exit(2) terminates only the calling
             * thread; use the real __NR_exit instead of exit_group. */
            return kbox_syscall_trap_host_syscall6(
                __NR_exit, (uint64_t) uc->uc_mcontext.gregs[REG_RDI], 0, 0, 0,
                0, 0);
        }
        kbox_lkl_shared_release_stack();
        return kbox_syscall_trap_host_exit_group_now(
            (int) uc->uc_mcontext.gregs[REG_RDI]);
    }
    if (nr == __NR_execve)
        return kbox_syscall_trap_host_execve_now(
            (const char *) (uintptr_t) uc->uc_mcontext.gregs[REG_RDI],
            (char *const *) (uintptr_t) uc->uc_mcontext.gregs[REG_RSI],
            (char *const *) (uintptr_t) uc->uc_mcontext.gregs[REG_RDX]);
    if (nr == __NR_execveat)
        return kbox_syscall_trap_host_execveat_now(
            (int) uc->uc_mcontext.gregs[REG_RDI],
            (const char *) (uintptr_t) uc->uc_mcontext.gregs[REG_RSI],
            (char *const *) (uintptr_t) uc->uc_mcontext.gregs[REG_RDX],
            (char *const *) (uintptr_t) uc->uc_mcontext.gregs[REG_R10],
            (int) uc->uc_mcontext.gregs[REG_R8]);
    if (nr == __NR_clone) {
        int64_t ret = kbox_syscall_trap_host_clone_now(
            (uint64_t) uc->uc_mcontext.gregs[REG_RDI],
            (uint64_t) uc->uc_mcontext.gregs[REG_RSI],
            (uint64_t) uc->uc_mcontext.gregs[REG_RDX],
            (uint64_t) uc->uc_mcontext.gregs[REG_R10],
            (uint64_t) uc->uc_mcontext.gregs[REG_R8]);
        if (ret == 0 &&
            !((uint64_t) uc->uc_mcontext.gregs[REG_RDI] & 0x100UL))
            kbox_lkl_shared_child_reset();
        return ret;
    }
    if (nr == __NR_clone3) {
        int64_t ret = kbox_syscall_trap_host_clone3_now(
            (const void *) (uintptr_t) uc->uc_mcontext.gregs[REG_RDI],
            (size_t) uc->uc_mcontext.gregs[REG_RSI]);
        if (ret == 0)
            kbox_lkl_shared_child_reset();
        return ret;
    }
    if (nr == __NR_fork) {
        int64_t ret = kbox_syscall_trap_host_fork_now();
        if (ret == 0)
            kbox_lkl_shared_child_reset();
        return ret;
    }
    if (nr == __NR_vfork) {
        if (kbox_lkl_shared_active())
            return kbox_syscall_trap_host_vfork_suspended_now(0, 0);
        return kbox_syscall_trap_host_vfork_now();
    }

    return kbox_syscall_trap_host_syscall6(
        nr, (uint64_t) uc->uc_mcontext.gregs[REG_RDI],
        (uint64_t) uc->uc_mcontext.gregs[REG_RSI],
        (uint64_t) uc->uc_mcontext.gregs[REG_RDX],
        (uint64_t) uc->uc_mcontext.gregs[REG_R10],
        (uint64_t) uc->uc_mcontext.gregs[REG_R8],
        (uint64_t) uc->uc_mcontext.gregs[REG_R9]);
#elif defined(__aarch64__)
    long nr = (long) uc->uc_mcontext.regs[8];

    if (nr == __NR_exit || nr == __NR_exit_group)
        return kbox_syscall_trap_host_exit_group_now(
            (int) uc->uc_mcontext.regs[0]);
    if (nr == __NR_execve)
        return kbox_syscall_trap_host_execve_now(
            (const char *) (uintptr_t) uc->uc_mcontext.regs[0],
            (char *const *) (uintptr_t) uc->uc_mcontext.regs[1],
            (char *const *) (uintptr_t) uc->uc_mcontext.regs[2]);
    if (nr == __NR_execveat)
        return kbox_syscall_trap_host_execveat_now(
            (int) uc->uc_mcontext.regs[0],
            (const char *) (uintptr_t) uc->uc_mcontext.regs[1],
            (char *const *) (uintptr_t) uc->uc_mcontext.regs[2],
            (char *const *) (uintptr_t) uc->uc_mcontext.regs[3],
            (int) uc->uc_mcontext.regs[4]);
    if (nr == __NR_clone)
        return kbox_syscall_trap_host_clone_now(
            (uint64_t) uc->uc_mcontext.regs[0],
            (uint64_t) uc->uc_mcontext.regs[1],
            (uint64_t) uc->uc_mcontext.regs[2],
            (uint64_t) uc->uc_mcontext.regs[3],
            (uint64_t) uc->uc_mcontext.regs[4]);
    if (nr == __NR_clone3)
        return kbox_syscall_trap_host_clone3_now(
            (const void *) (uintptr_t) uc->uc_mcontext.regs[0],
            (size_t) uc->uc_mcontext.regs[1]);

    return kbox_syscall_trap_host_syscall6(
        nr, (uint64_t) uc->uc_mcontext.regs[0],
        (uint64_t) uc->uc_mcontext.regs[1], (uint64_t) uc->uc_mcontext.regs[2],
        (uint64_t) uc->uc_mcontext.regs[3], (uint64_t) uc->uc_mcontext.regs[4],
        (uint64_t) uc->uc_mcontext.regs[5]);
#elif defined(__riscv) && (__riscv_xlen == 64)
    long nr = (long) uc->uc_mcontext.__gregs[17];

    if (nr == __NR_exit || nr == __NR_exit_group)
        return kbox_syscall_trap_host_exit_group_now(
            (int) uc->uc_mcontext.__gregs[10]);
    if (nr == __NR_execve)
        return kbox_syscall_trap_host_execve_now(
            (const char *) (uintptr_t) uc->uc_mcontext.__gregs[10],
            (char *const *) (uintptr_t) uc->uc_mcontext.__gregs[11],
            (char *const *) (uintptr_t) uc->uc_mcontext.__gregs[12]);
    if (nr == __NR_execveat)
        return kbox_syscall_trap_host_execveat_now(
            (int) uc->uc_mcontext.__gregs[10],
            (const char *) (uintptr_t) uc->uc_mcontext.__gregs[11],
            (char *const *) (uintptr_t) uc->uc_mcontext.__gregs[12],
            (char *const *) (uintptr_t) uc->uc_mcontext.__gregs[13],
            (int) uc->uc_mcontext.__gregs[14]);
    if (nr == __NR_clone)
        return kbox_syscall_trap_host_clone_now(
            (uint64_t) uc->uc_mcontext.__gregs[10],
            (uint64_t) uc->uc_mcontext.__gregs[11],
            (uint64_t) uc->uc_mcontext.__gregs[12],
            (uint64_t) uc->uc_mcontext.__gregs[13],
            (uint64_t) uc->uc_mcontext.__gregs[14]);
    if (nr == __NR_clone3)
        return kbox_syscall_trap_host_clone3_now(
            (const void *) (uintptr_t) uc->uc_mcontext.__gregs[10],
            (size_t) uc->uc_mcontext.__gregs[11]);

    return kbox_syscall_trap_host_syscall6(
        nr, (uint64_t) uc->uc_mcontext.__gregs[10],
        (uint64_t) uc->uc_mcontext.__gregs[11],
        (uint64_t) uc->uc_mcontext.__gregs[12],
        (uint64_t) uc->uc_mcontext.__gregs[13],
        (uint64_t) uc->uc_mcontext.__gregs[14],
        (uint64_t) uc->uc_mcontext.__gregs[15]);
#else
    (void) uc;
    return -ENOSYS;
#endif
}

int kbox_syscall_result_to_sigsys(void *ucontext_ptr,
                                  const struct kbox_dispatch *dispatch)
{
    ucontext_t *uc = ucontext_ptr;
    int64_t ret;

    if (!uc || !dispatch)
        return -1;

    if (dispatch->thread_clone) {
        void *tramp = kbox_syscall_trap_thread_clone_trampoline();
        uint64_t ret = (uint64_t) uc->uc_mcontext.gregs[REG_RIP];

        if (!tramp)
            return -1;
        kbox_syscall_trap_thread_arm_trampoline(tramp, ret);
        uc->uc_mcontext.gregs[REG_RIP] = (greg_t) tramp;
        /* Leave RAX = original syscall nr so the trampoline executes clone
         * with the guest's exact registers/stack/TLS semantics. */
        return 0;
    }
    if (dispatch->kind == KBOX_DISPATCH_CONTINUE) {
        /* In trap mode, CONTINUE means "let the host kernel handle
         * this syscall."  RET_TRAP blocks the original syscall, so
         * returning from the handler does NOT re-execute it.  We must
         * issue the syscall ourselves from the handler and write the
         * host kernel's return value into the ucontext.
         *
         * Multi-threaded guests: a blocking CONTINUE syscall (futex wait,
         * read, ...) must not hold the process dispatch gate, or sibling
         * threads cannot run to wake it.  Release the gate around the host
         * syscall and reacquire afterwards. */
        if ((long) uc->uc_mcontext.gregs[REG_RAX] == (long) SYS_exit ||
            (long) uc->uc_mcontext.gregs[REG_RAX] == (long) SYS_exit_group) {
            /* Thread exit never returns from host_syscall; unbind and release
             * the gate before executing it. */
            kbox_syscall_trap_thread_unbind(trap_raw_gettid());
            kbox_trap_dispatch_gate_leave();
            ret = host_syscall(uc);
            return 0;
        }
        kbox_trap_dispatch_gate_leave();
        ret = host_syscall(uc);
        kbox_trap_dispatch_gate_enter();
    } else if (dispatch->error != 0) {
        ret = -(int64_t) dispatch->error;
    } else {
        ret = dispatch->val;
    }

#if defined(__x86_64__)
    kbox_vma_registry_on_syscall(
        (long) uc->uc_mcontext.gregs[REG_RAX],
        (uint64_t) uc->uc_mcontext.gregs[REG_RDI],
        (uint64_t) uc->uc_mcontext.gregs[REG_RSI],
        (uint64_t) uc->uc_mcontext.gregs[REG_RDX],
        (uint64_t) uc->uc_mcontext.gregs[REG_R10],
        (uint64_t) uc->uc_mcontext.gregs[REG_R8],
        (uint64_t) uc->uc_mcontext.gregs[REG_R9], ret);
    uc->uc_mcontext.gregs[REG_RAX] = (greg_t) ret;
    if (dispatch->child_stack)
        uc->uc_mcontext.gregs[REG_RSP] = (greg_t) dispatch->child_stack;
    return 0;
#elif defined(__aarch64__)
    uc->uc_mcontext.regs[0] = (uint64_t) ret;
    return 0;
#elif defined(__riscv) && (__riscv_xlen == 64)
    uc->uc_mcontext.__gregs[10] = (uint64_t) ret;
    return 0;
#else
    return -1;
#endif
}

/* The SIGSYS handler must not have stack-protector instrumentation.
 * When the guest has set its own FS base via arch_prctl(SET_FS), the
 * signal handler is entered with FS pointing to guest TLS.  The stack
 * canary lives at %fs:0x28; if FS points to guest TLS, the canary
 * value is wrong and the function aborts on return.
 *
 * By disabling the stack protector for this one function, we can
 * safely swap FS to kbox's TLS before calling any C dispatch code
 * (which does have canaries and will work correctly with kbox's FS).
 */
/* The SIGSYS handler runs on the guest thread with a seccomp BPF filter
 * active.  The filter rejects syscalls from unregistered IP ranges with
 * EPERM.  ASAN instrumentation inserts load/store checks that may issue
 * syscalls from ASAN runtime IPs (outside registered ranges), deadlocking
 * the dispatch.  Disable both ASAN and stack protectors.
 */
__attribute__((no_stack_protector))
#if KBOX_HAS_ASAN
__attribute__((no_sanitize("address")))
#endif
static void
trap_sigsys_body(int signo, siginfo_t *info, void *ucontext_ptr)
{
    struct kbox_trap_thread_state *th = NULL;
    struct kbox_syscall_trap_runtime *runtime = NULL;
    uint64_t guest_fs = 0;
    int gate_held = 0;

    if (signo != SIGSYS)
        trap_host_exit_group(127);

#if defined(__x86_64__)
    /* Parallel host-side fast path: blocking/waiting syscalls that need no
     * LKL or shared kbox state execute directly without taking the process
     * dispatch gate, so sibling guest threads can dispatch concurrently. */
    if (info && ucontext_ptr) {
        struct kbox_syscall_trap_runtime *active = load_active_trap_runtime();
        const struct kbox_host_nrs *h =
            active && active->ctx ? active->ctx->host_nrs : NULL;
        long nr = (long) info->si_syscall;

        if (h && (nr == h->futex || nr == h->nanosleep ||
                  nr == h->clock_nanosleep || nr == h->sched_yield)) {
            ucontext_t *uc = (ucontext_t *) ucontext_ptr;
            int64_t ret = kbox_syscall_trap_host_syscall6(
                nr, (uint64_t) uc->uc_mcontext.gregs[REG_RDI],
                (uint64_t) uc->uc_mcontext.gregs[REG_RSI],
                (uint64_t) uc->uc_mcontext.gregs[REG_RDX],
                (uint64_t) uc->uc_mcontext.gregs[REG_R10],
                (uint64_t) uc->uc_mcontext.gregs[REG_R8],
                (uint64_t) uc->uc_mcontext.gregs[REG_R9]);
            uc->uc_mcontext.gregs[REG_RAX] = (greg_t) ret;
            return;
        }
    }
#endif

    /* Serialize thread-slot allocation, lazy binding and dispatch itself. */
    {
        struct kbox_syscall_trap_runtime *active = load_active_trap_runtime();
        if (active && active->ctx) {
            kbox_trap_dispatch_gate_enter();
            gate_held = 1;
        }
    }

#if defined(__x86_64__)
    guest_fs = read_host_fs_base();
    /* Prefer the current host tid: a true CLONE_VM child shares the guest FS
     * base with its suspended parent, so guest-FS lookup alone would bind the
     * child's traps to the parent's thread state/runtime. */
    th = trap_thread_lookup_tid(trap_raw_gettid());
    if (!th)
        th = trap_thread_lookup_guest_fs(guest_fs);
#else
    th = trap_thread_lookup_tid(trap_raw_gettid());
#endif
    runtime = th ? th->runtime : NULL;
    if ((!runtime || !runtime->ctx) && !th) {
        struct kbox_syscall_trap_runtime *active =
            load_active_trap_runtime();

        if (active && active->ctx) {
            if (kbox_syscall_trap_thread_bind_lazy(active, guest_fs) == 0) {
                th = trap_thread_lookup_tid(trap_raw_gettid());
                if (th)
                    kbox_syscall_trap_thread_setup_altstack(th);
                runtime = th ? th->runtime : NULL;
            }
        }
    }

    if (!runtime || !runtime->ctx) {
        /* Threads that predate the runtime (kbox workers, LKL helpers) carry
         * the filter only because it was installed with TSYNC.  Their
         * syscalls are kbox's own, so run them natively.  Guest threads
         * always have a runtime. */
        if (gate_held)
            kbox_trap_dispatch_gate_leave();
        int64_t hr = host_syscall((const ucontext_t *) ucontext_ptr);
        struct kbox_dispatch hd =
            hr < 0 ? kbox_dispatch_errno((int) -hr) : kbox_dispatch_value(hr);

        (void) kbox_syscall_result_to_sigsys(ucontext_ptr, &hd);
        return;
    }

#if defined(__x86_64__)
    /* Save guest FS base in this thread's supervisor-owned entry and restore
     * kbox's FS base so the dispatcher (which uses stack canaries, errno,
     * etc.) runs with correct TLS.
     */
    th->guest_fs_base = guest_fs;
    write_host_fs_base(th->host_fs_base);
#endif
    struct kbox_trap_thread_state *prev_override =
        trap_dispatch_override_push(th);

    if (handler_trace_state == KBOX_TRACE_ON) {
        /* Record pid + syscall number for every trap.  open/write are
         * async-signal-safe, so this works even before the FS swap. */
        static int hit_fd = -1;
        struct {
            int32_t pid;
            int32_t nr;
        } rec;
        ssize_t wr;

        if (hit_fd < 0)
            hit_fd = open("/tmp/kbox-hits.bin",
                          O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (hit_fd >= 0) {
            rec.pid = (int32_t) getpid();
            rec.nr = (int32_t) info->si_syscall;
            wr = write(hit_fd, &rec, sizeof(rec));
            (void) wr;
        }
    }

    if (kbox_syscall_trap_handle(runtime, info, ucontext_ptr) < 0) {
#if defined(__x86_64__)
        write_host_fs_base(th->guest_fs_base);
#endif
        trap_dispatch_override_pop(prev_override);
        kbox_trap_dispatch_gate_leave();
        trap_host_exit_group(127);
    }

#if defined(__x86_64__)
    /* Restore guest FS base.  If the dispatched syscall was
     * arch_prctl(SET_FS), guest_fs_base was updated in this thread's
     * entry by the interceptor in seccomp-dispatch.c.
     */
    write_host_fs_base(th->guest_fs_base);
#endif
    trap_dispatch_override_pop(prev_override);
    if (info && (long) info->si_syscall == (long) SYS_exit) {
        /* A non-group exit terminates only this guest thread; release its
         * slot for reuse.  The host exit syscall runs after sigreturn. */
        pid_t tid = trap_raw_gettid();
        kbox_shared_guest_exit_prepare();
        kbox_syscall_trap_thread_unbind(tid);
        kbox_trap_dispatch_gate_leave();
        return;
    }
    kbox_trap_dispatch_gate_leave();
}

#if defined(__x86_64__)
/* Run the C dispatch body on kbox's dedicated stack when the guest thread's
 * own stack is too small for its frames (e.g. glibc posix_spawn's 36 KB
 * clone3 stack).  The guest RSP itself is preserved exactly. */
extern void kbox_trap_call_on_alt_stack(void *stack_top,
                                        void (*fn)(int, siginfo_t *, void *),
                                        int signo, siginfo_t *info,
                                        void *ucontext);
__asm__(
    ".text\n"
    ".globl kbox_trap_call_on_alt_stack\n"
    ".type kbox_trap_call_on_alt_stack,@function\n"
    "kbox_trap_call_on_alt_stack:\n"
    "  push %rbp\n"
    "  mov %rsp, %rbp\n"
    "  push %rbx\n"
    "  push %r12\n"
    "  mov %rdi, %r10\n"
    "  mov %rsi, %r12\n"
    "  mov %rdx, %rdi\n"
    "  mov %rcx, %rsi\n"
    "  mov %r8, %rdx\n"
    "  mov %rsp, %rbx\n"
    "  mov %r10, %rsp\n"
    "  and $-16, %rsp\n"
    "  call *%r12\n"
    "  mov %rbx, %rsp\n"
    "  pop %r12\n"
    "  pop %rbx\n"
    "  pop %rbp\n"
    "  ret\n"
    ".size kbox_trap_call_on_alt_stack, .-kbox_trap_call_on_alt_stack\n");

__attribute__((no_stack_protector))
static inline uintptr_t trap_current_sp(void)
{
    uintptr_t sp;

    __asm__ volatile("mov %%rsp, %0" : "=r"(sp));
    return sp;
}
#endif

__attribute__((no_stack_protector))
#if KBOX_HAS_ASAN
__attribute__((no_sanitize("address")))
#endif
static void
trap_sigsys_handler(int signo, siginfo_t *info, void *ucontext_ptr)
{
#if defined(__x86_64__)
    void *top = __atomic_load_n(&kbox_dispatch_alt_stack_top_v,
                                __ATOMIC_ACQUIRE);

    if (__atomic_load_n(&kbox_dispatch_alt_required, __ATOMIC_ACQUIRE) &&
        top) {
        uintptr_t sp = trap_current_sp();
        uintptr_t top_addr = (uintptr_t) top;
        uintptr_t base = top_addr - KBOX_DISPATCH_ALT_STACK_SIZE;

        if (!(sp > base && sp <= top_addr)) {
            while (__atomic_exchange_n(&kt_trap_alt_stack_busy, 1,
                                       __ATOMIC_ACQUIRE))
                __asm__ volatile("pause");
            kt_trap_alt_stack_state = KBOX_TRAP_HOST_ALTSTACK_BUSY;
            kbox_trap_call_on_alt_stack(top, trap_sigsys_body, signo,
                                        info, ucontext_ptr);
            __atomic_store_n(&kt_trap_alt_stack_busy, 0, __ATOMIC_RELEASE);
            kt_trap_alt_stack_state = KBOX_TRAP_HOST_ALTSTACK_FREE;
            return;
        }
    }
#endif
    trap_sigsys_body(signo, info, ucontext_ptr);
}

int kbox_syscall_trap_runtime_install(struct kbox_syscall_trap_runtime *runtime,
                                      struct kbox_supervisor_ctx *ctx)
{
    struct sigaction sa;
    int sqpoll;
    int no_service;

    if (!runtime || !ctx)
        return -1;
    if (!trap_alt_stacks_mem) {
        size_t atotal = KBOX_TRAP_ALT_STACK_SIZE * KBOX_TRAP_MAX_THREADS;
        int aflags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
        aflags |= MAP_NORESERVE;
#endif
        void *am = mmap(NULL, atotal, PROT_READ | PROT_WRITE, aflags, -1, 0);
        trap_alt_stacks_mem = am == MAP_FAILED ? NULL : am;
    }
    trap_thread_tramp_init();
    kbox_guest_mm_capture_runtime();
    kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_INSTALLING);

    sqpoll = runtime->sqpoll;
    no_service = runtime->no_service;
    trap_inproc_mt_enabled =
        (runtime->inproc_mt || getenv("KBOX_INPROC_MT") != NULL) &&
        getenv("KBOX_INPROC_SERIAL") == NULL;
    if (kbox_syscall_trap_runtime_init(runtime, ctx, NULL) < 0)
        return -1;
    __atomic_store_n(&active_trap_runtime_global, runtime, __ATOMIC_RELEASE);
    runtime->sqpoll = sqpoll;
    runtime->no_service = no_service;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = trap_sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;

    if (handler_trace_state == KBOX_TRACE_UNSET)
        handler_trace_state = KBOX_TRACE_OFF;
    if (handler_trace_state == KBOX_TRACE_ON && handler_trace_fd < 0)
        handler_trace_fd = open("/tmp/kbox-handler.log",
                                O_WRONLY | O_CREAT | O_APPEND, 0644);

#if defined(__x86_64__)
    /* Probe for FSGSBASE support before reading the FS base.
     * rdfsbase/wrfsbase are ~750x faster than the arch_prctl
     * trampoline (~2ns vs ~1.5us).  Only probed once.
     */
    if (fsgsbase_state == KBOX_FSGSBASE_UNKNOWN)
        probe_fsgsbase();
#endif
    if (kbox_syscall_trap_thread_bind(runtime) < 0) {
        kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_UNINSTALLED);
        return -1;
    }
    kbox_syscall_trap_thread_setup_altstack(runtime->thread_state);
#if defined(__x86_64__)
    /* Save the host FS base in this thread's supervisor-owned entry. */
    runtime->thread_state->host_fs_base = read_host_fs_base();
    runtime->thread_state->guest_fs_base =
        runtime->thread_state->host_fs_base;
#endif

    /* no_service (rewrite default) or KBOX_NO_SERVICE=1: do not create the
     * dispatcher thread.  Every LKL-touching syscall then runs
     * kbox_dispatch_request() inline on the guest thread: no futex hop and no
     * second thread competing for lkl_cpu_get(). */
    if (!runtime->no_service && !getenv("KBOX_NO_SERVICE") &&
        kbox_syscall_trap_runtime_service_start(runtime) < 0) {
        kbox_syscall_trap_thread_unbind(trap_raw_gettid());
        kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_UNINSTALLED);
        return -1;
    }

    if (getenv("KBOX_MODE_DEBUG"))
        fprintf(stderr, "MODEDBG handler=%p installed_ok_pending\n",
                (void *) (uintptr_t) trap_sigsys_handler);

    if (sigaction(SIGSYS, &sa, &runtime->old_sigsys) < 0) {
        (void) kbox_syscall_trap_runtime_service_stop(runtime);
        kbox_syscall_trap_thread_unbind(trap_raw_gettid());
        kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_UNINSTALLED);
        return -1;
    }

    kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_INSTALLED);
    return 0;
}

void kbox_syscall_trap_runtime_uninstall(
    struct kbox_syscall_trap_runtime *runtime)
{
    if (!runtime || !kbox_syscall_trap_runtime_is_installed(runtime))
        return;

    if (__atomic_load_n(&active_trap_runtime_global, __ATOMIC_ACQUIRE) ==
        runtime)
        __atomic_store_n(&active_trap_runtime_global, NULL, __ATOMIC_RELEASE);
    kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_UNINSTALLING);
    (void) kbox_syscall_trap_runtime_service_stop(runtime);
    sigaction(SIGSYS, &runtime->old_sigsys, NULL);
    kbox_syscall_trap_thread_unbind(trap_raw_gettid());
    kbox_trap_install_transition(runtime, KBOX_TRAP_INSTALL_UNINSTALLED);
}

uint64_t kbox_syscall_trap_get_guest_fs(void)
{
#if defined(__x86_64__)
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    if (th)
        return th->guest_fs_base;
#endif
    return 0;
}

void kbox_syscall_trap_set_guest_fs(uint64_t val)
{
#if defined(__x86_64__)
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();

    if (th)
        th->guest_fs_base = val;
#endif
    (void) val;
}

int kbox_syscall_trap_get_sigmask(void *out, size_t len)
{
    ucontext_t *uc;
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    void *active = th ? th->active_ucontext
                      : (runtime ? runtime->active_ucontext : NULL);

    if (!runtime || !active || !out)
        return -1;

    uc = active;
    if (len > sizeof(uc->uc_sigmask))
        len = sizeof(uc->uc_sigmask);
    memcpy(out, &uc->uc_sigmask, len);
    return 0;
}

int kbox_syscall_trap_set_sigmask(const void *mask, size_t len)
{
    ucontext_t *uc;
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    void *active = th ? th->active_ucontext
                      : (runtime ? runtime->active_ucontext : NULL);

    if (!runtime || !active || !mask)
        return -1;

    uc = active;
    if (len > sizeof(uc->uc_sigmask))
        len = sizeof(uc->uc_sigmask);
    memcpy(&uc->uc_sigmask, mask, len);
    return 0;
}

int kbox_syscall_trap_get_pending(void *out, size_t len)
{
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    sigset_t *pending = th ? &th->emulated_pending
                           : (runtime ? &runtime->emulated_pending : NULL);

    if (!pending || !out)
        return -1;

    if (len > sizeof(*pending))
        len = sizeof(*pending);
    memcpy(out, pending, len);
    return 0;
}

int kbox_syscall_trap_set_pending(const void *mask, size_t len)
{
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    sigset_t *pending = th ? &th->emulated_pending
                           : (runtime ? &runtime->emulated_pending : NULL);

    if (!pending || !mask)
        return -1;

    if (len > sizeof(*pending))
        len = sizeof(*pending);
    memcpy(pending, mask, len);
    if (th)
        th->sigmask_state = KBOX_TRAP_SIGMASK_TRACKED;
    if (runtime)
        kbox_trap_sigmask_transition(runtime, KBOX_TRAP_SIGMASK_TRACKED);
    return 0;
}

int kbox_syscall_trap_get_shadow_sigmask(void *out, size_t len)
{
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    sigset_t *shadow = th ? &th->emulated_sigmask
                          : (runtime ? &runtime->emulated_sigmask : NULL);

    if (!shadow || !out)
        return -1;
    if (len > sizeof(*shadow))
        len = sizeof(*shadow);
    memcpy(out, shadow, len);
    return 0;
}

int kbox_syscall_trap_set_shadow_sigmask(const void *mask, size_t len)
{
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    sigset_t *shadow = th ? &th->emulated_sigmask
                          : (runtime ? &runtime->emulated_sigmask : NULL);

    if (!shadow || !mask)
        return -1;
    if (len > sizeof(*shadow))
        len = sizeof(*shadow);
    memcpy(shadow, mask, len);
    return 0;
}

int kbox_syscall_trap_add_pending_signal(int signo)
{
    sigset_t next;
    struct kbox_syscall_trap_runtime *runtime = load_active_trap_runtime();
    struct kbox_trap_thread_state *th = trap_thread_from_override_or_tid();
    sigset_t *pending = th ? &th->emulated_pending
                           : (runtime ? &runtime->emulated_pending : NULL);

    if (!pending || signo <= 0)
        return -1;

    next = *pending;
    if (sigaddset(&next, signo) < 0)
        return -1;
    *pending = next;
    if (th)
        th->sigmask_state = KBOX_TRAP_SIGMASK_TRACKED;
    if (runtime)
        kbox_trap_sigmask_transition(runtime, KBOX_TRAP_SIGMASK_TRACKED);
    return 0;
}
