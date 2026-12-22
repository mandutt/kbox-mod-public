/* SPDX-License-Identifier: MIT */
#ifndef KBOX_SYSCALL_TRAP_H
#define KBOX_SYSCALL_TRAP_H

#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#include "seccomp.h"
#include "state-slot.h"
#include "syscall-trap-signal.h"

struct kbox_syscall_trap_runtime;

struct kbox_syscall_trap_ops {
    int (*execute)(struct kbox_syscall_trap_runtime *runtime,
                   const struct kbox_syscall_request *req,
                   struct kbox_dispatch *out);
};

enum kbox_trap_ipc_state {
    KBOX_TRAP_IPC_IDLE = 0,
    KBOX_TRAP_IPC_REQUEST_PENDING,
    KBOX_TRAP_IPC_DISPATCHING,
    KBOX_TRAP_IPC_RESPONSE_READY,
};

enum kbox_trap_install_state {
    KBOX_TRAP_INSTALL_UNINSTALLED = 0,
    KBOX_TRAP_INSTALL_INSTALLING,
    KBOX_TRAP_INSTALL_INSTALLED,
    KBOX_TRAP_INSTALL_UNINSTALLING,
};

enum kbox_trap_signal_state {
    KBOX_TRAP_SIGNAL_IDLE = 0,
    KBOX_TRAP_SIGNAL_DISPATCHING,
};

enum kbox_trap_sigmask_state {
    KBOX_TRAP_SIGMASK_UNTRACKED = 0,
    KBOX_TRAP_SIGMASK_TRACKED,
};

enum kbox_trap_thread_slot_state {
    KBOX_TRAP_THREAD_SLOT_FREE = 0,
    KBOX_TRAP_THREAD_SLOT_BOUND,
};

enum kbox_trap_service_state {
    KBOX_TRAP_SERVICE_STOPPED = 0,
    KBOX_TRAP_SERVICE_STARTING,
    KBOX_TRAP_SERVICE_RUNNING,
    KBOX_TRAP_SERVICE_STOPPING,
    KBOX_TRAP_SERVICE_ORPHANED,
};

#define KBOX_TRAP_MAX_THREADS 64

/* Supervisor-owned per-tid trap state.  Kept outside guest ELF/stack
 * windows; lookups from the SIGSYS handler and rewrite entries are
 * lock-free and async-signal-safe. */
struct kbox_trap_thread_state {
    struct kbox_syscall_trap_runtime *runtime;
    pid_t tid;
    uint64_t host_fs_base;
    uint64_t guest_fs_base;
    int slot_index;
    enum kbox_trap_thread_slot_state slot_state;
    void *active_ucontext;
    void *alt_stack_base;
    void *alt_stack_top;
    enum kbox_trap_signal_state signal_state;
    sigset_t emulated_pending;
    sigset_t emulated_sigmask;
    enum kbox_trap_sigmask_state sigmask_state;
    /* Guest-visible sigaltstack.  Never installed into the host kernel: the
     * runtime reserves the real per-thread alt stack for its own SIGSYS
     * frames (SA_ONSTACK). */
    stack_t guest_altstack;
    int guest_altstack_valid;
    int guest_altstack_on_stack;
    enum kbox_trap_altstack_state guest_altstack_state;
    int pending_self_sig;
    int pending_self_kind;
    pid_t pending_self_tgid;
    pid_t pending_self_tid;
    enum kbox_trap_pending_self_state pending_self_state;
    int pending_sigmask_apply;
    enum kbox_trap_sigmask_pending_state pending_sigmask_state;
    void *wctx; /* per-thread kbox_supervisor_ctx copy (trap/rewrite MT) */
    void *clear_child_tid; /* guest child_tid pointer (CLONE_CHILD_CLEARTID) */
};

/* Shared-LKL guest threads: serialize in-process dispatch and lazily bind
 * threads created by the host kernel via clone(CLONE_THREAD). */
void kbox_syscall_trap_note_thread_created(void);
int kbox_syscall_trap_threads_active(void);
void kbox_trap_dispatch_gate_enter(void);
void kbox_trap_dispatch_gate_leave(void);
int kbox_syscall_trap_thread_bind_lazy(struct kbox_syscall_trap_runtime *runtime,
                                       uint64_t guest_fs);
int kbox_syscall_trap_thread_bind_host(struct kbox_syscall_trap_runtime *runtime,
                                       uint64_t guest_fs, uint64_t host_fs,
                                       void *clear_child_tid);
void kbox_syscall_trap_thread_exit_cleanup(pid_t tid);
uint64_t kbox_syscall_trap_read_fs_base(void);
void kbox_syscall_trap_write_fs_base(uint64_t fs);
void kbox_syscall_trap_thread_setup_altstack(struct kbox_trap_thread_state *th);
void *kbox_syscall_trap_thread_clone_trampoline(void);
void kbox_syscall_trap_thread_arm_trampoline(void *tramp, uint64_t target);
int kbox_syscall_trap_get_altstack(void *out);
int kbox_syscall_trap_set_altstack(const void *in);
int kbox_syscall_trap_altstack_on_stack(void);
void kbox_syscall_trap_set_altstack_on_stack(int on);
void kbox_syscall_trap_queue_self_signal(int kind, pid_t tgid, pid_t tid,
                                          int sig);
void kbox_syscall_trap_mark_sigmask_apply(void);
void kbox_syscall_trap_sigset_strip_reserved(void *mask, size_t len);

struct kbox_syscall_trap_runtime {
    struct kbox_supervisor_ctx *ctx;
    const struct kbox_syscall_trap_ops *ops;
    struct sigaction old_sigsys;
    struct kbox_syscall_request last_request;
    struct kbox_dispatch last_dispatch;
    struct kbox_syscall_request pending_request;
    struct kbox_dispatch pending_dispatch;
    pid_t pid;
    int wake_fd;
    int owns_wake_fd;
    enum kbox_trap_service_state service_state;
    enum kbox_trap_ipc_state ipc_state;
    pthread_t service_thread;
    enum kbox_cache_state last_request_state;
    enum kbox_cache_state last_dispatch_state;
    /* Cacheline-separated IPC wake words: guest writes has_pending_request,
     * service thread writes has_pending_dispatch.  ipc_state is the explicit
     * handshake state; these two words remain the futex wait addresses only,
     * with separate cache lines eliminating false sharing on x86_64.
     */
    _Alignas(64) int has_pending_request;
    _Alignas(64) int has_pending_dispatch;
    void *active_ucontext;
    void *alt_stack_base;
    void *alt_stack_top;
    enum kbox_trap_signal_state signal_state;
    sigset_t emulated_pending;
    sigset_t emulated_sigmask;
    enum kbox_trap_sigmask_state sigmask_state;
    enum kbox_trap_install_state install_state;
    int sqpoll;
    int no_service;
    int inproc_mt; /* rewrite: allow concurrent guest-thread dispatch */
    struct kbox_trap_thread_state *thread_state;
};

static inline int kbox_syscall_trap_service_running(
    const struct kbox_syscall_trap_runtime *runtime)
{
    return runtime &&
           __atomic_load_n(&runtime->service_state, __ATOMIC_ACQUIRE) ==
               KBOX_TRAP_SERVICE_RUNNING;
}

static inline int kbox_syscall_trap_service_should_stop(
    const struct kbox_syscall_trap_runtime *runtime)
{
    if (!runtime)
        return 1;
    enum kbox_trap_service_state st =
        (enum kbox_trap_service_state) __atomic_load_n(&runtime->service_state,
                                                       __ATOMIC_ACQUIRE);
    return st == KBOX_TRAP_SERVICE_STOPPING ||
           st == KBOX_TRAP_SERVICE_STOPPED ||
           st == KBOX_TRAP_SERVICE_ORPHANED;
}

static inline void kbox_trap_ipc_transition(
    struct kbox_syscall_trap_runtime *runtime,
    enum kbox_trap_ipc_state next)
{
    if (runtime)
        __atomic_store_n(&runtime->ipc_state, next, __ATOMIC_RELEASE);
}

static inline int kbox_trap_ipc_is(const struct kbox_syscall_trap_runtime *runtime,
                                   enum kbox_trap_ipc_state expected)
{
    return runtime &&
           __atomic_load_n(&runtime->ipc_state, __ATOMIC_ACQUIRE) == expected;
}

static inline int kbox_trap_ipc_try_transition(
    struct kbox_syscall_trap_runtime *runtime,
    enum kbox_trap_ipc_state expected,
    enum kbox_trap_ipc_state next)
{
    enum kbox_trap_ipc_state exp = expected;
    return runtime && __atomic_compare_exchange_n(&runtime->ipc_state, &exp, next,
                                                   0, __ATOMIC_ACQ_REL,
                                                   __ATOMIC_ACQUIRE);
}

static inline int kbox_syscall_trap_runtime_is_installed(
    const struct kbox_syscall_trap_runtime *runtime)
{
    return runtime && runtime->install_state == KBOX_TRAP_INSTALL_INSTALLED;
}

static inline void kbox_trap_install_transition(
    struct kbox_syscall_trap_runtime *runtime,
    enum kbox_trap_install_state next)
{
    if (runtime)
        runtime->install_state = next;
}

static inline void kbox_trap_signal_transition(
    struct kbox_syscall_trap_runtime *runtime,
    enum kbox_trap_signal_state next)
{
    if (runtime)
        runtime->signal_state = next;
}

static inline void kbox_trap_sigmask_transition(
    struct kbox_syscall_trap_runtime *runtime,
    enum kbox_trap_sigmask_state next)
{
    if (runtime)
        runtime->sigmask_state = next;
}

int kbox_syscall_regs_from_sigsys(const siginfo_t *info,
                                  const void *ucontext_ptr,
                                  struct kbox_syscall_regs *out);
int kbox_syscall_request_from_sigsys(struct kbox_syscall_request *out,
                                     pid_t pid,
                                     const siginfo_t *info,
                                     const void *ucontext_ptr,
                                     const struct kbox_guest_mem *guest_mem);
int kbox_syscall_trap_runtime_init(struct kbox_syscall_trap_runtime *runtime,
                                   struct kbox_supervisor_ctx *ctx,
                                   const struct kbox_syscall_trap_ops *ops);
void kbox_syscall_trap_runtime_set_wake_fd(
    struct kbox_syscall_trap_runtime *runtime,
    int wake_fd);
int kbox_syscall_trap_runtime_capture(struct kbox_syscall_trap_runtime *runtime,
                                      const struct kbox_syscall_request *req);
int kbox_syscall_trap_runtime_take_pending(
    struct kbox_syscall_trap_runtime *runtime,
    struct kbox_syscall_request *out);
int kbox_syscall_trap_runtime_complete(
    struct kbox_syscall_trap_runtime *runtime,
    const struct kbox_dispatch *dispatch);
int kbox_syscall_trap_runtime_take_dispatch(
    struct kbox_syscall_trap_runtime *runtime,
    struct kbox_dispatch *out);
int kbox_syscall_trap_active_dispatch(const struct kbox_syscall_request *req,
                                      struct kbox_dispatch *out);
pid_t kbox_syscall_trap_active_pid(void);
int kbox_syscall_trap_active_service_running(void);
int kbox_syscall_trap_runtime_dispatch_pending(
    struct kbox_syscall_trap_runtime *runtime,
    struct kbox_dispatch *out);
int kbox_syscall_trap_runtime_service_start(
    struct kbox_syscall_trap_runtime *runtime);
int kbox_syscall_trap_runtime_service_stop(
    struct kbox_syscall_trap_runtime *runtime);
int kbox_syscall_trap_handle(struct kbox_syscall_trap_runtime *runtime,
                             const siginfo_t *info,
                             void *ucontext_ptr);
int kbox_syscall_dispatch_sigsys(struct kbox_supervisor_ctx *ctx,
                                 pid_t pid,
                                 const siginfo_t *info,
                                 void *ucontext_ptr);
int kbox_syscall_result_to_sigsys(void *ucontext_ptr,
                                  const struct kbox_dispatch *dispatch);
int kbox_syscall_trap_thread_bind(struct kbox_syscall_trap_runtime *runtime);
void kbox_syscall_trap_thread_unbind(pid_t tid);
void kbox_shared_guest_exit_prepare(void);
struct kbox_trap_thread_state *kbox_syscall_trap_thread_current(void);
struct kbox_trap_thread_state *kbox_syscall_trap_thread_current_rewrite(void);

int kbox_syscall_trap_runtime_install(struct kbox_syscall_trap_runtime *runtime,
                                      struct kbox_supervisor_ctx *ctx);
void kbox_syscall_trap_runtime_uninstall(
    struct kbox_syscall_trap_runtime *runtime);
uint64_t kbox_syscall_trap_get_guest_fs(void);
#if defined(__x86_64__)
uint64_t kbox_rewrite_fs_enter(void);
void kbox_rewrite_fs_leave(uint64_t saved);
#endif
void kbox_syscall_trap_set_guest_fs(uint64_t val);
int kbox_syscall_trap_get_sigmask(void *out, size_t len);
int kbox_syscall_trap_set_sigmask(const void *mask, size_t len);
int kbox_syscall_trap_get_pending(void *out, size_t len);
int kbox_syscall_trap_set_pending(const void *mask, size_t len);
int kbox_syscall_trap_add_pending_signal(int signo);
int kbox_syscall_trap_get_shadow_sigmask(void *out, size_t len);
int kbox_syscall_trap_set_shadow_sigmask(const void *mask, size_t len);

void kbox_vma_registry_on_syscall(long nr, uint64_t a0, uint64_t a1,
                                  uint64_t a2, uint64_t a3, uint64_t a4,
                                  uint64_t a5, int64_t ret);

#endif /* KBOX_SYSCALL_TRAP_H */
