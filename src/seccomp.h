/* SPDX-License-Identifier: MIT */
#ifndef KBOX_SECCOMP_H
#define KBOX_SECCOMP_H

#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "fd-table.h"
#include "kbox/path.h"
#include "procmem.h"
#include "seccomp-defs.h"
#include "syscall-nr.h"
#include "syscall-trap-signal.h"
#include "vpid.h"

struct kbox_dispatch {
    enum {
        KBOX_DISPATCH_CONTINUE,
        KBOX_DISPATCH_RETURN,
        KBOX_DISPATCH_DEFER,
    } kind;
    int64_t val;
    int error;
    int creates_process; /* CONTINUE will create a child process (fork-like) */
    int thread_clone; /* trap mode: run clone natively from the thread trampoline */
    uint64_t child_stack; /* nonzero: guest child must switch RSP (vfork-style clone) */
};

struct kbox_web_ctx;
struct kbox_fd_inject_ops;

#define KBOX_PATH_SHADOW_CACHE_MAX 8
#define KBOX_TRANSLATED_PATH_CACHE_MAX 8
#define KBOX_LITERAL_PATH_CACHE_MAX 8

enum kbox_cache_state {
    KBOX_CACHE_EMPTY = 0,
    KBOX_CACHE_VALID = 1,
};

enum kbox_guest_process_role {
    KBOX_GUEST_ROLE_PRIMARY = 0,
    KBOX_GUEST_ROLE_ORPHAN = 1,
};

enum kbox_owner_liveness {
    KBOX_OWNER_UNKNOWN = 0,
    KBOX_OWNER_ALIVE = 1,
    KBOX_OWNER_DEAD = 2,
};

struct kbox_path_shadow_cache_entry {
    enum kbox_cache_state state;
    int memfd;
    char path[KBOX_MAX_PATH];
    struct stat host_stat;
};

struct kbox_translated_path_cache_entry {
    enum kbox_cache_state state;
    unsigned generation;
    char guest_path[KBOX_MAX_PATH];
    char translated[KBOX_MAX_PATH];
};

struct kbox_literal_path_cache_entry {
    enum kbox_cache_state state;
    unsigned generation;
    pid_t pid;
    uint64_t guest_addr;
    char translated[KBOX_MAX_PATH];
};

struct kbox_stat_cache_entry {
    enum kbox_cache_state state;
    long lkl_fd; /* key while state == KBOX_CACHE_VALID */
    struct stat st;
};

static inline int kbox_path_shadow_cache_entry_valid(
    const struct kbox_path_shadow_cache_entry *entry)
{
    return entry && entry->state == KBOX_CACHE_VALID;
}

static inline int kbox_stat_cache_entry_valid(
    const struct kbox_stat_cache_entry *entry)
{
    return entry && entry->state == KBOX_CACHE_VALID;
}

static inline void kbox_stat_cache_entry_set(struct kbox_stat_cache_entry *entry,
                                             long lkl_fd,
                                             const struct stat *st)
{
    if (!entry)
        return;
    entry->state = KBOX_CACHE_VALID;
    entry->lkl_fd = lkl_fd;
    if (st)
        entry->st = *st;
}

enum kbox_syscall_source {
    KBOX_SYSCALL_SOURCE_SECCOMP = 0,
    KBOX_SYSCALL_SOURCE_TRAP,
    KBOX_SYSCALL_SOURCE_REWRITE,
};

enum kbox_guest_mem_backend {
    KBOX_GUEST_MEM_UNSET = 0,
    KBOX_GUEST_MEM_PROCESS_VM = 1,
    KBOX_GUEST_MEM_CURRENT = 2,
};

enum kbox_fd_inject_mode {
    KBOX_FD_INJECT_UNSET = 0,
    KBOX_FD_INJECT_SECCOMP = 1,
    KBOX_FD_INJECT_LOCAL = 2,
};

enum kbox_exec_mode {
    KBOX_EXEC_MODE_UNSELECTED = 0,
    KBOX_EXEC_MODE_SECCOMP_SUPERVISOR = 1,
    KBOX_EXEC_MODE_TRAP_SERVICE = 2,
    KBOX_EXEC_MODE_ORPHAN_DIRECT = 3,
    KBOX_EXEC_MODE_REWRITE = 4,
};

struct kbox_syscall_regs {
    int nr;
    uint64_t instruction_pointer;
    uint64_t args[6];
};

struct kbox_syscall_request {
    enum kbox_syscall_source source;
    pid_t pid;
    uint64_t cookie;
    int nr;
    uint64_t instruction_pointer;
    uint64_t args[6];
    struct kbox_guest_mem guest_mem;
};

static inline pid_t kbox_syscall_request_pid(
    const struct kbox_syscall_request *req)
{
    return req->pid;
}

static inline uint64_t kbox_syscall_request_cookie(
    const struct kbox_syscall_request *req)
{
    return req->cookie;
}

static inline uint64_t kbox_syscall_request_arg(
    const struct kbox_syscall_request *req,
    size_t idx)
{
    return idx < 6 ? req->args[idx] : 0;
}

#define KBOX_PENDING_MAX 8
/* Host shadow-socket FDs are injected at/above this low-range floor so the
 * seccomp filter can fast-allow sendmsg on ordinary low FDs and trap only
 * shadow sockets (and guest virtual FDs >= KBOX_FD_BASE). */
#define KBOX_SHADOW_SOCKET_FD_MIN 512
enum kbox_pending_state {
    KBOX_PENDING_EMPTY = 0,
    KBOX_PENDING_DEFERRED,
    KBOX_PENDING_RESPONDED,
    KBOX_PENDING_ABANDONED,
};

struct kbox_pending_request {
    enum kbox_pending_state state;
    struct kbox_syscall_request req;
    long timeout_ms;
    uint64_t start_ms;
    int wake_fd; /* supervisor poll() wake FD for deferred recvmsg, else -1 */
};

static inline int kbox_pending_is_active(
    const struct kbox_pending_request *pe)
{
    return pe && pe->state == KBOX_PENDING_DEFERRED;
}

static inline int kbox_pending_begin(struct kbox_pending_request *pe,
                                     const struct kbox_syscall_request *req,
                                     long timeout_ms,
                                     uint64_t start_ms)
{
    if (!pe || pe->state != KBOX_PENDING_EMPTY)
        return -1;
    pe->state = KBOX_PENDING_DEFERRED;
    pe->req = *req;
    pe->timeout_ms = timeout_ms;
    pe->start_ms = start_ms;
    pe->wake_fd = -1;
    return 0;
}

static inline void kbox_pending_transition(struct kbox_pending_request *pe,
                                           enum kbox_pending_state next)
{
    if (pe)
        pe->state = next;
}

enum kbox_dispatch_bind_state {
    KBOX_DISPATCH_BIND_UNBOUND = 0,
    KBOX_DISPATCH_BIND_BOUND,
    KBOX_DISPATCH_BIND_DEFERRED_SWAPPED,
    KBOX_DISPATCH_BIND_RESTORED,
};

enum kbox_notif_result_probe_state {
    KBOX_NOTIF_RESULT_UNKNOWN = 0,
    KBOX_NOTIF_RESULT_SUPPORTED,
    KBOX_NOTIF_RESULT_UNSUPPORTED,
};

struct kbox_guest_mem_ctx_snapshot {
    struct kbox_guest_mem active;
    enum kbox_guest_mem_backend active_backend;
    enum kbox_guest_mem_backend guest_backend;
    const struct kbox_guest_mem_ops *guest_ops;
    enum kbox_dispatch_bind_state bind_state;
};

/* kbox-internal prctl option: opt this guest process tree into ptrace-based
 * fork event tracking (see seccomp-supervisor.c).  Unknown to the host kernel;
 * kbox intercepts it before dispatching prctl.  Only seccomp-supervisor mode
 * accepts it.
 */
#define KBOX_PRCTL_PTRACE_FORK 0x4B42

struct kbox_supervisor_ctx {
    const struct kbox_sysnrs *sysnrs;
    const struct kbox_host_nrs *host_nrs;
    struct kbox_fd_table *fd_table;
    struct kbox_proc_fd_tables proc_fd;
    /* Workers share the main supervisor proc_fd registry via this pointer. */
    struct kbox_proc_fd_tables *shared_proc_fd;
    int listener_fd;
    int proc_self_fd_dirfd;
    int proc_mem_fd;
    enum kbox_cache_state inherited_fds_state;
    pid_t child_pid;
    pid_t ptrace_fork_request_pid;
    int ptrace_active;
    int ptrace_fork_mode; /* 0=auto, 1=off, 2=require */
    int test_fork_kill_nth;
    int test_fork_seen;
#define KBOX_PTRACE_PENDING_MAX 256
    pid_t ptrace_pending_stops[KBOX_PTRACE_PENDING_MAX];
    unsigned ptrace_pending_stop_count;
    pid_t ptrace_pending_children[KBOX_PTRACE_PENDING_MAX];
    unsigned ptrace_pending_child_count;
#define KBOX_PTRACE_TID_MAX 512
    pid_t ptrace_tids[KBOX_PTRACE_TID_MAX];
    pid_t ptrace_tgids[KBOX_PTRACE_TID_MAX];
    unsigned ptrace_tid_count;
#define KBOX_PTRACE_PENDING_FORK_MAX 256
    struct {
        pid_t parent_tid;
        pid_t parent_tgid;
    } ptrace_pending_forks[KBOX_PTRACE_PENDING_FORK_MAX];
    unsigned ptrace_pending_fork_count;
#define KBOX_PTRACE_RESOLVED_CHILD_MAX 256
    pid_t ptrace_resolved_children[KBOX_PTRACE_RESOLVED_CHILD_MAX];
    unsigned ptrace_resolved_child_count;
    struct {
        pid_t child;
        pid_t parent_tgid;
    } ptrace_child_parents[KBOX_PTRACE_RESOLVED_CHILD_MAX];
    unsigned ptrace_child_parent_count;
    uint64_t ptrace_keepalive_until_ms;
    /* Set by the trap runtime rebind when a guest forks: the pid of the
     * forked child.  Only that process is LKL-less. */
    pid_t orphan_child_pid;
    enum kbox_exec_mode exec_mode;
    const char *host_root;
    int verbose;
    int root_identity;
    int net_allowed;
    uint64_t shadow_share_key;
    /* SECCOMP_USER_NOTIF_FLAG_RESULT feature probe state. */
    enum kbox_notif_result_probe_state notif_result_state;
    enum kbox_dispatch_bind_state dispatch_bind_state;
#define KBOX_NOTIF_RESULT_PENDING_MAX 256
    struct {
        uint64_t id;
        pid_t parent_tgid;
    } notif_result_pending[KBOX_NOTIF_RESULT_PENDING_MAX];
    unsigned notif_result_pending_count;
    uid_t override_uid;
    gid_t override_gid;
    int normalize;
    const struct kbox_guest_mem_ops *guest_mem_ops;
    enum kbox_guest_mem_backend guest_mem_backend;
    struct kbox_guest_mem active_guest_mem;
    enum kbox_guest_mem_backend active_guest_mem_backend;
    const struct kbox_fd_inject_ops *fd_inject_ops;
    enum kbox_fd_inject_mode fd_inject_mode;
    struct kbox_web_ctx *web;
    struct kbox_pending_request pending_accepts[KBOX_PENDING_MAX];
    struct kbox_pending_request pending_polls[KBOX_PENDING_MAX];
    struct kbox_pending_request pending_recvmsgs[KBOX_PENDING_MAX];
    struct kbox_pending_request pending_reads[KBOX_PENDING_MAX];
    struct kbox_pending_request pending_writes[KBOX_PENDING_MAX];
    struct kbox_pending_request pending_iovs[KBOX_PENDING_MAX];
    /* Active pending slots; let the supervisor skip the 8-slot scans on
     * the common no-deferred-request path. */
    unsigned pending_accepts_active;
    unsigned pending_polls_active;
    unsigned pending_polls_timed;
    unsigned pending_recvmsgs_active;
    unsigned pending_reads_active;
    unsigned pending_writes_active;
    unsigned pending_iovs_active;
    unsigned active_writeback_shadows;
    /* Set when a dispatched syscall may have modified the guest filesystem;
     * exit only calls kbox_lkl_sync() when this is set. */
    int lkl_fs_dirty;
    /* Worker-only fast path: read regular LKL files directly instead of
     * materializing a per-open host memfd shadow. */
    int no_read_shadow;
    /* Last consumed sequence in the process-shared path journal (shared LKL). */
    uint64_t shared_path_journal_seq;
    unsigned path_translation_generation;
    struct kbox_path_shadow_cache_entry
        path_shadow_cache[KBOX_PATH_SHADOW_CACHE_MAX];
    struct kbox_translated_path_cache_entry
        translated_path_cache[KBOX_TRANSLATED_PATH_CACHE_MAX];
    struct kbox_literal_path_cache_entry
        literal_path_cache[KBOX_LITERAL_PATH_CACHE_MAX];

    /* LRU stat cache: avoids repeated LKL inode lookups for fstat on the
     * same FD.  Keyed by lkl_fd.  Invalidated on write/truncate/close.
     */
#ifdef KBOX_STAT_CACHE_SIZE
#define KBOX_STAT_CACHE_MAX KBOX_STAT_CACHE_SIZE
#else
#define KBOX_STAT_CACHE_MAX 16
#endif
#if KBOX_STAT_CACHE_MAX > 0
#define KBOX_STAT_CACHE_ENABLED 1
#define KBOX_STAT_CACHE_STORAGE_MAX KBOX_STAT_CACHE_MAX
#else
#define KBOX_STAT_CACHE_ENABLED 0
#define KBOX_STAT_CACHE_STORAGE_MAX 1
#endif
    struct kbox_stat_cache_entry stat_cache[KBOX_STAT_CACHE_STORAGE_MAX];

    /* Guest-visible identity used by the minimal /proc overlay. */
    char guest_comm[32];
    char guest_cmdline[2048];
    size_t guest_cmdline_len;
    char guest_exe[KBOX_MAX_PATH];
    char lkl_cwd_cache[KBOX_MAX_PATH];

    /* Real host PID <-> guest virtual PID namespace table (seccomp mode). */
    struct kbox_vpid_table vpid;
    /* Workers share the main supervisor vpid table via this pointer. */
    struct kbox_vpid_table *shared_vpid;

#define KBOX_VPROC_DIR_MAX 16
    struct kbox_vproc_dir_state {
        pid_t pid;
        int fd;
        int kind;
        pid_t target_vpid;
        size_t next;
    } vproc_dirs[KBOX_VPROC_DIR_MAX];

    /* Temporary /tmp/.kbxs<pid>/... paths (host symlink + guest script copy)
     * created by multi-level shebang handling, cleaned on exit/re-exec. */
#define KBOX_EXEC_TMP_MAX 16
    struct kbox_exec_tmp_entry {
        pid_t pid;
        char path[192];
    } exec_tmps[KBOX_EXEC_TMP_MAX];
    unsigned exec_tmp_count;

    /* Placeholder-host-FD -> LKL virtual FD metadata for SCM_RIGHTS passing
     * of guest virtual FDs over host shadow sockets (0 = free slot). */
#define KBOX_SCM_VFD_MAX 32
    struct kbox_scm_vfd_entry {
        uint64_t dev;
        uint64_t ino;
        long lkl_fd;
        int used;
    } scm_vfds[KBOX_SCM_VFD_MAX];
};
#define KBOX_CTX_VPID(c) \
    ((c)->shared_vpid ? (c)->shared_vpid : &(c)->vpid)
#define KBOX_CTX_PROC_FD(c) \
    ((c)->shared_proc_fd ? (c)->shared_proc_fd : &(c)->proc_fd)

static inline enum kbox_guest_mem_backend kbox_guest_mem_backend_from_ops(
    const struct kbox_guest_mem_ops *ops)
{
    return ops == &kbox_current_guest_mem_ops ? KBOX_GUEST_MEM_CURRENT
                                              : KBOX_GUEST_MEM_PROCESS_VM;
}

static inline void kbox_guest_mem_bind_ctx(struct kbox_supervisor_ctx *ctx,
                                           const struct kbox_guest_mem *gm,
                                           pid_t pid)
{
    if (!ctx)
        return;
    ctx->active_guest_mem.ops = NULL;
    ctx->active_guest_mem.opaque = 0;
    if (gm && gm->ops)
        ctx->active_guest_mem = *gm;
    if (!ctx->active_guest_mem.ops) {
        ctx->active_guest_mem.ops = &kbox_process_vm_guest_mem_ops;
        ctx->active_guest_mem.opaque = (uintptr_t) pid;
    }
    ctx->active_guest_mem_backend =
        kbox_guest_mem_backend_from_ops(ctx->active_guest_mem.ops);
    ctx->guest_mem_backend = ctx->active_guest_mem_backend;
    ctx->guest_mem_ops = ctx->active_guest_mem.ops;
    ctx->dispatch_bind_state = KBOX_DISPATCH_BIND_BOUND;
}

static inline void kbox_exec_mode_transition(struct kbox_supervisor_ctx *ctx,
                                             enum kbox_exec_mode next)
{
    int allowed = 0;
    if (!ctx)
        return;
    switch (ctx->exec_mode) {
    case KBOX_EXEC_MODE_UNSELECTED:
        allowed = next == KBOX_EXEC_MODE_SECCOMP_SUPERVISOR ||
                  next == KBOX_EXEC_MODE_TRAP_SERVICE ||
                  next == KBOX_EXEC_MODE_REWRITE ||
                  next == KBOX_EXEC_MODE_ORPHAN_DIRECT;
        break;
    case KBOX_EXEC_MODE_TRAP_SERVICE:
        allowed = next == KBOX_EXEC_MODE_TRAP_SERVICE ||
                  next == KBOX_EXEC_MODE_ORPHAN_DIRECT;
        break;
    case KBOX_EXEC_MODE_REWRITE:
        allowed = next == KBOX_EXEC_MODE_REWRITE ||
                  next == KBOX_EXEC_MODE_TRAP_SERVICE ||
                  next == KBOX_EXEC_MODE_ORPHAN_DIRECT;
        break;
    case KBOX_EXEC_MODE_SECCOMP_SUPERVISOR:
        allowed = next == KBOX_EXEC_MODE_SECCOMP_SUPERVISOR ||
                  next == KBOX_EXEC_MODE_ORPHAN_DIRECT;
        break;
    case KBOX_EXEC_MODE_ORPHAN_DIRECT:
        allowed = next == KBOX_EXEC_MODE_ORPHAN_DIRECT;
        break;
    }
    if (allowed)
        ctx->exec_mode = next;
}

int kbox_install_seccomp_listener(const struct kbox_host_nrs *h);
int kbox_install_seccomp_trap(const struct kbox_host_nrs *h);
int kbox_install_seccomp_trap_ranges(
    const struct kbox_host_nrs *h,
    const struct kbox_syscall_trap_ip_range *trap_ranges,
    size_t trap_range_count);
int kbox_install_seccomp_rewrite_ranges(
    const struct kbox_host_nrs *h,
    const struct kbox_syscall_trap_ip_range *trap_ranges,
    size_t trap_range_count);
void kbox_dispatch_bind_guest_mem(struct kbox_supervisor_ctx *ctx,
                                  const struct kbox_guest_mem *gm,
                                  pid_t pid);
void kbox_dispatch_save_guest_mem_ctx(
    const struct kbox_supervisor_ctx *ctx,
    struct kbox_guest_mem_ctx_snapshot *out);
void kbox_dispatch_restore_guest_mem_ctx(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_guest_mem_ctx_snapshot *saved);
int kbox_notify_recv(int listener_fd, void *notif);
int kbox_notify_send(int listener_fd, const void *resp);
int kbox_notify_id_valid(int listener_fd, uint64_t id);
int kbox_notify_set_flags(int listener_fd, uint64_t flags);
int kbox_notify_addfd(int listener_fd,
                      uint64_t id,
                      int srcfd,
                      uint32_t newfd_flags);
int kbox_notify_addfd_at(int listener_fd,
                         uint64_t id,
                         int srcfd,
                         int target_fd,
                         uint32_t newfd_flags);
int kbox_syscall_request_init_from_regs(struct kbox_syscall_request *out,
                                        enum kbox_syscall_source source,
                                        pid_t pid,
                                        uint64_t cookie,
                                        const struct kbox_syscall_regs *regs,
                                        const struct kbox_guest_mem *guest_mem);
void kbox_dispatch_lock_enter(void);
void kbox_dispatch_lock_exit(void);
int kbox_dispatch_prepare_request_ctx(struct kbox_supervisor_ctx *ctx,
                                      const struct kbox_syscall_request *req);
struct kbox_dispatch kbox_dispatch_syscall(struct kbox_supervisor_ctx *ctx,
                                           const void *notif);
int kbox_syscall_request_from_notif(const void *notif,
                                    struct kbox_syscall_request *out);
struct kbox_dispatch kbox_dispatch_request(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req);
int kbox_dispatch_try_local_fast_path(const struct kbox_host_nrs *h,
                                      int nr,
                                      struct kbox_dispatch *out);
struct kbox_dispatch kbox_dispatch_continue(void);
struct kbox_dispatch kbox_dispatch_errno(int err);
struct kbox_dispatch kbox_dispatch_value(int64_t val);
struct kbox_dispatch kbox_dispatch_from_lkl(long ret);
int kbox_run_supervisor(const struct kbox_sysnrs *sysnrs,
                        const char *command,
                        const char *const *args,
                        int nargs,
                        const char *host_root,
                        int exec_memfd,
                        int verbose,
                        int root_identity,
                        int normalize,
                        struct kbox_web_ctx *web);

#define KBOX_IO_CHUNK_LEN (128 * 1024)

#endif /* KBOX_SECCOMP_H */
