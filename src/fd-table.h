/* SPDX-License-Identifier: MIT */

#ifndef KBOX_FD_TABLE_H
#define KBOX_FD_TABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct kbox_sysnrs; /* forward declaration */

/* Virtual FD table.
 *
 * Maps guest-visible FDs (starting at KBOX_FD_BASE) to LKL-internal FDs. Flat
 * array indexed by (vfd - KBOX_FD_BASE). O(1) lookup, zero allocator overhead,
 * cache-friendly.
 */

#define KBOX_FD_PROC_PATH_MAX 4096
#define KBOX_FD_BASE 32768
#define KBOX_FD_TABLE_MAX 4096
#define KBOX_FD_FAST_BASE (KBOX_FD_BASE + (KBOX_FD_TABLE_MAX / 2))
#define KBOX_FD_HOSTONLY_BASE (KBOX_FD_BASE + ((KBOX_FD_TABLE_MAX * 3) / 4))
/* redirect slots for FDs 0..1023 (dup2 targets) */
#define KBOX_LOW_FD_MAX 1024
/* tracked host-passthrough FDs in the gap [1024, 32768) */
#define KBOX_MID_FD_MAX (KBOX_FD_BASE - KBOX_LOW_FD_MAX)
#define KBOX_FD_TABLE_CAPACITY \
    (KBOX_FD_TABLE_MAX + KBOX_LOW_FD_MAX + KBOX_MID_FD_MAX)
#define KBOX_FD_HASH_BUCKETS 257

/* Reverse lookup for host_fd -> virtual fd. Sized to cover the
 * child's RLIMIT_NOFILE (65536). Host FDs at or above this bound
 * fall through to a slow linear scan.
 */
#define KBOX_HOST_FD_REVERSE_MAX 65536
/* Refcount array for lkl_fd. Sized to cover realistic LKL kernel FD
 * numbers; LKL is in-process and typically allocates low integers.
 * lkl_fds at or above this bound are tracked by a slow scan.
 */
#define KBOX_LKL_FD_REFMAX 16384

/* Sentinel lkl_fd value for host-passthrough FDs (pipes, eventfds, timerfds,
 * epoll FDs, stdio) that have no LKL backing.  Stored in kbox_fd_entry.lkl_fd
 * to mark the slot as occupied.  I/O handlers CONTINUE these to the host
 * kernel; untracked FDs (lkl_fd == -1) get EBADF instead.
 */
#define KBOX_LKL_FD_SHADOW_ONLY (-2)

#ifndef KBOX_FD_HOST_SAME_FD_SHADOW
#define KBOX_FD_HOST_SAME_FD_SHADOW (-2)
#endif
#ifndef KBOX_FD_LOCAL_ONLY_SHADOW
#define KBOX_FD_LOCAL_ONLY_SHADOW (-3)
#endif

/* Explicit lifecycle states for a kbox_fd_entry.  The legacy sentinel
 * fields remain the storage, but every transition is classified through
 * kbox_fd_entry_sync_lifecycle() so the state is observable and validated.
 */
enum kbox_fd_lifecycle_state {
    KBOX_FD_LIFECYCLE_FREE = 0,
    KBOX_FD_LIFECYCLE_HOST_PASSTHROUGH,
    KBOX_FD_LIFECYCLE_VIRTUAL,
    KBOX_FD_LIFECYCLE_SHADOW_SOCKET,
    KBOX_FD_LIFECYCLE_SAME_FD_SHADOW,
    KBOX_FD_LIFECYCLE_LOCAL_ONLY_SHADOW,
};

enum kbox_shadow_writeback_state {
    KBOX_SHADOW_WB_NONE = 0,
    KBOX_SHADOW_WB_ACTIVE = 1,
};

enum kbox_shadow_materialization_state {
    KBOX_SHADOW_MAT_UNMATERIALIZED = 0,
    KBOX_SHADOW_MAT_READ_ONLY_SEALED = 1,
    KBOX_SHADOW_MAT_WRITABLE_WRITEBACK = 2,
    KBOX_SHADOW_MAT_LOCAL_ONLY = 3,
    KBOX_SHADOW_MAT_SAME_FD = 4,
};

enum kbox_shadow_hostfd_mode {
    KBOX_SHADOW_HOSTFD_NONE = 0,
    KBOX_SHADOW_HOSTFD_NORMAL,
    KBOX_SHADOW_HOSTFD_SAME_FD,
    KBOX_SHADOW_HOSTFD_LOCAL_ONLY,
};

struct kbox_fd_entry {
    long lkl_fd;   /* LKL-internal FD, -1 if slot is free */
    long host_fd;  /* host memfd shadow / tracee FD number, -1 if none */
    int shadow_sp; /* supervisor's dup of shadow socket sp[1], -1 if none.
                    * Kept alive so dup/dup2/dup3 can inject new copies into
                    * the tracee via ADDFD.
                    */
    int sup_fd;    /* supervisor-owned copy of the host open file
                    * description, -1 if none.  Lets poll() watch
                    * tracee host fds without pidfd_getfd.
                    */
    enum kbox_shadow_writeback_state shadow_writeback; /* writeback lifecycle */
    enum kbox_shadow_materialization_state shadow_materialization;
    enum kbox_fd_lifecycle_state lifecycle; /* derived explicit state */
    int mirror_tty;       /* 1 if this FD mirrors a host TTY */
    int lkl_tty;          /* 1 if this LKL FD is a tty (pty) needing deferred I/O */
    int listening;        /* 1 if this is a listening socket (poll via LKL) */
    int cloexec;          /* O_CLOEXEC tracking */
    int opath;            /* 1 if host-passthrough FD must behave as O_PATH */
    pid_t owner_pid;      /* guest pid that created this entry; 0 = unknown */
};

static inline enum kbox_shadow_hostfd_mode
kbox_fd_shadow_hostfd_mode(const struct kbox_fd_entry *e)
{
    if (!e || e->lkl_fd == -1 || e->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
        return KBOX_SHADOW_HOSTFD_NONE;
    if (e->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        return KBOX_SHADOW_HOSTFD_SAME_FD;
    if (e->host_fd == KBOX_FD_LOCAL_ONLY_SHADOW)
        return KBOX_SHADOW_HOSTFD_LOCAL_ONLY;
    if (e->host_fd >= 0)
        return KBOX_SHADOW_HOSTFD_NORMAL;
    return KBOX_SHADOW_HOSTFD_NONE;
}

/* Per-process sparse entry node for mid/high FDs (>=1024). Low FDs 0..1023
 * stay in a fixed array (compact, always present). */
struct kbox_fd_node {
    long fd;
    struct kbox_fd_entry e;
    struct kbox_fd_node *next;
};

struct kbox_guest_path;

enum kbox_path_cache_state {
    KBOX_PATH_CACHE_UNRESOLVED = 0,
    KBOX_PATH_CACHE_RESOLVED,
    KBOX_PATH_CACHE_STALE,
};

struct kbox_fd_path_entry {
    long fd;
    struct kbox_guest_path *path;
    enum kbox_path_cache_state state;
};

struct kbox_fd_table {
    struct kbox_fd_entry low_fds[KBOX_LOW_FD_MAX]; /* FDs 0..1023 */
    struct kbox_fd_node *buckets[KBOX_FD_HASH_BUCKETS]; /* FDs >= 1024 */
    unsigned node_count;
    /* Per-table refcounts for duplicated lkl_fd values; safe because
     * kbox_fd_table_clone() duplicates LKL FDs for each process table. */
    uint16_t lkl_fd_refs[KBOX_LKL_FD_REFMAX];
    long next_fd;          /* Next virtual FD to allocate */
    long next_fast_fd;     /* Next host-shadow fast FD to allocate */
    long next_hostonly_fd; /* Next host-only cached-shadow FD to allocate */
    pid_t current_owner;   /* owner pid/tgid stamped by current dispatch */
    pid_t tgid;            /* process table key (0 = unbound/unit test) */
    int is_root;
    struct kbox_fd_path_entry *paths; /* side table: guest path per open FD */
    unsigned path_count;
    unsigned path_cap;
    /* Per-process exec/cwd metadata; inherited on fork, exe updated on exec. */
    char guest_exe[KBOX_FD_PROC_PATH_MAX];
    char guest_cwd[KBOX_FD_PROC_PATH_MAX];
};

/* Process FD table registry: one sparse table per guest thread-group (tgid).
 * Tables are lazily created on first syscall from a pid, cloned from the
 * parent process table on fork, and pruned when the process exits.
 */
#define KBOX_PROC_FD_INIT_CAP 32
enum kbox_proc_fd_slot_state {
    KBOX_PROC_SLOT_EMPTY = 0,
    KBOX_PROC_SLOT_LIVE,
    KBOX_PROC_SLOT_DEAD_GRACE,
};

struct kbox_proc_fd_slots {
    pid_t tgid;
    struct kbox_fd_table *table;
    unsigned dead_scans; /* preserve_dead grace counter for late ptrace forks */
    enum kbox_proc_fd_slot_state state;
};
enum kbox_proc_fd_registry_state {
    KBOX_PROC_FD_REGISTRY_UNINIT = 0,
    KBOX_PROC_FD_REGISTRY_INIT,
    KBOX_PROC_FD_REGISTRY_DESTROYED,
};

struct kbox_proc_fd_tables {
    enum kbox_proc_fd_registry_state registry_state;
    struct kbox_proc_fd_slots *slots;
    int cap;
    int count;
    int next_prune;
    enum kbox_proc_cache_entry_state {
        KBOX_PROC_CACHE_EMPTY = 0,
        KBOX_PROC_CACHE_VALID,
        KBOX_PROC_CACHE_UNVERIFIABLE,
        KBOX_PROC_CACHE_DEAD,
    } cache_state[8];
    pid_t cache_pid[8];
    struct kbox_fd_table *cache_table[8];
    int cache_pidfd[8];
    int cache_next;
#define KBOX_PROC_FD_HASH 256
    pid_t hash_tgid[KBOX_PROC_FD_HASH];
    int hash_slot[KBOX_PROC_FD_HASH];
    int preserve_dead;
};

static inline int kbox_proc_fd_ready(const struct kbox_proc_fd_tables *r)
{
    return r && r->registry_state == KBOX_PROC_FD_REGISTRY_INIT;
}

void kbox_fd_table_init(struct kbox_fd_table *t);
void kbox_fd_entry_sync_lifecycle(struct kbox_fd_entry *e);
static inline void kbox_fd_writeback_transition(
    struct kbox_fd_entry *e, enum kbox_shadow_writeback_state st)
{
    if (e)
        e->shadow_writeback = st;
}

static inline void kbox_fd_shadow_transition(
    struct kbox_fd_entry *e, enum kbox_shadow_materialization_state st)
{
    if (e)
        e->shadow_materialization = st;
}
unsigned kbox_fd_table_count_writeback(const struct kbox_fd_table *t);
struct kbox_fd_entry *kbox_fd_table_find_shadow_ino(
    const struct kbox_fd_table *t, uint64_t ino);
int kbox_fd_table_shadow_entries(const struct kbox_fd_table *t,
                               struct kbox_fd_entry **out, int max);
long kbox_fd_table_insert(struct kbox_fd_table *t, long lkl_fd, int mirror_tty);
long kbox_fd_table_insert_open_ex(struct kbox_fd_table *t, long lkl_fd,
                                  int mirror_tty, int lkl_tty, int cloexec,
                                  int opath, const char *guest_path);
long kbox_fd_table_insert_fast(struct kbox_fd_table *t,
                               long lkl_fd,
                               int mirror_tty);
int kbox_fd_table_insert_at(struct kbox_fd_table *t,
                            long fd,
                            long lkl_fd,
                            int mirror_tty);
struct kbox_fd_entry *kbox_fd_table_entry(struct kbox_fd_table *t, long fd);
struct kbox_fd_entry *kbox_fd_table_ensure_entry(struct kbox_fd_table *t, long fd);
long *kbox_fd_table_live_fds(const struct kbox_fd_table *t, size_t *count_out);
void kbox_fd_table_destroy(struct kbox_fd_table *t, const struct kbox_sysnrs *s);
int kbox_fd_table_clone(struct kbox_fd_table *dst,
                        const struct kbox_fd_table *src,
                        const struct kbox_sysnrs *s,
                        pid_t tgid,
                        unsigned *skipped_out);
int kbox_proc_fd_init(struct kbox_proc_fd_tables *r,
                      pid_t root_real,
                      struct kbox_fd_table *root_table);
struct kbox_fd_table *kbox_proc_fd_for(struct kbox_proc_fd_tables *r,
                                       pid_t pid,
                                       const struct kbox_sysnrs *s);
int kbox_proc_fd_clone_from(struct kbox_proc_fd_tables *r,
                            pid_t parent_tgid,
                            pid_t child_pid,
                            const struct kbox_sysnrs *s);
int kbox_proc_fd_clone_from_tgid(struct kbox_proc_fd_tables *r,
                                 pid_t parent_tgid,
                                 pid_t child_pid,
                                 pid_t child_tgid,
                                 const struct kbox_sysnrs *s);
void kbox_proc_fd_set_preserve_dead(struct kbox_proc_fd_tables *r, int on);
int kbox_proc_fd_preexit(struct kbox_proc_fd_tables *r,
                         pid_t tgid,
                         const struct kbox_sysnrs *s);
void kbox_proc_fd_rename_paths(struct kbox_proc_fd_tables *r,
                               const char *old_path,
                               const char *new_path);
void kbox_proc_fd_exchange_paths(struct kbox_proc_fd_tables *r,
                                 const char *path_a,
                                 const char *path_b);
void kbox_proc_fd_mark_path_deleted(struct kbox_proc_fd_tables *r,
                                    const char *path);
typedef int (*kbox_path_resolve_fn)(void *opaque,
                                    const char *in,
                                    char *out,
                                    size_t cap);
void kbox_proc_fd_resolve_paths(struct kbox_proc_fd_tables *r,
                                kbox_path_resolve_fn fn,
                                void *opaque);
/* Snapshot direct children before a fork-like syscall response, then wait
 * briefly after CONTINUE for a new child to appear and pre-create its table.
 */
enum kbox_proc_fd_fork_watch_state {
    KBOX_FORK_WATCH_IDLE = 0,
    KBOX_FORK_WATCH_ACTIVE,
    KBOX_FORK_WATCH_WAITING,
    KBOX_FORK_WATCH_DONE,
};

struct kbox_proc_fd_fork_watch {
    pid_t tgid;
    int active;
    pid_t *before;
    size_t n_before;
    enum kbox_proc_fd_fork_watch_state state;
};
typedef void (*kbox_proc_fd_new_child_fn)(pid_t child, void *opaque);
void kbox_proc_fd_fork_watch_begin(struct kbox_proc_fd_tables *r,
                                   pid_t tgid,
                                   struct kbox_proc_fd_fork_watch *w);
int kbox_proc_fd_fork_watch_wait(struct kbox_proc_fd_tables *r,
                                 struct kbox_proc_fd_fork_watch *w,
                                 const struct kbox_sysnrs *s,
                                 int timeout_ms);
int kbox_proc_fd_fork_watch_wait_cb(struct kbox_proc_fd_tables *r,
                                    struct kbox_proc_fd_fork_watch *w,
                                    const struct kbox_sysnrs *s,
                                    int timeout_ms,
                                    kbox_proc_fd_new_child_fn cb,
                                    void *opaque);
void kbox_proc_fd_fork_watch_destroy(struct kbox_proc_fd_fork_watch *w);
void kbox_proc_fd_destroy_all(struct kbox_proc_fd_tables *r,
                              const struct kbox_sysnrs *s);
pid_t kbox_proc_fd_host_tgid(pid_t pid);
pid_t kbox_proc_fd_host_ppid(pid_t pid);
long kbox_fd_table_get_lkl(const struct kbox_fd_table *t, long fd);
long kbox_fd_table_remove(struct kbox_fd_table *t, long fd);
bool kbox_fd_table_mirror_tty(const struct kbox_fd_table *t, long fd);
void kbox_fd_table_set_cloexec(struct kbox_fd_table *t, long fd, int val);
int kbox_fd_table_set_guest_path(struct kbox_fd_table *t, long fd,
                                 const char *path);
const char *kbox_fd_table_get_guest_path(const struct kbox_fd_table *t, long fd);
void kbox_fd_table_clear_guest_path(struct kbox_fd_table *t, long fd);
int kbox_fd_table_copy_guest_path(struct kbox_fd_table *dst, long dst_fd,
                                  const struct kbox_fd_table *src, long src_fd);
void kbox_fd_table_rename_path_prefix(struct kbox_fd_table *t,
                                      const char *old_path,
                                      const char *new_path);
void kbox_fd_table_exchange_path_prefixes(struct kbox_fd_table *t,
                                          const char *path_a,
                                          const char *path_b);
int kbox_fd_table_guest_path_resolved(const struct kbox_fd_table *t, long fd);
void kbox_fd_table_set_guest_path_resolved(struct kbox_fd_table *t, long fd,
                                           int resolved);
void kbox_fd_table_mark_path_deleted(struct kbox_fd_table *t,
                                     const char *path);
int kbox_fd_path_enabled(void);
int kbox_fd_table_get_cloexec(const struct kbox_fd_table *t, long fd);
void kbox_fd_table_set_opath(struct kbox_fd_table *t, long fd, int val);
int kbox_fd_table_is_opath(const struct kbox_fd_table *t, long fd);
void kbox_fd_table_close_cloexec(struct kbox_fd_table *t,
                                 const struct kbox_sysnrs *s,
                                 pid_t pid);
void kbox_fd_table_set_sup_fd(struct kbox_fd_table *t, long fd, int sup_fd);
int kbox_fd_table_get_sup_fd(const struct kbox_fd_table *t, long fd);
void kbox_fd_table_set_host_fd(struct kbox_fd_table *t, long fd, long host_fd);
long kbox_fd_table_get_host_fd(const struct kbox_fd_table *t, long fd);
long kbox_fd_table_find_by_host_fd(const struct kbox_fd_table *t, long host_fd);
/* Return the number of virtual FDs currently referencing @lkl_fd. */
unsigned kbox_fd_table_lkl_ref_count(const struct kbox_fd_table *t,
                                     long lkl_fd);
unsigned kbox_fd_table_count(const struct kbox_fd_table *t);

#endif /* KBOX_FD_TABLE_H */
