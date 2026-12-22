/* SPDX-License-Identifier: MIT */

/* Per-process FD table mapping guest FDs to LKL/host FDs.
 *
 * Low FDs 0..1023 are a fixed array (64KB-ish per process). Mid/high FDs
 * (>=1024) are sparse hash nodes so each process table stays small.
 */
#include "fd-table.h"
#include "state-slot.h"

#include <errno.h>
#include <pthread.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "lkl-wrap.h"
#ifndef KBOX_UNIT_TEST
void kbox_net_deregister_socket(int lkl_fd);
#endif

struct kbox_guest_path {
    uint32_t refs;
    uint32_t pool_owned;
    uint32_t slot; /* 0-based pool index */
    uint32_t next; /* 1-based next slot index (active/free list) */
    uint32_t prev; /* 1-based */
    uint32_t pad;
    char path[];
};

struct kbox_shared_path_pool_hdr {
    volatile uint32_t lock;
    uint32_t pad;
    uint32_t next_slot;
    uint32_t free_head;   /* 1-based slot index, 0 = none */
    uint32_t active_head; /* 1-based slot index, 0 = none */
    uint32_t active_count;
    uint32_t pad2[10];
};

_Static_assert(sizeof(struct kbox_guest_path) <= 32,
               "shared path slot header must fit in 32 bytes");
_Static_assert(sizeof(struct kbox_shared_path_pool_hdr) ==
                   KBOX_SHARED_PATH_POOL_HDR_BYTES,
               "shared path pool header size mismatch");
_Static_assert(KBOX_SHARED_PATH_POOL_SLOT_BYTES - sizeof(struct kbox_guest_path) >=
                   KBOX_MAX_PATH,
               "shared path slot must hold KBOX_MAX_PATH");

static struct kbox_shared_path_pool_hdr *shared_path_pool(void)
{
#ifdef KBOX_UNIT_TEST
    return NULL;
#else
    return (struct kbox_shared_path_pool_hdr *) kbox_lkl_shared_path_pool(NULL);
#endif
}

static void shared_path_pool_lock(struct kbox_shared_path_pool_hdr *p)
{
    while (__atomic_exchange_n(&p->lock, 1, __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__)
        __asm__ volatile("pause" ::: "memory");
#endif
    }
}

static void shared_path_pool_unlock(struct kbox_shared_path_pool_hdr *p)
{
    __atomic_store_n(&p->lock, 0, __ATOMIC_RELEASE);
}

static struct kbox_guest_path *shared_path_slot(struct kbox_shared_path_pool_hdr *p,
                                                uint32_t slot1)
{
    return (struct kbox_guest_path *) ((char *) p +
                                       KBOX_SHARED_PATH_POOL_HDR_BYTES +
                                       (size_t) (slot1 - 1) *
                                           KBOX_SHARED_PATH_POOL_SLOT_BYTES);
}


/* Process-local rwlock protecting public fd-table operations.  Readers may
 * run concurrently; mutators take the write lock.  Writer recursion and
 * read-under-write are tracked per thread so nested public helpers work. */
static pthread_rwlock_t g_fd_table_rwlock;
static pthread_once_t g_fd_table_once = PTHREAD_ONCE_INIT;
static __thread int g_fd_write_held;
static __thread int g_fd_read_held;
static int g_fd_table_nolock = -1;
static int g_fd_rw_pthread = -1;
static volatile int g_fd_rw_state; /* bit0 writer, bits1+ readers */
static int kbox_fd_rw_use_pthread(void)
{
    if (g_fd_rw_pthread < 0)
        g_fd_rw_pthread = getenv("KBOX_FD_PTHREAD_RWLOCK") != NULL;
    return g_fd_rw_pthread;
}
static void kbox_fd_rw_spin_read_lock(void)
{
    for (;;) {
        int v = __atomic_load_n(&g_fd_rw_state, __ATOMIC_RELAXED);
        if (v & 1) {
            __asm__ volatile("pause" ::: "memory");
            continue;
        }
        if (__atomic_compare_exchange_n(&g_fd_rw_state, &v, v + 2, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
    }
}
static void kbox_fd_rw_spin_read_unlock(void)
{
    __atomic_fetch_sub(&g_fd_rw_state, 2, __ATOMIC_RELEASE);
}
static void kbox_fd_rw_spin_write_lock(void)
{
    int z = 0;
    for (;;) {
        if (__atomic_compare_exchange_n(&g_fd_rw_state, &z, 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        __asm__ volatile("pause" ::: "memory");
        z = 0;
    }
}
static void kbox_fd_rw_spin_write_unlock(void)
{
    __atomic_store_n(&g_fd_rw_state, 0, __ATOMIC_RELEASE);
}
static void g_fd_table_init(void)
{
    pthread_rwlock_init(&g_fd_table_rwlock, NULL);
}
static int g_fd_nolock(void)
{
    if (g_fd_table_nolock < 0)
        g_fd_table_nolock = getenv("KBOX_FD_TABLE_NOLOCK") != NULL;
    return g_fd_table_nolock;
}
static int g_fd_read_nolock = -1;
static int g_fd_read_nl(void)
{
    if (g_fd_read_nolock < 0)
        g_fd_read_nolock = getenv("KBOX_FD_READ_NOLOCK") != NULL;
    return g_fd_read_nolock;
}
static void g_fd_read_lock(void)
{
    if (g_fd_read_nl() || g_fd_nolock() || g_fd_write_held)
        return;
    if (g_fd_read_held++ > 0)
        return;
    if (kbox_fd_rw_use_pthread()) {
        pthread_once(&g_fd_table_once, g_fd_table_init);
        pthread_rwlock_rdlock(&g_fd_table_rwlock);
    } else {
        kbox_fd_rw_spin_read_lock();
    }
}
static void g_fd_read_unlock(void)
{
    if (g_fd_read_nl() || g_fd_nolock() || g_fd_write_held)
        return;
    if (g_fd_read_held <= 0)
        return;
    if (--g_fd_read_held == 0) {
        if (kbox_fd_rw_use_pthread())
            pthread_rwlock_unlock(&g_fd_table_rwlock);
        else
            kbox_fd_rw_spin_read_unlock();
    }
}
static void g_fd_write_lock(void)
{
    if (g_fd_nolock())
        return;
    if (g_fd_write_held++ > 0)
        return;
    if (kbox_fd_rw_use_pthread()) {
        pthread_once(&g_fd_table_once, g_fd_table_init);
        pthread_rwlock_wrlock(&g_fd_table_rwlock);
    } else {
        kbox_fd_rw_spin_write_lock();
    }
}
static void g_fd_write_unlock(void)
{
    if (g_fd_nolock())
        return;
    if (g_fd_write_held <= 0)
        return;
    if (--g_fd_write_held == 0) {
        if (kbox_fd_rw_use_pthread())
            pthread_rwlock_unlock(&g_fd_table_rwlock);
        else
            kbox_fd_rw_spin_write_unlock();
    }
}
struct kbox_fd_guard { int mode; };
static void kbox_fd_guard_cleanup(struct kbox_fd_guard *g)
{
    if (g->mode == 1) {
        g->mode = 0;
        g_fd_read_unlock();
    } else if (g->mode == 2) {
        g->mode = 0;
        g_fd_write_unlock();
    }
}
#define KBOX_FD_READ_GUARD \
    struct kbox_fd_guard kbox_fd_guard_var __attribute__((cleanup(kbox_fd_guard_cleanup))) = {1}; \
    g_fd_read_lock()
#define KBOX_FD_WRITE_GUARD \
    struct kbox_fd_guard kbox_fd_guard_var __attribute__((cleanup(kbox_fd_guard_cleanup))) = {2}; \
    g_fd_write_lock()

static struct kbox_fd_entry *fd_lookup(const struct kbox_fd_table *t, long fd);

static int fd_path_gate = -1;

int kbox_fd_path_enabled(void)
{
    int v = __atomic_load_n(&fd_path_gate, __ATOMIC_ACQUIRE);
    if (v >= 0)
        return v;
    const char *e = getenv("KBOX_FD_PATH");
    v = !(e && strcmp(e, "0") == 0);
    __atomic_store_n(&fd_path_gate, v, __ATOMIC_RELEASE);
    return v;
}

static void guest_path_release(struct kbox_guest_path *gp)
{
    struct kbox_shared_path_pool_hdr *p;

    if (!gp)
        return;
    if (!gp->pool_owned) {
        if (--gp->refs == 0)
            free(gp);
        return;
    }
    p = shared_path_pool();
    if (!p)
        return;
    shared_path_pool_lock(p);
    if (--gp->refs == 0) {
        if (gp->prev)
            shared_path_slot(p, gp->prev)->next = gp->next;
        else
            p->active_head = gp->next;
        if (gp->next)
            shared_path_slot(p, gp->next)->prev = gp->prev;
        if (p->active_count > 0)
            p->active_count--;
        gp->next = p->free_head;
        gp->prev = 0;
        p->free_head = gp->slot + 1;
    }
    shared_path_pool_unlock(p);
}

static void guest_path_ref(struct kbox_guest_path *gp)
{
    struct kbox_shared_path_pool_hdr *p;

    if (!gp)
        return;
    if (!gp->pool_owned) {
        gp->refs++;
        return;
    }
    p = shared_path_pool();
    if (!p)
        return;
    shared_path_pool_lock(p);
    gp->refs++;
    shared_path_pool_unlock(p);
}

static struct kbox_guest_path *guest_path_new(const char *path)
{
    size_t len;
    struct kbox_guest_path *gp;
    struct kbox_shared_path_pool_hdr *p;

    if (!path)
        return NULL;
    len = strlen(path) + 1;
    if (len > KBOX_MAX_PATH)
        return NULL;
    p = shared_path_pool();
    if (p) {
        uint32_t slot1 = 0;

        shared_path_pool_lock(p);
        if (p->free_head) {
            slot1 = p->free_head;
            gp = shared_path_slot(p, slot1);
            p->free_head = gp->next;
        } else if (p->next_slot < KBOX_SHARED_PATH_POOL_SLOTS) {
            slot1 = ++p->next_slot;
            gp = shared_path_slot(p, slot1);
        } else {
            gp = NULL;
        }
        if (gp) {
            gp->refs = 1;
            gp->pool_owned = 1;
            gp->slot = slot1 - 1;
            gp->next = p->active_head;
            gp->prev = 0;
            gp->pad = 0;
            if (p->active_head)
                shared_path_slot(p, p->active_head)->prev = slot1;
            p->active_head = slot1;
            p->active_count++;
            memcpy(gp->path, path, len);
        }
        shared_path_pool_unlock(p);
        return gp;
    }
    gp = malloc(sizeof(*gp) + len);
    if (!gp)
        return NULL;
    gp->refs = 1;
    gp->pool_owned = 0;
    gp->slot = 0;
    gp->next = 0;
    gp->prev = 0;
    gp->pad = 0;
    memcpy(gp->path, path, len);
    return gp;
}

static void fd_path_clear(struct kbox_fd_table *t, long fd)
{
    if (!t || t->path_count == 0)
        return;
    for (unsigned i = 0; i < t->path_count; i++) {
        if (t->paths[i].fd == fd) {
            guest_path_release(t->paths[i].path);
            t->paths[i] = t->paths[--t->path_count];
            return;
        }
    }
}

void kbox_fd_table_clear_guest_path(struct kbox_fd_table *t, long fd)
{
    KBOX_FD_WRITE_GUARD;
    if (!t)
        return;
    fd_path_clear(t, fd);
}

static struct kbox_guest_path *fd_path_find(const struct kbox_fd_table *t,
                                            long fd)
{
    if (!t || t->path_count == 0)
        return NULL;
    for (unsigned i = 0; i < t->path_count; i++) {
        if (t->paths[i].fd == fd)
            return t->paths[i].path;
    }
    return NULL;
}

static int fd_path_index(const struct kbox_fd_table *t, long fd)
{
    if (!t || t->path_count == 0)
        return -1;
    for (unsigned i = 0; i < t->path_count; i++) {
        if (t->paths[i].fd == fd)
            return (int) i;
    }
    return -1;
}

int kbox_fd_table_guest_path_resolved(const struct kbox_fd_table *t, long fd)
{
    KBOX_FD_READ_GUARD;
    int idx = fd_path_index(t, fd);
    if (idx < 0 || !t->paths[idx].path)
        return -1;
    return t->paths[idx].resolved ? 1 : 0;
}

void kbox_fd_table_set_guest_path_resolved(struct kbox_fd_table *t, long fd,
                                           int resolved)
{
    KBOX_FD_WRITE_GUARD;
    int idx = fd_path_index(t, fd);
    if (idx < 0 || !t->paths[idx].path)
        return;
    t->paths[idx].resolved = resolved ? 1 : 0;
    t->paths[idx].state = resolved ? KBOX_PATH_CACHE_RESOLVED
                                   : KBOX_PATH_CACHE_UNRESOLVED;
}

static int fd_path_set(struct kbox_fd_table *t,
                       long fd,
                       struct kbox_guest_path *gp)
{
    if (!t || !gp)
        return -1;
    for (unsigned i = 0; i < t->path_count; i++) {
        if (t->paths[i].fd == fd) {
            guest_path_release(t->paths[i].path);
            t->paths[i].path = gp;
            t->paths[i].resolved = 0;
            t->paths[i].state = KBOX_PATH_CACHE_UNRESOLVED;
            return 0;
        }
    }
    if (t->path_count == t->path_cap) {
        unsigned nc = t->path_cap ? t->path_cap * 2 : 8;
        struct kbox_fd_path_entry *np =
            realloc(t->paths, (size_t) nc * sizeof(*np));
        if (!np) {
            guest_path_release(gp);
            return -1;
        }
        t->paths = np;
        t->path_cap = nc;
    }
    t->paths[t->path_count].fd = fd;
    t->paths[t->path_count].path = gp;
    t->paths[t->path_count].resolved = 0;
    t->paths[t->path_count].state = KBOX_PATH_CACHE_UNRESOLVED;
    t->path_count++;
    return 0;
}

int kbox_fd_table_set_guest_path(struct kbox_fd_table *t, long fd,
                                 const char *path)
{
    struct kbox_fd_entry *e;
    struct kbox_guest_path *gp;

    if (!t || !path)
        return -1;
    if (!kbox_fd_path_enabled())
        return 0;
    gp = guest_path_new(path);
    if (!gp)
        return -1;
    KBOX_FD_WRITE_GUARD;
    e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1) {
        guest_path_release(gp);
        return -1;
    }
    return fd_path_set(t, fd, gp);
}

const char *kbox_fd_table_get_guest_path(const struct kbox_fd_table *t, long fd)
{
    struct kbox_guest_path *gp = fd_path_find(t, fd);
    return gp ? gp->path : NULL;
}

int kbox_fd_table_copy_guest_path(struct kbox_fd_table *dst, long dst_fd,
                                  const struct kbox_fd_table *src, long src_fd)
{
    KBOX_FD_WRITE_GUARD;
    struct kbox_guest_path *gp;
    struct kbox_fd_entry *de;

    if (!dst || !src)
        return -1;
    if (!kbox_fd_path_enabled())
        return 0;
    de = fd_lookup(dst, dst_fd);
    if (!de || de->lkl_fd == -1)
        return -1;
    int src_idx = fd_path_index(src, src_fd);
    if (src_idx < 0 || !src->paths[src_idx].path)
        return 0;
    gp = src->paths[src_idx].path;
    guest_path_ref(gp);
    int rc = fd_path_set(dst, dst_fd, gp);
    if (rc == 0 && src->paths[src_idx].resolved)
        kbox_fd_table_set_guest_path_resolved(dst, dst_fd, 1);
    return rc;
}

static int path_matches_prefix(const char *path,
                               const char *prefix,
                               size_t prefix_len)
{
    return strncmp(path, prefix, prefix_len) == 0 &&
           (path[prefix_len] == '\0' || path[prefix_len] == '/');
}

static int path_matches_any(const char *path,
                            const char *a,
                            const char *b,
                            int *is_a);

static void fd_path_replace(struct kbox_fd_table *t,
                            unsigned index,
                            const char *path)
{
    struct kbox_guest_path *gp;
    if (!t || index >= t->path_count || !path)
        return;
    gp = guest_path_new(path);
    if (!gp)
        return;
    guest_path_release(t->paths[index].path);
    t->paths[index].path = gp;
    t->paths[index].resolved = 0;
    t->paths[index].state = KBOX_PATH_CACHE_UNRESOLVED;
}

static void shared_guest_paths_rename(const char *old_path,
                                      const char *new_path)
{
    struct kbox_shared_path_pool_hdr *p = shared_path_pool();
    size_t old_len, new_len;
    char joined[KBOX_MAX_PATH];

    if (!p || !old_path || !new_path)
        return;
    old_len = strlen(old_path);
    new_len = strlen(new_path);
    if (old_len <= 1 || old_path[0] != '/' || new_path[0] != '/' ||
        strcmp(old_path, new_path) == 0)
        return;
    shared_path_pool_lock(p);
    for (uint32_t s = p->active_head; s; s = shared_path_slot(p, s)->next) {
        struct kbox_guest_path *gp = shared_path_slot(p, s);
        const char *pp = gp->path;
        const char *suffix;
        size_t suffix_len;
        size_t total;

        if (!path_matches_prefix(pp, old_path, old_len))
            continue;
        suffix = pp + old_len;
        suffix_len = strlen(suffix);
        total = new_len + suffix_len + 1;
        if (total > KBOX_MAX_PATH)
            continue;
        memcpy(joined, new_path, new_len);
        memcpy(joined + new_len, suffix, suffix_len + 1);
        memcpy(gp->path, joined, total);
    }
    shared_path_pool_unlock(p);
}

static void shared_guest_paths_exchange(const char *path_a,
                                        const char *path_b)
{
    struct kbox_shared_path_pool_hdr *p = shared_path_pool();
    size_t alen, blen;
    char joined[KBOX_MAX_PATH];

    if (!p || !path_a || !path_b)
        return;
    alen = strlen(path_a);
    blen = strlen(path_b);
    if (alen <= 1 || blen <= 1 || path_a[0] != '/' || path_b[0] != '/' ||
        strcmp(path_a, path_b) == 0)
        return;
    shared_path_pool_lock(p);
    for (uint32_t s = p->active_head; s; s = shared_path_slot(p, s)->next) {
        struct kbox_guest_path *gp = shared_path_slot(p, s);
        const char *pp = gp->path;
        int is_a = 0;
        const char *dst;
        size_t src_len, dst_len, suffix_len, total;

        if (!path_matches_any(pp, path_a, path_b, &is_a))
            continue;
        if (is_a) {
            src_len = alen;
            dst = path_b;
            dst_len = blen;
        } else {
            src_len = blen;
            dst = path_a;
            dst_len = alen;
        }
        suffix_len = strlen(pp + src_len);
        total = dst_len + suffix_len + 1;
        if (total > KBOX_MAX_PATH)
            continue;
        memcpy(joined, dst, dst_len);
        memcpy(joined + dst_len, pp + src_len, suffix_len + 1);
        memcpy(gp->path, joined, total);
    }
    shared_path_pool_unlock(p);
}

static void shared_guest_paths_mark_deleted(const char *path)
{
    static const char suffix[] = " (deleted)";
    size_t suffix_len = sizeof(suffix) - 1;
    struct kbox_shared_path_pool_hdr *p = shared_path_pool();

    if (!p || !path || !path[0])
        return;
    shared_path_pool_lock(p);
    for (uint32_t s = p->active_head; s; s = shared_path_slot(p, s)->next) {
        struct kbox_guest_path *gp = shared_path_slot(p, s);
        size_t len;

        if (strcmp(gp->path, path) != 0)
            continue;
        len = strlen(gp->path);
        if (len >= suffix_len &&
            strcmp(gp->path + len - suffix_len, suffix) == 0)
            continue;
        if (len + suffix_len + 1 > KBOX_MAX_PATH)
            continue;
        memcpy(gp->path + len, suffix, suffix_len + 1);
    }
    shared_path_pool_unlock(p);
}

static void proc_paths_set_resolved(struct kbox_proc_fd_tables *r, int resolved)
{
    if (!r || !r->initialized)
        return;
    for (int si = 0; si < r->cap; si++) {
        struct kbox_fd_table *t = r->slots[si].table;
        if (!t)
            continue;
        for (unsigned i = 0; i < t->path_count; i++) {
            if (resolved == 2) {
                const char *pp = t->paths[i].path ? t->paths[i].path->path
                                                  : NULL;
                if (pp && strstr(pp, " (deleted)") != NULL) {
                    t->paths[i].resolved = 1;
                    t->paths[i].state = KBOX_PATH_CACHE_RESOLVED;
                }
            } else {
                t->paths[i].resolved = resolved ? 1 : 0;
                t->paths[i].state = resolved ? KBOX_PATH_CACHE_RESOLVED
                                             : KBOX_PATH_CACHE_UNRESOLVED;
            }
        }
    }
}

void kbox_fd_table_rename_path_prefix(struct kbox_fd_table *t,
                                      const char *old_path,
                                      const char *new_path)
{
    KBOX_FD_WRITE_GUARD;
    size_t old_len;
    size_t new_len;

    if (!t || !old_path || !new_path || !kbox_fd_path_enabled())
        return;
    old_len = strlen(old_path);
    new_len = strlen(new_path);
    if (old_len <= 1 || !old_path[0] || old_path[0] != '/' || !new_path[0] ||
        new_path[0] != '/' || strcmp(old_path, new_path) == 0)
        return;
    if (shared_path_pool()) {
        shared_guest_paths_rename(old_path, new_path);
        for (unsigned i = 0; i < t->path_count; i++) {
            t->paths[i].resolved = 0;
            t->paths[i].state = KBOX_PATH_CACHE_STALE;
        }
        return;
    }
    for (unsigned i = 0; i < t->path_count; i++) {
        const char *p = t->paths[i].path ? t->paths[i].path->path : NULL;
        const char *suffix;
        size_t suffix_len;
        size_t total;
        char *joined;
        if (!p || !path_matches_prefix(p, old_path, old_len))
            continue;
        suffix = p + old_len;
        suffix_len = strlen(suffix);
        total = new_len + suffix_len + 1;
        joined = malloc(total);
        if (!joined)
            continue;
        memcpy(joined, new_path, new_len);
        memcpy(joined + new_len, suffix, suffix_len + 1);
        fd_path_replace(t, i, joined);
        free(joined);
    }
}

static int path_matches_any(const char *path,
                            const char *a,
                            const char *b,
                            int *is_a)
{
    size_t alen = strlen(a);
    size_t blen = strlen(b);
    if (path_matches_prefix(path, a, alen)) {
        *is_a = 1;
        return 1;
    }
    if (path_matches_prefix(path, b, blen)) {
        *is_a = 0;
        return 1;
    }
    return 0;
}

void kbox_fd_table_exchange_path_prefixes(struct kbox_fd_table *t,
                                          const char *path_a,
                                          const char *path_b)
{
    KBOX_FD_WRITE_GUARD;
    size_t alen;
    size_t blen;

    if (!t || !path_a || !path_b || !kbox_fd_path_enabled())
        return;
    alen = strlen(path_a);
    blen = strlen(path_b);
    if (alen <= 1 || blen <= 1 || path_a[0] != '/' || path_b[0] != '/' ||
        !path_a[0] || !path_b[0] || strcmp(path_a, path_b) == 0)
        return;
    if (shared_path_pool()) {
        shared_guest_paths_exchange(path_a, path_b);
        for (unsigned i = 0; i < t->path_count; i++) {
            t->paths[i].resolved = 0;
            t->paths[i].state = KBOX_PATH_CACHE_STALE;
        }
        return;
    }
    for (unsigned i = 0; i < t->path_count; i++) {
        const char *p = t->paths[i].path ? t->paths[i].path->path : NULL;
        int is_a = 0;
        const char *dst;
        size_t src_len;
        const char *suffix;
        size_t suffix_len;
        size_t dst_len;
        size_t total;
        char *joined;
        if (!p || !path_matches_any(p, path_a, path_b, &is_a))
            continue;
        if (is_a) {
            src_len = alen;
            dst = path_b;
            dst_len = blen;
        } else {
            src_len = blen;
            dst = path_a;
            dst_len = alen;
        }
        suffix = p + src_len;
        suffix_len = strlen(suffix);
        total = dst_len + suffix_len + 1;
        joined = malloc(total);
        if (!joined)
            continue;
        memcpy(joined, dst, dst_len);
        memcpy(joined + dst_len, suffix, suffix_len + 1);
        fd_path_replace(t, i, joined);
        free(joined);
    }
}

void kbox_proc_fd_rename_paths(struct kbox_proc_fd_tables *r,
                               const char *old_path,
                               const char *new_path)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized || !r->slots || !kbox_fd_path_enabled())
        return;
    if (shared_path_pool()) {
        shared_guest_paths_rename(old_path, new_path);
        proc_paths_set_resolved(r, 0);
        return;
    }
    for (int i = 0; i < r->cap; i++) {
        if (r->slots[i].table)
            kbox_fd_table_rename_path_prefix(r->slots[i].table, old_path,
                                             new_path);
    }
}

void kbox_proc_fd_exchange_paths(struct kbox_proc_fd_tables *r,
                                 const char *path_a,
                                 const char *path_b)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized || !r->slots || !kbox_fd_path_enabled())
        return;
    if (shared_path_pool()) {
        shared_guest_paths_exchange(path_a, path_b);
        proc_paths_set_resolved(r, 0);
        return;
    }
    for (int i = 0; i < r->cap; i++) {
        if (r->slots[i].table)
            kbox_fd_table_exchange_path_prefixes(r->slots[i].table, path_a,
                                                 path_b);
    }
}

void kbox_fd_table_mark_path_deleted(struct kbox_fd_table *t,
                                     const char *path)
{
    KBOX_FD_WRITE_GUARD;
    static const char suffix[] = " (deleted)";
    size_t suffix_len = sizeof(suffix) - 1;

    if (!t || !path || !path[0] || !kbox_fd_path_enabled())
        return;
    if (shared_path_pool()) {
        shared_guest_paths_mark_deleted(path);
        for (unsigned i = 0; i < t->path_count; i++) {
            const char *pp = t->paths[i].path ? t->paths[i].path->path : NULL;
            if (pp && strstr(pp, " (deleted)") != NULL) {
                t->paths[i].resolved = 1;
                t->paths[i].state = KBOX_PATH_CACHE_RESOLVED;
            }
        }
        return;
    }
    for (unsigned i = 0; i < t->path_count; i++) {
        const char *p = t->paths[i].path ? t->paths[i].path->path : NULL;
        size_t len;
        char *joined;
        struct kbox_guest_path *gp;
        if (!p || strcmp(p, path) != 0)
            continue;
        len = strlen(p);
        if (len >= suffix_len &&
            strcmp(p + len - suffix_len, suffix) == 0)
            continue;
        joined = malloc(len + suffix_len + 1);
        if (!joined)
            continue;
        memcpy(joined, p, len);
        memcpy(joined + len, suffix, suffix_len + 1);
        gp = guest_path_new(joined);
        free(joined);
        if (!gp)
            continue;
        guest_path_release(t->paths[i].path);
        t->paths[i].path = gp;
        t->paths[i].resolved = 1;
        t->paths[i].state = KBOX_PATH_CACHE_RESOLVED;
    }
}

void kbox_proc_fd_mark_path_deleted(struct kbox_proc_fd_tables *r,
                                    const char *path)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized || !r->slots || !kbox_fd_path_enabled())
        return;
    if (shared_path_pool()) {
        shared_guest_paths_mark_deleted(path);
        proc_paths_set_resolved(r, 2);
        return;
    }
    for (int i = 0; i < r->cap; i++) {
        if (r->slots[i].table)
            kbox_fd_table_mark_path_deleted(r->slots[i].table, path);
    }
}

static unsigned fd_hash(long fd)
{
    uint64_t x = (uint64_t) fd;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return (unsigned) (x % KBOX_FD_HASH_BUCKETS);
}

static struct kbox_fd_node **fd_bucket_slot(struct kbox_fd_table *t, long fd)
{
    struct kbox_fd_node **pp = &t->buckets[fd_hash(fd)];
    while (*pp && (*pp)->fd != fd)
        pp = &(*pp)->next;
    return pp;
}

static struct kbox_fd_entry *fd_lookup(const struct kbox_fd_table *t, long fd)
{
    if (!t || fd < 0)
        return NULL;
    if (fd < KBOX_LOW_FD_MAX)
        return (struct kbox_fd_entry *) &t->low_fds[fd];
    if (fd >= KBOX_LOW_FD_MAX && fd < KBOX_FD_BASE + KBOX_FD_TABLE_MAX) {
        struct kbox_fd_node *n = __atomic_load_n(&t->buckets[fd_hash(fd)], __ATOMIC_ACQUIRE);
        while (n) {
            if (n->fd == fd)
                return &n->e;
            n = __atomic_load_n(&n->next, __ATOMIC_ACQUIRE);
        }
        return NULL;
    }
    return NULL;
}

struct kbox_fd_entry *kbox_fd_table_entry(struct kbox_fd_table *t, long fd)
{
    return fd_lookup(t, fd);
}

static void clear_fd_entry(struct kbox_fd_entry *e)
{
    e->lkl_fd = -1;
    e->host_fd = -1;
    e->shadow_sp = -1;
    e->sup_fd = -1;
    e->shadow_writeback = KBOX_SHADOW_WB_NONE;
    e->shadow_materialization = KBOX_SHADOW_MAT_UNMATERIALIZED;
    e->shadow_hostfd_mode = KBOX_SHADOW_HOSTFD_NONE;
    e->mirror_tty = 0;
    e->listening = 0;
    e->cloexec = 0;
    e->owner_pid = 0;
    e->lifecycle = KBOX_FD_LIFECYCLE_FREE;
}

void kbox_fd_entry_sync_lifecycle(struct kbox_fd_entry *e)
{
    KBOX_FD_WRITE_GUARD;
    if (!e)
        return;
    if (e->lkl_fd == -1)
        e->lifecycle = KBOX_FD_LIFECYCLE_FREE;
    else if (e->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
        e->lifecycle = KBOX_FD_LIFECYCLE_HOST_PASSTHROUGH;
    else if (e->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        e->lifecycle = KBOX_FD_LIFECYCLE_SAME_FD_SHADOW;
    else if (e->host_fd == KBOX_FD_LOCAL_ONLY_SHADOW)
        e->lifecycle = KBOX_FD_LIFECYCLE_LOCAL_ONLY_SHADOW;
    else if (e->shadow_sp >= 0 || e->host_fd >= 0)
        e->lifecycle = KBOX_FD_LIFECYCLE_SHADOW_SOCKET;
    else
        e->lifecycle = KBOX_FD_LIFECYCLE_VIRTUAL;
    if (e->lkl_fd == -1 || e->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
        e->shadow_hostfd_mode = KBOX_SHADOW_HOSTFD_NONE;
    else if (e->host_fd == KBOX_FD_HOST_SAME_FD_SHADOW)
        e->shadow_hostfd_mode = KBOX_SHADOW_HOSTFD_SAME_FD;
    else if (e->host_fd == KBOX_FD_LOCAL_ONLY_SHADOW)
        e->shadow_hostfd_mode = KBOX_SHADOW_HOSTFD_LOCAL_ONLY;
    else if (e->host_fd >= 0)
        e->shadow_hostfd_mode = KBOX_SHADOW_HOSTFD_NORMAL;
    else
        e->shadow_hostfd_mode = KBOX_SHADOW_HOSTFD_NONE;
}

static inline void init_live_entry(struct kbox_fd_entry *e,
                                   long lkl_fd,
                                   int mirror_tty,
                                   pid_t owner)
{
    e->lkl_fd = lkl_fd;
    e->host_fd = -1;
    e->shadow_sp = -1;
    e->sup_fd = -1;
    e->shadow_writeback = KBOX_SHADOW_WB_NONE;
    e->shadow_materialization = KBOX_SHADOW_MAT_UNMATERIALIZED;
    e->shadow_hostfd_mode = KBOX_SHADOW_HOSTFD_NONE;
    e->mirror_tty = mirror_tty;
    e->listening = 0;
    e->cloexec = 0;
    e->opath = 0;
    e->owner_pid = owner;
    kbox_fd_entry_sync_lifecycle(e);
}

static inline void lkl_ref_inc(struct kbox_fd_table *t, long lkl_fd)
{
    if (lkl_fd >= 0 && (uint64_t) lkl_fd < KBOX_LKL_FD_REFMAX &&
        t->lkl_fd_refs[lkl_fd] < UINT16_MAX)
        t->lkl_fd_refs[lkl_fd]++;
}

static inline void lkl_ref_dec(struct kbox_fd_table *t, long lkl_fd)
{
    if (lkl_fd >= 0 && (uint64_t) lkl_fd < KBOX_LKL_FD_REFMAX &&
        t->lkl_fd_refs[lkl_fd] > 0)
        t->lkl_fd_refs[lkl_fd]--;
}

static struct kbox_fd_entry *fd_ensure(struct kbox_fd_table *t, long fd)
{
    if (!t || fd < 0)
        return NULL;
    if (fd < KBOX_LOW_FD_MAX)
        return &t->low_fds[fd];
    if (fd >= KBOX_LOW_FD_MAX && fd < KBOX_FD_BASE + KBOX_FD_TABLE_MAX) {
        struct kbox_fd_node **pp = fd_bucket_slot(t, fd);
        if (*pp)
            return &(*pp)->e;
        struct kbox_fd_node *n = calloc(1, sizeof(*n));
        if (!n)
            return NULL;
        n->fd = fd;
        clear_fd_entry(&n->e);
        n->next = NULL;
        __atomic_store_n(pp, n, __ATOMIC_RELEASE);
        t->node_count++;
        return &n->e;
    }
    return NULL;
}

struct kbox_fd_entry *kbox_fd_table_ensure_entry(struct kbox_fd_table *t, long fd)
{
    KBOX_FD_WRITE_GUARD;
    return fd_ensure(t, fd);
}

struct kbox_fd_entry *kbox_fd_table_find_shadow_ino(
    const struct kbox_fd_table *t, uint64_t ino)
{
    if (!t || ino == 0)
        return NULL;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++) {
        struct kbox_fd_entry *e = (struct kbox_fd_entry *) &t->low_fds[i];
        if (e->lkl_fd == -1 || e->shadow_sp < 0)
            continue;
        struct stat st;
        if (fstat(e->shadow_sp, &st) == 0 && (uint64_t) st.st_ino == ino)
            return e;
    }
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++) {
        for (struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next) {
            struct kbox_fd_entry *e = &nd->e;
            if (e->lkl_fd == -1 || e->shadow_sp < 0)
                continue;
            struct stat st;
            if (fstat(e->shadow_sp, &st) == 0 &&
                (uint64_t) st.st_ino == ino)
                return e;
        }
    }
    return NULL;
}

int kbox_fd_table_shadow_entries(const struct kbox_fd_table *t,
                                 struct kbox_fd_entry **out, int max)
{
    KBOX_FD_WRITE_GUARD;
    int n = 0;
    if (!t || !out || max <= 0)
        return 0;
    for (long i = 0; i < KBOX_LOW_FD_MAX && n < max; i++) {
        struct kbox_fd_entry *e = (struct kbox_fd_entry *) &t->low_fds[i];
        if (e->shadow_writeback && e->lkl_fd >= 0 && e->shadow_sp >= 0)
            out[n++] = e;
    }
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS && n < max; b++) {
        for (struct kbox_fd_node *nd = t->buckets[b]; nd && n < max;
             nd = nd->next) {
            struct kbox_fd_entry *e = &nd->e;
            if (e->shadow_writeback && e->lkl_fd >= 0 && e->shadow_sp >= 0)
                out[n++] = e;
        }
    }
    return n;
}

long *kbox_fd_table_live_fds(const struct kbox_fd_table *t, size_t *count_out)
{
    size_t n = 0;
    if (count_out)
        *count_out = 0;
    if (!t)
        return NULL;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        if (t->low_fds[i].lkl_fd != -1)
            n++;
    n += t->node_count; /* all nodes are kept live; free nodes are removed */
    if (n == 0)
        return NULL;
    long *out = malloc(n * sizeof(long));
    if (!out)
        return NULL;
    size_t k = 0;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        if (t->low_fds[i].lkl_fd != -1)
            out[k++] = i;
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++) {
        for (struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next) {
            if (nd->e.lkl_fd != -1 && k < n)
                out[k++] = nd->fd;
        }
    }
    if (count_out)
        *count_out = k;
    return out;
}

void kbox_fd_table_init(struct kbox_fd_table *t)
{
    KBOX_FD_WRITE_GUARD;
    if (!t)
        return;
    memset(t, 0, sizeof(*t));
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++) {
        struct kbox_fd_entry *e = &t->low_fds[i];
        e->lkl_fd = -1;
        e->host_fd = -1;
        e->shadow_sp = -1;
        e->sup_fd = -1;
    }
    t->next_fd = KBOX_FD_BASE;
    t->next_fast_fd = KBOX_FD_FAST_BASE;
    t->next_hostonly_fd = KBOX_FD_HOSTONLY_BASE;
    t->current_owner = 0;
    t->tgid = 0;
    t->is_root = 0;
}

/* Auto-allocate high virtual FD. */
long kbox_fd_table_insert(struct kbox_fd_table *t, long lkl_fd, int mirror_tty)
{
    KBOX_FD_WRITE_GUARD;
    long base = KBOX_FD_BASE;
    long limit = KBOX_FD_FAST_BASE;
    long start = t->next_fd;
    if (start < base || start >= limit)
        start = base;
    for (long vfd = start; vfd < limit; vfd++) {
        struct kbox_fd_entry *e = fd_lookup(t, vfd);
        if (!e || e->lkl_fd == -1) {
            if (kbox_fd_table_insert_at(t, vfd, lkl_fd, mirror_tty) < 0)
                return -1;
            t->next_fd = vfd + 1;
            return vfd;
        }
    }
    for (long vfd = base; vfd < start; vfd++) {
        struct kbox_fd_entry *e = fd_lookup(t, vfd);
        if (!e || e->lkl_fd == -1) {
            if (kbox_fd_table_insert_at(t, vfd, lkl_fd, mirror_tty) < 0)
                return -1;
            t->next_fd = vfd + 1;
            return vfd;
        }
    }
    return -1;
}

/* Insert an open() result with its metadata and guest path under a single
 * write-lock section.  The path object is allocated before taking the lock. */
long kbox_fd_table_insert_open_ex(struct kbox_fd_table *t, long lkl_fd,
                                  int mirror_tty, int lkl_tty, int cloexec,
                                  int opath, const char *guest_path)
{
    struct kbox_guest_path *gp = NULL;
    struct kbox_fd_entry *e;
    long vfd;
    int have_path = guest_path && guest_path[0] && kbox_fd_path_enabled();

    if (have_path) {
        gp = guest_path_new(guest_path);
        have_path = gp != NULL;
    }
    KBOX_FD_WRITE_GUARD;
    if (!t) {
        if (gp)
            guest_path_release(gp);
        return -1;
    }
    vfd = kbox_fd_table_insert(t, lkl_fd, mirror_tty);
    if (vfd < 0) {
        if (gp)
            guest_path_release(gp);
        return -1;
    }
    e = fd_lookup(t, vfd);
    if (e) {
        e->lkl_tty = lkl_tty ? 1 : 0;
        e->cloexec = cloexec ? 1 : 0;
        e->opath = opath ? 1 : 0;
    }
    if (have_path) {
        if (fd_path_set(t, vfd, gp) != 0)
            guest_path_release(gp);
    }
    return vfd;
}

long kbox_fd_table_insert_fast(struct kbox_fd_table *t,
                               long lkl_fd,
                               int mirror_tty)
{
    KBOX_FD_WRITE_GUARD;
    long base = KBOX_FD_FAST_BASE;
    long limit = KBOX_FD_HOSTONLY_BASE;
    long start = t->next_fast_fd;
    if (start < base || start >= limit)
        start = base;
    for (long vfd = start; vfd < limit; vfd++) {
        struct kbox_fd_entry *e = fd_lookup(t, vfd);
        if (!e || e->lkl_fd == -1) {
            if (kbox_fd_table_insert_at(t, vfd, lkl_fd, mirror_tty) < 0)
                return -1;
            t->next_fast_fd = vfd + 1;
            return vfd;
        }
    }
    for (long vfd = base; vfd < start; vfd++) {
        struct kbox_fd_entry *e = fd_lookup(t, vfd);
        if (!e || e->lkl_fd == -1) {
            if (kbox_fd_table_insert_at(t, vfd, lkl_fd, mirror_tty) < 0)
                return -1;
            t->next_fast_fd = vfd + 1;
            return vfd;
        }
    }
    return -1;
}

int kbox_fd_table_insert_at(struct kbox_fd_table *t,
                            long fd,
                            long lkl_fd,
                            int mirror_tty)
{
    KBOX_FD_WRITE_GUARD;
    if (!t || fd < 0)
        return -1;
    if (!(fd < KBOX_LOW_FD_MAX ||
          (fd >= KBOX_LOW_FD_MAX && fd < KBOX_FD_BASE + KBOX_FD_TABLE_MAX)))
        return -1;
    struct kbox_fd_entry *e = fd_ensure(t, fd);
    if (!e)
        return -1;
    fd_path_clear(t, fd);
    if (e->lkl_fd != -1) {
        long old_lkl = e->lkl_fd;
        lkl_ref_dec(t, old_lkl);
#ifndef KBOX_UNIT_TEST
        int closed_fd = -1;
        if (e->shadow_sp >= 0) {
            close(e->shadow_sp);
            closed_fd = e->shadow_sp;
        }
        if (e->sup_fd > 2 && e->sup_fd != closed_fd)
            close(e->sup_fd);
        if (old_lkl >= 0 && e->shadow_sp >= 0 && e->host_fd >= 0 &&
            kbox_fd_table_lkl_ref_count(t, old_lkl) == 0)
            kbox_net_deregister_socket((int) old_lkl);
#else
        (void) old_lkl;
#endif
    }
    init_live_entry(e, lkl_fd, mirror_tty, t->current_owner);
    lkl_ref_inc(t, lkl_fd);
    if (fd >= KBOX_FD_BASE && fd >= t->next_fd)
        t->next_fd = fd + 1;
    if (fd >= KBOX_FD_FAST_BASE && fd < KBOX_FD_HOSTONLY_BASE &&
        (t->next_fast_fd < KBOX_FD_FAST_BASE || fd >= t->next_fast_fd))
        t->next_fast_fd = fd + 1;
    if (fd >= KBOX_FD_HOSTONLY_BASE && fd < KBOX_FD_BASE + KBOX_FD_TABLE_MAX &&
        (t->next_hostonly_fd < KBOX_FD_HOSTONLY_BASE ||
         fd >= t->next_hostonly_fd))
        t->next_hostonly_fd = fd + 1;
    return 0;
}

long kbox_fd_table_get_lkl(const struct kbox_fd_table *t, long fd)
{
    const struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e)
        return -1;
    return __atomic_load_n(&e->lkl_fd, __ATOMIC_ACQUIRE);
}

long kbox_fd_table_remove(struct kbox_fd_table *t, long fd)
{
    KBOX_FD_WRITE_GUARD;
    if (!t)
        return -1;
    struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e)
        return -1;
    fd_path_clear(t, fd);
    long old = e->lkl_fd;
    if (e->lkl_fd != -1)
        lkl_ref_dec(t, e->lkl_fd);
#ifndef KBOX_UNIT_TEST
    int closed_fd = -1;
    if (e->shadow_sp >= 0) {
        close(e->shadow_sp);
        closed_fd = e->shadow_sp;
    }
    if (e->sup_fd > 2 && e->sup_fd != closed_fd)
        close(e->sup_fd);
#endif
    /* Keep the node allocated (cleared) so lockless readers never follow a
     * freed pointer.  fd_ensure reuses the same node on the next open. */
    clear_fd_entry(e);
    if (fd >= KBOX_FD_HOSTONLY_BASE && fd < KBOX_FD_BASE + KBOX_FD_TABLE_MAX &&
        (t->next_hostonly_fd < KBOX_FD_HOSTONLY_BASE ||
         fd < t->next_hostonly_fd))
        t->next_hostonly_fd = fd;
    if (fd >= KBOX_FD_FAST_BASE && fd < KBOX_FD_HOSTONLY_BASE &&
        (t->next_fast_fd < KBOX_FD_FAST_BASE || fd < t->next_fast_fd))
        t->next_fast_fd = fd;
    if (fd >= KBOX_FD_BASE && fd < KBOX_FD_FAST_BASE &&
        (t->next_fd < KBOX_FD_BASE || fd < t->next_fd))
        t->next_fd = fd;
    return old;
}

bool kbox_fd_table_mirror_tty(const struct kbox_fd_table *t, long fd)
{
    KBOX_FD_READ_GUARD;
    const struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return false;
    return e->mirror_tty != 0;
}

void kbox_fd_table_set_cloexec(struct kbox_fd_table *t, long fd, int val)
{
    KBOX_FD_WRITE_GUARD;
    struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return;
    e->cloexec = val ? 1 : 0;
}

int kbox_fd_table_get_cloexec(const struct kbox_fd_table *t, long fd)
{
    KBOX_FD_READ_GUARD;
    const struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return 0;
    return e->cloexec;
}

void kbox_fd_table_set_opath(struct kbox_fd_table *t, long fd, int val)
{
    KBOX_FD_WRITE_GUARD;
    struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return;
    e->opath = val ? 1 : 0;
}

int kbox_fd_table_is_opath(const struct kbox_fd_table *t, long fd)
{
    KBOX_FD_READ_GUARD;
    const struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return 0;
    return e->opath;
}

unsigned kbox_fd_table_count_writeback(const struct kbox_fd_table *t)
{
    KBOX_FD_READ_GUARD;
    unsigned n = 0;
    if (!t)
        return 0;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        if (t->low_fds[i].lkl_fd != -1 &&
            t->low_fds[i].shadow_writeback != KBOX_SHADOW_WB_NONE)
            n++;
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++)
        for (struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next)
            if (nd->e.lkl_fd != -1 &&
                nd->e.shadow_writeback != KBOX_SHADOW_WB_NONE)
                n++;
    return n;
}

#ifndef KBOX_UNIT_TEST
static int lkl_fd_is_sole_ref(const struct kbox_fd_table *t,
                              const struct kbox_fd_entry *skip,
                              long lkl_fd)
{
    if (lkl_fd < 0)
        return 1;
    if ((uint64_t) lkl_fd < KBOX_LKL_FD_REFMAX)
        return t->lkl_fd_refs[lkl_fd] <= 1;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        if (&t->low_fds[i] != skip && t->low_fds[i].lkl_fd == lkl_fd)
            return 0;
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++)
        for (struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next)
            if (&nd->e != skip && nd->e.lkl_fd == lkl_fd)
                return 0;
    return 1;
}

static void close_cloexec_one(struct kbox_fd_table *t,
                              long fd,
                              const struct kbox_sysnrs *s,
                              pid_t pid)
{
    struct kbox_fd_entry *e = fd_lookup(t, fd);
    (void) pid;
    if (!e || e->lkl_fd == -1 || !e->cloexec)
        return;
    if (e->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
        return;
    if (e->lkl_fd >= 0 && lkl_fd_is_sole_ref(t, e, e->lkl_fd)) {
        kbox_lkl_close(s, e->lkl_fd);
        kbox_net_deregister_socket((int) e->lkl_fd);
    }
    kbox_fd_table_remove(t, fd);
}

void kbox_fd_table_close_cloexec(struct kbox_fd_table *t,
                                 const struct kbox_sysnrs *s,
                                 pid_t pid)
{
    KBOX_FD_WRITE_GUARD;
    if (!t)
        return;
    size_t n = 0;
    long *fds = kbox_fd_table_live_fds(t, &n);
    for (size_t i = 0; i < n; i++)
        close_cloexec_one(t, fds[i], s, pid);
    free(fds);
}
#endif

void kbox_fd_table_set_sup_fd(struct kbox_fd_table *t, long fd, int sup_fd)
{
    KBOX_FD_WRITE_GUARD;
    struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return;
    e->sup_fd = sup_fd;
    kbox_fd_entry_sync_lifecycle(e);
}

int kbox_fd_table_get_sup_fd(const struct kbox_fd_table *t, long fd)
{
    KBOX_FD_READ_GUARD;
    const struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (e && e->lkl_fd != -1 && e->sup_fd >= 0)
        return e->sup_fd;
    if (!t)
        return -1;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++) {
        const struct kbox_fd_entry *x = &t->low_fds[i];
        if (x->lkl_fd != -1 && x->host_fd == (int) fd && x->sup_fd >= 0)
            return x->sup_fd;
    }
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++)
        for (const struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next)
            if (nd->e.lkl_fd != -1 && nd->e.host_fd == (int) fd &&
                nd->e.sup_fd >= 0)
                return nd->e.sup_fd;
    return -1;
}

void kbox_fd_table_set_host_fd(struct kbox_fd_table *t, long fd, long host_fd)
{
    KBOX_FD_WRITE_GUARD;
    struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return;
    e->host_fd = host_fd;
    kbox_fd_entry_sync_lifecycle(e);
}

long kbox_fd_table_get_host_fd(const struct kbox_fd_table *t, long fd)
{
    KBOX_FD_READ_GUARD;
    const struct kbox_fd_entry *e = fd_lookup(t, fd);
    if (!e || e->lkl_fd == -1)
        return -1;
    return e->host_fd;
}

long kbox_fd_table_find_by_host_fd(const struct kbox_fd_table *t, long host_fd)
{
    KBOX_FD_READ_GUARD;
    if (!t || host_fd < 0)
        return -1;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        if (t->low_fds[i].lkl_fd != -1 && t->low_fds[i].host_fd == host_fd)
            return i;
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++)
        for (const struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next)
            if (nd->e.lkl_fd != -1 && nd->e.host_fd == host_fd)
                return nd->fd;
    return -1;
}

unsigned kbox_fd_table_lkl_ref_count(const struct kbox_fd_table *t, long lkl_fd)
{
    KBOX_FD_READ_GUARD;
    if (!t || lkl_fd < 0)
        return 0;
    if ((uint64_t) lkl_fd < KBOX_LKL_FD_REFMAX)
        return t->lkl_fd_refs[lkl_fd];
    unsigned count = 0;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        if (t->low_fds[i].lkl_fd == lkl_fd)
            count++;
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++)
        for (const struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next)
            if (nd->e.lkl_fd == lkl_fd)
                count++;
    return count;
}

unsigned kbox_fd_table_count(const struct kbox_fd_table *t)
{
    KBOX_FD_READ_GUARD;
    unsigned n = 0;
    if (!t)
        return 0;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        if (t->low_fds[i].lkl_fd != -1)
            n++;
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++)
        for (const struct kbox_fd_node *nd = t->buckets[b]; nd; nd = nd->next)
            if (nd->e.lkl_fd != -1)
                n++;
    return n;
}

void kbox_fd_table_destroy(struct kbox_fd_table *t, const struct kbox_sysnrs *s)
{
    KBOX_FD_WRITE_GUARD;
    if (!t)
        return;
    size_t n = 0;
    long *fds = kbox_fd_table_live_fds(t, &n);
#ifndef KBOX_UNIT_TEST
    for (size_t i = 0; i < n; i++) {
        long fd = fds[i];
        struct kbox_fd_entry *e = fd_lookup(t, fd);
        if (!e)
            continue;
        long lkl = e->lkl_fd;
        kbox_fd_table_remove(t, fd);
        if (lkl >= 0 && s && kbox_fd_table_lkl_ref_count(t, lkl) == 0) {
            kbox_lkl_close(s, lkl);
            kbox_net_deregister_socket((int) lkl);
        }
    }
#else
    (void) s;
    for (size_t i = 0; i < n; i++)
        kbox_fd_table_remove(t, fds[i]);
#endif
    free(fds);
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++) {
        struct kbox_fd_node *nd = t->buckets[b];
        while (nd) {
            struct kbox_fd_node *next = nd->next;
            free(nd);
            nd = next;
        }
        t->buckets[b] = NULL;
    }
    t->node_count = 0;
    for (long i = 0; i < KBOX_LOW_FD_MAX; i++)
        clear_fd_entry(&t->low_fds[i]);
    memset(t->lkl_fd_refs, 0, sizeof(t->lkl_fd_refs));
    for (unsigned i = 0; i < t->path_count; i++)
        guest_path_release(t->paths[i].path);
    free(t->paths);
    t->paths = NULL;
    t->path_count = 0;
    t->path_cap = 0;
}

/* Clone one live entry.  Returns 0 when copied or skipped (per-FD resource or
 * table-node allocation failure increments *skipped); -1 only for bad args.
 */
static int fd_clone_entry(struct kbox_fd_table *dst,
                          long fd,
                          const struct kbox_fd_entry *se,
                          const struct kbox_sysnrs *s,
                          pid_t tgid,
                          unsigned *skipped)
{
    struct kbox_fd_entry ne = *se;
    ne.owner_pid = tgid;
    int owned_lkl = 0;
    int owned_shadow = 0;
    int owned_sup = 0;
#ifdef KBOX_UNIT_TEST
    (void) owned_lkl;
#endif
    if (ne.lkl_fd >= 0) {
        long nl;
#ifdef KBOX_UNIT_TEST
        nl = ne.lkl_fd;
#else
        nl = s ? kbox_lkl_dup(s, ne.lkl_fd) : ne.lkl_fd;
        if (nl >= 0 && s)
            owned_lkl = 1;
#endif
        if (nl < 0) {
            (*skipped)++;
            return 0;
        }
        ne.lkl_fd = nl;
    }
    if (ne.shadow_sp >= 0) {
        int ns = dup(ne.shadow_sp);
        if (ns < 0) {
#ifndef KBOX_UNIT_TEST
            if (owned_lkl && s)
                kbox_lkl_close(s, ne.lkl_fd);
#endif
            (*skipped)++;
            return 0;
        }
        ne.shadow_sp = ns;
        owned_shadow = 1;
    }
    if (ne.sup_fd > 2) {
        int nd = dup(ne.sup_fd);
        if (nd < 0) {
            if (owned_shadow)
                close(ne.shadow_sp);
#ifndef KBOX_UNIT_TEST
            if (owned_lkl && s)
                kbox_lkl_close(s, ne.lkl_fd);
#endif
            (*skipped)++;
            return 0;
        }
        ne.sup_fd = nd;
        owned_sup = 1;
    }
    struct kbox_fd_entry *de = fd_ensure(dst, fd);
    if (!de) {
        if (owned_shadow)
            close(ne.shadow_sp);
        if (owned_sup)
            close(ne.sup_fd);
#ifndef KBOX_UNIT_TEST
        if (owned_lkl && s)
            kbox_lkl_close(s, ne.lkl_fd);
#endif
        (*skipped)++;
        return 0;
    }
    *de = ne;
    kbox_fd_entry_sync_lifecycle(de);
    lkl_ref_inc(dst, de->lkl_fd);
    return 0;
}

int kbox_fd_table_clone(struct kbox_fd_table *dst,
                        const struct kbox_fd_table *src,
                        const struct kbox_sysnrs *s,
                        pid_t tgid,
                        unsigned *skipped_out)
{
    KBOX_FD_WRITE_GUARD;
    if (skipped_out)
        *skipped_out = 0;
    if (!dst || !src)
        return -1;
    kbox_fd_table_init(dst);
    dst->tgid = tgid;
    dst->current_owner = tgid;
    dst->is_root = 0;
    dst->next_fd = src->next_fd;
    dst->next_fast_fd = src->next_fast_fd;
    dst->next_hostonly_fd = src->next_hostonly_fd;
    memcpy(dst->guest_exe, src->guest_exe, sizeof(dst->guest_exe));
    memcpy(dst->guest_cwd, src->guest_cwd, sizeof(dst->guest_cwd));
    unsigned skipped = 0;
    for (long fd = 0; fd < KBOX_LOW_FD_MAX; fd++) {
        const struct kbox_fd_entry *se = &src->low_fds[fd];
        if (se->lkl_fd == -1)
            continue;
        (void) fd_clone_entry(dst, fd, se, s, tgid, &skipped);
    }
    for (unsigned b = 0; b < KBOX_FD_HASH_BUCKETS; b++) {
        for (const struct kbox_fd_node *nd = src->buckets[b]; nd;
             nd = nd->next) {
            if (nd->e.lkl_fd == -1)
                continue;
            (void) fd_clone_entry(dst, nd->fd, &nd->e, s, tgid, &skipped);
        }
    }
    if (src->path_count > 0) {
        dst->paths = calloc(src->path_count, sizeof(*dst->paths));
        if (dst->paths) {
            dst->path_cap = src->path_count;
            for (unsigned i = 0; i < src->path_count; i++) {
                struct kbox_guest_path *gp = src->paths[i].path;
                struct kbox_fd_entry *de = fd_lookup(dst, src->paths[i].fd);
                if (!gp || !de || de->lkl_fd == -1)
                    continue;
                guest_path_ref(gp);
                dst->paths[dst->path_count].fd = src->paths[i].fd;
                dst->paths[dst->path_count].path = gp;
                dst->paths[dst->path_count].resolved =
                                    src->paths[i].resolved;
                                dst->paths[dst->path_count].state = src->paths[i].state;
                dst->path_count++;
            }
        }
    }
    if (skipped_out)
        *skipped_out = skipped;
    return 0;
}

/* ---------- per-process FD table registry ---------- */

pid_t kbox_proc_fd_host_tgid(pid_t pid)
{
    KBOX_FD_READ_GUARD;
    char path[64], buf[4096];
    if (pid <= 0)
        return pid;
    snprintf(path, sizeof(path), "/proc/%d/status", (int) pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return pid;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return pid;
    buf[n] = 0;
    const char *p = strstr(buf, "\nTgid:");
    if (!p)
        return pid;
    p += 6;
    while (*p == ' ' || *p == '\t')
        p++;
    pid_t tgid = (pid_t) atoi(p);
    return tgid > 0 ? tgid : pid;
}

pid_t kbox_proc_fd_host_ppid(pid_t pid)
{
    KBOX_FD_READ_GUARD;
    char path[64], buf[512];
    if (pid <= 0)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ')
        return 0;
    char state = 0;
    int ppid = 0;
    if (sscanf(rp + 2, "%c %d", &state, &ppid) != 2)
        return 0;
    return ppid > 0 ? (pid_t) ppid : 0;
}

/* Read /proc/<tgid>/task/<tgid>/children completely (dynamic buffer), then
 * parse the whitespace-separated PIDs into a malloc'd array.  Returns NULL on
 * open/read/alloc error; *open_ok distinguishes an unreadable proc file from
 * an empty child list (callers that only need pids can ignore open_ok).
 */
static pid_t *proc_parse_pids(const char *buf, size_t *count_out)
{
    size_t cap = 16, n = 0;
    pid_t *arr = malloc(cap * sizeof(*arr));
    if (!arr) {
        *count_out = 0;
        return NULL;
    }
    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (!*p)
            break;
        char *end = NULL;
        errno = 0;
        long child = strtol(p, &end, 10);
        if (end == p)
            break;
        p = end;
        if (child <= 0)
            continue;
        if (n == cap) {
            if (cap > SIZE_MAX / 2 / sizeof(*arr)) {
                free(arr);
                *count_out = 0;
                return NULL;
            }
            cap *= 2;
            pid_t *na = realloc(arr, cap * sizeof(*na));
            if (!na) {
                free(arr);
                *count_out = 0;
                return NULL;
            }
            arr = na;
        }
        arr[n++] = (pid_t) child;
    }
    *count_out = n;
    return arr;
}

static pid_t *proc_read_children(pid_t tgid, size_t *count_out, int *open_ok)
{
    char path[128];
    *count_out = 0;
    if (open_ok)
        *open_ok = 0;
    if (tgid <= 0)
        return NULL;
    snprintf(path, sizeof(path), "/proc/%d/task/%d/children", (int) tgid,
             (int) tgid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    if (open_ok)
        *open_ok = 1;
    size_t cap = 4096, n = 0;
    char *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    for (;;) {
        if (n + 1 >= cap) {
            if (cap > SIZE_MAX / 2)
                break;
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                close(fd);
                return NULL;
            }
            buf = nb;
        }
        ssize_t r = read(fd, buf + n, cap - n - 1);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0)
            break;
        n += (size_t) r;
    }
    close(fd);
    buf[n] = 0;
    pid_t *arr = proc_parse_pids(buf, count_out);
    free(buf);
    return arr;
}

static int proc_pid_contains(const pid_t *arr, size_t n, pid_t pid)
{
    for (size_t i = 0; i < n; i++)
        if (arr[i] == pid)
            return 1;
    return 0;
}

static int proc_pid_alive(pid_t tgid)
{
    char path[64], buf[512];
    if (tgid <= 0)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) tgid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ')
        return 0;
    char state = rp[2];
    return state != 'Z' && state != 'X' && state != 'x';
}

static void proc_cache_clear_slot(struct kbox_proc_fd_tables *r, int i)
{
    if (r->cache_pidfd[i] >= 0) {
        close(r->cache_pidfd[i]);
        r->cache_pidfd[i] = -1;
    }
    r->cache_table[i] = NULL;
    r->cache_pid[i] = 0;
    r->cache_state[i] = KBOX_PROC_CACHE_EMPTY;
}

static int proc_pidfd_open(pid_t pid)
{
#ifdef SYS_pidfd_open
    if (pid <= 0)
        return -1;
    int fd = (int) syscall(SYS_pidfd_open, pid, 0);
    if (fd >= 0)
        fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
#else
    (void) pid;
    return -1;
#endif
}

static int proc_pidfd_alive(int pfd)
{
#ifdef SYS_pidfd_send_signal
    if (syscall(SYS_pidfd_send_signal, pfd, 0, NULL, 0) == 0)
        return 1;
    return errno == EPERM ? 1 : 0;
#else
    (void) pfd;
    return 0;
#endif
}

static void proc_cache_drop(struct kbox_proc_fd_tables *r, const struct kbox_fd_table *t)
{
    for (int i = 0; i < 8; i++) {
        if (r->cache_table[i] == t)
            proc_cache_clear_slot(r, i);
    }
}

static void proc_cache_put(struct kbox_proc_fd_tables *r, pid_t pid,
                           struct kbox_fd_table *t)
{
    for (int i = 0; i < 8; i++) {
        if (r->cache_pid[i] == pid)
            proc_cache_clear_slot(r, i);
    }
    proc_cache_clear_slot(r, r->cache_next);
    r->cache_pid[r->cache_next] = pid;
    r->cache_table[r->cache_next] = t;
    r->cache_pidfd[r->cache_next] =
        (t && t->is_root) ? -1
                          : proc_pidfd_open(t && t->tgid > 0 ? t->tgid : pid);
    r->cache_state[r->cache_next] =
        (r->cache_pidfd[r->cache_next] >= 0 || (t && t->is_root))
            ? KBOX_PROC_CACHE_VALID
            : KBOX_PROC_CACHE_UNVERIFIABLE;
    r->cache_next = (r->cache_next + 1) % 8;
}

static int proc_grow(struct kbox_proc_fd_tables *r, int need)
{
    int cap = r->cap > 0 ? r->cap : KBOX_PROC_FD_INIT_CAP;
    if (need < 1)
        need = 1;
    while (cap < need) {
        if (cap > (1 << 20))
            return -1;
        cap *= 2;
    }
    if (cap == r->cap && r->slots)
        return 0;
    struct kbox_proc_fd_slots *ns =
        realloc(r->slots, (size_t) cap * sizeof(*ns));
    if (!ns)
        return -1;
    if (cap > r->cap)
        memset(ns + r->cap, 0, (size_t) (cap - r->cap) * sizeof(*ns));
    r->slots = ns;
    r->cap = cap;
    return 0;
}

static unsigned proc_hash_index(pid_t tgid)
{
    return ((uint32_t) tgid * 2654435761u) >> (32 - 8);
}

static int proc_hash_find(const struct kbox_proc_fd_tables *r, pid_t tgid)
{
    unsigned h = proc_hash_index(tgid);

    for (int n = 0; n < KBOX_PROC_FD_HASH; n++) {
        unsigned i = (h + (unsigned) n) & (KBOX_PROC_FD_HASH - 1);
        int s = r->hash_slot[i];
        if (s <= 0 || s >= r->cap)
            continue;
        if (r->hash_tgid[i] == tgid && r->slots[s].table &&
            r->slots[s].tgid == tgid)
            return s;
    }
    return -1;
}

static void proc_hash_put(struct kbox_proc_fd_tables *r, pid_t tgid, int slot)
{
    unsigned h = proc_hash_index(tgid);

    for (int n = 0; n < KBOX_PROC_FD_HASH; n++) {
        unsigned i = (h + (unsigned) n) & (KBOX_PROC_FD_HASH - 1);
        int old = r->hash_slot[i];
        if (old == 0 || old == slot ||
            (old > 0 && old < r->cap && !r->slots[old].table)) {
            r->hash_tgid[i] = tgid;
            r->hash_slot[i] = slot;
            return;
        }
    }
}

static void proc_hash_drop(struct kbox_proc_fd_tables *r, pid_t tgid, int slot)
{
    for (int i = 0; i < KBOX_PROC_FD_HASH; i++) {
        if (r->hash_slot[i] == slot && r->hash_tgid[i] == tgid) {
            r->hash_slot[i] = 0;
            r->hash_tgid[i] = 0;
        }
    }
}

static int proc_find_slot(struct kbox_proc_fd_tables *r, pid_t tgid)
{
    int slot = proc_hash_find(r, tgid);
    if (slot >= 0)
        return slot;
    for (int i = 1; i < r->cap; i++) {
        if (r->slots[i].table && r->slots[i].tgid == tgid) {
            proc_hash_put(r, tgid, i);
            return i;
        }
    }
    return -1;
}

static void proc_prune(struct kbox_proc_fd_tables *r, const struct kbox_sysnrs *s)
{
    for (int i = 1; i < r->cap; i++) {
        if (!r->slots[i].table)
            continue;
        if (proc_pid_alive(r->slots[i].tgid)) {
            r->slots[i].dead_scans = 0;
            r->slots[i].state = KBOX_PROC_SLOT_LIVE;
            continue;
        }
        r->slots[i].state = KBOX_PROC_SLOT_DEAD_GRACE;
        if (r->preserve_dead) {
            /* Keep a dead parent's table for a short grace window so a late
             * ptrace fork/vfork/clone event can still clone from it, but do
             * not retain every dead process table for the whole traced
             * lifetime (that leaked ~64 KiB per guest process). */
            if (r->slots[i].dead_scans < 2) {
                r->slots[i].dead_scans++;
                continue;
            }
        }
        proc_cache_drop(r, r->slots[i].table);
        proc_hash_drop(r, r->slots[i].tgid, i);
        kbox_fd_table_destroy(r->slots[i].table, s);
        free(r->slots[i].table);
        r->slots[i].table = NULL;
        r->slots[i].tgid = 0;
        r->slots[i].dead_scans = 0;
        r->slots[i].state = KBOX_PROC_SLOT_EMPTY;
        if (r->count > 0)
            r->count--;
    }
}

int kbox_proc_fd_init(struct kbox_proc_fd_tables *r,
                      pid_t root_real,
                      struct kbox_fd_table *root_table)
{
    KBOX_FD_WRITE_GUARD;
    if (!r)
        return -1;
    memset(r, 0, sizeof(*r));
    for (int i = 0; i < 8; i++)
        r->cache_pidfd[i] = -1;
    if (proc_grow(r, KBOX_PROC_FD_INIT_CAP) < 0) {
        fprintf(stderr, "kbox: proc fd table registry allocation failed\n");
        return -1;
    }
    r->initialized = 1;
    r->registry_state = KBOX_PROC_FD_REGISTRY_INIT;
    if (root_table) {
        root_table->tgid = root_real;
        root_table->current_owner = root_real;
        root_table->is_root = 1;
        r->slots[0].tgid = root_real;
        r->slots[0].table = root_table;
        r->slots[0].state = KBOX_PROC_SLOT_LIVE;
        r->count = 1;
        proc_cache_put(r, root_real, root_table);
    }
    return 0;
}

struct kbox_fd_table *kbox_proc_fd_for(struct kbox_proc_fd_tables *r,
                                       pid_t pid,
                                       const struct kbox_sysnrs *s)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized || !r->slots || r->cap <= 0 ||
        !r->slots[0].table)
        return NULL;
    struct kbox_fd_table *root = r->slots[0].table;
    pid_t root_real = r->slots[0].tgid;
    if (kbox_state_slot_current()->clone_vm_child) {
        /* P2 true CLONE_VM child: share the parent's fd table instead of
         * allocating a host-heap copy (the guest musl heap and host glibc
         * malloc both grow the process brk in trap mode). */
        if (root->current_owner != root_real)
            root->current_owner = root_real;
        return root;
    }
    for (int i = 0; i < 8; i++) {
        if (r->cache_table[i] && r->cache_pid[i] == pid) {
            if (!r->cache_table[i]->is_root &&
                (r->cache_pidfd[i] < 0 ||
                 !proc_pidfd_alive(r->cache_pidfd[i]))) {
                r->cache_state[i] = r->cache_pidfd[i] < 0
                                        ? KBOX_PROC_CACHE_UNVERIFIABLE
                                        : KBOX_PROC_CACHE_DEAD;
                proc_cache_clear_slot(r, i);
                continue;
            }
            if (r->cache_table[i]->current_owner != r->cache_table[i]->tgid)
                r->cache_table[i]->current_owner = r->cache_table[i]->tgid;
            return r->cache_table[i];
        }
    }
    pid_t tgid = (pid == root_real) ? root_real : kbox_proc_fd_host_tgid(pid);
    if (tgid <= 0)
        tgid = pid;
    if (tgid == root_real) {
        if (root->current_owner != root_real)
            root->current_owner = root_real;
        proc_cache_put(r, pid, root);
        return root;
    }
    int found = proc_find_slot(r, tgid);
    if (found >= 0) {
        struct kbox_fd_table *t = r->slots[found].table;
        if (t->current_owner != tgid)
            t->current_owner = tgid;
        proc_cache_put(r, pid, t);
        return t;
    }
    /* Prune dead process tables periodically. */
    if ((r->next_prune++ % 32) == 0)
        proc_prune(r, s);
    int slot = -1;
    for (int i = 1; i < r->cap; i++) {
        if (!r->slots[i].table) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        proc_prune(r, s);
        for (int i = 1; i < r->cap; i++) {
            if (!r->slots[i].table) {
                slot = i;
                break;
            }
        }
    }
    if (slot < 0) {
        int old_cap = r->cap;
        if (proc_grow(r, old_cap + 1) < 0)
            return NULL;
        slot = old_cap;
    }
    struct kbox_fd_table *nt = malloc(sizeof(*nt));
    if (!nt)
        return NULL;
    pid_t ppid = kbox_proc_fd_host_ppid(tgid);
    const struct kbox_fd_table *pt = NULL;
    if (ppid == root_real)
        pt = root;
    else if (ppid > 0) {
        int pslot = proc_find_slot(r, ppid);
        if (pslot >= 0)
            pt = r->slots[pslot].table;
    }
    if (pt) {
        unsigned skipped = 0;
        if (kbox_fd_table_clone(nt, pt, s, tgid, &skipped) < 0) {
            free(nt);
            return NULL;
        }
        if (skipped)
            fprintf(stderr,
                    "kbox: proc fd table clone for tgid=%d skipped %u fd(s)\n",
                    (int) tgid, skipped);
    } else {
        kbox_fd_table_init(nt);
        nt->tgid = tgid;
        nt->current_owner = tgid;
    }
    r->slots[slot].tgid = tgid;
    r->slots[slot].table = nt;
    r->slots[slot].dead_scans = 0;
    r->slots[slot].state = KBOX_PROC_SLOT_LIVE;
    proc_hash_put(r, tgid, slot);
    r->count++;
    proc_cache_put(r, pid, nt);
    return nt;
}

void kbox_proc_fd_set_preserve_dead(struct kbox_proc_fd_tables *r, int on)
{
    KBOX_FD_WRITE_GUARD;
    if (r)
        r->preserve_dead = on ? 1 : 0;
}

/* Clone the FD table for child_pid directly from the already-known parent
 * tgid's registry slot.  Unlike kbox_proc_fd_for(), this never consults
 * /proc/<child>/stat ppid, so it still works when the parent was SIGKILLed
 * or reparented between fork and this call.  Returns 1 when a new table was
 * created, 0 when the child already has one or the parent slot is missing.
 */
int kbox_proc_fd_clone_from(struct kbox_proc_fd_tables *r,
                            pid_t parent_tgid,
                            pid_t child_pid,
                            const struct kbox_sysnrs *s)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized || !r->slots || r->cap <= 0 ||
        parent_tgid <= 0 || child_pid <= 0 || !r->slots[0].table)
        return 0;
    /* Fork paths create child tables through this helper without going
     * through kbox_proc_fd_for(), so prune dead process tables here too. */
    if ((r->next_prune++ % 32) == 0)
        proc_prune(r, s);
    pid_t child_tgid = kbox_proc_fd_host_tgid(child_pid);
    if (child_tgid <= 0)
        child_tgid = child_pid;
    if (r->slots[0].tgid == child_tgid || proc_find_slot(r, child_tgid) >= 0)
        return 0;
    const struct kbox_fd_table *pt = NULL;
    if (r->slots[0].tgid == parent_tgid)
        pt = r->slots[0].table;
    else {
        int pslot = proc_find_slot(r, parent_tgid);
        if (pslot >= 0)
            pt = r->slots[pslot].table;
    }
    if (!pt)
        return 0;
    int slot = -1;
    for (int i = 1; i < r->cap; i++) {
        if (!r->slots[i].table) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        proc_prune(r, s);
        for (int i = 1; i < r->cap; i++) {
            if (!r->slots[i].table) {
                slot = i;
                break;
            }
        }
    }
    if (slot < 0) {
        int old_cap = r->cap;
        if (proc_grow(r, old_cap + 1) < 0)
            return 0;
        slot = old_cap;
    }
    struct kbox_fd_table *nt = malloc(sizeof(*nt));
    if (!nt)
        return 0;
    unsigned skipped = 0;
    if (kbox_fd_table_clone(nt, pt, s, child_tgid, &skipped) < 0) {
        free(nt);
        return 0;
    }
    if (skipped)
        fprintf(stderr,
                "kbox: proc fd table clone (ptrace) for tgid=%d skipped %u fd(s)\n",
                (int) child_tgid, skipped);
    r->slots[slot].tgid = child_tgid;
    r->slots[slot].table = nt;
    r->slots[slot].dead_scans = 0;
    r->slots[slot].state = KBOX_PROC_SLOT_LIVE;
    proc_hash_put(r, child_tgid, slot);
    r->count++;
    proc_cache_put(r, child_pid, nt);
    return 1;
}

/* Called from the supervisor dispatch for exit/exit_group before the process
 * is allowed to die.  Pre-creates FD tables for all direct children so a
 * double-forked grandchild whose parent exits before its first syscall still
 * inherits the parent's table instead of being treated as an unknown orphan.
 */
int kbox_proc_fd_preexit(struct kbox_proc_fd_tables *r,
                         pid_t tgid,
                         const struct kbox_sysnrs *s)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized || !r->slots || tgid <= 0)
        return 0;
    size_t n = 0;
    int open_ok = 0;
    pid_t *kids = proc_read_children(tgid, &n, &open_ok);
    if (!kids || !open_ok) {
        free(kids);
        return 0;
    }
    int cloned = 0;
    if (r->slots[0].tgid == tgid) {
        proc_cache_drop(r, r->slots[0].table);
    } else {
        int eslot = proc_find_slot(r, tgid);
        if (eslot >= 0)
            proc_cache_drop(r, r->slots[eslot].table);
    }
    for (size_t k = 0; k < n; k++) {
        pid_t child = kids[k];
        pid_t ctgid = kbox_proc_fd_host_tgid(child);
        if (ctgid <= 0)
            ctgid = child;
        int exists = (r->slots[0].tgid == ctgid) ||
                     proc_find_slot(r, ctgid) >= 0;
        if (exists)
            continue;
        if (kbox_proc_fd_for(r, child, s))
            cloned++;
    }
    free(kids);
    return cloned;
}

void kbox_proc_fd_fork_watch_destroy(struct kbox_proc_fd_fork_watch *w)
{
    KBOX_FD_WRITE_GUARD;
    if (!w)
        return;
    free(w->before);
    w->before = NULL;
    w->n_before = 0;
    w->active = 0;
    w->state = KBOX_FORK_WATCH_IDLE;
}

void kbox_proc_fd_fork_watch_begin(struct kbox_proc_fd_tables *r,
                                   pid_t tgid,
                                   struct kbox_proc_fd_fork_watch *w)
{
    KBOX_FD_WRITE_GUARD;
    if (!w)
        return;
    memset(w, 0, sizeof(*w));
    w->tgid = tgid;
    if (!r || !r->initialized || !r->slots || tgid <= 0)
        return;
    int open_ok = 0;
    size_t n = 0;
    pid_t *before = proc_read_children(tgid, &n, &open_ok);
    if (!open_ok) {
        free(before);
        return;
    }
    w->before = before;
    w->n_before = n;
    w->active = 1;
    w->state = KBOX_FORK_WATCH_ACTIVE;
}

/* Poll for a child PID that was absent from the pre-response snapshot.  A new
 * child is created by the host kernel asynchronously after SECCOMP_NOTIF_SEND
 * returns; once it appears, create its FD table while the parent is still
 * alive.  Returns number of tables created, or 0 on timeout/parent death.
 */
int kbox_proc_fd_fork_watch_wait_cb(struct kbox_proc_fd_tables *r,
                                    struct kbox_proc_fd_fork_watch *w,
                                    const struct kbox_sysnrs *s,
                                    int timeout_ms,
                                    kbox_proc_fd_new_child_fn cb,
                                    void *opaque)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !w || !w->active)
        return 0;
    w->state = KBOX_FORK_WATCH_WAITING;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int open_ok = 0;
        size_t n = 0;
        pid_t *kids = proc_read_children(w->tgid, &n, &open_ok);
        if (!open_ok) {
            free(kids);
            break;
        }
        int found_new = 0;
        int created = 0;
        for (size_t k = 0; k < n; k++) {
            if (proc_pid_contains(w->before, w->n_before, kids[k]))
                continue;
            found_new = 1;
            if (cb)
                cb(kids[k], opaque);
            if (kbox_proc_fd_for(r, kids[k], s))
                created++;
        }
        free(kids);
        if (found_new) {
            w->state = KBOX_FORK_WATCH_DONE;
            kbox_proc_fd_fork_watch_destroy(w);
            return created;
        }
        if (timeout_ms <= 0)
            break;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed_ms = (now.tv_sec - start.tv_sec) * 1000L +
                          (now.tv_nsec - start.tv_nsec) / 1000000L;
        if (elapsed_ms >= timeout_ms)
            break;
        struct timespec ts = {0, 200000L}; /* 0.2 ms */
        nanosleep(&ts, NULL);
    }
    w->state = KBOX_FORK_WATCH_DONE;
    kbox_proc_fd_fork_watch_destroy(w);
    return 0;
}

int kbox_proc_fd_fork_watch_wait(struct kbox_proc_fd_tables *r,
                                 struct kbox_proc_fd_fork_watch *w,
                                 const struct kbox_sysnrs *s,
                                 int timeout_ms)
{
    KBOX_FD_WRITE_GUARD;
    return kbox_proc_fd_fork_watch_wait_cb(r, w, s, timeout_ms, NULL, NULL);
}

void kbox_proc_fd_resolve_paths(struct kbox_proc_fd_tables *r,
                                kbox_path_resolve_fn fn,
                                void *opaque)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized || !r->slots || !fn ||
        !kbox_fd_path_enabled())
        return;
    for (int si = 0; si < r->cap; si++) {
        struct kbox_fd_table *t = r->slots[si].table;
        if (!t || t->path_count == 0)
            continue;
        for (unsigned i = 0; i < t->path_count; i++) {
            struct kbox_fd_path_entry *pe = &t->paths[i];
            const char *p;
            char resolved[4096];
            long fd;
            if (!pe->path || pe->resolved)
                continue;
            p = pe->path->path;
            fd = pe->fd;
            if (!p || !p[0])
                continue;
            if (fn(opaque, p, resolved, sizeof(resolved)) &&
                resolved[0] == '/') {
                if (strcmp(resolved, p) != 0) {
                    if (kbox_fd_table_set_guest_path(t, fd, resolved) != 0)
                        kbox_fd_table_set_guest_path_resolved(t, fd, 1);
                }
                kbox_fd_table_set_guest_path_resolved(t, fd, 1);
            } else {
                kbox_fd_table_set_guest_path_resolved(t, fd, 1);
            }
        }
    }
}

void kbox_proc_fd_destroy_all(struct kbox_proc_fd_tables *r,
                              const struct kbox_sysnrs *s)
{
    KBOX_FD_WRITE_GUARD;
    if (!r || !r->initialized)
        return;
    for (int i = r->cap - 1; i >= 0; i--) {
        if (!r->slots[i].table)
            continue;
        kbox_fd_table_destroy(r->slots[i].table, s);
        if (!r->slots[i].table->is_root)
            free(r->slots[i].table);
        r->slots[i].table = NULL;
        r->slots[i].tgid = 0;
        r->slots[i].dead_scans = 0;
        r->slots[i].state = KBOX_PROC_SLOT_EMPTY;
    }
    free(r->slots);
    r->slots = NULL;
    r->cap = 0;
    r->count = 0;
    r->initialized = 0;
    r->registry_state = KBOX_PROC_FD_REGISTRY_DESTROYED;
    for (int i = 0; i < 8; i++)
        proc_cache_clear_slot(r, i);
}
