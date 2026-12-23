/* SPDX-License-Identifier: MIT */
/* Virtual PID table and host /proc identity helpers for the seccomp
 * supervisor runtime.  The table is owned by the single-threaded supervisor;
 * guest processes use the KBOX_PRCTL_VPID_* commands to allocate, register and
 * translate PIDs without sharing writable state across address spaces. */

#include "vpid.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>

static pthread_mutex_t g_vpid_lock = PTHREAD_MUTEX_INITIALIZER;

#define VPID_MAP_EMPTY 0U
#define VPID_MAP_TOMB 0xffffffffU

static int vpid_read_file(const char *path, char *buf, size_t cap)
{
    int fd;
    ssize_t n;

    if (!buf || cap == 0)
        return -1;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    return (int) n;
}

/* Parse /proc/<pid>/stat without assuming that comm has no spaces or ')'.
 * Returns 1 when ppid/starttime were obtained.  This runs on the fork/wait
 * hot path, so parse in place without strdup()/strtok(). */
static int vpid_parse_stat(const char *buf,
                           pid_t *ppid_out,
                           unsigned long long *starttime_out)
{
    const char *rp;
    const char *p;
    int idx = 0;
    int got_ppid = 0;
    int got_start = 0;
    pid_t ppid = 0;
    unsigned long long start = 0;

    if (!buf)
        return 0;
    rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ')
        return 0;
    p = rp + 2;
    /* Fields after comm: 0=state (non-numeric), 1=ppid, ..., 19=starttime. */
    while (*p && idx <= 19) {
        const char *tok;
        char *end = NULL;

        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p || *p == '\n')
            break;
        tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n')
            p++;
        if (idx == 1) {
            ppid = (pid_t) strtoll(tok, &end, 10);
            got_ppid = (end != tok);
        } else if (idx == 19) {
            start = (unsigned long long) strtoll(tok, &end, 10);
            got_start = (end != tok);
        }
        idx++;
    }
    if (!got_ppid || !got_start)
        return 0;
    if (ppid_out)
        *ppid_out = ppid;
    if (starttime_out)
        *starttime_out = start;
    return 1;
}

int kbox_vpid_host_ppid(pid_t pid, pid_t *ppid_out)
{
    char path[64];
    char buf[1024];

    if (pid <= 0 || !ppid_out)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    if (vpid_read_file(path, buf, sizeof(buf)) < 0)
        return 0;
    return vpid_parse_stat(buf, ppid_out, NULL);
}

int kbox_vpid_host_starttime(pid_t pid, unsigned long long *starttime_out)
{
    char path[64];
    char buf[1024];

    if (pid <= 0 || !starttime_out)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    if (vpid_read_file(path, buf, sizeof(buf)) < 0)
        return 0;
    return vpid_parse_stat(buf, NULL, starttime_out);
}

int kbox_vpid_host_tgid(pid_t pid, pid_t *tgid_out)
{
    char path[64];
    char buf[4096];
    char *line;

    if (pid <= 0 || !tgid_out)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/status", (int) pid);
    if (vpid_read_file(path, buf, sizeof(buf)) < 0)
        return 0;
    line = strstr(buf, "\nTgid:");
    if (line)
        line += 6;
    else if (strncmp(buf, "Tgid:", 5) == 0)
        line = buf + 5;
    else
        return 0;
    while (*line == ' ' || *line == '\t')
        line++;
    *tgid_out = (pid_t) strtol(line, NULL, 10);
    return *tgid_out > 0;
}

static uint32_t vpid_map_hash(uint32_t key)
{
    key ^= key >> 16;
    key *= 0x7feb352dU;
    key ^= key >> 15;
    key *= 0x846ca68bU;
    key ^= key >> 16;
    return key;
}

static unsigned vpid_map_cap_for(unsigned capacity)
{
    unsigned cap = 16;

    while (cap < capacity * 2U && cap < (1U << 30))
        cap <<= 1;
    return cap;
}

static uint32_t vpid_map_lookup(const struct kbox_vpid_table *table,
                                const struct kbox_vpid_map_slot *map,
                                uint32_t key)
{
    unsigned cap;
    uint32_t idx;

    if (!table || !map || key == 0 || key == VPID_MAP_TOMB)
        return 0;
    cap = table->map_cap;
    idx = vpid_map_hash(key) & (cap - 1U);
    for (unsigned n = 0; n < cap; n++) {
        const struct kbox_vpid_map_slot *s = &map[idx];
        if (s->key == VPID_MAP_EMPTY)
            return 0;
        if (s->key == key)
            return s->slot_plus1;
        idx = (idx + 1U) & (cap - 1U);
    }
    return 0;
}

static int vpid_map_insert(struct kbox_vpid_map_slot *map,
                           unsigned cap,
                           uint32_t key,
                           uint32_t slot_plus1,
                           unsigned *tombstones)
{
    uint32_t idx = vpid_map_hash(key) & (cap - 1U);
    uint32_t first_tomb = cap;

    for (unsigned n = 0; n < cap; n++) {
        struct kbox_vpid_map_slot *s = &map[idx];
        if (s->key == key) {
            s->slot_plus1 = slot_plus1;
            return 0;
        }
        if (s->key == VPID_MAP_EMPTY) {
            uint32_t use = first_tomb != cap ? first_tomb : idx;
            struct kbox_vpid_map_slot *d = &map[use];
            if (d->key == VPID_MAP_TOMB && tombstones && *tombstones > 0)
                (*tombstones)--;
            d->key = key;
            d->slot_plus1 = slot_plus1;
            return 0;
        }
        if (s->key == VPID_MAP_TOMB && first_tomb == cap)
            first_tomb = idx;
        idx = (idx + 1U) & (cap - 1U);
    }
    if (first_tomb != cap) {
        struct kbox_vpid_map_slot *d = &map[first_tomb];
        if (d->key == VPID_MAP_TOMB && tombstones && *tombstones > 0)
            (*tombstones)--;
        d->key = key;
        d->slot_plus1 = slot_plus1;
        return 0;
    }
    return -ENOSPC;
}

static int vpid_map_remove(struct kbox_vpid_map_slot *map,
                           unsigned cap,
                           uint32_t key,
                           unsigned *tombstones)
{
    uint32_t idx;

    if (!map || key == 0 || key == VPID_MAP_TOMB)
        return -ENOENT;
    idx = vpid_map_hash(key) & (cap - 1U);
    for (unsigned n = 0; n < cap; n++) {
        struct kbox_vpid_map_slot *s = &map[idx];
        if (s->key == VPID_MAP_EMPTY)
            return -ENOENT;
        if (s->key == key) {
            s->key = VPID_MAP_TOMB;
            s->slot_plus1 = 0;
            if (tombstones)
                (*tombstones)++;
            return 0;
        }
        idx = (idx + 1U) & (cap - 1U);
    }
    return -ENOENT;
}

static int vpid_rebuild_maps_locked(struct kbox_vpid_table *table)
{
    unsigned i;

    if (!table || !table->entries || !table->real_map || !table->vpid_map)
        return -ENOMEM;
    memset(table->real_map, 0,
           (size_t) table->map_cap * sizeof(*table->real_map));
    memset(table->vpid_map, 0,
           (size_t) table->map_cap * sizeof(*table->vpid_map));
    table->real_tombstones = 0;
    table->vpid_tombstones = 0;
    for (i = 0; i < table->capacity; i++) {
        struct kbox_vpid_entry *e = &table->entries[i];
        if (e->state != KBOX_VPID_ENTRY_ALLOCATED)
            continue;
        if (vpid_map_insert(table->real_map, table->map_cap,
                            (uint32_t) e->real, i + 1U,
                            &table->real_tombstones) != 0 ||
            vpid_map_insert(table->vpid_map, table->map_cap,
                            (uint32_t) e->vpid, i + 1U,
                            &table->vpid_tombstones) != 0)
            return -ENOSPC;
    }
    return 0;
}

static void vpid_maybe_rebuild_maps(struct kbox_vpid_table *table)
{
    if (!table || !table->map_cap)
        return;
    if (table->real_tombstones + table->vpid_tombstones >
        table->map_cap / 4U)
        (void) vpid_rebuild_maps_locked(table);
}

static int vpid_find_real(const struct kbox_vpid_table *table, pid_t real)
{
    uint32_t s;

    if (!table || real <= 0)
        return -1;
    s = vpid_map_lookup(table, table->real_map, (uint32_t) real);
    return s ? (int) (s - 1U) : -1;
}

static int vpid_find_vpid(const struct kbox_vpid_table *table, pid_t vpid)
{
    uint32_t s;

    if (!table || vpid <= 0)
        return -1;
    s = vpid_map_lookup(table, table->vpid_map, (uint32_t) vpid);
    return s ? (int) (s - 1U) : -1;
}

static void vpid_reap_cache_clear_real(struct kbox_vpid_table *table, pid_t real)
{
    if (!table || real <= 0)
        return;
    for (int i = 0; i < KBOX_VPID_REAP_CACHE; i++) {
        if (table->reap_cache[i].real == real) {
            memset(&table->reap_cache[i], 0,
                   sizeof(table->reap_cache[i]));
            table->reap_cache[i].state = KBOX_VPID_REAP_FREE;
        }
    }
}

static void vpid_reap_cache_put(struct kbox_vpid_table *table,
                                pid_t real,
                                pid_t vpid)
{
    unsigned idx;

    if (!table || real <= 0 || vpid <= 1)
        return;
    vpid_reap_cache_clear_real(table, real);
    idx = table->reap_next++ % KBOX_VPID_REAP_CACHE;
    table->reap_cache[idx].real = real;
    table->reap_cache[idx].vpid = vpid;
    table->reap_cache[idx].state = KBOX_VPID_REAP_CACHED;
}

static pid_t vpid_reap_cache_get(const struct kbox_vpid_table *table, pid_t real)
{
    if (!table || real <= 0)
        return 0;
    for (int i = 0; i < KBOX_VPID_REAP_CACHE; i++) {
        if (table->reap_cache[i].real == real)
            return table->reap_cache[i].vpid;
    }
    return 0;
}

static unsigned vpid_limit_from_env(void)
{
    const char *e = getenv("KBOX_VPID_LIMIT");
    char *end = NULL;
    unsigned long v;

    if (!e || !*e)
        return KBOX_VPID_MAX;
    errno = 0;
    v = strtoul(e, &end, 10);
    if (errno || end == e || !end || *end != '\0' ||
        v < 2 || v > KBOX_VPID_LIMIT_MAX)
        return KBOX_VPID_MAX;
    return (unsigned) v;
}

static void vpid_free_storage(struct kbox_vpid_table *table)
{
    free(table->entries);
    free(table->real_map);
    free(table->vpid_map);
    free(table->free_slots);
}

static int vpid_table_alloc(struct kbox_vpid_table *table,
                            unsigned initial,
                            unsigned limit)
{
    unsigned map_cap;

    memset(table, 0, sizeof(*table));
    map_cap = vpid_map_cap_for(initial);
    table->entries = calloc(initial, sizeof(*table->entries));
    table->real_map = calloc(map_cap, sizeof(*table->real_map));
    table->vpid_map = calloc(map_cap, sizeof(*table->vpid_map));
    table->free_slots = malloc((size_t) initial * sizeof(*table->free_slots));
    if (!table->entries || !table->real_map || !table->vpid_map ||
        !table->free_slots) {
        vpid_free_storage(table);
        memset(table, 0, sizeof(*table));
        return -ENOMEM;
    }
    table->capacity = initial;
    table->limit = limit;
    table->map_cap = map_cap;
    for (unsigned i = 0; i < initial; i++)
        table->free_slots[i] = i;
    table->free_top = initial;
    table->next_vpid = 2;
    return 0;
}

static int vpid_grow_locked(struct kbox_vpid_table *table)
{
    unsigned newcap;
    unsigned new_map_cap;
    struct kbox_vpid_entry *new_entries;
    struct kbox_vpid_map_slot *new_real;
    struct kbox_vpid_map_slot *new_vpid;
    unsigned *new_free;

    if (!table || !table->entries)
        return -ENOSPC;
    if (table->capacity >= table->limit)
        return -ENOSPC;
    newcap = table->capacity ? table->capacity * 2U : KBOX_VPID_MAX;
    if (newcap > table->limit)
        newcap = table->limit;
    if (newcap <= table->capacity)
        return -ENOSPC;
    new_map_cap = vpid_map_cap_for(newcap);
    new_entries = calloc(newcap, sizeof(*new_entries));
    new_real = calloc(new_map_cap, sizeof(*new_real));
    new_vpid = calloc(new_map_cap, sizeof(*new_vpid));
    new_free = malloc((size_t) newcap * sizeof(*new_free));
    if (!new_entries || !new_real || !new_vpid || !new_free) {
        free(new_entries);
        free(new_real);
        free(new_vpid);
        free(new_free);
        return -ENOMEM;
    }
    memcpy(new_entries, table->entries,
           (size_t) table->capacity * sizeof(*new_entries));
    table->free_top = 0;
    for (unsigned i = 0; i < newcap; i++) {
        if (new_entries[i].state != KBOX_VPID_ENTRY_ALLOCATED)
            new_free[table->free_top++] = i;
    }
    free(table->entries);
    free(table->real_map);
    free(table->vpid_map);
    free(table->free_slots);
    table->entries = new_entries;
    table->real_map = new_real;
    table->vpid_map = new_vpid;
    table->free_slots = new_free;
    table->capacity = newcap;
    table->map_cap = new_map_cap;
    table->real_tombstones = 0;
    table->vpid_tombstones = 0;
    if (vpid_rebuild_maps_locked(table) != 0)
        return -ENOSPC;
    return 0;
}

void kbox_vpid_destroy(struct kbox_vpid_table *table)
{
    if (!table)
        return;
    if (table->entries) {
        vpid_free_storage(table);
    }
    memset(table, 0, sizeof(*table));
}

void kbox_vpid_reset(struct kbox_vpid_table *table)
{
    if (!table)
        return;
    if (!table->entries) {
        memset(table, 0, sizeof(*table));
        table->next_vpid = 2;
        return;
    }
    memset(table->entries, 0,
           (size_t) table->capacity * sizeof(*table->entries));
    memset(table->real_map, 0,
           (size_t) table->map_cap * sizeof(*table->real_map));
    memset(table->vpid_map, 0,
           (size_t) table->map_cap * sizeof(*table->vpid_map));
    table->used = 0;
    table->real_tombstones = 0;
    table->vpid_tombstones = 0;
    table->free_top = table->capacity;
    for (unsigned i = 0; i < table->capacity; i++)
        table->free_slots[i] = i;
    table->reap_next = 0;
    memset(table->reap_cache, 0, sizeof(table->reap_cache));
    table->next_vpid = 2;
    table->root_real = 0;
}

int kbox_vpid_init_limit(struct kbox_vpid_table *table, pid_t root_real,
                         unsigned limit)
{
    int rc;

    if (!table)
        return -EINVAL;
    if (limit < 2)
        limit = 2;
    if (limit > KBOX_VPID_LIMIT_MAX)
        limit = KBOX_VPID_LIMIT_MAX;
    unsigned initial = limit < KBOX_VPID_MAX ? limit : KBOX_VPID_MAX;
    rc = vpid_table_alloc(table, initial, limit);
    if (rc != 0)
        return rc;
    if (root_real <= 0)
        return 0;
    table->root_real = root_real;
    return kbox_vpid_add(table, root_real, 1, 0);
}

void kbox_vpid_init(struct kbox_vpid_table *table, pid_t root_real)
{
    (void) kbox_vpid_init_limit(table, root_real, vpid_limit_from_env());
}

unsigned kbox_vpid_capacity(const struct kbox_vpid_table *table)
{
    return table ? table->capacity : 0;
}

const struct kbox_vpid_entry *kbox_vpid_entry_at(
    const struct kbox_vpid_table *table, unsigned index)
{
    if (!table || !table->entries || index >= table->capacity)
        return NULL;
    return &table->entries[index];
}

pid_t vpid_alloc_locked(struct kbox_vpid_table *table)
{
    if (!table || !table->entries)
        return 0;
    if (table->used >= table->limit)
        return 0;
    if (table->free_top == 0) {
        if (vpid_grow_locked(table) != 0)
            return 0;
    }
    vpid_maybe_rebuild_maps(table);
    for (unsigned tries = 0; tries < table->limit * 2U + 2U; tries++) {
        unsigned next = table->next_vpid;
        if (next < 2)
            next = 2;
        table->next_vpid = next + 1U;
        if (table->next_vpid < 2)
            table->next_vpid = 2;
        if (vpid_find_vpid(table, (pid_t) next) < 0)
            return (pid_t) next;
    }
    return 0;
}

int vpid_add_locked(struct kbox_vpid_table *table,
                  pid_t real,
                  pid_t vpid,
                  pid_t ppid_vpid)
{
    int ir;
    int iv;
    unsigned slot;
    struct kbox_vpid_entry *e;

    if (!table || !table->entries || real <= 0 || vpid <= 0)
        return -EINVAL;
    ir = vpid_find_real(table, real);
    if (ir >= 0) {
        if (table->entries[ir].vpid != vpid)
            return -EEXIST;
        if (ppid_vpid > 0 && table->entries[ir].ppid_vpid == 0)
            table->entries[ir].ppid_vpid = ppid_vpid;
        return 0;
    }
    iv = vpid_find_vpid(table, vpid);
    if (iv >= 0)
        return -EEXIST;
    if (table->free_top == 0) {
        if (vpid_grow_locked(table) != 0)
            return -ENOSPC;
    }
    vpid_maybe_rebuild_maps(table);
    vpid_reap_cache_clear_real(table, real);
    slot = table->free_slots[--table->free_top];
    e = &table->entries[slot];
    memset(e, 0, sizeof(*e));
    e->state = KBOX_VPID_ENTRY_ALLOCATED;
    e->real = real;
    e->vpid = vpid;
    e->ppid_vpid = ppid_vpid;
    if (vpid_map_insert(table->real_map, table->map_cap, (uint32_t) real,
                        slot + 1U, &table->real_tombstones) != 0 ||
        vpid_map_insert(table->vpid_map, table->map_cap, (uint32_t) vpid,
                        slot + 1U, &table->vpid_tombstones) != 0) {
        (void) vpid_map_remove(table->real_map, table->map_cap,
                               (uint32_t) real, &table->real_tombstones);
        (void) vpid_map_remove(table->vpid_map, table->map_cap,
                               (uint32_t) vpid, &table->vpid_tombstones);
        memset(e, 0, sizeof(*e));
        table->free_slots[table->free_top++] = slot;
        return -ENOSPC;
    }
    table->used++;
    if ((unsigned) vpid >= table->next_vpid)
        table->next_vpid = (unsigned) vpid + 1U;
    return 0;
}

int vpid_set_ppid_locked(struct kbox_vpid_table *table,
                       pid_t vpid,
                       pid_t ppid_vpid)
{
    int i;

    if (!table || vpid <= 0)
        return -EINVAL;
    i = vpid_find_vpid(table, vpid);
    if (i < 0)
        return -ENOENT;
    table->entries[i].ppid_vpid = ppid_vpid;
    return 0;
}

pid_t vpid_vpid_for_real_locked(const struct kbox_vpid_table *table, pid_t real)
{
    int i;

    if (!table || real <= 0)
        return 0;
    i = vpid_find_real(table, real);
    if (i >= 0)
        return table->entries[i].vpid;
    return 0;
}

pid_t vpid_real_for_vpid_locked(const struct kbox_vpid_table *table, pid_t vpid)
{
    int i;

    if (!table || vpid <= 0)
        return 0;
    i = vpid_find_vpid(table, vpid);
    if (i >= 0)
        return table->entries[i].real;
    return 0;
}

pid_t vpid_ppid_for_vpid_locked(const struct kbox_vpid_table *table, pid_t vpid)
{
    int i;

    if (!table || vpid <= 0)
        return 0;
    i = vpid_find_vpid(table, vpid);
    if (i >= 0)
        return table->entries[i].ppid_vpid;
    return 0;
}

static void vpid_release_slot_locked(struct kbox_vpid_table *table, int i)
{
    struct kbox_vpid_entry *e = &table->entries[i];
    pid_t real = e->real;
    pid_t vpid = e->vpid;

    if (real > 0)
        (void) vpid_map_remove(table->real_map, table->map_cap,
                               (uint32_t) real, &table->real_tombstones);
    if (vpid > 0)
        (void) vpid_map_remove(table->vpid_map, table->map_cap,
                               (uint32_t) vpid, &table->vpid_tombstones);
    memset(e, 0, sizeof(*e));
    e->state = KBOX_VPID_ENTRY_FREE;
    if (table->free_top < table->capacity)
        table->free_slots[table->free_top++] = (unsigned) i;
    if (table->used > 0)
        table->used--;
}

int vpid_remove_vpid_locked(struct kbox_vpid_table *table, pid_t vpid)
{
    int i;

    if (!table || vpid <= 1)
        return -EINVAL;
    i = vpid_find_vpid(table, vpid);
    if (i < 0)
        return -ENOENT;
    vpid_reap_cache_clear_real(table, table->entries[i].real);
    vpid_release_slot_locked(table, i);
    vpid_maybe_rebuild_maps(table);
    return 0;
}

int vpid_remove_real_locked(struct kbox_vpid_table *table, pid_t real)
{
    int i;

    if (!table || real <= 0 || real == table->root_real)
        return -EINVAL;
    i = vpid_find_real(table, real);
    if (i < 0)
        return -ENOENT;
    vpid_reap_cache_clear_real(table, real);
    vpid_release_slot_locked(table, i);
    vpid_maybe_rebuild_maps(table);
    return 0;
}

pid_t vpid_reap_real_locked(struct kbox_vpid_table *table, pid_t real)
{
    int i;
    pid_t vpid;

    if (!table || real <= 0)
        return 0;
    i = vpid_find_real(table, real);
    if (i < 0)
        return vpid_reap_cache_get(table, real);
    vpid = table->entries[i].vpid;
    if (vpid <= 1)
        return vpid;
    vpid_release_slot_locked(table, i);
    vpid_reap_cache_put(table, real, vpid);
    vpid_maybe_rebuild_maps(table);
    return vpid;
}

unsigned vpid_count_locked(const struct kbox_vpid_table *table)
{
    return table ? table->used : 0;
}

pid_t kbox_vpid_alloc(struct kbox_vpid_table *table)
{
    pid_t r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_alloc_locked(table);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

int kbox_vpid_add(struct kbox_vpid_table *table, pid_t real, pid_t vpid,
                  pid_t ppid_vpid)
{
    int r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_add_locked(table, real, vpid, ppid_vpid);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

int kbox_vpid_set_ppid(struct kbox_vpid_table *table, pid_t vpid,
                       pid_t ppid_vpid)
{
    int r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_set_ppid_locked(table, vpid, ppid_vpid);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

pid_t kbox_vpid_vpid_for_real(const struct kbox_vpid_table *table, pid_t real)
{
    pid_t r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_vpid_for_real_locked(table, real);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

pid_t kbox_vpid_real_for_vpid(const struct kbox_vpid_table *table, pid_t vpid)
{
    pid_t r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_real_for_vpid_locked(table, vpid);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

pid_t kbox_vpid_ppid_for_vpid(const struct kbox_vpid_table *table, pid_t vpid)
{
    pid_t r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_ppid_for_vpid_locked(table, vpid);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

int kbox_vpid_remove_vpid(struct kbox_vpid_table *table, pid_t vpid)
{
    int r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_remove_vpid_locked(table, vpid);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

int kbox_vpid_remove_real(struct kbox_vpid_table *table, pid_t real)
{
    int r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_remove_real_locked(table, real);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

pid_t kbox_vpid_reap_real(struct kbox_vpid_table *table, pid_t real)
{
    pid_t r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_reap_real_locked(table, real);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}

unsigned kbox_vpid_count(const struct kbox_vpid_table *table)
{
    unsigned r;
    pthread_mutex_lock(&g_vpid_lock);
    r = vpid_count_locked(table);
    pthread_mutex_unlock(&g_vpid_lock);
    return r;
}
