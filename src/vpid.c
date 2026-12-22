/* SPDX-License-Identifier: MIT */
/* Virtual PID table and host /proc identity helpers for the seccomp
 * supervisor runtime.  The table is owned by the single-threaded supervisor;
 * guest processes use the KBOX_PRCTL_VPID_* commands to allocate, register and
 * translate PIDs without sharing writable state across address spaces. */

#include "vpid.h"

#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static pthread_mutex_t g_vpid_lock = PTHREAD_MUTEX_INITIALIZER;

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

static int vpid_find_real(const struct kbox_vpid_table *table, pid_t real)
{
    if (!table || real <= 0)
        return -1;
    for (int i = 0; i < KBOX_VPID_MAX; i++) {
        if (table->entries[i].state == KBOX_VPID_ENTRY_ALLOCATED && table->entries[i].real == real)
            return i;
    }
    return -1;
}

static int vpid_find_vpid(const struct kbox_vpid_table *table, pid_t vpid)
{
    if (!table || vpid <= 0)
        return -1;
    for (int i = 0; i < KBOX_VPID_MAX; i++) {
        if (table->entries[i].state == KBOX_VPID_ENTRY_ALLOCATED && table->entries[i].vpid == vpid)
            return i;
    }
    return -1;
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

void kbox_vpid_reset(struct kbox_vpid_table *table)
{
    if (!table)
        return;
    memset(table, 0, sizeof(*table));
    table->next_vpid = 2;
}

void kbox_vpid_init(struct kbox_vpid_table *table, pid_t root_real)
{
    if (!table)
        return;
    kbox_vpid_reset(table);
    if (root_real <= 0)
        return;
    table->root_real = root_real;
    (void) kbox_vpid_add(table, root_real, 1, 0);
}

pid_t vpid_alloc_locked(struct kbox_vpid_table *table)
{
    unsigned used = 0;

    if (!table)
        return 0;
    for (int i = 0; i < KBOX_VPID_MAX; i++)
        used += table->entries[i].state == KBOX_VPID_ENTRY_ALLOCATED ? 1u : 0u;
    if (used >= KBOX_VPID_MAX)
        return 0;

    for (int tries = 0; tries < KBOX_VPID_MAX * 2; tries++) {
        unsigned next = table->next_vpid;
        if (next < 2)
            next = 2;
        table->next_vpid = next + 1;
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

    if (!table || real <= 0 || vpid <= 0)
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

    vpid_reap_cache_clear_real(table, real);
    for (int i = 0; i < KBOX_VPID_MAX; i++) {
        if (table->entries[i].state != KBOX_VPID_ENTRY_FREE)
            continue;
        table->entries[i].state = KBOX_VPID_ENTRY_ALLOCATED;
        table->entries[i].real = real;
        table->entries[i].vpid = vpid;
        table->entries[i].ppid_vpid = ppid_vpid;
        table->entries[i].starttime = 0;
        if ((unsigned) vpid >= table->next_vpid)
            table->next_vpid = (unsigned) vpid + 1;
        return 0;
    }
    return -ENOSPC;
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

int vpid_remove_vpid_locked(struct kbox_vpid_table *table, pid_t vpid)
{
    int i;

    if (!table || vpid <= 1)
        return -EINVAL;
    i = vpid_find_vpid(table, vpid);
    if (i < 0)
        return -ENOENT;
    vpid_reap_cache_clear_real(table, table->entries[i].real);
    memset(&table->entries[i], 0, sizeof(table->entries[i]));
    table->entries[i].state = KBOX_VPID_ENTRY_FREE;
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
    memset(&table->entries[i], 0, sizeof(table->entries[i]));
    table->entries[i].state = KBOX_VPID_ENTRY_FREE;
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
    memset(&table->entries[i], 0, sizeof(table->entries[i]));
    table->entries[i].state = KBOX_VPID_ENTRY_FREE;
    vpid_reap_cache_put(table, real, vpid);
    return vpid;
}

unsigned vpid_count_locked(const struct kbox_vpid_table *table)
{
    unsigned n = 0;

    if (!table)
        return 0;
    for (int i = 0; i < KBOX_VPID_MAX; i++)
        n += table->entries[i].state == KBOX_VPID_ENTRY_ALLOCATED ? 1u : 0u;
    return n;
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
