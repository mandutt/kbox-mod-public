/* SPDX-License-Identifier: MIT */
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fd-table.h"
#include "test-runner.h"

static void test_fd_table_init_zeros(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    ASSERT_EQ(t.next_fd, KBOX_FD_BASE);
    ASSERT_EQ(kbox_fd_table_count(&t), 0);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_FD_BASE), -1);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_FD_BASE + KBOX_FD_TABLE_MAX - 1), -1);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_LOW_FD_MAX), -1);
    for (int i = 0; i < KBOX_LOW_FD_MAX; i++)
        ASSERT_EQ(t.low_fds[i].lkl_fd, -1);
    for (int i = 0; i < 16; i++)
        ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_LOW_FD_MAX + i), -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_insert_basic(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd = kbox_fd_table_insert(&t, 42, 0);
    ASSERT_EQ(vfd, KBOX_FD_BASE);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, vfd), 42);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_insert_sequential(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd1 = kbox_fd_table_insert(&t, 10, 0);
    long vfd2 = kbox_fd_table_insert(&t, 20, 0);
    long vfd3 = kbox_fd_table_insert(&t, 30, 0);
    ASSERT_EQ(vfd1, KBOX_FD_BASE);
    ASSERT_EQ(vfd2, KBOX_FD_BASE + 1);
    ASSERT_EQ(vfd3, KBOX_FD_BASE + 2);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, vfd1), 10);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, vfd2), 20);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, vfd3), 30);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_remove(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd = kbox_fd_table_insert(&t, 99, 0);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, vfd), 99);
    long old = kbox_fd_table_remove(&t, vfd);
    ASSERT_EQ(old, 99);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, vfd), -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_remove_nonexistent(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long old = kbox_fd_table_remove(&t, KBOX_FD_BASE + 500);
    ASSERT_EQ(old, -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_insert_at(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    int rc = kbox_fd_table_insert_at(&t, KBOX_FD_BASE + 100, 77, 1);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_FD_BASE + 100), 77);
    ASSERT_TRUE(kbox_fd_table_mirror_tty(&t, KBOX_FD_BASE + 100));
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_mirror_tty(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd1 = kbox_fd_table_insert(&t, 10, 0);
    long vfd2 = kbox_fd_table_insert(&t, 20, 1);
    ASSERT_TRUE(!kbox_fd_table_mirror_tty(&t, vfd1));
    ASSERT_TRUE(kbox_fd_table_mirror_tty(&t, vfd2));
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_cloexec(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd = kbox_fd_table_insert(&t, 55, 0);
    ASSERT_EQ(kbox_fd_table_get_cloexec(&t, vfd), 0);
    kbox_fd_table_set_cloexec(&t, vfd, 1);
    ASSERT_EQ(kbox_fd_table_get_cloexec(&t, vfd), 1);
    kbox_fd_table_set_cloexec(&t, vfd, 0);
    ASSERT_EQ(kbox_fd_table_get_cloexec(&t, vfd), 0);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_out_of_range(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    /* Mid-range host FDs are now directly trackable. */
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_LOW_FD_MAX), -1);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_FD_BASE - 1), -1);
    /* Above range */
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_FD_BASE + KBOX_FD_TABLE_MAX), -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_insert_at_low_range(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);

    /* Boundary: FD 0 (stdin redirect via dup2) */
    int rc = kbox_fd_table_insert_at(&t, 0, 10, 0);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, 0), 10);

    /* Mid-range: FD 100 */
    rc = kbox_fd_table_insert_at(&t, 100, 55, 0);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, 100), 55);

    /* Boundary: FD 1023 (last valid low slot) */
    rc = kbox_fd_table_insert_at(&t, KBOX_LOW_FD_MAX - 1, 77, 1);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_LOW_FD_MAX - 1), 77);
    ASSERT_TRUE(kbox_fd_table_mirror_tty(&t, KBOX_LOW_FD_MAX - 1));

    /* Mid-range host FD: FD 1024 */
    rc = kbox_fd_table_insert_at(&t, KBOX_LOW_FD_MAX, 66, 0);
    ASSERT_EQ(rc, 0);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, KBOX_LOW_FD_MAX), 66);

    /* Low-range remove */
    long old = kbox_fd_table_remove(&t, 100);
    ASSERT_EQ(old, 55);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, 100), -1);

    /* Low-range host_fd operations */
    kbox_fd_table_set_host_fd(&t, 0, 42);
    ASSERT_EQ(kbox_fd_table_get_host_fd(&t, 0), 42);
    ASSERT_EQ(kbox_fd_table_find_by_host_fd(&t, 42), 0);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_overwrite_at(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd = kbox_fd_table_insert(&t, 10, 0);
    kbox_fd_table_insert_at(&t, vfd, 20, 1);
    ASSERT_EQ(kbox_fd_table_get_lkl(&t, vfd), 20);
    ASSERT_TRUE(kbox_fd_table_mirror_tty(&t, vfd));
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_host_fd_init(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    ASSERT_EQ(kbox_fd_table_count(&t), 0);
    ASSERT_EQ(kbox_fd_table_get_host_fd(&t, KBOX_FD_BASE), -1);
    ASSERT_EQ(kbox_fd_table_get_host_fd(&t, KBOX_FD_BASE + 17), -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_host_fd_default(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd = kbox_fd_table_insert(&t, 42, 0);
    ASSERT_EQ(kbox_fd_table_get_host_fd(&t, vfd), -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_set_get_host_fd(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd = kbox_fd_table_insert(&t, 42, 0);
    kbox_fd_table_set_host_fd(&t, vfd, 99);
    ASSERT_EQ(kbox_fd_table_get_host_fd(&t, vfd), 99);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_find_by_host_fd(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd1 = kbox_fd_table_insert(&t, 10, 0);
    long vfd2 = kbox_fd_table_insert(&t, 20, 0);
    kbox_fd_table_set_host_fd(&t, vfd2, 77);

    ASSERT_EQ(kbox_fd_table_find_by_host_fd(&t, 77), vfd2);
    /* vfd1 has no host_fd set; should not match */
    ASSERT_EQ(kbox_fd_table_find_by_host_fd(&t, -1), -1);

    (void) vfd1;
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_find_by_host_fd_unknown(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    kbox_fd_table_insert(&t, 10, 0);
    ASSERT_EQ(kbox_fd_table_find_by_host_fd(&t, 999), -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_remove_resets_host_fd(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    long vfd = kbox_fd_table_insert(&t, 42, 0);
    kbox_fd_table_set_host_fd(&t, vfd, 88);
    ASSERT_EQ(kbox_fd_table_get_host_fd(&t, vfd), 88);
    kbox_fd_table_remove(&t, vfd);
    /* After removal, slot is free; get_host_fd returns -1. */
    ASSERT_EQ(kbox_fd_table_get_host_fd(&t, vfd), -1);
    /* Reverse lookup should also fail. */
    ASSERT_EQ(kbox_fd_table_find_by_host_fd(&t, 88), -1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_find_by_host_fd_duplicate_holder_survives(void)
{
    /* After duplicate set_host_fd the reverse map enters the MULTI
     * sentinel state and find_by_host_fd falls through to the linear
     * scan, which returns the first matching entry in scan order.
     * Once one holder is removed, the remaining holder is still
     * findable (via either the fast path or the slow scan).
     */
    struct kbox_fd_table t;
    long vfd1;
    long vfd2;
    long found;

    kbox_fd_table_init(&t);
    vfd1 = kbox_fd_table_insert(&t, 10, 0);
    vfd2 = kbox_fd_table_insert(&t, 20, 0);
    kbox_fd_table_set_host_fd(&t, vfd1, 77);
    kbox_fd_table_set_host_fd(&t, vfd2, 77);

    found = kbox_fd_table_find_by_host_fd(&t, 77);
    ASSERT_TRUE(found == vfd1 || found == vfd2);
    ASSERT_EQ(kbox_fd_table_remove(&t, vfd2), 20);
    ASSERT_EQ(kbox_fd_table_find_by_host_fd(&t, 77), vfd1);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_find_by_host_fd_requires_api(void)
{
    /* Invariant: positive host_fd values must be installed via
     * kbox_fd_table_set_host_fd so the O(1) reverse map stays
     * consistent. Direct writes to entry->host_fd with positive
     * values bypass the reverse map and are intentionally not
     * findable; the authoritative-NONE fast path in
     * find_by_host_fd returns -1 without scanning. Only the
     * negative sentinel values (KBOX_FD_HOST_SAME_FD_SHADOW and
     * KBOX_FD_LOCAL_ONLY_SHADOW) may be written directly, and
     * only on entries whose host_fd is already negative.
     */
    struct kbox_fd_table t;
    long vfd;

    kbox_fd_table_init(&t);
    vfd = kbox_fd_table_insert(&t, 10, 0);
    kbox_fd_table_entry(&t, vfd)->host_fd = 123;
    /* Sparse per-process tables scan live entries directly; direct host_fd
     * writes are therefore visible without a separate reverse map. */
    ASSERT_EQ(kbox_fd_table_find_by_host_fd(&t, 123), vfd);
    kbox_fd_table_destroy(&t, NULL);
}


static void test_fd_table_clone_isolated(void)
{
    struct kbox_fd_table src, dst;
    kbox_fd_table_init(&src);
    ASSERT_EQ(kbox_fd_table_insert_at(&src, 0, KBOX_LKL_FD_SHADOW_ONLY, 0), 0);
    long h = kbox_fd_table_insert(&src, 10, 0);
    ASSERT_EQ(kbox_fd_table_insert_at(&src, 2000, 11, 0), 0);
    ASSERT_EQ(kbox_fd_table_count(&src), 3);
    unsigned skipped = 42;
    ASSERT_EQ(kbox_fd_table_clone(&dst, &src, NULL, 1234, &skipped), 0);
    ASSERT_EQ(skipped, 0);
    ASSERT_EQ(dst.tgid, 1234);
    ASSERT_EQ(kbox_fd_table_count(&dst), 3);
    ASSERT_EQ(kbox_fd_table_get_lkl(&dst, h), 10);
    ASSERT_EQ(kbox_fd_table_get_lkl(&dst, 2000), 11);
    ASSERT_EQ(kbox_fd_table_get_lkl(&dst, 0), KBOX_LKL_FD_SHADOW_ONLY);
    ASSERT_EQ(kbox_fd_table_remove(&dst, h), 10);
    ASSERT_EQ(kbox_fd_table_count(&dst), 2);
    ASSERT_EQ(kbox_fd_table_get_lkl(&src, h), 10);
    ASSERT_EQ(kbox_fd_table_count(&src), 3);
    kbox_fd_table_destroy(&dst, NULL);
    kbox_fd_table_destroy(&src, NULL);
}

static void test_proc_fd_registry_grow_and_preexit(void)
{
    enum { CHILDREN = 36 };
    struct kbox_fd_table root;
    struct kbox_proc_fd_tables reg;
    pid_t kids[CHILDREN];
    int i;

    kbox_fd_table_init(&root);
    ASSERT_EQ(kbox_proc_fd_init(&reg, getpid(), &root), 0);
    ASSERT_EQ(reg.cap, KBOX_PROC_FD_INIT_CAP);
    for (i = 0; i < CHILDREN; i++) {
        pid_t p = fork();
        if (p == 0) {
            pause();
            _exit(0);
        }
        ASSERT_TRUE(p > 0);
        kids[i] = p;
    }
    for (i = 0; i < CHILDREN - 1; i++) {
        struct kbox_fd_table *t = kbox_proc_fd_for(&reg, kids[i], NULL);
        ASSERT_TRUE(t != NULL);
        ASSERT_EQ(t->tgid, kids[i]);
        struct kbox_fd_table *again = kbox_proc_fd_for(&reg, kids[i], NULL);
        ASSERT_TRUE(again == t);
    }
    ASSERT_TRUE(reg.cap > KBOX_PROC_FD_INIT_CAP);
    int before = reg.count;
    ASSERT_EQ(kbox_proc_fd_preexit(&reg, getpid(), NULL), 1);
    ASSERT_EQ(reg.count, before + 1);
    ASSERT_TRUE(kbox_proc_fd_for(&reg, kids[CHILDREN - 1], NULL) != NULL);
    for (i = 0; i < CHILDREN; i++) {
        kill(kids[i], SIGKILL);
        waitpid(kids[i], NULL, 0);
    }
    kbox_proc_fd_destroy_all(&reg, NULL);
}




static int test_resolve_cb(void *opaque, const char *in, char *out, size_t cap)
{
    int *calls = (int *) opaque;
    (*calls)++;
    if (strcmp(in, "/tmp/link") == 0)
        snprintf(out, cap, "/tmp/target");
    else
        snprintf(out, cap, "%s", in);
    return 1;
}

static void test_proc_fd_resolve_paths(void)
{
    struct kbox_fd_table root;
    struct kbox_proc_fd_tables reg;
    int calls = 0;

    kbox_fd_table_init(&root);
    ASSERT_EQ(kbox_proc_fd_init(&reg, getpid(), &root), 0);
    ASSERT_EQ(kbox_fd_table_insert_at(&root, 3, 100, 0), 0);
    ASSERT_EQ(kbox_fd_table_insert_at(&root, 4, 101, 0), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&root, 3, "/tmp/link"), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&root, 4, "/tmp/other"), 0);
    kbox_proc_fd_resolve_paths(&reg, test_resolve_cb, &calls);
    ASSERT_EQ(calls, 2);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&root, 3), "/tmp/target") == 0);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&root, 4), "/tmp/other") == 0);
    ASSERT_EQ(kbox_fd_table_guest_path_resolved(&root, 3), 1);
    ASSERT_EQ(kbox_fd_table_guest_path_resolved(&root, 4), 1);
    kbox_proc_fd_resolve_paths(&reg, test_resolve_cb, &calls);
    ASSERT_EQ(calls, 2);
    kbox_proc_fd_destroy_all(&reg, NULL);
}

static void test_proc_fd_clone_from_dead_parent(void)
{
    struct kbox_fd_table root;
    struct kbox_proc_fd_tables reg;
    pid_t parent, dead_child;
    long h;

    kbox_fd_table_init(&root);
    h = kbox_fd_table_insert(&root, 7, 0);
    ASSERT_TRUE(h >= 0);
    ASSERT_EQ(kbox_proc_fd_init(&reg, getpid(), &root), 0);

    parent = fork();
    if (parent == 0) {
        pause();
        _exit(0);
    }
    ASSERT_TRUE(parent > 0);
    struct kbox_fd_table *pt = kbox_proc_fd_for(&reg, parent, NULL);
    ASSERT_TRUE(pt != NULL);
    kill(parent, SIGKILL);
    waitpid(parent, NULL, 0);

    dead_child = fork();
    if (dead_child == 0) {
        pause();
        _exit(0);
    }
    ASSERT_TRUE(dead_child > 0);
    kbox_proc_fd_set_preserve_dead(&reg, 1);
    /* parent is dead, but the explicit parent-tgid clone must still work */
    ASSERT_EQ(kbox_proc_fd_clone_from(&reg, parent, dead_child, NULL), 1);
    struct kbox_fd_table *ct = kbox_proc_fd_for(&reg, dead_child, NULL);
    ASSERT_TRUE(ct != NULL);
    ASSERT_EQ(kbox_fd_table_count(ct), 1);
    ASSERT_EQ(kbox_fd_table_get_lkl(ct, h), 7);
    kill(dead_child, SIGKILL);
    waitpid(dead_child, NULL, 0);
    kbox_proc_fd_destroy_all(&reg, NULL);
}

static void test_proc_fd_fork_watch(void)
{
    struct kbox_fd_table root;
    struct kbox_proc_fd_tables reg;
    struct kbox_proc_fd_fork_watch w;
    kbox_fd_table_init(&root);
    ASSERT_EQ(kbox_proc_fd_init(&reg, getpid(), &root), 0);
    kbox_proc_fd_fork_watch_begin(&reg, getpid(), &w);
    ASSERT_TRUE(w.active);
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    ASSERT_TRUE(child > 0);
    int created = kbox_proc_fd_fork_watch_wait(&reg, &w, NULL, 100);
    ASSERT_TRUE(created >= 1);
    ASSERT_TRUE(!w.active);
    struct kbox_fd_table *t = kbox_proc_fd_for(&reg, child, NULL);
    ASSERT_TRUE(t != NULL);
    ASSERT_EQ(t->tgid, child);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    kbox_proc_fd_destroy_all(&reg, NULL);
}


static void test_fd_table_guest_path(void)
{
    struct kbox_fd_table src, dst;
    kbox_fd_table_init(&src);
    ASSERT_EQ(kbox_fd_table_insert_at(&src, 3, 100, 0), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&src, 3, "/etc/a"), 0);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&src, 3), "/etc/a") == 0);

    ASSERT_EQ(kbox_fd_table_insert_at(&src, 4, 101, 0), 0);
    ASSERT_EQ(kbox_fd_table_copy_guest_path(&src, 4, &src, 3), 0);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&src, 4), "/etc/a") == 0);

    ASSERT_EQ(kbox_fd_table_insert_at(&src, 5, 102, 0), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&src, 5, "/tmp/x"), 0);
    unsigned skipped = 42;
    ASSERT_EQ(kbox_fd_table_clone(&dst, &src, NULL, 1234, &skipped), 0);
    ASSERT_EQ(skipped, 0);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&dst, 5), "/tmp/x") == 0);

    kbox_fd_table_clear_guest_path(&src, 3);
    ASSERT_TRUE(kbox_fd_table_get_guest_path(&src, 3) == NULL);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&dst, 3), "/etc/a") == 0);

    ASSERT_EQ(kbox_fd_table_remove(&src, 5), 102);
    ASSERT_TRUE(kbox_fd_table_get_guest_path(&dst, 5) != NULL);
    ASSERT_EQ(kbox_fd_table_insert_at(&src, 4, 103, 0), 0);
    ASSERT_TRUE(kbox_fd_table_get_guest_path(&src, 4) == NULL);

    kbox_fd_table_destroy(&dst, NULL);
    kbox_fd_table_destroy(&src, NULL);
}


static void test_fd_table_rename_paths(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    ASSERT_EQ(kbox_fd_table_insert_at(&t, 3, 100, 0), 0);
    ASSERT_EQ(kbox_fd_table_insert_at(&t, 4, 101, 0), 0);
    ASSERT_EQ(kbox_fd_table_insert_at(&t, 5, 102, 0), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&t, 3, "/tmp/a"), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&t, 4, "/tmp/dir/file"), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&t, 5, "/tmp/other"), 0);

    kbox_fd_table_rename_path_prefix(&t, "/tmp/a", "/tmp/b");
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 3), "/tmp/b") == 0);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 4), "/tmp/dir/file") == 0);

    kbox_fd_table_rename_path_prefix(&t, "/tmp/dir", "/tmp/newdir");
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 4), "/tmp/newdir/file") == 0);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 5), "/tmp/other") == 0);

    kbox_fd_table_exchange_path_prefixes(&t, "/tmp/b", "/tmp/newdir/file");
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 3), "/tmp/newdir/file") == 0);
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 4), "/tmp/b") == 0);

    kbox_fd_table_set_guest_path_resolved(&t, 3, 1);
    ASSERT_EQ(kbox_fd_table_guest_path_resolved(&t, 3), 1);
    ASSERT_EQ(kbox_fd_table_copy_guest_path(&t, 5, &t, 3), 0);
    ASSERT_EQ(kbox_fd_table_guest_path_resolved(&t, 5), 1);

    kbox_fd_table_clear_guest_path(&t, 3);
    ASSERT_TRUE(kbox_fd_table_get_guest_path(&t, 3) == NULL);
    kbox_fd_table_destroy(&t, NULL);
}

static void test_fd_table_mark_deleted(void)
{
    struct kbox_fd_table t;
    kbox_fd_table_init(&t);
    ASSERT_EQ(kbox_fd_table_insert_at(&t, 3, 100, 0), 0);
    ASSERT_EQ(kbox_fd_table_set_guest_path(&t, 3, "/tmp/del"), 0);
    kbox_fd_table_set_guest_path_resolved(&t, 3, 1);
    kbox_fd_table_mark_path_deleted(&t, "/tmp/del");
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 3),
                       "/tmp/del (deleted)") == 0);
    ASSERT_EQ(kbox_fd_table_guest_path_resolved(&t, 3), 1);
    kbox_fd_table_mark_path_deleted(&t, "/tmp/del");
    ASSERT_TRUE(strcmp(kbox_fd_table_get_guest_path(&t, 3),
                       "/tmp/del (deleted)") == 0);
    kbox_fd_table_destroy(&t, NULL);
}

struct proc_fd_thread_arg {
    struct kbox_proc_fd_tables *reg;
    pid_t pid;
    int failures;
};

static void *proc_fd_thread_main(void *opaque)
{
    struct proc_fd_thread_arg *a = (struct proc_fd_thread_arg *) opaque;

    for (int i = 0; i < 2000; i++) {
        struct kbox_fd_table *t = kbox_proc_fd_for(a->reg, a->pid, NULL);
        if (!t || t->tgid != a->pid)
            a->failures++;
    }
    return NULL;
}

static void test_proc_fd_lookup_concurrent(void)
{
    struct kbox_fd_table root;
    struct kbox_proc_fd_tables reg;
    pthread_t th[2];
    struct proc_fd_thread_arg args[2];

    kbox_fd_table_init(&root);
    ASSERT_EQ(kbox_proc_fd_init(&reg, getpid(), &root), 0);
    pid_t child = fork();
    ASSERT_TRUE(child >= 0);
    if (child == 0) {
        pause();
        _exit(0);
    }
    for (int i = 0; i < 2; i++) {
        args[i].reg = &reg;
        args[i].pid = child;
        args[i].failures = 0;
        ASSERT_EQ(pthread_create(&th[i], NULL, proc_fd_thread_main, &args[i]), 0);
    }
    for (int i = 0; i < 2; i++) {
        pthread_join(th[i], NULL);
        ASSERT_EQ(args[i].failures, 0);
    }
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    kbox_proc_fd_destroy_all(&reg, NULL);
}

static void test_proc_fd_hash_prune(void)
{
    struct kbox_fd_table root;
    struct kbox_proc_fd_tables reg;

    kbox_fd_table_init(&root);
    ASSERT_EQ(kbox_proc_fd_init(&reg, getpid(), &root), 0);
    pid_t a = fork();
    ASSERT_TRUE(a >= 0);
    if (a == 0) { pause(); _exit(0); }
    struct kbox_fd_table *ta = kbox_proc_fd_for(&reg, a, NULL);
    ASSERT_TRUE(ta != NULL);
    ASSERT_EQ(reg.count, 2);
    kill(a, SIGKILL);
    waitpid(a, NULL, 0);
    reg.next_prune = 32;
    pid_t b = fork();
    ASSERT_TRUE(b >= 0);
    if (b == 0) { pause(); _exit(0); }
    struct kbox_fd_table *tb = kbox_proc_fd_for(&reg, b, NULL);
    ASSERT_TRUE(tb != NULL);
    ASSERT_EQ(reg.count, 2);
    int stale = 0, b_hash = 0;
    for (int i = 0; i < KBOX_PROC_FD_HASH; i++) {
        if (reg.hash_slot[i] != 0 && reg.hash_tgid[i] == a) stale = 1;
        if (reg.hash_slot[i] != 0 && reg.hash_tgid[i] == b) b_hash = 1;
    }
    if (b != a)
        ASSERT_EQ(stale, 0);
    ASSERT_EQ(b_hash, 1);
    kill(b, SIGKILL);
    waitpid(b, NULL, 0);
    kbox_proc_fd_destroy_all(&reg, NULL);
}

void test_fd_table_init(void)
{
    TEST_REGISTER(test_fd_table_init_zeros);
    TEST_REGISTER(test_fd_table_insert_basic);
    TEST_REGISTER(test_fd_table_insert_sequential);
    TEST_REGISTER(test_fd_table_remove);
    TEST_REGISTER(test_fd_table_remove_nonexistent);
    TEST_REGISTER(test_fd_table_insert_at);
    TEST_REGISTER(test_fd_table_mirror_tty);
    TEST_REGISTER(test_fd_table_cloexec);
    TEST_REGISTER(test_fd_table_out_of_range);
    TEST_REGISTER(test_fd_table_insert_at_low_range);
    TEST_REGISTER(test_fd_table_overwrite_at);
    TEST_REGISTER(test_fd_table_host_fd_init);
    TEST_REGISTER(test_fd_table_host_fd_default);
    TEST_REGISTER(test_fd_table_set_get_host_fd);
    TEST_REGISTER(test_fd_table_find_by_host_fd);
    TEST_REGISTER(test_fd_table_find_by_host_fd_unknown);
    TEST_REGISTER(test_fd_table_remove_resets_host_fd);
    TEST_REGISTER(test_fd_table_find_by_host_fd_duplicate_holder_survives);
    TEST_REGISTER(test_fd_table_find_by_host_fd_requires_api);
    TEST_REGISTER(test_fd_table_clone_isolated);
    TEST_REGISTER(test_proc_fd_registry_grow_and_preexit);
    TEST_REGISTER(test_proc_fd_fork_watch);
    TEST_REGISTER(test_fd_table_guest_path);
    TEST_REGISTER(test_fd_table_rename_paths);
    TEST_REGISTER(test_fd_table_mark_deleted);
    TEST_REGISTER(test_proc_fd_clone_from_dead_parent);
    TEST_REGISTER(test_proc_fd_resolve_paths);
    TEST_REGISTER(test_proc_fd_lookup_concurrent);
    TEST_REGISTER(test_proc_fd_hash_prune);
}
