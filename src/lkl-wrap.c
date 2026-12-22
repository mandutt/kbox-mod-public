/* SPDX-License-Identifier: MIT */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "lkl-wrap.h"

#define KBOX_SHARED_STACK_SIZE (1024UL * 1024UL)
#define KBOX_SHARED_STACK_SLOTS 256UL
#define KBOX_SHARED_ARENA_HEADER 4096UL

/* Process-shared stack slot ownership.  A slot is claimed by the first
 * process that enters LKL after fork; the owner pid is released when the
 * keeper reaps the guest, when a single-threaded guest exits, or lazily when
 * the allocating process notices the owner pid is gone.  The old bump-only
 * counter leaked one 1 MB slot per keeper request and exhausted the arena
 * after 62 requests. */
enum kbox_shared_stack_slot_state {
    KBOX_SHARED_STACK_FREE = 0,
    KBOX_SHARED_STACK_LEASED,
    KBOX_SHARED_STACK_ORPHANED,
};

struct kbox_shared_stack_header {
    volatile uint32_t owner[KBOX_SHARED_STACK_SLOTS];
    volatile unsigned char state[KBOX_SHARED_STACK_SLOTS];
    unsigned char pad[KBOX_SHARED_ARENA_HEADER -
                      sizeof(uint32_t) * KBOX_SHARED_STACK_SLOTS -
                      sizeof(unsigned char) * KBOX_SHARED_STACK_SLOTS];
};

struct kbox_shared_stack_tls {
    pid_t pid;
    int slot;
    void *top;
};

enum kbox_shared_bootstrap_state {
    KBOX_SHARED_BOOTSTRAP_UNPARSED = 0,
    KBOX_SHARED_BOOTSTRAP_DISABLED,
    KBOX_SHARED_BOOTSTRAP_PREPARING,
    KBOX_SHARED_BOOTSTRAP_READY,
    KBOX_SHARED_BOOTSTRAP_FAILED,
};

static enum kbox_shared_bootstrap_state g_lkl_shared_bootstrap;
static int g_lkl_shared_enabled;
static int g_lkl_shared_ready;
static int g_lkl_keeper_active;
static void *g_lkl_stack_arena;
static struct kbox_shared_stack_header *g_lkl_stack_header;

static void *g_lkl_path_pool;
static void *g_lkl_dispatch_stack;
static __thread struct kbox_shared_stack_tls g_lkl_stack_tls;

/* Keep the caller's rbp/rbx (and therefore the caller stack) intact. */
extern long kbox_shared_call_on_stack(void *newsp, long (*fn)(void *),
                                      void *arg);
__asm__(
    ".text\n"
    ".global kbox_shared_call_on_stack\n"
    ".type kbox_shared_call_on_stack,@function\n"
    "kbox_shared_call_on_stack:\n"
    "  push %rbp\n"
    "  mov %rsp, %rbp\n"
    "  push %rbx\n"
    "  mov %rsp, %rbx\n"
    "  mov %rdi, %rsp\n"
    "  mov %rdx, %rdi\n"
    "  call *%rsi\n"
    "  mov %rbx, %rsp\n"
    "  pop %rbx\n"
    "  pop %rbp\n"
    "  ret\n"
    ".size kbox_shared_call_on_stack, .-kbox_shared_call_on_stack\n");

struct kbox_shared_syscall_args {
    long nr;
    long *params;
    long ret;
};

static long kbox_shared_syscall_trampoline(void *arg)
{
    struct kbox_shared_syscall_args *a = arg;

    a->ret = lkl_syscall(a->nr, a->params);
    return a->ret;
}

struct kbox_liblkl_remap_state {
    int found;
    int failed;
};

static int kbox_remap_liblkl_segments(struct dl_phdr_info *info, size_t size,
                                      void *data)
{
    struct kbox_liblkl_remap_state *state = data;
    size_t page = (size_t) sysconf(_SC_PAGESIZE);
    uintptr_t base;

    (void) size;
    if (!info->dlpi_name || !strstr(info->dlpi_name, "liblkl.so"))
        return 0;
    state->found = 1;
    base = (uintptr_t) info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t start, end;
        size_t len;
        int fd;
        size_t done = 0;

        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_W))
            continue;
        start = (base + ph->p_vaddr) & ~(page - 1);
        end = (base + ph->p_vaddr + ph->p_memsz + page - 1) &
              ~(page - 1);
        len = (size_t) (end - start);
        if (!len)
            continue;
        fd = (int) syscall(SYS_memfd_create, "kbox-lkl-shared", 0);
        if (fd < 0) {
            state->failed = 1;
            return 1;
        }
        if (ftruncate(fd, (off_t) len) < 0) {
            close(fd);
            state->failed = 1;
            return 1;
        }
        while (done < len) {
            ssize_t n = pwrite(fd, (const void *) (start + done),
                               len - done, (off_t) done);
            if (n <= 0) {
                close(fd);
                state->failed = 1;
                return 1;
            }
            done += (size_t) n;
        }
        if (mmap((void *) start, len, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) {
            close(fd);
            state->failed = 1;
            return 1;
        }
        close(fd);
    }
    return 0;
}

static void kbox_shared_stack_atfork_child(void)
{
    /* The child's main thread must not reuse the parent's shared stack. */
    g_lkl_stack_tls.pid = 0;
    g_lkl_stack_tls.slot = 0;
    g_lkl_stack_tls.top = NULL;
}

extern void lkl_m1_child_reset(void) __attribute__((weak));
extern void lkl_m1_shared_preinit(void) __attribute__((weak));
extern void lkl_m1_shmem_preinit(void) __attribute__((weak));
extern void *lkl_m1_shmem_map_base(void *va) __attribute__((weak));
extern void lkl_m1_retire_host_task(void) __attribute__((weak));
extern void *lkl_m1_current_host_task(void) __attribute__((weak));
extern void lkl_m1_retire_host_task_ptr(void *taskp) __attribute__((weak));
extern int lkl_m1_nr_cpus(void) __attribute__((weak));

int kbox_lkl_shared_prepare(void)
{
    static int parsed;
    struct kbox_liblkl_remap_state state = {0, 0};

    if (g_lkl_shared_ready)
        return 0;
    if (!parsed) {
        const char *v = getenv("KBOX_SHARED_LKL");

        g_lkl_shared_enabled = v && *v && strcmp(v, "0") != 0;
        g_lkl_shared_bootstrap = g_lkl_shared_enabled
                                     ? KBOX_SHARED_BOOTSTRAP_PREPARING
                                     : KBOX_SHARED_BOOTSTRAP_DISABLED;
        parsed = 1;
    }
    if (!g_lkl_shared_enabled) {
        g_lkl_shared_bootstrap = KBOX_SHARED_BOOTSTRAP_DISABLED;
        return 0;
    }
    g_lkl_shared_bootstrap = KBOX_SHARED_BOOTSTRAP_PREPARING;

    dl_iterate_phdr(kbox_remap_liblkl_segments, &state);
    if (!state.found || state.failed) {
        fprintf(stderr,
                "kbox: KBOX_SHARED_LKL requires a writable liblkl.so "
                "(found=%d failed=%d): %s\n",
                state.found, state.failed, strerror(errno));
        g_lkl_shared_bootstrap = KBOX_SHARED_BOOTSTRAP_FAILED;
        return -1;
    }
    if (!lkl_m1_child_reset || !lkl_m1_shared_preinit ||
        !lkl_m1_shmem_preinit || !lkl_m1_shmem_map_base ||
        !lkl_m1_retire_host_task || !lkl_m1_current_host_task ||
        !lkl_m1_retire_host_task_ptr) {
        fprintf(stderr,
                "kbox: KBOX_SHARED_LKL requires the shared-LKL host "
                "library (missing lkl_m1_* exports)\n");
        g_lkl_shared_bootstrap = KBOX_SHARED_BOOTSTRAP_FAILED;
        return -1;
    }
    /* Create process-shared M1 arena and the LKL physical-memory memfd
     * before any keeper/guest fork so every descendant inherits them. */
    lkl_m1_shared_preinit();
    lkl_m1_shmem_preinit();

    g_lkl_stack_arena = mmap(
        NULL,
        KBOX_SHARED_ARENA_HEADER +
            KBOX_SHARED_STACK_SIZE * KBOX_SHARED_STACK_SLOTS,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS
#ifdef MAP_NORESERVE
            | MAP_NORESERVE
#endif
        , -1, 0);
    if (g_lkl_stack_arena == MAP_FAILED) {
        fprintf(stderr, "kbox: shared stack arena mmap failed: %s\n",
                strerror(errno));
        g_lkl_stack_arena = NULL;
        g_lkl_shared_bootstrap = KBOX_SHARED_BOOTSTRAP_FAILED;
        return -1;
    }
    g_lkl_stack_header = g_lkl_stack_arena;
    for (unsigned long si = 0; si < KBOX_SHARED_STACK_SLOTS; si++) {
        __atomic_store_n(&g_lkl_stack_header->owner[si], 0u,
                         __ATOMIC_RELEASE);
        __atomic_store_n(&g_lkl_stack_header->state[si],
                         (unsigned char) KBOX_SHARED_STACK_FREE,
                         __ATOMIC_RELEASE);
    }

    /* Process-shared guest-path record pool: shared-fork children keep their
     * own fd tables, but every path string lives in this pool so any process's
     * rename/exchange/unlink updates are visible immediately to all other
     * processes.  Pages populate lazily as slots are allocated. */
    {
        int jflags = MAP_SHARED | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
        jflags |= MAP_NORESERVE;
#endif
        void *jp = mmap(NULL, KBOX_SHARED_PATH_POOL_BYTES,
                        PROT_READ | PROT_WRITE, jflags, -1, 0);
        if (jp == MAP_FAILED) {
            fprintf(stderr, "kbox: shared path pool mmap failed: %s\n",
                    strerror(errno));
            g_lkl_path_pool = NULL;
            g_lkl_shared_bootstrap = KBOX_SHARED_BOOTSTRAP_FAILED;
            return -1;
        }
        g_lkl_path_pool = jp;
    }

    /* Dedicated stack for kbox C dispatch when a guest thread's own stack is
     * too small for trap/rewrite frames (e.g. glibc posix_spawn's 36 KB clone3
     * stack: forward_execve needs ~26 KB plus nesting). */
    g_lkl_dispatch_stack = mmap(NULL, KBOX_DISPATCH_ALT_STACK_SIZE,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_lkl_dispatch_stack != MAP_FAILED) {
        uintptr_t top = (uintptr_t) ((char *) g_lkl_dispatch_stack +
                                     KBOX_DISPATCH_ALT_STACK_SIZE);

        kbox_dispatch_alt_stack_top_v = (void *) (top & ~(uintptr_t) 0xF);
    } else {
        g_lkl_dispatch_stack = NULL;
        kbox_dispatch_alt_stack_top_v = NULL;
    }

    (void) pthread_atfork(NULL, NULL, kbox_shared_stack_atfork_child);
    g_lkl_shared_ready = 1;
    g_lkl_shared_bootstrap = KBOX_SHARED_BOOTSTRAP_READY;
    return 0;
}


/* Shared-LKL: retire the calling thread's LKL host task before a raw host
 * exit_group/exit that would otherwise leave the task runnable in the shared
 * kernel scheduler (later __switch_to picks it and deadlocks). */
static void *kbox_shared_stack_top(void);

static long kbox_shared_retire_host_task_trampoline(void *arg)
{
    (void) arg;
    if (lkl_m1_retire_host_task)
        lkl_m1_retire_host_task();
    return 0;
}

void kbox_lkl_retire_current_host_task(void)
{
    void *top;

    if (!lkl_m1_retire_host_task)
        return;
    top = kbox_shared_stack_top();
    if (top) {
        kbox_shared_call_on_stack(top, kbox_shared_retire_host_task_trampoline,
                                  NULL);
        return;
    }
    (void) kbox_shared_retire_host_task_trampoline(NULL);
}

void kbox_lkl_shared_retire_host_task(void)
{
    if (!g_lkl_shared_ready)
        return;
    kbox_lkl_retire_current_host_task();
}

void *kbox_lkl_shared_current_host_task(void)
{
    if (!g_lkl_shared_ready || !lkl_m1_current_host_task)
        return NULL;
    return lkl_m1_current_host_task();
}

static long kbox_shared_retire_task_ptr_trampoline(void *arg)
{
    if (lkl_m1_retire_host_task_ptr)
        lkl_m1_retire_host_task_ptr(arg);
    return 0;
}

int kbox_lkl_shared_retire_task_ptr(void *task)
{
    void *top;

    if (!g_lkl_shared_ready || !lkl_m1_retire_host_task_ptr || !task)
        return -1;
    top = kbox_shared_stack_top();
    if (top) {
        kbox_shared_call_on_stack(top, kbox_shared_retire_task_ptr_trampoline,
                                  task);
        return 0;
    }
    (void) kbox_shared_retire_task_ptr_trampoline(task);
    return 0;
}

int kbox_lkl_shared_active(void)
{
    return g_lkl_shared_ready;
}

int kbox_lkl_nr_cpus(void)
{
    int n = 1;

    if (lkl_m1_nr_cpus)
        n = lkl_m1_nr_cpus();
    if (n < 1)
        n = 1;
    if (n > 64)
        n = 64;
    return n;
}

void kbox_lkl_shared_keeper_mark(void)
{
    g_lkl_keeper_active = 1;
}

int kbox_lkl_shared_keeper_active(void)
{
    return g_lkl_keeper_active;
}

void kbox_lkl_shared_tls_save(struct kbox_lkl_shared_tls_snapshot *out)
{
    if (!out)
        return;
    out->pid = g_lkl_stack_tls.pid;
    out->slot = g_lkl_stack_tls.slot;
    out->top = g_lkl_stack_tls.top;
}

void kbox_lkl_shared_tls_restore(const struct kbox_lkl_shared_tls_snapshot *in)
{
    if (!in)
        return;
    g_lkl_stack_tls.pid = in->pid;
    g_lkl_stack_tls.slot = in->slot;
    g_lkl_stack_tls.top = in->top;
}

void kbox_lkl_shared_clone_vm_child_reset(void)
{
    if (!g_lkl_shared_ready)
        return;
    g_lkl_stack_tls.pid = 0;
    g_lkl_stack_tls.slot = 0;
    g_lkl_stack_tls.top = NULL;
    if (lkl_m1_child_reset)
        lkl_m1_child_reset();
}

void kbox_lkl_shared_child_reset(void)
{
    if (!g_lkl_shared_ready)
        return;
    g_lkl_stack_tls.pid = 0;
    g_lkl_stack_tls.slot = 0;
    g_lkl_stack_tls.top = NULL;
    if (lkl_m1_child_reset)
        lkl_m1_child_reset();
    {
        extern void kbox_syscall_trap_child_reset(void) __attribute__((weak));
        if (kbox_syscall_trap_child_reset)
            kbox_syscall_trap_child_reset();
    }
    {
        extern void kbox_net_isolated_child_reset(void) __attribute__((weak));
        if (kbox_net_isolated_child_reset)
            kbox_net_isolated_child_reset();
    }
}

int kbox_lkl_shared_map_kernel(void)
{
    void *p;

    if (!g_lkl_shared_ready)
        return 0;
    if (!lkl_m1_shmem_map_base)
        return -1;
    p = lkl_m1_shmem_map_base((void *) 0x50000000UL);
    if (!p)
        return -1;
    return 0;
}

void *kbox_lkl_shared_path_pool(size_t *bytes_out)
{
    if (bytes_out)
        *bytes_out = g_lkl_path_pool ? (size_t) KBOX_SHARED_PATH_POOL_BYTES
                                     : 0;
    return g_lkl_path_pool;
}

/* Legacy path-journal API kept as no-ops: shared path state now lives in the
 * record pool (fd-table.c), not in an event log. */
uint64_t kbox_lkl_shared_path_journal_record(int op,
                                             const char *path_a,
                                             const char *path_b,
                                             const char *path_c,
                                             int dest_deleted)
{
    (void) op;
    (void) path_a;
    (void) path_b;
    (void) path_c;
    (void) dest_deleted;
    return 0;
}

int kbox_lkl_shared_path_journal_next(uint64_t *cursor,
                                      struct kbox_shared_path_event *out)
{
    (void) cursor;
    (void) out;
    return 0;
}

static int kbox_shared_pid_alive(pid_t pid)
{
    char path[48];
    char buf[256];
    int fd;
    int n;
    char *rp;

    if (pid <= 0)
        return 0;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    n = (int) read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    rp = strrchr(buf, ')');
    if (rp && rp[1] == ' ' && (rp[2] == 'Z' || rp[2] == 'X' || rp[2] == 'x'))
        return 0;
    return 1;
}

static void *kbox_shared_stack_slot_top(int slot)
{
    uintptr_t base = (uintptr_t) g_lkl_stack_arena + KBOX_SHARED_ARENA_HEADER;
    uintptr_t top = base + (uintptr_t) (slot + 1) * KBOX_SHARED_STACK_SIZE;

    return (void *) (top & ~(uintptr_t) 0xF);
}

static int kbox_shared_stack_alloc_slot(pid_t self)
{
    struct kbox_shared_stack_header *h = g_lkl_stack_header;

    for (unsigned long i = 0; i < KBOX_SHARED_STACK_SLOTS; i++) {
        uint32_t expect = 0;

        if (__atomic_compare_exchange_n(&h->owner[i], &expect,
                                        (uint32_t) self, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&h->state[i],
                             (unsigned char) KBOX_SHARED_STACK_LEASED,
                             __ATOMIC_RELEASE);
            return (int) i;
        }
    }
    /* Reclaim slots whose owning process or thread is gone (SIGKILLed
     * keeper children are normally released explicitly; this catches guest
     * forks/threads that died without reaching an exit hook). */
    for (unsigned long i = 0; i < KBOX_SHARED_STACK_SLOTS; i++) {
        uint32_t cur = __atomic_load_n(&h->owner[i], __ATOMIC_ACQUIRE);
        uint32_t expect;

        if (cur == 0 || kbox_shared_pid_alive((pid_t) cur))
            continue;
        expect = cur;
        __atomic_store_n(&h->state[i],
                         (unsigned char) KBOX_SHARED_STACK_ORPHANED,
                         __ATOMIC_RELAXED);
        if (!__atomic_compare_exchange_n(&h->owner[i], &expect, 0, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        expect = 0;
        if (__atomic_compare_exchange_n(&h->owner[i], &expect,
                                        (uint32_t) self, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&h->state[i],
                             (unsigned char) KBOX_SHARED_STACK_LEASED,
                             __ATOMIC_RELEASE);
            return (int) i;
        }
    }
    return -1;
}

static void *kbox_shared_stack_top(void)
{
    pid_t self;
    int slot;

    if (g_lkl_stack_tls.top)
        return g_lkl_stack_tls.top;
    if (!g_lkl_stack_header)
        return NULL;
    if (!g_lkl_stack_tls.pid)
        g_lkl_stack_tls.pid = getpid();
    self = g_lkl_stack_tls.pid;
    slot = kbox_shared_stack_alloc_slot(self);
    if (slot < 0) {
        fprintf(stderr, "kbox: shared stack arena exhausted\n");
        return NULL;
    }
    g_lkl_stack_tls.slot = slot;
    g_lkl_stack_tls.top = kbox_shared_stack_slot_top(slot);
    return g_lkl_stack_tls.top;
}

/* Return this process/thread's shared stack slice to the pool.  Call only
 * when no further LKL call will run on it (single-threaded process exit, or
 * the keeper server child after waiting for its guest). */
void kbox_lkl_shared_release_stack(void)
{
    struct kbox_shared_stack_header *h = g_lkl_stack_header;

    if (g_lkl_shared_ready && h && g_lkl_stack_tls.top &&
        g_lkl_stack_tls.slot >= 0 &&
        (unsigned long) g_lkl_stack_tls.slot < KBOX_SHARED_STACK_SLOTS) {
        uint32_t expect = (uint32_t) g_lkl_stack_tls.pid;

        if (__atomic_compare_exchange_n(&h->owner[g_lkl_stack_tls.slot],
                                        &expect, 0, 0,
                                        __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED))
            __atomic_store_n(&h->state[g_lkl_stack_tls.slot],
                             (unsigned char) KBOX_SHARED_STACK_FREE,
                             __ATOMIC_RELEASE);
    }
    g_lkl_stack_tls.pid = 0;
    g_lkl_stack_tls.slot = 0;
    g_lkl_stack_tls.top = NULL;
}

/* Release every slice owned by @pid (keeper reaped its request guest, so all
 * its threads are gone). */
int kbox_lkl_shared_release_stack_pid(pid_t pid)
{
    struct kbox_shared_stack_header *h = g_lkl_stack_header;
    int freed = 0;

    if (!g_lkl_shared_ready || !h || pid <= 0)
        return 0;
    for (unsigned long i = 0; i < KBOX_SHARED_STACK_SLOTS; i++) {
        uint32_t expect = (uint32_t) pid;

        if (__atomic_compare_exchange_n(&h->owner[i], &expect, 0, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&h->state[i],
                             (unsigned char) KBOX_SHARED_STACK_FREE,
                             __ATOMIC_RELEASE);
            freed++;
        }
    }
    return freed;
}

extern void kbox_lkl_call_pre(void) __attribute__((weak));
extern void kbox_lkl_call_post(void) __attribute__((weak));

long lkl_syscall6(long nr, long a1, long a2, long a3, long a4, long a5,
                  long a6)
{
    long args[6] = {a1, a2, a3, a4, a5, a6};
    long ret;

    if (kbox_lkl_call_pre)
        kbox_lkl_call_pre();
    if (g_lkl_shared_ready) {
        void *top = kbox_shared_stack_top();

        if (top) {
            struct kbox_shared_syscall_args ca = {nr, args, 0};

            kbox_shared_call_on_stack(top, kbox_shared_syscall_trampoline,
                                      &ca);
            ret = ca.ret;
            goto out;
        }
    }
    ret = lkl_syscall(nr, args);
out:
    if (kbox_lkl_call_post)
        kbox_lkl_call_post();
    return ret;
}

const char *kbox_err_text(long code)
{
    return lkl_strerror((int) code);
}

static int kbox_lkl_want_cpus(const char **mode_out)
{
    const char *smp = getenv("KBOX_LKL_SMP");
    const char *nr = getenv("KBOX_LKL_NR_CPUS");
    int off = smp && (strcmp(smp, "0") == 0 || strcmp(smp, "off") == 0);
    int want = 0;

    if (mode_out)
        *mode_out = smp;
    if (off)
        return 1;
    if (nr && *nr)
        want = atoi(nr);
    else if (smp && (strcmp(smp, "auto") == 0 || strcmp(smp, "1") == 0 ||
                     strcmp(smp, "on") == 0 || strcmp(smp, "require") == 0)) {
        long n = sysconf(_SC_NPROCESSORS_ONLN);
        want = n > 0 ? (int) n : 2;
    }
    if (want < 0)
        want = 0;
    if (want > 64)
        want = 64;
    return want;
}

int kbox_boot_kernel(const char *cmdline)
{
    const char *effective = cmdline;
    char buf[768];
    int ret;
    sigset_t mask;
    const char *smp_mode = NULL;
    int want_cpus = kbox_lkl_want_cpus(&smp_mode);
    const char *base = cmdline ? cmdline : "";
    const char *cons = NULL;

    /* Block SIGCHLD before booting LKL so that all kernel threads created
     * by lkl_start_kernel inherit the blocked mask.
     */
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    pthread_sigmask(SIG_BLOCK, &mask, NULL);

    if (!strstr(base, "console=")) {
        const char *env_cons = getenv("KBOX_LKL_CONSOLE");
        cons = env_cons && *env_cons ? env_cons : "console=null";
    }
    if (smp_mode && strcmp(smp_mode, "require") == 0 && want_cpus < 2) {
        fprintf(stderr, "kbox: KBOX_LKL_SMP=require needs at least 2 CPUs\n");
        return -1;
    }
    if (cons || (want_cpus > 0 && !strstr(base, "lkl_nr_cpus="))) {
        size_t off = 0;

        if (base[0])
            off += (size_t) snprintf(buf + off, sizeof(buf) - off, "%s ", base);
        if (cons)
            off += (size_t) snprintf(buf + off, sizeof(buf) - off, "%s ", cons);
        if (want_cpus > 0 && !strstr(base, "lkl_nr_cpus="))
            (void) snprintf(buf + off, sizeof(buf) - off, "lkl_nr_cpus=%d",
                            want_cpus);
        effective = buf;
    }

    ret = lkl_init(&lkl_host_ops);
    if (ret < 0) {
        fprintf(stderr, "lkl_init failed: %s (%d)\n", lkl_strerror(ret), ret);
        return -1;
    }

    ret = lkl_start_kernel("%s", effective);
    if (ret < 0) {
        fprintf(stderr, "lkl_start_kernel failed: %s (%d)\n", lkl_strerror(ret),
                ret);
        lkl_cleanup();
        return -1;
    }

    return 0;
}

void kbox_halt_kernel(void)
{
    long ret = lkl_sys_halt();
    if (ret < 0)
        fprintf(stderr, "lkl_sys_halt failed: %s (%ld)\n",
                lkl_strerror((int) ret), ret);
}

/* Typed LKL syscall wrappers. */

long kbox_lkl_mount(const struct kbox_sysnrs *s,
                    const char *src,
                    const char *target,
                    const char *fstype,
                    long flags,
                    const void *data)
{
    return lkl_syscall6(s->mount, (long) src, (long) target, (long) fstype,
                        flags, (long) data, 0);
}

long kbox_lkl_umount2(const struct kbox_sysnrs *s,
                      const char *target,
                      long flags)
{
    return lkl_syscall6(s->umount2, (long) target, flags, 0, 0, 0, 0);
}

long kbox_lkl_openat(const struct kbox_sysnrs *s,
                     long dirfd,
                     const char *path,
                     long flags,
                     long mode)
{
    return lkl_syscall6(s->openat, dirfd, (long) path, flags, mode, 0, 0);
}

long kbox_lkl_openat2(const struct kbox_sysnrs *s,
                      long dirfd,
                      const char *path,
                      const struct kbox_open_how *how,
                      long size)
{
    return lkl_syscall6(s->openat2, dirfd, (long) path, (long) how, size, 0, 0);
}

long kbox_lkl_close(const struct kbox_sysnrs *s, long fd)
{
    return lkl_syscall6(s->close, fd, 0, 0, 0, 0, 0);
}

long kbox_lkl_nanosleep(const struct kbox_sysnrs *s, void *req, void *rem)
{
    return lkl_syscall6(s->nanosleep, (long) req, (long) rem, 0, 0, 0, 0);
}

long kbox_lkl_clock_nanosleep(const struct kbox_sysnrs *s,
                              long clockid,
                              long flags,
                              void *req,
                              void *rem)
{
    return lkl_syscall6(s->clock_nanosleep, clockid, flags, (long) req,
                        (long) rem, 0, 0);
}

long kbox_lkl_read(const struct kbox_sysnrs *s, long fd, void *buf, long len)
{
    return lkl_syscall6(s->read, fd, (long) buf, len, 0, 0, 0);
}

long kbox_lkl_write(const struct kbox_sysnrs *s,
                    long fd,
                    const void *buf,
                    long len)
{
    return lkl_syscall6(s->write, fd, (long) buf, len, 0, 0, 0);
}

long kbox_lkl_pread64(const struct kbox_sysnrs *s,
                      long fd,
                      void *buf,
                      long len,
                      long offset)
{
    return lkl_syscall6(s->pread64, fd, (long) buf, len, offset, 0, 0);
}

long kbox_lkl_lseek(const struct kbox_sysnrs *s,
                    long fd,
                    long offset,
                    long whence)
{
    return lkl_syscall6(s->lseek, fd, offset, whence, 0, 0, 0);
}

long kbox_lkl_fcntl(const struct kbox_sysnrs *s, long fd, long cmd, long arg)
{
    return lkl_syscall6(s->fcntl, fd, cmd, arg, 0, 0, 0);
}

long kbox_lkl_ioctl(const struct kbox_sysnrs *s, long fd, long cmd, long arg)
{
    return lkl_syscall6(s->ioctl, fd, cmd, arg, 0, 0, 0);
}

long kbox_lkl_dup(const struct kbox_sysnrs *s, long fd)
{
    return lkl_syscall6(s->dup, fd, 0, 0, 0, 0, 0);
}

long kbox_lkl_fstat(const struct kbox_sysnrs *s, long fd, void *buf)
{
    return lkl_syscall6(s->fstat, fd, (long) buf, 0, 0, 0, 0);
}

long kbox_lkl_statfs(const struct kbox_sysnrs *s, const char *path, void *buf)
{
    return lkl_syscall6(s->statfs, (long) path, (long) buf, 0, 0, 0, 0);
}

long kbox_lkl_fstatfs(const struct kbox_sysnrs *s, long fd, void *buf)
{
    return lkl_syscall6(s->fstatfs, fd, (long) buf, 0, 0, 0, 0);
}

long kbox_lkl_newfstatat(const struct kbox_sysnrs *s,
                         long dirfd,
                         const char *path,
                         void *buf,
                         long flags)
{
    return lkl_syscall6(s->newfstatat, dirfd, (long) path, (long) buf, flags, 0,
                        0);
}

long kbox_lkl_faccessat2(const struct kbox_sysnrs *s,
                         long dirfd,
                         const char *path,
                         long mode,
                         long flags)
{
    return lkl_syscall6(s->faccessat2, dirfd, (long) path, mode, flags, 0, 0);
}

long kbox_lkl_statx(const struct kbox_sysnrs *s,
                    long dirfd,
                    const char *path,
                    int flags,
                    unsigned mask,
                    void *buf)
{
    return lkl_syscall6(s->statx, dirfd, (long) path, (long) flags, (long) mask,
                        (long) buf, 0);
}

long kbox_lkl_getdents(const struct kbox_sysnrs *s,
                       long fd,
                       void *dirp,
                       long count)
{
    return lkl_syscall6(s->getdents, fd, (long) dirp, count, 0, 0, 0);
}

long kbox_lkl_getdents64(const struct kbox_sysnrs *s,
                         long fd,
                         void *dirp,
                         long count)
{
    return lkl_syscall6(s->getdents64, fd, (long) dirp, count, 0, 0, 0);
}

long kbox_lkl_mkdirat(const struct kbox_sysnrs *s,
                      long dirfd,
                      const char *path,
                      long mode)
{
    return lkl_syscall6(s->mkdirat, dirfd, (long) path, mode, 0, 0, 0);
}

long kbox_lkl_mkdir(const struct kbox_sysnrs *s, const char *path, int mode)
{
    if (s->mkdirat_style)
        return lkl_syscall6(s->mkdir_no, AT_FDCWD_LINUX, (long) path,
                            (long) mode, 0, 0, 0);
    return lkl_syscall6(s->mkdir_no, (long) path, (long) mode, 0, 0, 0, 0);
}

long kbox_lkl_unlinkat(const struct kbox_sysnrs *s,
                       long dirfd,
                       const char *path,
                       long flags)
{
    return lkl_syscall6(s->unlinkat, dirfd, (long) path, flags, 0, 0, 0);
}

long kbox_lkl_renameat2(const struct kbox_sysnrs *s,
                        long olddirfd,
                        const char *oldpath,
                        long newdirfd,
                        const char *newpath,
                        long flags)
{
    return lkl_syscall6(s->renameat2, olddirfd, (long) oldpath, newdirfd,
                        (long) newpath, flags, 0);
}

long kbox_lkl_fchmodat(const struct kbox_sysnrs *s,
                       long dirfd,
                       const char *path,
                       long mode,
                       long flags)
{
    return lkl_syscall6(s->fchmodat, dirfd, (long) path, mode, flags, 0, 0);
}

long kbox_lkl_fchownat(const struct kbox_sysnrs *s,
                       long dirfd,
                       const char *path,
                       long owner,
                       long group,
                       long flags)
{
    return lkl_syscall6(s->fchownat, dirfd, (long) path, owner, group, flags,
                        0);
}

long kbox_lkl_chroot(const struct kbox_sysnrs *s, const char *path)
{
    return lkl_syscall6(s->chroot, (long) path, 0, 0, 0, 0, 0);
}

long kbox_lkl_unshare(const struct kbox_sysnrs *s, long flags)
{
    return lkl_syscall6(s->unshare, flags, 0, 0, 0, 0, 0);
}

long kbox_lkl_setns(const struct kbox_sysnrs *s, long fd, long nstype)
{
    return lkl_syscall6(s->setns, fd, nstype, 0, 0, 0, 0);
}

long kbox_lkl_chdir(const struct kbox_sysnrs *s, const char *path)
{
    return lkl_syscall6(s->chdir, (long) path, 0, 0, 0, 0, 0);
}

long kbox_lkl_fchdir(const struct kbox_sysnrs *s, long fd)
{
    return lkl_syscall6(s->fchdir, fd, 0, 0, 0, 0, 0);
}

long kbox_lkl_getcwd(const struct kbox_sysnrs *s, char *buf, long size)
{
    return lkl_syscall6(s->getcwd, (long) buf, size, 0, 0, 0, 0);
}

long kbox_lkl_socket(const struct kbox_sysnrs *s,
                     long domain,
                     long type,
                     long protocol)
{
    return lkl_syscall6(s->socket, domain, type, protocol, 0, 0, 0);
}

long kbox_lkl_connect(const struct kbox_sysnrs *s,
                      long fd,
                      const void *addr,
                      long addrlen)
{
    return lkl_syscall6(s->connect, fd, (long) addr, addrlen, 0, 0, 0);
}

long kbox_lkl_getuid(const struct kbox_sysnrs *s)
{
    return lkl_syscall6(s->getuid, 0, 0, 0, 0, 0, 0);
}

long kbox_lkl_geteuid(const struct kbox_sysnrs *s)
{
    return lkl_syscall6(s->geteuid, 0, 0, 0, 0, 0, 0);
}

long kbox_lkl_getgid(const struct kbox_sysnrs *s)
{
    return lkl_syscall6(s->getgid, 0, 0, 0, 0, 0, 0);
}

long kbox_lkl_getegid(const struct kbox_sysnrs *s)
{
    return lkl_syscall6(s->getegid, 0, 0, 0, 0, 0, 0);
}

long kbox_lkl_setuid(const struct kbox_sysnrs *s, long uid)
{
    return lkl_syscall6(s->setuid, uid, 0, 0, 0, 0, 0);
}

long kbox_lkl_setreuid(const struct kbox_sysnrs *s, long ruid, long euid)
{
    return lkl_syscall6(s->setreuid, ruid, euid, 0, 0, 0, 0);
}

long kbox_lkl_setresuid(const struct kbox_sysnrs *s,
                        long ruid,
                        long euid,
                        long suid)
{
    return lkl_syscall6(s->setresuid, ruid, euid, suid, 0, 0, 0);
}

long kbox_lkl_setgid(const struct kbox_sysnrs *s, long gid)
{
    return lkl_syscall6(s->setgid, gid, 0, 0, 0, 0, 0);
}

long kbox_lkl_setregid(const struct kbox_sysnrs *s, long rgid, long egid)
{
    return lkl_syscall6(s->setregid, rgid, egid, 0, 0, 0, 0);
}

long kbox_lkl_setresgid(const struct kbox_sysnrs *s,
                        long rgid,
                        long egid,
                        long sgid)
{
    return lkl_syscall6(s->setresgid, rgid, egid, sgid, 0, 0, 0);
}

long kbox_lkl_getgroups(const struct kbox_sysnrs *s, long size, unsigned *list)
{
    return lkl_syscall6(s->getgroups, size, (long) list, 0, 0, 0, 0);
}

long kbox_lkl_setgroups(const struct kbox_sysnrs *s,
                        long size,
                        const unsigned *list)
{
    return lkl_syscall6(s->setgroups, size, (long) list, 0, 0, 0, 0);
}

long kbox_lkl_setfsgid(const struct kbox_sysnrs *s, long gid)
{
    return lkl_syscall6(s->setfsgid, gid, 0, 0, 0, 0, 0);
}

long kbox_lkl_pwrite64(const struct kbox_sysnrs *s,
                       long fd,
                       const void *buf,
                       long len,
                       long offset)
{
    return lkl_syscall6(s->pwrite64, fd, (long) buf, len, offset, 0, 0);
}

long kbox_lkl_readlinkat(const struct kbox_sysnrs *s,
                         long dirfd,
                         const char *path,
                         char *buf,
                         long bufsiz)
{
    return lkl_syscall6(s->readlinkat, dirfd, (long) path, (long) buf, bufsiz,
                        0, 0);
}

long kbox_lkl_umask(const struct kbox_sysnrs *s, long mask)
{
    return lkl_syscall6(s->umask, mask, 0, 0, 0, 0, 0);
}

long kbox_lkl_ftruncate(const struct kbox_sysnrs *s, long fd, long length)
{
    return lkl_syscall6(s->ftruncate, fd, length, 0, 0, 0, 0);
}

long kbox_lkl_fallocate(const struct kbox_sysnrs *s,
                        long fd,
                        long mode,
                        long offset,
                        long len)
{
    return lkl_syscall6(s->fallocate, fd, mode, offset, len, 0, 0);
}

long kbox_lkl_flock(const struct kbox_sysnrs *s, long fd, long operation)
{
    return lkl_syscall6(s->flock, fd, operation, 0, 0, 0, 0);
}

long kbox_lkl_fsync(const struct kbox_sysnrs *s, long fd)
{
    return lkl_syscall6(s->fsync, fd, 0, 0, 0, 0, 0);
}

long kbox_lkl_fdatasync(const struct kbox_sysnrs *s, long fd)
{
    return lkl_syscall6(s->fdatasync, fd, 0, 0, 0, 0, 0);
}

long kbox_lkl_sync(const struct kbox_sysnrs *s)
{
    return lkl_syscall6(s->sync, 0, 0, 0, 0, 0, 0);
}

long kbox_lkl_symlinkat(const struct kbox_sysnrs *s,
                        const char *target,
                        long newdirfd,
                        const char *linkpath)
{
    return lkl_syscall6(s->symlinkat, (long) target, newdirfd, (long) linkpath,
                        0, 0, 0);
}

long kbox_lkl_linkat(const struct kbox_sysnrs *s,
                     long olddirfd,
                     const char *oldpath,
                     long newdirfd,
                     const char *newpath,
                     long flags)
{
    return lkl_syscall6(s->linkat, olddirfd, (long) oldpath, newdirfd,
                        (long) newpath, flags, 0);
}

long kbox_lkl_utimensat(const struct kbox_sysnrs *s,
                        long dirfd,
                        const char *path,
                        const void *times,
                        long flags)
{
    return lkl_syscall6(s->utimensat, dirfd, (long) path, (long) times, flags,
                        0, 0);
}

/* Socket wrappers. */

long kbox_lkl_bind(const struct kbox_sysnrs *s,
                   long fd,
                   const void *addr,
                   long addrlen)
{
    return lkl_syscall6(s->bind, fd, (long) addr, addrlen, 0, 0, 0);
}

long kbox_lkl_getsockopt(const struct kbox_sysnrs *s,
                         long fd,
                         long level,
                         long optname,
                         void *optval,
                         void *optlen)
{
    return lkl_syscall6(s->getsockopt, fd, level, optname, (long) optval,
                        (long) optlen, 0);
}

long kbox_lkl_setsockopt(const struct kbox_sysnrs *s,
                         long fd,
                         long level,
                         long optname,
                         const void *optval,
                         long optlen)
{
    return lkl_syscall6(s->setsockopt, fd, level, optname, (long) optval,
                        optlen, 0);
}

long kbox_lkl_getsockname(const struct kbox_sysnrs *s,
                          long fd,
                          void *addr,
                          void *addrlen)
{
    return lkl_syscall6(s->getsockname, fd, (long) addr, (long) addrlen, 0, 0,
                        0);
}

long kbox_lkl_getpeername(const struct kbox_sysnrs *s,
                          long fd,
                          void *addr,
                          void *addrlen)
{
    return lkl_syscall6(s->getpeername, fd, (long) addr, (long) addrlen, 0, 0,
                        0);
}

long kbox_lkl_shutdown(const struct kbox_sysnrs *s, long fd, long how)
{
    return lkl_syscall6(s->shutdown, fd, how, 0, 0, 0, 0);
}

long kbox_lkl_listen(const struct kbox_sysnrs *s, long fd, long backlog)
{
    return lkl_syscall6(s->listen, fd, backlog, 0, 0, 0, 0);
}

long kbox_lkl_accept4(const struct kbox_sysnrs *s,
                      long fd,
                      void *addr,
                      void *addrlen,
                      long flags)
{
    return lkl_syscall6(s->accept4, fd, (long) addr, (long) addrlen, flags, 0,
                        0);
}

long kbox_lkl_sendto(const struct kbox_sysnrs *s,
                     long fd,
                     const void *buf,
                     long len,
                     long flags,
                     const void *addr,
                     long addrlen)
{
    return lkl_syscall6(s->sendto, fd, (long) buf, len, flags, (long) addr,
                        addrlen);
}

long kbox_lkl_recvfrom(const struct kbox_sysnrs *s,
                       long fd,
                       void *buf,
                       long len,
                       long flags,
                       void *addr,
                       void *addrlen)
{
    return lkl_syscall6(s->recvfrom, fd, (long) buf, len, flags, (long) addr,
                        (long) addrlen);
}

long kbox_lkl_sendmsg(const struct kbox_sysnrs *s,
                      long fd,
                      void *msg,
                      long flags)
{
    return lkl_syscall6(s->sendmsg, fd, (long) msg, flags, 0, 0, 0);
}

long kbox_lkl_recvmsg(const struct kbox_sysnrs *s,
                      long fd,
                      void *msg,
                      long flags)
{
    return lkl_syscall6(s->recvmsg, fd, (long) msg, flags, 0, 0, 0);
}
