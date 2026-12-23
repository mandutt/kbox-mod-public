/* SPDX-License-Identifier: MIT */

/* Image mode lifecycle.
 *
 * Opens a rootfs disk image, registers it as an LKL block device, boots the
 * kernel, mounts the filesystem, chroots in, applies recommended / bind
 * mounts, sets identity, and then forks the seccomp-supervised child process.
 */

#include "vproc.h"
#include "net-slot.h"
#include <errno.h>
#include <dirent.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>

/* Set when the launch filter covers the whole guest mapping windows,
 * so an exec needs no new filter. */
int kbox_trap_windows_covered;
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "fd-table.h"
#include "exec-env.h"
#include "kbox/compiler.h"
#include "kbox/elf.h"
#include "kbox/exec-addr.h"
#include "kbox/identity.h"
#include "kbox/image.h"
#include "kbox/mount.h"
#include "kbox/probe.h"
#include "lkl-wrap.h"
#include "loader-launch.h"
#include "net.h"
#include "rewrite.h"
#include "seccomp.h"
#include "shadow-fd.h"
#include "state-slot.h"
#include "syscall-trap.h"
#include "exec-debug.h"
#ifdef KBOX_HAS_WEB
#include "web.h"
#endif


int kbox_rewrite_has_fork_sites_memfd(int fd,
                                      const struct kbox_host_nrs *host_nrs);

/* Determine the root image path from the three mutually exclusive options.
 * Returns the path, or NULL on error.
 */
static const char *select_root_path(const struct kbox_image_args *a)
{
    if (a->system_root)
        return a->root_dir;
    if (a->recommended)
        return a->root_dir;
    if (a->root_dir)
        return a->root_dir;

    fprintf(stderr, "no rootfs image specified (-r, -R, or -S)\n");
    return NULL;
}

/* Join mount_opts[] into a single comma-separated string.
 * Writes into buf[bufsz].  Returns buf, or "" if no options.
 */
static const char *join_mount_opts(const struct kbox_image_args *a,
                                   char *buf,
                                   size_t bufsz)
{
    size_t pos = 0;
    int i;

    buf[0] = '\0';
    for (i = 0; i < a->mount_opt_count; i++) {
        size_t len = strlen(a->mount_opts[i]);
        if (pos + len + 2 > bufsz) {
            fprintf(stderr, "kbox: mount options overflow (%zu bytes)\n",
                    bufsz);
            return NULL;
        }
        if (pos > 0)
            buf[pos++] = ',';
        memcpy(buf + pos, a->mount_opts[i], len);
        pos += len;
    }
    buf[pos] = '\0';
    return buf;
}

extern char **environ;

/* AUTO fast-path selection.
 *
 * When KBOX_AUTO_FAST_PATH is set (via Kconfig SYSCALL_FAST_PATH=y), AUTO
 * mode selects rewrite/trap for non-shell, non-networking binaries on
 * both x86_64 and aarch64.  The guest-thread local fast-path handles 50+
 * CONTINUE syscalls without service-thread IPC, giving trap/rewrite mode
 * a throughput advantage for workloads heavy on futex/brk/epoll/mmap.
 *
 * Users can override with --syscall-mode=rewrite or --syscall-mode=trap.
 */
#ifndef KBOX_AUTO_FAST_PATH
#define KBOX_AUTO_FAST_PATH 1
#endif

/* ASAN and the trap/rewrite path are fundamentally incompatible: the
 * trap path switches to a guest stack that ASAN doesn't track, and the
 * dispatch chain accesses ASAN-tracked memory.  AUTO uses seccomp under
 * ASAN; release builds get the full fast-path.  This is the correct
 * separation: ASAN tests correctness, release tests performance.
 */
#if KBOX_HAS_ASAN
#define KBOX_AUTO_ENABLE_USERSPACE_FAST_PATH 0
#else
#define KBOX_AUTO_ENABLE_USERSPACE_FAST_PATH KBOX_AUTO_FAST_PATH
#endif

static int is_shell_command(const char *command)
{
    static const char *const shells[] = {
        "sh", "bash", "ash", "zsh", "dash", "fish", "csh", "tcsh", "ksh", NULL,
    };
    const char *base = strrchr(command, '/');

    base = base ? base + 1 : command;
    for (const char *const *s = shells; *s; s++) {
        if (strcmp(base, *s) == 0)
            return 1;
    }
    return 0;
}

#if KBOX_AUTO_ENABLE_USERSPACE_FAST_PATH
/* Decide whether AUTO mode should prefer the userspace fast path (trap/rewrite)
 * over the seccomp supervisor path for a given binary.
 *
 * Considers the combined syscall site count from both the main binary and its
 * interpreter (if dynamic). The fast path is viable as long as ANY executable
 * segment has rewritable sites -- trap mode catches everything via SIGSYS, and
 * rewrite mode patches sites in both the main binary and the interpreter.
 *
 * Returns 1 to use trap/rewrite, 0 to fall back to seccomp.
 */
static int auto_prefers_userspace_fast_path(
    const struct kbox_rewrite_report *exec_report,
    const struct kbox_rewrite_report *interp_report,
    int has_fork_sites)
{
    if (!exec_report)
        return 0;

    /* Trap/rewrite mode duplicates the in-process LKL state on fork, so
     * parent and child see independent filesystem state. AUTO selects the
     * fast path for non-shell commands that do not contain fork/clone
     * wrapper sites in the main executable. The interpreter (libc) is
     * NOT scanned because it always contains fork wrappers regardless of
     * whether the specific program uses them.
     *
     * Dynamic binaries whose main executable has no fork wrappers get
     * the fast path. If the program does fork through libc, children
     * inherit their own LKL copy and run independently. This is a known
     * trade-off: cross-process filesystem coherence is not guaranteed in
     * trap/rewrite mode.
     */
    if (has_fork_sites)
        return 0;

    if (exec_report->candidate_count == 0 &&
        (!interp_report || interp_report->candidate_count == 0))
        return 0;

    return 1;
}
#endif

static void maybe_apply_virtual_procinfo_fast_path(int fd,
                                                   const char *label,
                                                   int verbose)
{
    struct kbox_rewrite_report report;
    size_t applied = 0;

    if (fd < 0)
        return;
    if (kbox_rewrite_analyze_memfd(fd, &report) < 0)
        return;
    if (report.arch != KBOX_REWRITE_ARCH_X86_64 &&
        report.arch != KBOX_REWRITE_ARCH_AARCH64)
        return;
    if (kbox_rewrite_apply_virtual_procinfo_memfd(fd, &applied, &report) < 0)
        return;
    if (verbose && applied > 0) {
        fprintf(stderr,
                "kbox: seccomp procinfo fast path: %s: patched %zu wrapper%s\n",
                label ? label : "memfd", applied, applied == 1 ? "" : "s");
    }
}

static uint32_t memfd_wrapper_family_mask(int fd,
                                          const struct kbox_host_nrs *host_nrs)
{
    uint32_t mask = 0;

    if (fd < 0 || !host_nrs)
        return 0;
    if (kbox_rewrite_wrapper_family_mask_memfd(fd, host_nrs, &mask) < 0)
        return 0;
    return mask;
}

static int wrapper_family_mask_has_stat(uint32_t mask)
{
    return (mask & KBOX_REWRITE_WRAPPER_FAMILY_STAT) != 0;
}

static int wrapper_family_mask_has_open(uint32_t mask)
{
    return (mask & KBOX_REWRITE_WRAPPER_FAMILY_OPEN) != 0;
}

static int memfd_has_stat_wrapper_fast_candidates(
    int fd,
    const struct kbox_host_nrs *host_nrs)
{
    return wrapper_family_mask_has_stat(
        memfd_wrapper_family_mask(fd, host_nrs));
}

static int memfd_has_open_wrapper_fast_candidates(
    int fd,
    const struct kbox_host_nrs *host_nrs)
{
    return wrapper_family_mask_has_open(
        memfd_wrapper_family_mask(fd, host_nrs));
}

struct wrapper_candidate_count_ctx {
    size_t count;
    int filter_enabled;
    enum kbox_rewrite_wrapper_candidate_kind kind_filter;
};

static int count_wrapper_candidate_cb(
    const struct kbox_rewrite_wrapper_candidate *candidate,
    void *opaque)
{
    struct wrapper_candidate_count_ctx *ctx = opaque;

    if (!candidate || !ctx)
        return -1;
    if (ctx->filter_enabled && candidate->kind != ctx->kind_filter)
        return 0;
    ctx->count++;
    return 0;
}

static size_t memfd_count_wrapper_family_candidates(
    int fd,
    const struct kbox_host_nrs *host_nrs,
    uint32_t family_mask)
{
    struct wrapper_candidate_count_ctx ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.filter_enabled = 0;
    if (fd < 0 || !host_nrs || family_mask == 0)
        return 0;
    if (kbox_rewrite_visit_memfd_wrapper_candidates(
            fd, host_nrs, family_mask, count_wrapper_candidate_cb, &ctx) < 0) {
        return 0;
    }
    return ctx.count;
}

static size_t memfd_count_wrapper_family_candidates_by_kind(
    int fd,
    const struct kbox_host_nrs *host_nrs,
    uint32_t family_mask,
    enum kbox_rewrite_wrapper_candidate_kind kind)
{
    struct wrapper_candidate_count_ctx ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.filter_enabled = 1;
    ctx.kind_filter = kind;
    if (fd < 0 || !host_nrs || family_mask == 0)
        return 0;
    if (kbox_rewrite_visit_memfd_wrapper_candidates(
            fd, host_nrs, family_mask, count_wrapper_candidate_cb, &ctx) < 0) {
        return 0;
    }
    return ctx.count;
}

static size_t memfd_count_phase1_path_candidates(
    int fd,
    const struct kbox_host_nrs *host_nrs)
{
    struct kbox_rewrite_wrapper_candidate candidates[16];
    size_t count = 0;

    if (fd < 0 || !host_nrs)
        return 0;
    if (kbox_rewrite_collect_memfd_phase1_path_candidates(
            fd, host_nrs, candidates,
            sizeof(candidates) / sizeof(candidates[0]), &count) < 0) {
        return 0;
    }
    return count;
}

struct wrapper_candidate_log_ctx {
    const char *label;
    const char *family_name;
    const char *prefix;
};

static const char *wrapper_candidate_kind_name(
    enum kbox_rewrite_wrapper_candidate_kind kind)
{
    switch (kind) {
    case KBOX_REWRITE_WRAPPER_CANDIDATE_DIRECT:
        return "direct";
    case KBOX_REWRITE_WRAPPER_CANDIDATE_SYSCALL_CANCEL:
        return "cancel";
    default:
        return "unknown";
    }
}

static int log_wrapper_candidate_cb(
    const struct kbox_rewrite_wrapper_candidate *candidate,
    void *opaque)
{
    const struct wrapper_candidate_log_ctx *ctx = opaque;

    if (!candidate || !ctx)
        return -1;
    fprintf(stderr,
            "kbox: %s %s%s: off=0x%llx vaddr=0x%llx "
            "nr=%llu kind=%s\n",
            ctx->label ? ctx->label : "memfd",
            ctx->family_name ? ctx->family_name : "path",
            ctx->prefix ? ctx->prefix : "-wrapper candidate",
            (unsigned long long) candidate->file_offset,
            (unsigned long long) candidate->vaddr,
            (unsigned long long) candidate->nr,
            wrapper_candidate_kind_name(candidate->kind));
    return 0;
}

static void maybe_log_wrapper_family_candidates(
    const char *label,
    int fd,
    const struct kbox_host_nrs *host_nrs,
    uint32_t family_mask,
    const char *family_name,
    int verbose)
{
    struct kbox_rewrite_wrapper_candidate candidates[16];
    struct wrapper_candidate_log_ctx ctx;
    size_t count = 0;

    if (!verbose || fd < 0 || !host_nrs || family_mask == 0)
        return;
    if (kbox_rewrite_collect_memfd_wrapper_candidates(
            fd, host_nrs, family_mask, candidates,
            sizeof(candidates) / sizeof(candidates[0]), &count) < 0) {
        return;
    }
    ctx.label = label;
    ctx.family_name = family_name;
    ctx.prefix = "-wrapper candidate";
    for (size_t i = 0;
         i < count && i < (sizeof(candidates) / sizeof(candidates[0])); i++) {
        (void) log_wrapper_candidate_cb(&candidates[i], &ctx);
    }
}

static void maybe_log_phase1_path_candidates(
    const char *label,
    int fd,
    const struct kbox_host_nrs *host_nrs,
    int verbose)
{
    struct kbox_rewrite_wrapper_candidate candidates[16];
    struct wrapper_candidate_log_ctx ctx;
    size_t count = 0;

    if (!verbose || fd < 0 || !host_nrs)
        return;
    if (kbox_rewrite_collect_memfd_phase1_path_candidates(
            fd, host_nrs, candidates,
            sizeof(candidates) / sizeof(candidates[0]), &count) < 0) {
        return;
    }
    ctx.label = label;
    ctx.family_name = "phase1-path";
    ctx.prefix = " target";
    for (size_t i = 0;
         i < count && i < (sizeof(candidates) / sizeof(candidates[0])); i++) {
        (void) log_wrapper_candidate_cb(&candidates[i], &ctx);
    }
}

static size_t count_envp(char *const *envp)
{
    size_t n = 0;

    if (!envp)
        return 0;
    while (envp[n])
        n++;
    return n;
}

/* Guest environment: the caller's environ with LD_PRELOAD pointing at the exec
 * shim when KBOX_EXEC_SHIM is set.  kbox must not load the shim itself (it is a
 * musl object and kbox is glibc), so the entry is only ever added to the array
 * handed to the guest.
 *
 * The shim rewrites libc execve() into execveat(AT_FDCWD, ...).  Under an outer
 * ptracer such as proot, the kernel evaluates seccomp after the ptrace
 * syscall-enter stop, so the tracer consumes execve before kbox's filter can see
 * it; execveat reaches kbox (measured on proot sandbox).
 */
static char **kbox_exec_env_build(int enable_vpid)
{
    static char **cached;
    static int cached_enable = -1;
    const char *shim;
    const char *vpid_shim;
    const char *vpid_env;
    int vpid_on;
    const char *preloads[4];
    int npreloads = 0;

    if (cached && cached_enable == enable_vpid)
        return cached;

    shim = getenv("KBOX_EXEC_SHIM");
    vpid_shim = getenv("KBOX_VPID_SHIM");
    if (!vpid_shim || !*vpid_shim)
        vpid_shim = "/usr/lib/libkbox_vpid.so";
    vpid_env = getenv("KBOX_VPID");
    vpid_on = enable_vpid && !(vpid_env && strcmp(vpid_env, "0") == 0);
    (void) vpid_on;
    if ((!shim || !*shim) && !(vpid_shim && *vpid_shim)) {
        cached = environ;
        cached_enable = enable_vpid;
        return cached;
    }

    {
        size_t n = count_envp(environ);
        char **env = calloc(n + 2, sizeof(*env));
        size_t out = 0;
        size_t total;
        char *entry;
        char *p;
        const char *existing = NULL;

        if (!env) {
            cached = environ;
            cached_enable = enable_vpid;
            return cached;
        }
        for (size_t i = 0; i < n; i++) {
            if (strncmp(environ[i], "LD_PRELOAD=", 11) == 0) {
                existing = environ[i] + 11;
                continue;
            }
            env[out++] = environ[i];
        }
        /* Always preload the vpid shim: besides vPID wrappers it carries the
         * guest sendmsg hook (also active when KBOX_VPID=0). */
        if (vpid_shim && vpid_shim[0])
            preloads[npreloads++] = vpid_shim;
        if (shim && *shim)
            preloads[npreloads++] = shim;
        if (existing && *existing)
            preloads[npreloads++] = existing;

        total = sizeof("LD_PRELOAD=");
        for (int i = 0; i < npreloads; i++)
            total += strlen(preloads[i]) + 1;
        entry = malloc(total);
        if (entry) {
            p = entry;
            p += snprintf(p, total, "LD_PRELOAD=");
            for (int i = 0; i < npreloads; i++) {
                size_t rem = (size_t) (entry + total - p);
                p += snprintf(p, rem, "%s%s", i ? ":" : "", preloads[i]);
            }
            env[out++] = entry;
        }
        env[out] = NULL;
        cached = env;
        cached_enable = enable_vpid;
        return cached;
    }
}

char **kbox_exec_env(void)
{
    return kbox_exec_env_build(0);
}

char **kbox_exec_env_with_vpid(int enable_vpid)
{
    return kbox_exec_env_build(enable_vpid);
}

static const char **build_loader_argv(const char *command,
                                      const char *const *extra_args,
                                      int extra_argc)
{
    size_t argc = (size_t) extra_argc + 1;
    const char **argv = calloc(argc + 1, sizeof(*argv));

    if (!argv)
        return NULL;
    argv[0] = command;
    for (int i = 0; i < extra_argc; i++)
        argv[i + 1] = extra_args[i];
    return argv;
}

static double kbox_timing_now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + (double) ts.tv_nsec / 1e9;
}

#define KBOX_TIMING_MARK(name, t0)                                            \
    do {                                                                      \
        if (getenv("KBOX_TIMING"))                                            \
            fprintf(stderr, "TIMING %-12s %.1f ms\n", name,                     \
                    (kbox_timing_now() - (t0)) * 1000.0);                     \
    } while (0)

static int prepare_userspace_launch(const struct kbox_image_args *args,
                                    const char *command,
                                    int exec_memfd,
                                    int interp_memfd,
                                    uid_t override_uid,
                                    gid_t override_gid,
                                    struct kbox_loader_launch *launch)
{
    unsigned char launch_random[KBOX_LOADER_RANDOM_SIZE];
    struct kbox_loader_launch_spec spec;
    const char **argv = NULL;
    size_t argc = (size_t) args->extra_argc + 1;
    uint32_t uid = (uint32_t) (args->root_id || args->system_root
                                   ? 0
                                   : (override_uid != (uid_t) -1 ? override_uid
                                                                 : getuid()));
    uint32_t gid = (uint32_t) (args->root_id || args->system_root
                                   ? 0
                                   : (override_gid != (gid_t) -1 ? override_gid
                                                                 : getgid()));
    int rc;

    if (!launch || exec_memfd < 0)
        return -1;

    /* Fill AT_RANDOM with real entropy for stack canary and libc PRNG seeding.
     * Fall back to zeros only if getrandom is unavailable.
     */
    memset(launch_random, 0, sizeof(launch_random));
    {
        ssize_t n = getrandom(launch_random, sizeof(launch_random), 0);
        (void) n;
    }

    argv = build_loader_argv(command, args->extra_args, args->extra_argc);
    if (!argv)
        return -1;

    memset(&spec, 0, sizeof(spec));
    spec.exec_fd = exec_memfd;
    spec.interp_fd = interp_memfd;
    spec.argv = argv;
    spec.argc = argc;
    {
        char **guest_env = kbox_exec_env();

        spec.envp = (const char *const *) guest_env;
        spec.envc = count_envp(guest_env);
    }
    spec.execfn = command;
    spec.random_bytes = launch_random;
    spec.page_size = (uint64_t) sysconf(_SC_PAGESIZE);
    spec.stack_top = kbox_exec_stack_top();
    spec.main_load_bias = kbox_exec_launch_main_load_bias();
    spec.interp_load_bias = kbox_exec_interp_load_bias();
    spec.uid = uid;
    spec.euid = uid;
    spec.gid = gid;
    spec.egid = gid;
    spec.secure = 0;

    rc = kbox_loader_prepare_launch(&spec, launch);
    free(argv);
    return rc;
}

static const struct kbox_host_nrs *select_host_nrs(void)
{
#if defined(__x86_64__)
    return &HOST_NRS_X86_64;
#elif defined(__aarch64__) || (defined(__riscv) && (__riscv_xlen == 64))
    return &HOST_NRS_GENERIC;
#else
    return NULL;
#endif
}

static int collect_trap_exec_ranges(const struct kbox_loader_launch *launch,
                                    struct kbox_syscall_trap_ip_range *ranges,
                                    size_t range_cap,
                                    size_t *range_count)
{
    struct kbox_loader_exec_range exec_ranges[KBOX_LOADER_MAX_MAPPINGS];
    size_t exec_count = 0;

    if (!launch || !ranges || !range_count)
        return -1;
    if (kbox_loader_collect_exec_ranges(
            launch, exec_ranges, KBOX_LOADER_MAX_MAPPINGS, &exec_count) < 0) {
        return -1;
    }
    if (exec_count > range_cap)
        return -1;

    for (size_t i = 0; i < exec_count; i++) {
        ranges[i].start = (uintptr_t) exec_ranges[i].start;
        ranges[i].end = (uintptr_t) exec_ranges[i].end;
    }
    *range_count = exec_count;
    return 0;
}

static void drop_launch_caps(void)
{
    prctl(47 /* PR_CAP_AMBIENT */, 4 /* PR_CAP_AMBIENT_CLEAR_ALL */, 0, 0, 0);
    for (int cap = 0; cap <= 63; cap++)
        prctl(24 /* PR_CAPBSET_DROP */, cap, 0, 0, 0);
}

static int set_launch_rlimits(void)
{
    struct rlimit nofile = {65536, 65536};
    struct rlimit rtprio = {0, 0};
    struct rlimit current;
    rlim_t required_nofile = (rlim_t) (KBOX_FD_BASE + KBOX_FD_TABLE_MAX);

    if (setrlimit(RLIMIT_NOFILE, &nofile) != 0)
        return -1;
    if (getrlimit(RLIMIT_NOFILE, &current) != 0)
        return -1;
    if (current.rlim_cur < required_nofile) {
        errno = EMFILE;
        return -1;
    }
    if (setrlimit(RLIMIT_RTPRIO, &rtprio) != 0)
        return -1;
    return 0;
}

static void dump_loader_launch(const struct kbox_loader_launch *launch)
{
    if (!launch)
        return;

    fprintf(stderr, "kbox: trap launch: pc=0x%llx sp=0x%llx mappings=%zu\n",
            (unsigned long long) launch->transfer.pc,
            (unsigned long long) launch->transfer.sp,
            launch->layout.mapping_count);
    for (size_t i = 0; i < launch->layout.mapping_count; i++) {
        const struct kbox_loader_mapping *mapping = &launch->layout.mappings[i];

        fprintf(stderr,
                "kbox: trap launch: map[%zu] src=%d addr=0x%llx size=0x%llx "
                "prot=%d flags=0x%x file_off=0x%llx file_size=0x%llx "
                "zero_fill=0x%llx+0x%llx\n",
                i, mapping->source, (unsigned long long) mapping->addr,
                (unsigned long long) mapping->size, mapping->prot,
                mapping->flags, (unsigned long long) mapping->file_offset,
                (unsigned long long) mapping->file_size,
                (unsigned long long) mapping->zero_fill_start,
                (unsigned long long) mapping->zero_fill_size);
    }
}

static void init_launch_ctx(struct kbox_supervisor_ctx *ctx,
                            struct kbox_fd_table *fd_table,
                            const struct kbox_image_args *args,
                            const struct kbox_sysnrs *sysnrs,
                            const struct kbox_host_nrs *host_nrs,
                            struct kbox_web_ctx *web_ctx)
{
    kbox_net_shared_init();
    kbox_fd_table_init(fd_table);
    for (int i = 0; i < 3; i++)
        kbox_fd_table_insert_at(fd_table, i, KBOX_LKL_FD_SHADOW_ONLY, 0);
    memset(ctx, 0, sizeof(*ctx));
#if KBOX_STAT_CACHE_ENABLED
    for (int ci = 0; ci < KBOX_STAT_CACHE_MAX; ci++) {
        ctx->stat_cache[ci].state = KBOX_CACHE_EMPTY;
        ctx->stat_cache[ci].lkl_fd = -1;
    }
#endif
    ctx->sysnrs = sysnrs;
    ctx->host_nrs = host_nrs;
    ctx->fd_table = fd_table;
    ctx->listener_fd = -1;
    ctx->proc_self_fd_dirfd = -1;
    ctx->proc_mem_fd = -1;
    ctx->child_pid = getpid();
    if (kbox_proc_fd_init(&ctx->proc_fd, ctx->child_pid, fd_table) < 0)
        fprintf(stderr,
                "kbox: proc fd table registry init failed (single-process fallback)\n");
    ctx->host_root = NULL;
    ctx->verbose = args->verbose;
    ctx->root_identity = args->root_id || args->system_root;
    ctx->net_allowed = args->net ? 1 : 0;
    {
        const char *sk = getenv("KBOX_SHADOW_SHARE_KEY");
        ctx->shadow_share_key = sk ? strtoull(sk, NULL, 16) : 0;
    }
    ctx->override_uid = (uid_t) -1;
    ctx->override_gid = (gid_t) -1;
    ctx->normalize = args->normalize;
    ctx->guest_mem_ops = &kbox_current_guest_mem_ops;
    ctx->guest_mem_backend = KBOX_GUEST_MEM_CURRENT;
    ctx->active_guest_mem.ops = &kbox_current_guest_mem_ops;
    ctx->active_guest_mem.opaque = 0;
    ctx->active_guest_mem_backend = KBOX_GUEST_MEM_CURRENT;
    ctx->fd_inject_ops = NULL;
    ctx->fd_inject_mode = KBOX_FD_INJECT_UNSET;
    ctx->exec_mode = KBOX_EXEC_MODE_UNSELECTED;
    ctx->web = web_ctx;
    kbox_vproc_build_identity(args->command ? args->command : "/bin/sh",
                              args->extra_args, (int) args->extra_argc,
                              ctx->guest_comm, sizeof(ctx->guest_comm),
                              ctx->guest_cmdline, sizeof(ctx->guest_cmdline),
                              &ctx->guest_cmdline_len);
    if (args->command && args->command[0] == '/')
        snprintf(ctx->guest_exe, sizeof(ctx->guest_exe), "%s", args->command);
    else
        ctx->guest_exe[0] = '\0';
}

/* After the exec-range seccomp filter is installed, the success path must
 * branch directly into guest code. ASAN/UBSAN runtimes and stack-protector
 * epilogues may issue host syscalls from unregistered IPs, which the filter
 * rejects with EPERM.
 */
__attribute__((no_stack_protector))
#if KBOX_HAS_ASAN
__attribute__((no_sanitize("address")))
#endif
__attribute__((no_sanitize("undefined"))) static int
install_exec_filter_and_transfer(
    int (*install_filter)(const struct kbox_host_nrs *h,
                          const struct kbox_syscall_trap_ip_range *trap_ranges,
                          size_t trap_range_count),
    const struct kbox_host_nrs *host_nrs,
    const struct kbox_syscall_trap_ip_range *ranges,
    size_t range_count,
    const struct kbox_loader_transfer_state *transfer)
{
    if (!install_filter || !host_nrs || !ranges || range_count == 0 ||
        !transfer) {
        errno = EINVAL;
        return -1;
    }
    if (install_filter(host_nrs, ranges, range_count) < 0)
        return -1;

    if (getenv("KBOX_EXEC_DEBUG")) {
        fprintf(stderr,
                "TRANSFER launch pc=%#lx sp=%#lx entry=[%#lx,%#lx) stack=[%#lx,%#lx)"
                " pc_in=%d sp_in=%d\n",
                (unsigned long) transfer->pc, (unsigned long) transfer->sp,
                (unsigned long) transfer->entry_map_start,
                (unsigned long) transfer->entry_map_end,
                (unsigned long) transfer->stack_map_start,
                (unsigned long) transfer->stack_map_end,
                transfer->pc >= transfer->entry_map_start &&
                    transfer->pc < transfer->entry_map_end,
                transfer->sp >= transfer->stack_map_start &&
                    transfer->sp < transfer->stack_map_end);
        kbox_dump_transfer("launch", transfer);
    }
    kbox_loader_transfer_to_guest(transfer);
}

static int run_trap_launch(const struct kbox_image_args *args,
                           const struct kbox_sysnrs *sysnrs,
                           struct kbox_loader_launch *launch,
                           struct kbox_web_ctx *web_ctx)
{
    if (getenv("KBOX_MODE_DEBUG"))
        fprintf(stderr, "MODEDBG enter run_trap_launch\n");

    struct kbox_syscall_trap_ip_range ranges[KBOX_LOADER_MAX_MAPPINGS];
    const struct kbox_host_nrs *host_nrs = select_host_nrs();
    struct kbox_fd_table fd_table;
    struct kbox_supervisor_ctx ctx;
    struct kbox_syscall_trap_runtime runtime;
    size_t range_count = 0;

    if (!host_nrs || !launch)
        return -1;
#if defined(__x86_64__) && KBOX_HAS_ASAN
    (void) sysnrs;
    (void) web_ctx;
    fprintf(stderr,
            "kbox: trap mode is unsupported in x86_64 ASAN builds; "
            "use --syscall-mode=seccomp or BUILD=release\n");
    errno = ENOTSUP;
    return -1;
#endif
    if (collect_trap_exec_ranges(launch, ranges, KBOX_LOADER_MAX_MAPPINGS,
                                 &range_count) < 0) {
        fprintf(stderr,
                "kbox: trap launch failed: cannot collect guest exec ranges\n");
        return -1;
    }
    if (args->verbose)
        dump_loader_launch(launch);

    init_launch_ctx(&ctx, &fd_table, args, sysnrs, host_nrs, web_ctx);
    kbox_exec_mode_transition(&ctx, KBOX_EXEC_MODE_TRAP_SERVICE);

    runtime.sqpoll = args->sqpoll;
    /* Dispatch inline on the guest thread: userspace exec performs a noreturn
     * loader transfer that cannot run on the service thread (the guest thread
     * would wait forever).  Inline dispatch also avoids the per-syscall
     * futex hop and the second thread competing for lkl_cpu_get(). */
    runtime.no_service = 1;
    runtime.inproc_mt = 0;
    if (kbox_syscall_trap_runtime_install(&runtime, &ctx) < 0) {
        fprintf(stderr,
                "kbox: trap launch failed: cannot install SIGSYS handler\n");
        return -1;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "prctl(PR_SET_NO_NEW_PRIVS): %s\n", strerror(errno));
        kbox_syscall_trap_runtime_uninstall(&runtime);
        return -1;
    }

    drop_launch_caps();
    if (set_launch_rlimits() < 0) {
        fprintf(stderr, "kbox: trap launch failed: RLIMIT_NOFILE too low\n");
        kbox_syscall_trap_runtime_uninstall(&runtime);
        return -1;
    }

    /* Widen the trapped set to the whole guest mapping windows.  The filter
     * cannot be re-installed later from inside the SIGSYS handler (the
     * seccomp() call blocks there), and every userspace exec maps the new
     * image at these same biases, so covering the windows once here is what
     * keeps an exec'd child inside the sandbox.
     */
    if (range_count + 3 <= KBOX_LOADER_MAX_MAPPINGS) {
        ranges[range_count].start = (uintptr_t) 0x400000000000ULL;
        ranges[range_count].end =
            (uintptr_t) 0x400000000000ULL + 256UL * 1024 * 1024;
        range_count++;
        /* Subsequent (userspace) execs map the main image at 0x600000000000. */
        ranges[range_count].start = kbox_exec_main_load_bias();
        ranges[range_count].end =
            kbox_exec_main_load_bias() + 256UL * 1024 * 1024;
        range_count++;
        ranges[range_count].start = kbox_exec_interp_load_bias();
        ranges[range_count].end =
            kbox_exec_interp_load_bias() + 64UL * 1024 * 1024;
        range_count++;
    }

    /* Install the IP-gated trap filter for the guest's executable ranges.
     * The userspace trap runtime handles the intercepted syscalls; kbox's
     * own text stays outside the trapped ranges and executes natively.
     */
    if (args->verbose || getenv("KBOX_EXEC_DEBUG")) {
        for (size_t ri = 0; ri < range_count; ri++)
            fprintf(stderr, "kbox: trap exec range[%zu]: %p-%p\n", ri,
                    (void *) ranges[ri].start, (void *) ranges[ri].end);
    }
    {
        int wide = 0;

        for (size_t wi = 0; wi < range_count; wi++) {
            uintptr_t s = ranges[wi].start;
            uintptr_t e = ranges[wi].end;

            if (s <= 0x400000000000ULL && e >= 0x400010000000ULL)
                wide |= 1;
            if (s <= kbox_exec_main_load_bias() &&
                e >= kbox_exec_main_load_bias() + 0x10000000ULL)
                wide |= 2;
            if (s <= kbox_exec_interp_load_bias() &&
                e >= kbox_exec_interp_load_bias() + 0x04000000ULL)
                wide |= 4;
        }
        kbox_trap_windows_covered = (wide == 7);
        if (getenv("KBOX_EXEC_DEBUG"))
            fprintf(stderr, "EXECDBG windows_covered=%d\n", wide == 7);
    }

    if (install_exec_filter_and_transfer(kbox_install_seccomp_trap_ranges,
                                         host_nrs, ranges, range_count,
                                         &launch->transfer) < 0) {
        fprintf(stderr,
                "kbox: trap launch failed: cannot install guest trap filter\n");
        kbox_syscall_trap_runtime_uninstall(&runtime);
        return -1;
    }
    __builtin_unreachable();
}




struct kbox_vpid_direct_plan_ctx {
    int fd;
    char buf[4096];
    size_t len;
    int count;
};

static int kbox_vpid_direct_plan_cb(const struct kbox_rewrite_site *site,
                                    void *opaque)
{
    struct kbox_vpid_direct_plan_ctx *ctx =
        (struct kbox_vpid_direct_plan_ctx *) opaque;
    unsigned long vaddr = 0;
    char kind = 0;

    if (site->width == 7 && site->original[0] == 0xb8 &&
        site->original[1] == 0x39 && site->original[2] == 0 &&
        site->original[3] == 0 && site->original[4] == 0 &&
        site->original[5] == 0x0f && site->original[6] == 0x05) {
        kind = 'F';
        vaddr = site->vaddr;
    } else if (site->width == 5 && site->original[0] == 0xb8 &&
               site->original[1] == 0x0e && site->original[2] == 0 &&
               site->original[3] == 0 && site->original[4] == 0 &&
               site->file_offset >= 0xd) {
        unsigned char b[27];
        static const unsigned char pat[27] = {
            0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x89, 0xfe, 0x41, 0xba,
            0x08, 0x00, 0x00, 0x00, 0xb8, 0x0e, 0x00, 0x00, 0x00,
            0x31, 0xd2, 0xbf, 0x02, 0x00, 0x00, 0x00, 0x0f, 0x05
        };
        if (pread(ctx->fd, b, sizeof(b), (off_t) (site->file_offset - 0xd)) ==
                (ssize_t) sizeof(b) && memcmp(b, pat, sizeof(b)) == 0) {
            kind = 'R';
            vaddr = site->vaddr - 0xd;
        }
    } else if (site->width == 2 && site->original[0] == 0x0f &&
               site->original[1] == 0x05 && site->file_offset >= 4) {
        unsigned char pre[4];
        if (pread(ctx->fd, pre, sizeof(pre), (off_t) (site->file_offset - 4)) ==
                (ssize_t) sizeof(pre) && pre[0] == 0x4c && pre[1] == 0x8b &&
            pre[2] == 0x4d && pre[3] == 0x10) {
            kind = 'C';
            vaddr = site->vaddr;
        }
    }
    if (!kind || ctx->len + 40 >= sizeof(ctx->buf))
        return 0;
    int n = snprintf(ctx->buf + ctx->len, sizeof(ctx->buf) - ctx->len,
                     "%s%c:%llx", ctx->count ? "," : "", kind,
                     (unsigned long long) vaddr);
    if (n > 0 && ctx->len + (size_t) n < sizeof(ctx->buf)) {
        ctx->len += (size_t) n;
        ctx->count++;
    }
    return 0;
}

static void kbox_vpid_direct_prepare_plan(int exec_memfd, int verbose)
{
    struct kbox_vpid_direct_plan_ctx ctx;
    struct kbox_rewrite_report report;

    const char *vd = getenv("KBOX_VPID_DIRECT");
    if (exec_memfd < 0 || (vd && (strcmp(vd, "0") == 0 || strcmp(vd, "off") == 0)))
        return;
    memset(&ctx, 0, sizeof(ctx));
    memset(&report, 0, sizeof(report));
    ctx.fd = exec_memfd;
    if (kbox_rewrite_visit_memfd_sites(exec_memfd, kbox_vpid_direct_plan_cb,
                                       &ctx, &report) != 0 || ctx.count == 0) {
        if (verbose)
            fprintf(stderr, "kbox: vpid direct plan unavailable\n");
        return;
    }
    if (setenv("KBOX_VPID_DIRECT_PLAN", ctx.buf, 1) != 0) {
        if (verbose)
            fprintf(stderr, "kbox: vpid direct plan setenv failed\n");
        return;
    }
    if (verbose)
        fprintf(stderr, "kbox: vpid direct plan %s\n", ctx.buf);
}

static int kbox_vpid_prepare_root_static(const struct kbox_sysnrs *sysnrs,
                                         int exec_memfd,
                                         int verbose,
                                         int *interp_fd_out)
{
    const char *vpid_env = getenv("KBOX_VPID");
    const char *guest_interp = getenv("KBOX_VPID_INTERP");
    long lkl_fd;
    int memfd;
    char path[64];
    int rc;

    if (vpid_env && strcmp(vpid_env, "0") == 0)
        return 0;
    if (kbox_vpid_elf_has_interp(exec_memfd) != 0)
        return 0; /* dynamic binary already has its interpreter */
    if (!guest_interp || !*guest_interp)
        guest_interp = "/usr/lib/libkbox_vpid_interp";
    lkl_fd = kbox_lkl_openat(sysnrs, AT_FDCWD_LINUX, guest_interp, O_RDONLY,
                             0);
    if (lkl_fd < 0) {
        if (verbose)
            fprintf(stderr, "kbox: vpid interpreter %s not available: %s\n",
                    guest_interp, kbox_err_text(lkl_fd));
        return 0;
    }
    memfd = kbox_shadow_create(sysnrs, lkl_fd);
    kbox_lkl_close(sysnrs, lkl_fd);
    if (memfd < 0)
        return 0;
    (void) fcntl(memfd, F_SETFD, 0);
    snprintf(path, sizeof(path), "/proc/self/fd/%d", memfd);
    rc = kbox_vpid_elf_add_interp(exec_memfd, path);
    if (rc < 0) {
        if (verbose)
            fprintf(stderr, "kbox: cannot add vpid PT_INTERP to %s: %d\n",
                    path, rc);
        close(memfd);
        return 0;
    }
    *interp_fd_out = memfd;
    return 1;
}

static int run_rewrite_launch(const struct kbox_image_args *args,
                              const struct kbox_sysnrs *sysnrs,
                              struct kbox_loader_launch *launch,
                              struct kbox_web_ctx *web_ctx)
{
    if (getenv("KBOX_MODE_DEBUG"))
        fprintf(stderr, "MODEDBG enter run_rewrite_launch\n");

    struct kbox_syscall_trap_ip_range ranges[KBOX_LOADER_MAX_MAPPINGS];
    const struct kbox_host_nrs *host_nrs = select_host_nrs();
    struct kbox_fd_table fd_table;
    struct kbox_supervisor_ctx ctx;
    struct kbox_syscall_trap_runtime trap_runtime;
    struct kbox_rewrite_runtime rewrite_runtime;
    size_t range_count;

    if (!host_nrs || !launch)
        return -1;
#if defined(__x86_64__)
#if KBOX_HAS_ASAN
    fprintf(stderr,
            "kbox: rewrite mode is unsupported in x86_64 ASAN builds; "
            "use --syscall-mode=seccomp or BUILD=release\n");
    errno = ENOTSUP;
    return -1;
#endif
#endif
    if (collect_trap_exec_ranges(launch, ranges, KBOX_LOADER_MAX_MAPPINGS,
                                 &range_count) < 0) {
        fprintf(
            stderr,
            "kbox: rewrite launch failed: cannot collect guest exec ranges\n");
        return -1;
    }
    if (args->verbose)
        dump_loader_launch(launch);

    init_launch_ctx(&ctx, &fd_table, args, sysnrs, host_nrs, web_ctx);
    kbox_exec_mode_transition(&ctx, KBOX_EXEC_MODE_REWRITE);

    if (kbox_rewrite_runtime_install(&rewrite_runtime, &ctx, launch) < 0) {
        fprintf(
            stderr,
            "kbox: rewrite launch failed: cannot install rewrite runtime: %s\n",
            strerror(errno));
        return -1;
    }

    trap_runtime.sqpoll = args->sqpoll;
    /* Rewrite is in-process: run LKL-touching dispatches inline on the
     * guest thread instead of paying a per-syscall service-thread roundtrip. */
    trap_runtime.no_service = 1;
    trap_runtime.inproc_mt = 1;
    if (kbox_syscall_trap_runtime_install(&trap_runtime, &ctx) < 0) {
        fprintf(stderr,
                "kbox: rewrite launch failed: cannot install SIGSYS handler\n");
        kbox_rewrite_runtime_reset(&rewrite_runtime);
        return -1;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "prctl(PR_SET_NO_NEW_PRIVS): %s\n", strerror(errno));
        kbox_syscall_trap_runtime_uninstall(&trap_runtime);
        kbox_rewrite_runtime_reset(&rewrite_runtime);
        return -1;
    }

    drop_launch_caps();
    if (set_launch_rlimits() < 0) {
        fprintf(stderr, "kbox: rewrite launch failed: RLIMIT_NOFILE too low\n");
        kbox_syscall_trap_runtime_uninstall(&trap_runtime);
        kbox_rewrite_runtime_reset(&rewrite_runtime);
        return -1;
    }

    if (install_exec_filter_and_transfer(kbox_install_seccomp_rewrite_ranges,
                                         host_nrs, ranges, range_count,
                                         &launch->transfer) < 0) {
        fprintf(
            stderr,
            "kbox: rewrite launch failed: cannot install guest trap filter\n");
        kbox_syscall_trap_runtime_uninstall(&trap_runtime);
        kbox_rewrite_runtime_reset(&rewrite_runtime);
        return -1;
    }
    __builtin_unreachable();
}

/* Public entry point. */

/* An external ptracer (proot and friends) sees syscall-enter stops before
 * seccomp does, so it can consume a syscall kbox expects to intercept - execve is
 * the one that hurts: a guest fork+exec then fails with ENOENT and looks like a
 * missing binary.  Report the condition once instead of letting the user decode
 * it.  Returns the tracer pid, or 0 when none is attached.
 */
static pid_t kbox_external_tracer_pid(void)
{
    FILE *fp = fopen("/proc/self/status", "re");
    char line[256];
    pid_t tracer = 0;

    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            tracer = (pid_t) strtol(line + 10, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return tracer;
}

enum kbox_launch_strategy_state {
    KBOX_LAUNCH_SELECTING = 0,
    KBOX_LAUNCH_REWRITE_ATTEMPTING,
    KBOX_LAUNCH_TRAP_ATTEMPTING,
    KBOX_LAUNCH_REWRITE_FALLBACK,
    KBOX_LAUNCH_TRAP_FALLBACK,
    KBOX_LAUNCH_SECCOMP_FALLBACK,
    KBOX_LAUNCH_SELECTED_SUPERVISOR,
};

static inline void launch_strategy_transition(
    enum kbox_launch_strategy_state *cur,
    enum kbox_launch_strategy_state next)
{
    if (cur)
        *cur = next;
}

struct kbox_shared_boot_msg {
    int32_t rc;
    int32_t err;
};

static int kbox_guard_proc_dead(pid_t pid)
{
    char path[64];
    char buf[512];
    int fd;
    ssize_t n;

    if (pid <= 1)
        return 1;
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 1;
    buf[n] = '\0';
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ')
        return 1;
    char st = rp[2];
    return st == 'Z' || st == 'X' || st == 'x';
}

static int kbox_guard_find_lkl_memfd(uint64_t *dev_out, uint64_t *ino_out)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    struct dirent *e;
    int found = -1;
    while ((e = readdir(d)) != NULL) {
        char path[512], target[256];
        if (e->d_name[0] == '.')
            continue;
        snprintf(path, sizeof(path), "/proc/self/fd/%s", e->d_name);
        ssize_t n = readlink(path, target, sizeof(target) - 1);
        if (n <= 0)
            continue;
        target[n] = '\0';
        if (!strstr(target, "lkl_phys_mem"))
            continue;
        struct stat st;
        if (stat(path, &st) == 0) {
            *dev_out = (uint64_t) st.st_dev;
            *ino_out = (uint64_t) st.st_ino;
            int fd = atoi(e->d_name);
            if (fd > 2)
                close(fd);
            found = 0;
            break;
        }
    }
    closedir(d);
    return found;
}

static int kbox_guard_pid_holds(pid_t pid, uint64_t dev, uint64_t ino)
{
    char dirpath[64];
    DIR *d;
    struct dirent *e;
    int holds = 0;

    snprintf(dirpath, sizeof(dirpath), "/proc/%d/fd", (int) pid);
    d = opendir(dirpath);
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char path[512], target[256];
            if (e->d_name[0] == '.')
                continue;
            snprintf(path, sizeof(path), "/proc/%d/fd/%s", (int) pid,
                     e->d_name);
            ssize_t n = readlink(path, target, sizeof(target) - 1);
            if (n <= 0)
                continue;
            target[n] = '\0';
            if (!strstr(target, "lkl_phys_mem"))
                continue;
            struct stat st;
            if (stat(path, &st) == 0 && (uint64_t) st.st_dev == dev &&
                (uint64_t) st.st_ino == ino) {
                holds = 1;
                break;
            }
        }
        closedir(d);
    }
    if (!holds && ino != 0) {
        char mpath[64];
        snprintf(mpath, sizeof(mpath), "/proc/%d/maps", (int) pid);
        FILE *f = fopen(mpath, "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                if (!strstr(line, "lkl_phys_mem"))
                    continue;
                char *q = line;
                for (int t = 0; t < 4; t++) {
                    while (*q && *q != ' ')
                        q++;
                    while (*q == ' ')
                        q++;
                }
                unsigned long long mi = strtoull(q, NULL, 10);
                if ((uint64_t) mi == ino) {
                    holds = 1;
                    break;
                }
            }
            fclose(f);
        }
    }
    return holds;
}

static void kbox_guard_kill_holders(uint64_t dev, uint64_t ino,
                                    pid_t parent_pid)
{
    for (int pass = 0; pass < 4; pass++) {
        pid_t pids[1024];
        int n = 0;
        if (parent_pid > 1 && !kbox_guard_proc_dead(parent_pid))
            pids[n++] = parent_pid;
        DIR *pd = opendir("/proc");
        if (pd) {
            struct dirent *e;
            while ((e = readdir(pd)) != NULL && n < 1024) {
                if (e->d_name[0] < '1' || e->d_name[0] > '9')
                    continue;
                pid_t pid = (pid_t) atoi(e->d_name);
                if (pid <= 1 || pid == getpid())
                    continue;
                int dup = 0;
                for (int k = 0; k < n; k++) {
                    if (pids[k] == pid) {
                        dup = 1;
                        break;
                    }
                }
                if (dup)
                    continue;
                if (kbox_guard_pid_holds(pid, dev, ino))
                    pids[n++] = pid;
            }
            closedir(pd);
        }
        if (n == 0)
            break;
        for (int k = 0; k < n; k++) {
            if (pids[k] > 1 && pids[k] != getpid())
                (void) kill(pids[k], SIGKILL);
        }
        usleep(20000);
    }
}

__attribute__((noreturn)) static void kbox_shared_keeper_guard(
    pid_t keeper_pid, int life_w, int image_fd)
{
    uint64_t dev = 0, ino = 0;
    pid_t parent_pid = getppid();
    char marker[128];
    int pidfd, parent_fd;
    int have_inode;
    int keep_idle = getenv("KBOX_SHARED_KEEPER_SOCK") != NULL;

    if (life_w >= 0)
        close(life_w);
    if (image_fd >= 0)
        close(image_fd);
    {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void) dup2(dn, STDIN_FILENO);
            (void) dup2(dn, STDOUT_FILENO);
            (void) dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO)
                close(dn);
        }
    }
    have_inode = kbox_guard_find_lkl_memfd(&dev, &ino) == 0;
    snprintf(marker, sizeof(marker), "/tmp/.kbox-keeper-%d.state",
             (int) getpid());
    {
        int fd = open(marker, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            char buf[160];
            int len = snprintf(buf, sizeof(buf), "%d %llu %d %d\n",
                               (int) keeper_pid,
                               (unsigned long long) ino, (int) getpid(),
                               (int) parent_pid);
            if (len > 0) {
                ssize_t wr = write(fd, buf, (size_t) len);
                (void) wr;
            }
            close(fd);
        }
    }
    pidfd = (int) syscall(SYS_pidfd_open, keeper_pid, 0);
    parent_fd = (int) syscall(SYS_pidfd_open, parent_pid, 0);
    for (;;) {
        int parent_dead = kbox_guard_proc_dead(parent_pid);
        if (!keep_idle && parent_dead)
            break;
        if (keep_idle && parent_dead && parent_fd >= 0) {
            close(parent_fd);
            parent_fd = -1;
        }
        if (pidfd >= 0) {
            struct pollfd pfds[2];
            int np = 1;
            pfds[0].fd = pidfd;
            pfds[0].events = POLLIN;
            pfds[0].revents = 0;
            if (!keep_idle && parent_fd >= 0) {
                pfds[1].fd = parent_fd;
                pfds[1].events = POLLIN;
                pfds[1].revents = 0;
                np = 2;
            }
            int pr = poll(pfds, (nfds_t) np, 250);
            if (pr < 0 && errno == EINTR)
                continue;
            if (!keep_idle && np == 2 &&
                (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)))
                break;
            if (pr > 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                for (int i = 0; i < 10; i++) {
                    if (!keep_idle && kbox_guard_proc_dead(parent_pid))
                        break;
                    usleep(10000);
                }
                if (!keep_idle && !kbox_guard_proc_dead(parent_pid)) {
                    unlink(marker);
                    if (have_inode)
                        kbox_guard_kill_holders(dev, ino, parent_pid);
                    else
                        (void) kill(parent_pid, SIGKILL);
                }
                break;
            }
        } else {
            if (kbox_guard_proc_dead(keeper_pid)) {
                for (int i = 0; i < 10; i++) {
                    if (!keep_idle && kbox_guard_proc_dead(parent_pid))
                        break;
                    usleep(10000);
                }
                if (!keep_idle && !kbox_guard_proc_dead(parent_pid)) {
                    unlink(marker);
                    if (have_inode)
                        kbox_guard_kill_holders(dev, ino, parent_pid);
                    else
                        (void) kill(parent_pid, SIGKILL);
                }
                break;
            }
            usleep(200000);
        }
    }
    unlink(marker);
    _exit(0);
}

static int kbox_spawn_keeper_guard(pid_t keeper_pid, int life_w, int image_fd)
{
    pid_t g = fork();
    if (g < 0)
        return -1;
    if (g == 0)
        kbox_shared_keeper_guard(keeper_pid, life_w, image_fd);
    return 0;
}


static int kbox_shared_keeper_mode(const struct kbox_image_args *args)
{
    if (!kbox_lkl_shared_active() || !args)
        return 0;
    return args->syscall_mode == KBOX_SYSCALL_MODE_TRAP ||
           args->syscall_mode == KBOX_SYSCALL_MODE_REWRITE;
}

static int kbox_read_full(int fd, void *buf, size_t len)
{
    char *p = buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = read(fd, p + done, len - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        done += (size_t) n;
    }
    return (int) done;
}

/* Kernel-thread host process for shared-LKL trap/rewrite launches.
 *
 * LKL kernel threads live in the process that boots the kernel.  A forked
 * guest cannot take those pthreads with it, so the keeper boots the kernel
 * and stays alive while any guest process exists.  The life pipe is the
 * lifetime token: every guest process inherits its write end; the keeper
 * blocks reading the read end and halts the kernel only after the last
 * guest (including SIGKILLed ones) has closed it.
 */
static struct kbox_net_slot_state *g_net_slot_state;

static inline void kbox_net_slot_set_state(int slot,
                                           enum kbox_net_slot_lifecycle st)
{
    kbox_net_slot_pool_set_state(g_net_slot_state, slot, st);
}

static int kbox_net_slot_alloc(void)
{
    return kbox_net_slot_pool_alloc(g_net_slot_state, kbox_net_pool_count());
}

static void kbox_net_slot_release(int slot)
{
    kbox_net_slot_pool_release(g_net_slot_state, slot);
}

enum kbox_keeper_phase {
    KBOX_KEEPER_BOOTING = 0,
    KBOX_KEEPER_DISK_ADDED,
    KBOX_KEEPER_NET_ADDED,
    KBOX_KEEPER_KERNEL_BOOTED,
    KBOX_KEEPER_READY,
    KBOX_KEEPER_SERVING,
    KBOX_KEEPER_IDLE,
    KBOX_KEEPER_SHUTDOWN,
    KBOX_KEEPER_FAILED,
};

__attribute__((noreturn)) static void kbox_shared_keeper_main(
    const struct kbox_image_args *args,
    int image_fd,
    const struct kbox_bind_spec *bind_specs,
    int bind_count,
    int boot_fd,
    int life_fd)
{
    struct lkl_disk disk;
    int disk_id;
    char mount_buf[256];
    char opts_buf[1024];
    const char *opts;
    const char *fs_type;
    const char *work_dir;
    const struct kbox_sysnrs *sysnrs = NULL;
    uid_t override_uid = (uid_t) -1;
    gid_t override_gid = (gid_t) -1;
    struct kbox_shared_boot_msg msg = {-1, 0};
    enum kbox_keeper_phase keeper_phase = KBOX_KEEPER_BOOTING;
    long ret;

    (void) signal(SIGPIPE, SIG_IGN);
    kbox_lkl_shared_child_reset();
    if (!g_net_slot_state) {
        g_net_slot_state = mmap(NULL, sizeof(*g_net_slot_state),
                                PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (g_net_slot_state == MAP_FAILED) {
            g_net_slot_state = NULL;
        } else {
            g_net_slot_state->lock = 0;
            g_net_slot_state->used = 0;
            memset((void *) g_net_slot_state->state, 0,
                   sizeof(g_net_slot_state->state));
        }
    }

    fs_type = args->fs_type ? args->fs_type : "ext4";
    work_dir = args->work_dir ? args->work_dir : "/";

    memset(&disk, 0, sizeof(disk));
    disk.dev = NULL;
    disk.fd = image_fd;
    disk.ops = &lkl_dev_blk_ops;
    disk_id = lkl_disk_add(&disk);
    if (disk_id < 0) {
        fprintf(stderr, "lkl_disk_add: %s (%d)\n",
                kbox_err_text((long) disk_id), disk_id);
        goto fail;
    }
    keeper_phase = KBOX_KEEPER_DISK_ADDED;
    if (args->net) {
        if (kbox_net_add_device() < 0)
            goto fail;
        keeper_phase = KBOX_KEEPER_NET_ADDED;
    }
    if (kbox_boot_kernel(args->cmdline) < 0)
        goto fail;
    keeper_phase = KBOX_KEEPER_KERNEL_BOOTED;

    opts = join_mount_opts(args, opts_buf, sizeof(opts_buf));
    if (!opts)
        goto fail;
    ret = lkl_mount_dev((unsigned) disk_id, args->part, fs_type, 0,
                        opts[0] ? opts : NULL, mount_buf, sizeof(mount_buf));
    if (ret < 0) {
        fprintf(stderr, "lkl_mount_dev: %s (%ld)\n", kbox_err_text(ret), ret);
        goto fail;
    }
    sysnrs = detect_sysnrs();
    if (!sysnrs) {
        fprintf(stderr, "detect_sysnrs failed\n");
        goto fail;
    }
    ret = kbox_lkl_chroot(sysnrs, mount_buf);
    if (ret < 0) {
        fprintf(stderr, "chroot(%s): %s\n", mount_buf, kbox_err_text(ret));
        goto fail;
    }
    if (args->recommended || args->system_root) {
        if (kbox_apply_recommended_mounts(sysnrs, args->mount_profile) < 0)
            goto fail;
    }
    if (bind_count > 0) {
        if (kbox_apply_bind_mounts(sysnrs, bind_specs, bind_count) < 0)
            goto fail;
    }
    ret = kbox_lkl_chdir(sysnrs, work_dir);
    if (ret < 0) {
        fprintf(stderr, "chdir(%s): %s\n", work_dir, kbox_err_text(ret));
        goto fail;
    }
    if (args->change_id) {
        if (kbox_parse_change_id(args->change_id, &override_uid,
                                 &override_gid) < 0)
            goto fail;
    }
    {
        int root_id = args->root_id || args->system_root;
        if (kbox_apply_guest_identity(sysnrs, root_id, override_uid,
                                      override_gid) < 0)
            goto fail;
    }
    if (args->net) {
        if (kbox_net_configure(sysnrs) < 0)
            goto fail;
    }

    msg.rc = 0;
    msg.err = 0;
    if (write(boot_fd, &msg, sizeof(msg)) != (ssize_t) sizeof(msg)) {
        msg.rc = -1;
        goto fail;
    }
    close(boot_fd);
    boot_fd = -1;
    keeper_phase = KBOX_KEEPER_READY;

    if (getenv("KBOX_SHARED_FORK_PROBE")) {
        struct timespec p0, p1;
        clock_gettime(CLOCK_MONOTONIC, &p0);
        pid_t cp = fork();
        if (cp == 0) {
            kbox_lkl_shared_child_reset();
            long gp = kbox_lkl_getuid(sysnrs);
            _exit(gp >= 0 ? 0 : 2);
        }
        int st = 0;
        if (cp > 0)
            (void) waitpid(cp, &st, 0);
        clock_gettime(CLOCK_MONOTONIC, &p1);
        long us = (long) ((p1.tv_sec - p0.tv_sec) * 1000000L +
                          (p1.tv_nsec - p0.tv_nsec) / 1000L);
        int lf = open("/tmp/.kbox-fork-probe.log",
                      O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (lf >= 0) {
            char lb[160];
            int ln = snprintf(lb, sizeof(lb), "fork_us=%ld status=%d\n", us, st);
            if (ln > 0) { ssize_t wr = write(lf, lb, (size_t) ln); (void) wr; }
            close(lf);
        }
    }

    {
        const char *sockpath = getenv("KBOX_SHARED_KEEPER_SOCK");
        int lfd = -1;
        long idle_secs = 60;
        const char *iv = getenv("KBOX_SHARED_KEEPER_IDLE");
        if (iv && *iv) idle_secs = atol(iv);
        if (sockpath && *sockpath) {
            struct sockaddr_un sa;
            memset(&sa, 0, sizeof(sa));
            sa.sun_family = AF_UNIX;
            if (strlen(sockpath) < sizeof(sa.sun_path)) {
                lfd = socket(AF_UNIX, SOCK_STREAM, 0);
            }
            if (lfd >= 0) {
                snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sockpath);
                unlink(sockpath);
                if (bind(lfd, (struct sockaddr *) &sa, sizeof(sa)) == 0 &&
                    listen(lfd, 16) == 0) {
                    chmod(sockpath, 0600);
                } else {
                    close(lfd); lfd = -1;
                }
            }
        }
        time_t last_activity = time(NULL);
        keeper_phase = KBOX_KEEPER_SERVING;
        for (;;) {
            (void) waitpid(-1, NULL, WNOHANG);
            struct pollfd pf[2];
            pf[0].fd = keeper_phase != KBOX_KEEPER_IDLE ? life_fd : -1;
            pf[0].events = POLLIN;
            int nf = 1;
            if (lfd >= 0) { pf[1].fd = lfd; pf[1].events = POLLIN; nf = 2; }
            int pr = poll(pf, (nfds_t) nf, 500);
            if (pr < 0 && errno == EINTR) continue;
            if (pr < 0) break;
            if (keeper_phase != KBOX_KEEPER_IDLE &&
                (pf[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                char c;
                ssize_t rn = read(life_fd, &c, 1);
                if (rn <= 0) { close(life_fd); life_fd = -1; keeper_phase = KBOX_KEEPER_IDLE; }
            }
            if (lfd >= 0 && nf == 2 && (pf[1].revents & POLLIN)) {
                int cfd = accept(lfd, NULL, NULL);
                if (cfd >= 0) {
                    last_activity = time(NULL);
                    char buf[32768];
                    struct msghdr mh; memset(&mh, 0, sizeof(mh));
                    struct iovec iov = { buf, sizeof(buf) };
                    char cbuf[CMSG_SPACE(sizeof(int) * 3)];
                    mh.msg_iov = &iov; mh.msg_iovlen = 1;
                    mh.msg_control = cbuf; mh.msg_controllen = sizeof(cbuf);
                    ssize_t rn = recvmsg(cfd, &mh, 0);
                    int sfds[3] = {-1, -1, -1};
                    if (rn > 4) {
                        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
                            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                                cm->cmsg_len >= CMSG_LEN(sizeof(int) * 3))
                                memcpy(sfds, CMSG_DATA(cm), sizeof(int) * 3);
                        }
                        pid_t cp = fork();
                        if (cp == 0) {
                            /* Reset inherited M1 TLS identity/task pointer: this
                             * server child calls LKL (recover/retire) on the
                             * killed-isolated path and must not reuse the
                             * keeper main thread's host task record. */
                            kbox_lkl_shared_child_reset();
#define KEEPER_REQ_BAD() do { int badrc_ = 125; \
    ssize_t wr_ = write(cfd, &badrc_, sizeof(badrc_)); (void) wr_; \
    _exit(125); } while (0)
                            for (int k = 0; k < 3; k++)
                                if (sfds[k] >= 0) (void) dup2(sfds[k], k);
                            for (int k = 0; k < 3; k++)
                                if (sfds[k] > 2) close(sfds[k]);
                            if (lfd >= 0) close(lfd);
                            if (life_fd >= 0) close(life_fd);
                            setenv("KBOX_SHARED_KEEPER_CHILD", "1", 1);
                            struct kbox_image_args ca = *args;
                            char cmdbuf[2049];
                            char abuf[32][512];
                            const char *aptr[32] = {0};
                            uint32_t clen = 0, acnt = 0, acnt_used = 0;
                            size_t off = 0;
                            if (rn < 4) KEEPER_REQ_BAD();
                            memcpy(&clen, buf, 4); off = 4;
                            if (clen > 2048 || off + clen + 4 > (size_t) rn)
                                KEEPER_REQ_BAD();
                            memcpy(cmdbuf, buf + off, clen); cmdbuf[clen] = 0; off += clen;
                            memcpy(&acnt, buf + off, 4); off += 4;
                            if (acnt > 16) KEEPER_REQ_BAD();
                            for (uint32_t ai = 0; ai < acnt; ai++) {
                                if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                                uint32_t al = 0; memcpy(&al, buf + off, 4); off += 4;
                                if (al > 510 || off + al > (size_t) rn) KEEPER_REQ_BAD();
                                memcpy(abuf[ai], buf + off, al); abuf[ai][al] = 0; off += al;
                                aptr[acnt_used++] = abuf[ai];
                            }
                            char wdbuf[512] = "/";
                            char ebuf[32][320];
                            uint32_t wl = 0, ecnt = 0;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&wl, buf + off, 4); off += 4;
                            if (wl > 510 || off + wl > (size_t) rn) KEEPER_REQ_BAD();
                            if (wl) { memcpy(wdbuf, buf + off, wl); wdbuf[wl] = 0; off += wl; }
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&ecnt, buf + off, 4); off += 4;
                            if (ecnt > 32) KEEPER_REQ_BAD();
                            for (uint32_t ei = 0; ei < ecnt; ei++) {
                                if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                                uint32_t el = 0; memcpy(&el, buf + off, 4); off += 4;
                                if (el > 318 || off + el > (size_t) rn) KEEPER_REQ_BAD();
                                memcpy(ebuf[ei], buf + off, el); ebuf[ei][el] = 0; off += el;
                            }
                            uint32_t timeout_ms = 0, req_mode = 0xffffffffu;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&timeout_ms, buf + off, 4); off += 4;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&req_mode, buf + off, 4); off += 4;
                            char bbuf[KBOX_MAX_BIND_MOUNTS][512];
                            const char *bptr[KBOX_MAX_BIND_MOUNTS] = {0};
                            uint32_t bcnt = 0, bcnt_used = 0;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&bcnt, buf + off, 4); off += 4;
                            if (bcnt > KBOX_MAX_BIND_MOUNTS) KEEPER_REQ_BAD();
                            for (uint32_t bi = 0; bi < bcnt; bi++) {
                                if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                                uint32_t bl = 0; memcpy(&bl, buf + off, 4); off += 4;
                                if (bl > 510 || off + bl > (size_t) rn) KEEPER_REQ_BAD();
                                memcpy(bbuf[bi], buf + off, bl); bbuf[bi][bl] = 0; off += bl;
                                bptr[bcnt_used++] = bbuf[bi];
                            }
                            ca.bind_mount_count = 0;
                            for (uint32_t bi = 0; bi < bcnt_used; bi++) {
                                ca.bind_mounts[ca.bind_mount_count++] = bptr[bi];
                            }
                            uint32_t netf = args->net ? 1u : 0u;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&netf, buf + off, 4); off += 4;
                            ca.net = netf ? true : false;
                            uint32_t idf = 0;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&idf, buf + off, 4); off += 4;
                            ca.root_id = (idf & 1u) ? true : false;
                            ca.normalize = (idf & 2u) ? true : false;
                            char cidbuf[80] = "";
                            uint32_t cidl = 0;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&cidl, buf + off, 4); off += 4;
                            if (cidl > 64 || off + cidl > (size_t) rn) KEEPER_REQ_BAD();
                            if (cidl) { memcpy(cidbuf, buf + off, cidl); cidbuf[cidl] = 0; off += cidl; }
                            ca.change_id = cidbuf[0] ? cidbuf : NULL;
                            uint32_t iso = 0;
                            if (off + 4 > (size_t) rn) KEEPER_REQ_BAD();
                            memcpy(&iso, buf + off, 4); off += 4;
                            ca.net_isolated = iso ? true : false;
                            if (ca.net_isolated) {
                                ca.net = true;
                                setenv("KBOX_NET_ISOLATED", "1", 1);
                            }
                            ca.command = cmdbuf;
                            ca.extra_argc = (int) acnt_used;
                            ca.extra_args = acnt_used ? (const char *const *) aptr : NULL;
                            ca.work_dir = wdbuf;
                            if (ecnt > 0) {
                                clearenv();
                                for (uint32_t ei = 0; ei < ecnt; ei++) {
                                    char *eq = strchr(ebuf[ei], '=');
                                    if (eq) { *eq = 0; setenv(ebuf[ei], eq + 1, 1); }
                                }
                                setenv("KBOX_SHARED_KEEPER_CHILD", "1", 1);
                                setenv("KBOX_SHARED_LKL", "1", 1);
                            }
                            if (wdbuf[0]) setenv("PWD", wdbuf, 1);
                            if (req_mode <= (uint32_t) KBOX_SYSCALL_MODE_REWRITE)
                                ca.syscall_mode = (enum kbox_syscall_mode) req_mode;
                            int iso_slot = -1;
                            if (ca.net_isolated) {
                                iso_slot = kbox_net_slot_alloc();
                                if (iso_slot > 0) {
                                    char slbuf[16];
                                    snprintf(slbuf, sizeof(slbuf), "%d", iso_slot);
                                    setenv("KBOX_NET_SLOT", slbuf, 1);
                                }
                            }
                            int gp_killed = 0;
                            pid_t gp = fork();
                            if (gp == 0) {
                                int crc = kbox_run_image(&ca);
                                kbox_lkl_shared_release_stack();
                                _exit(crc < 0 ? 1 : crc);
                            }
                            int st = 0, gone = 0;
                            if (iso_slot > 0)
                                kbox_net_slot_set_state(iso_slot, KBOX_NET_SLOT_ATTACHED);
                            struct timespec ts0; clock_gettime(CLOCK_MONOTONIC, &ts0);
                            for (;;) {
                                pid_t wr = waitpid(gp, &st, WNOHANG);
                                if (wr == gp) break;
                                if (wr < 0) { gone = 1; break; }
                                int wait_ms = 100;
                                if (timeout_ms) {
                                    struct timespec tsn; clock_gettime(CLOCK_MONOTONIC, &tsn);
                                    long el = (long)((tsn.tv_sec - ts0.tv_sec) * 1000L +
                                                     (tsn.tv_nsec - ts0.tv_nsec) / 1000000L);
                                    if (el >= (long) timeout_ms) {
                                        (void) kill(gp, SIGKILL);
                                        gp_killed = 1;
                                        (void) waitpid(gp, &st, 0);
                                        st = 124 << 8;
                                        break;
                                    }
                                    if ((long) timeout_ms - el < wait_ms) wait_ms = (int)((long) timeout_ms - el);
                                }
                                struct pollfd pc = { cfd, POLLHUP | POLLERR, 0 };
                                int pollrc = poll(&pc, 1, wait_ms);
                                if (pollrc > 0 && (pc.revents & (POLLHUP | POLLERR))) {
                                    (void) kill(gp, SIGKILL);
                                    gp_killed = 1;
                                    (void) waitpid(gp, &st, 0);
                                    gone = 1;
                                    break;
                                }
                            }
                            int code = WIFEXITED(st) ? WEXITSTATUS(st)
                                      : (WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 1);
                            if (iso_slot > 0) {
                                extern int kbox_net_recover_slot(int, const struct kbox_sysnrs *);
                                kbox_net_slot_set_state(iso_slot, KBOX_NET_SLOT_RECOVERING);
                                void *dead_task = NULL;
                                if (g_net_slot_state)
                                    dead_task = __atomic_exchange_n(
                                        &g_net_slot_state->host_task[iso_slot], NULL,
                                        __ATOMIC_ACQ_REL);
                                /* Always move the slot netdev back to init_net.
                                 * Normally the guest's leave hook already did it
                                 * (0x89fd returns 0 when the dev is already in
                                 * init_net); this also covers guests that drop
                                 * privileges before exit, where the leave ioctl
                                 * is denied by the LKL capability guard. */
                                (void) kbox_net_recover_slot(iso_slot, sysnrs);
                                if (gp_killed || WIFSIGNALED(st)) {
                                    if (dead_task)
                                        (void) kbox_lkl_shared_retire_task_ptr(dead_task);
                                }
                                kbox_lkl_shared_retire_host_task();
                                kbox_net_slot_release(iso_slot);
                            }
                            if (!gone) {
                                ssize_t wr = write(cfd, &code, sizeof(code));
                                (void) wr;
                            }
                            /* The request guest is reaped: its shared LKL
                             * stack slices are no longer referenced, and this
                             * server child's own slice (recover/retire path)
                             * is released before exit too. */
                            kbox_lkl_shared_release_stack_pid(gp);
                            kbox_lkl_shared_release_stack();
                            _exit(code);
                        }
                        for (int k = 0; k < 3; k++) if (sfds[k] >= 0) close(sfds[k]);
                        close(cfd);
                    } else {
                        close(cfd);
                    }
                }
            }
            if (keeper_phase == KBOX_KEEPER_IDLE && lfd >= 0) {
                time_t now = time(NULL);
                if (now - last_activity >= idle_secs) break;
            }
            if (keeper_phase == KBOX_KEEPER_IDLE && lfd < 0) break;
        }
        if (lfd >= 0) { close(lfd); if (sockpath) unlink(sockpath); }
    }
    keeper_phase = KBOX_KEEPER_SHUTDOWN;
    if (sysnrs)
        (void) kbox_lkl_sync(sysnrs);
    if (args->net)
        kbox_net_cleanup();
    kbox_halt_kernel();
    _exit(0);

fail:
    {
        enum kbox_keeper_phase fail_phase = keeper_phase;
        keeper_phase = KBOX_KEEPER_FAILED;
        msg.rc = -1;
    msg.err = errno;
    if (boot_fd >= 0) {
        ssize_t wr = write(boot_fd, &msg, sizeof(msg));
        (void) wr;
        (void) close(boot_fd);
    }
    (void) close(life_fd);
        if (args->net && fail_phase >= KBOX_KEEPER_NET_ADDED)
            kbox_net_cleanup();
        if (fail_phase >= KBOX_KEEPER_KERNEL_BOOTED)
            (void) kbox_halt_kernel();
        _exit(1);
    }
}

static int kbox_supervisor_vm_prepare(const struct kbox_image_args *args)
{
    const char *v = getenv("KBOX_SUPERVISOR_VM");
    int auto_mode;
    int require;
    int supported = 0;

    if (v && *v && (strcmp(v, "0") == 0 || strcmp(v, "off") == 0))
        return 0;
    auto_mode = (!v || !*v || strcmp(v, "auto") == 0);
    if (!auto_mode && strcmp(v, "require") != 0 && strcmp(v, "1") != 0) {
        fprintf(stderr,
                "kbox: invalid KBOX_SUPERVISOR_VM=%s (use off|auto|require)\n",
                v);
        return -1;
    }
    require = v && strcmp(v, "require") == 0;
#if defined(__x86_64__)
    supported = args && args->syscall_mode == KBOX_SYSCALL_MODE_SECCOMP &&
                kbox_lkl_shared_active();
#endif
    if (!supported) {
        if (require) {
            fprintf(stderr,
                    "kbox: KBOX_SUPERVISOR_VM=require requires "
                    "--syscall-mode=seccomp with shared LKL on x86_64\n");
            return -1;
        }
        (void) setenv("KBOX_SUPERVISOR_VM", "0", 1);
        return 0;
    }
    if (auto_mode)
        (void) setenv("KBOX_SUPERVISOR_VM", "1", 1);
    return 0;
}

int kbox_run_image(const struct kbox_image_args *args)
{
    (void) kbox_state_slot_init();

    /* Block SIGCHLD before any kbox helper thread (e.g. SLIRP's event loop
     * and RX reader, created before kbox_boot_kernel) exists.  The seccomp
     * supervisor relies on SIGCHLD being blocked in every thread so its
     * signalfd sees ptrace stop notifications; an unblocked helper thread
     * can absorb the process-directed SIGCHLD and drop it, stalling ptrace
     * fork/exit reaping.  kbox_boot_kernel repeats this idempotently for
     * threads created later (LKL kernel threads). */
    {
        sigset_t chld_mask;

        sigemptyset(&chld_mask);
        sigaddset(&chld_mask, SIGCHLD);
        (void) sigprocmask(SIG_BLOCK, &chld_mask, NULL);
    }

    if (kbox_lkl_shared_prepare() < 0)
        return -1;

    {
        pid_t tracer = kbox_external_tracer_pid();

        if (tracer > 0)
            fprintf(stderr,
                    "kbox: note: an external tracer (pid %d) owns this process. "
                    "It consumes syscalls before seccomp sees them, so guest "
                    "execve is not intercepted and fork+exec of guest binaries "
                    "will fail with ENOENT; fork without exec is unaffected.\n",
                    (int) tracer);
    }


    const char *root_path;
    int image_fd;
    struct lkl_disk disk;
    int disk_id;
    char mount_buf[256];
    char opts_buf[1024];
    const char *opts;
    const char *fs_type;
    const char *work_dir;
    const char *command;
    const struct kbox_sysnrs *sysnrs = NULL;
    enum kbox_syscall_mode probe_mode;
    long ret;
    struct kbox_bind_spec bind_specs[KBOX_MAX_BIND_MOUNTS];
    int bind_count = 0;
    int i;
    uid_t override_uid = (uid_t) -1;
    gid_t override_gid = (gid_t) -1;
    int rewrite_requested = 0;
    int shared_keeper = 0;
    int keeper_life_w = -1;
    enum kbox_launch_strategy_state launch_strategy =
        KBOX_LAUNCH_SELECTING;

    /* Per-request net gate for seccomp supervisor path. */
    setenv("KBOX_NET_ALLOWED", args->net ? "1" : "0", 1);

    /* Resolve parameters with defaults. */
    root_path = select_root_path(args);
    if (!root_path)
        return -1;
    {
        uint64_t h = 1469598103934665603ULL;
        for (const char *cp = root_path; *cp; cp++) {
            h ^= (unsigned char) *cp;
            h *= 1099511628211ULL;
        }
        struct stat st;
        if (stat(root_path, &st) == 0) {
            h ^= (uint64_t) st.st_dev;
            h *= 1099511628211ULL;
            h ^= (uint64_t) st.st_ino;
            h *= 1099511628211ULL;
            h ^= (uint64_t) st.st_size;
            h *= 1099511628211ULL;
        }
        char skbuf[32];
        snprintf(skbuf, sizeof(skbuf), "%016llx", (unsigned long long) h);
        setenv("KBOX_SHADOW_SHARE_KEY", skbuf, 1);
        {
            const char *ak = getenv("KBOX_SHARED_KEEPER");
            const char *sp = getenv("KBOX_SHARED_KEEPER_SOCK");
            if (ak && *ak && strcmp(ak, "0") != 0 && (!sp || !*sp)) {
                char spb[128];
                snprintf(spb, sizeof(spb),
                         "/tmp/.kbox-shared-keeper-%s.sock", skbuf);
                setenv("KBOX_SHARED_KEEPER_SOCK", spb, 1);
            }
        }
    }

    {
        const char *sockpath = getenv("KBOX_SHARED_KEEPER_SOCK");
        if (sockpath && *sockpath && !getenv("KBOX_SHARED_KEEPER_CHILD") &&
            !getenv("KBOX_SHARED_KEEPER_SERVER")) {
            int fd = socket(AF_UNIX, SOCK_STREAM, 0);
            struct sockaddr_un sa;
            memset(&sa, 0, sizeof(sa));
            sa.sun_family = AF_UNIX;
            int sockpath_ok = strlen(sockpath) < sizeof(sa.sun_path);
            if (sockpath_ok)
                snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sockpath);
            if (fd >= 0 && sockpath_ok &&
                connect(fd, (struct sockaddr *) &sa, sizeof(sa)) == 0) {
                const char *cmd = args->command ? args->command : "/bin/sh";
                char buf[32768]; size_t pos = 0;
                enum { TAIL_RESERVE = 1024 };
                size_t clen0 = strlen(cmd);
                if (clen0 > 2048) { close(fd); return 124; }
                uint32_t l = (uint32_t) clen0;
                memcpy(buf + pos, &l, 4); pos += 4;
                memcpy(buf + pos, cmd, l); pos += l;
                uint32_t ac = (uint32_t) (args->extra_argc > 0 ? args->extra_argc : 0);
                if (ac > 16) ac = 16;
                size_t acpos = pos;
                pos += 4;
                uint32_t ac_written = 0;
                for (uint32_t ai = 0; ai < ac && args->extra_args && args->extra_args[ai]; ai++) {
                    size_t al0 = strlen(args->extra_args[ai]);
                    if (al0 > 510) break;
                    uint32_t al = (uint32_t) al0;
                    if (pos + 4 + al > sizeof(buf) - TAIL_RESERVE) break;
                    memcpy(buf + pos, &al, 4); pos += 4;
                    memcpy(buf + pos, args->extra_args[ai], al); pos += al;
                    ac_written++;
                }
                memcpy(buf + acpos, &ac_written, 4);
                {
                    const char *wd = args->work_dir ? args->work_dir : "/";
                    size_t wl0 = strlen(wd);
                    if (wl0 > 510) wl0 = 510;
                    uint32_t wl = (uint32_t) wl0;
                    memcpy(buf + pos, &wl, 4); pos += 4;
                    memcpy(buf + pos, wd, wl); pos += wl;
                    extern char **environ;
                    uint32_t ec = 0; size_t ecpos = pos;
                    pos += 4;
                    for (char **ep = environ; ep && *ep && ec < 32; ep++) {
                        uint32_t el = (uint32_t) strlen(*ep);
                        if (el > 300 || pos + 4 + el > sizeof(buf) - TAIL_RESERVE) continue;
                        memcpy(buf + pos, &el, 4); pos += 4;
                        memcpy(buf + pos, *ep, el); pos += el;
                        ec++;
                    }
                    memcpy(buf + ecpos, &ec, 4);
                    const char *tv = getenv("KBOX_KEEPER_TIMEOUT_MS");
                    uint32_t tmo = (uint32_t) (tv ? atol(tv) : 0);
                    memcpy(buf + pos, &tmo, 4); pos += 4;
                    uint32_t sm = (uint32_t) args->syscall_mode;
                    memcpy(buf + pos, &sm, 4); pos += 4;
                    uint32_t bc = 0;
                    size_t bcpos = pos;
                    pos += 4;
                    for (int bi = 0; bi < args->bind_mount_count && bi < KBOX_MAX_BIND_MOUNTS; bi++) {
                        const char *bs = args->bind_mounts[bi];
                        if (!bs) continue;
                        uint32_t bl = (uint32_t) strlen(bs);
                        if (bl > 500 || pos + 4 + bl > sizeof(buf) - TAIL_RESERVE) break;
                        memcpy(buf + pos, &bl, 4); pos += 4;
                        memcpy(buf + pos, bs, bl); pos += bl;
                        bc++;
                    }
                    memcpy(buf + bcpos, &bc, 4);
                    uint32_t nf = args->net ? 1u : 0u;
                    memcpy(buf + pos, &nf, 4); pos += 4;
                    uint32_t idf = 0;
                    if (args->root_id) idf |= 1u;
                    if (args->normalize) idf |= 2u;
                    memcpy(buf + pos, &idf, 4); pos += 4;
                    const char *cid = args->change_id ? args->change_id : "";
                    uint32_t cidl = (uint32_t) strlen(cid);
                    if (cidl > 64) cidl = 64;
                    memcpy(buf + pos, &cidl, 4); pos += 4;
                    if (cidl) { memcpy(buf + pos, cid, cidl); pos += cidl; }
                    uint32_t iso = (args->net_isolated || getenv("KBOX_NET_ISOLATED")) ? 1u : 0u;
                    memcpy(buf + pos, &iso, 4); pos += 4;
                }
                struct msghdr mh; memset(&mh, 0, sizeof(mh));
                struct iovec iov = { buf, pos };
                char cbuf[CMSG_SPACE(sizeof(int) * 3)];
                memset(cbuf, 0, sizeof(cbuf));
                mh.msg_iov = &iov; mh.msg_iovlen = 1;
                mh.msg_control = cbuf; mh.msg_controllen = sizeof(cbuf);
                struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
                cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS;
                cm->cmsg_len = CMSG_LEN(sizeof(int) * 3);
                int sfds[3] = {0, 1, 2};
                memcpy(CMSG_DATA(cm), sfds, sizeof(int) * 3);
                (void) sendmsg(fd, &mh, 0);
                int st = 0;
                ssize_t rd = read(fd, &st, sizeof(st));
                (void) rd;
                close(fd);
                return st;
            }
            if (fd >= 0) close(fd);
        }
    }

    fs_type = args->fs_type ? args->fs_type : "ext4";
    work_dir = args->work_dir ? args->work_dir : "/";
    command = args->command ? args->command : "/bin/sh";
    probe_mode = args->syscall_mode;
    rewrite_requested = args->syscall_mode == KBOX_SYSCALL_MODE_REWRITE;
    setenv("KBOX_SYSCALL_MODE", kbox_syscall_mode_name(args->syscall_mode), 1);

    if (getenv("KBOX_SHARED_KEEPER_CHILD")) {
        kbox_lkl_shared_child_reset();
        sysnrs = detect_sysnrs();
        if (!sysnrs) return -1;
        bind_count = 0;
        for (i = 0; i < args->bind_mount_count && i < KBOX_MAX_BIND_MOUNTS; i++) {
            if (!args->bind_mounts[i]) continue;
            if (kbox_parse_bind_spec(args->bind_mounts[i], &bind_specs[i]) < 0)
                return -1;
            bind_count++;
        }
        shared_keeper = 1;
        probe_mode = args->syscall_mode;
        rewrite_requested = args->syscall_mode == KBOX_SYSCALL_MODE_REWRITE;
        if (args->change_id) {
            if (kbox_parse_change_id(args->change_id, &override_uid, &override_gid) < 0)
                return -1;
        }
        if (kbox_apply_guest_identity(sysnrs, args->root_id || args->system_root,
                                      override_uid, override_gid) < 0)
            return -1;
        if (bind_count > 0) {
            long ur = kbox_lkl_unshare(sysnrs, 0x00020000L /* CLONE_NEWNS */);
            if (ur < 0) {
                fprintf(stderr, "keeper child unshare(CLONE_NEWNS): %s\n",
                        kbox_err_text(ur));
                return -1;
            }
            if (kbox_apply_bind_mounts(sysnrs, bind_specs, bind_count) < 0)
                return -1;
        }
        if (args->net_isolated) {
            const char *sv = getenv("KBOX_NET_SLOT");
            int slot = (sv && *sv) ? atoi(sv) : -1;
            int pool = kbox_net_pool_count();
            if (pool < 1) pool = 1;
            if (slot < 1 || slot >= pool) {
                fprintf(stderr, "kbox: isolated netns: no free netdev slot (slot=%d pool=%d)\n", slot, pool);
                return -1;
            }
            if (kbox_net_attach_slot_current_ns(slot, sysnrs) < 0)
                return -1;
            if (g_net_slot_state && slot > 0 && slot < 32)
                __atomic_store_n(&g_net_slot_state->host_task[slot],
                                 kbox_lkl_shared_current_host_task(),
                                 __ATOMIC_RELEASE);
        }
        if (work_dir && *work_dir)
            (void) kbox_lkl_chdir(sysnrs, work_dir);
        goto keeper_booted;
    }

    kbox_syscall_trap_enable_handler_trace(
        getenv("KBOX_HANDLER_TRACE") != NULL);

    if (getenv("KBOX_MODE_DEBUG"))
        fprintf(stderr, "MODEDBG mode=%s rewrite_requested=%d command=%s net=%d\n",
                kbox_syscall_mode_name(args->syscall_mode), rewrite_requested,
                command, args->net);

    /* AUTO enables rewrite analysis for non-shell commands so the
     * auto_prefers_userspace_fast_path() selection function can see the
     * exec_report and make an informed decision.  Shell commands always
     * fall back to seccomp (fork coherence), so skip the analysis.
     */
    if (args->syscall_mode == KBOX_SYSCALL_MODE_AUTO) {
#if KBOX_AUTO_ENABLE_USERSPACE_FAST_PATH
        if (!is_shell_command(command) && !args->net)
            rewrite_requested = 1;
#else
        /* On current x86_64 and aarch64 builds, AUTO is intentionally
         * pinned to seccomp. Skip rewrite/trap analysis entirely and probe
         * the supervisor path directly so startup does not do dead work or
         * print duplicate probe messages.
         */
        probe_mode = KBOX_SYSCALL_MODE_SECCOMP;
#endif
    }

    /* Parse bind mount specs. */
    for (i = 0; i < args->bind_mount_count; i++) {
        if (kbox_parse_bind_spec(args->bind_mounts[i], &bind_specs[i]) < 0)
            return -1;
        bind_count++;
    }

    /* Open image file. */
    image_fd = open(root_path, O_RDWR);
    if (image_fd < 0) {
        fprintf(stderr, "open(%s): %s\n", root_path, strerror(errno));
        return -1;
    }

    if (kbox_shared_keeper_mode(args)) {
        int boot_pipe[2];
        int life_pipe[2];
        pid_t keeper_pid;
        struct kbox_shared_boot_msg bmsg;

        if (pipe(boot_pipe) < 0 || pipe(life_pipe) < 0) {
            fprintf(stderr, "kbox: shared LKL keeper pipes failed: %s\n",
                    strerror(errno));
            return -1;
        }
        keeper_pid = fork();
        if (keeper_pid < 0) {
            fprintf(stderr, "kbox: shared LKL keeper fork failed: %s\n",
                    strerror(errno));
            return -1;
        }
        if (keeper_pid == 0) {
            close(boot_pipe[0]);
            close(life_pipe[1]);
            kbox_shared_keeper_main(args, image_fd, bind_specs, bind_count,
                                    boot_pipe[1], life_pipe[0]);
        }
        close(boot_pipe[1]);
        close(life_pipe[0]);
        keeper_life_w = life_pipe[1];
        if (kbox_read_full(boot_pipe[0], &bmsg, sizeof(bmsg)) !=
            (int) sizeof(bmsg)) {
            fprintf(stderr, "kbox: shared LKL keeper boot handshake failed\n");
            close(boot_pipe[0]);
            close(keeper_life_w);
            return -1;
        }
        close(boot_pipe[0]);
        if (bmsg.rc != 0) {
            fprintf(stderr,
                    "kbox: shared LKL keeper boot failed (errno=%d: %s)\n",
                    (int) bmsg.err, strerror((int) bmsg.err));
            close(keeper_life_w);
            (void) waitpid(keeper_pid, NULL, 0);
            return -1;
        }
        if (kbox_spawn_keeper_guard(keeper_pid, keeper_life_w, image_fd) < 0)
            fprintf(stderr, "kbox: shared keeper guard fork failed: %s\n",
                    strerror(errno));
        if (kbox_lkl_shared_map_kernel() < 0) {
            fprintf(stderr,
                    "kbox: shared LKL kernel memory mapping failed: %s\n",
                    strerror(errno));
            close(keeper_life_w);
            return -1;
        }
        sysnrs = detect_sysnrs();
        if (!sysnrs) {
            fprintf(stderr, "detect_sysnrs failed\n");
            close(keeper_life_w);
            return -1;
        }
        shared_keeper = 1;
        kbox_lkl_shared_keeper_mark();
        goto keeper_booted;
    }

    /* Register as LKL block device. */
    memset(&disk, 0, sizeof(disk));
    disk.dev = NULL;
    disk.fd = image_fd;
    disk.ops = &lkl_dev_blk_ops;

    disk_id = lkl_disk_add(&disk);
    if (disk_id < 0) {
        fprintf(stderr, "lkl_disk_add: %s (%d)\n",
                kbox_err_text((long) disk_id), disk_id);
        return -1;
    }

    /* Register netdev before boot (LKL probes during boot). */
    if (args->net) {
        if (kbox_net_add_device() < 0)
            return -1;
    }

    /* Boot the LKL kernel. */
    if (kbox_boot_kernel(args->cmdline) < 0) {
        if (args->net)
            kbox_net_cleanup();
        return -1;
    }

    /* Mount the filesystem. */
    opts = join_mount_opts(args, opts_buf, sizeof(opts_buf));
    if (!opts)
        goto err_post_boot;
    ret = lkl_mount_dev((unsigned) disk_id, args->part, fs_type, 0,
                        opts[0] ? opts : NULL, mount_buf, sizeof(mount_buf));
    if (ret < 0) {
        fprintf(stderr, "lkl_mount_dev: %s (%ld)\n", kbox_err_text(ret), ret);
        goto err_post_boot;
    }

    /* Detect syscall ABI. */
    sysnrs = detect_sysnrs();
    if (!sysnrs) {
        fprintf(stderr, "detect_sysnrs failed\n");
        goto err_post_boot;
    }

    /* Chroot into mountpoint. */
    ret = kbox_lkl_chroot(sysnrs, mount_buf);
    if (ret < 0) {
        fprintf(stderr, "chroot(%s): %s\n", mount_buf, kbox_err_text(ret));
        goto err_post_boot;
    }

    /* Recommended mounts. */
    if (args->recommended || args->system_root) {
        if (kbox_apply_recommended_mounts(sysnrs, args->mount_profile) < 0)
            goto err_post_boot;
    }

    /* Bind mounts. */
    if (bind_count > 0) {
        if (kbox_apply_bind_mounts(sysnrs, bind_specs, bind_count) < 0)
            goto err_post_boot;
    }

    /* Working directory. */
    ret = kbox_lkl_chdir(sysnrs, work_dir);
    if (ret < 0) {
        fprintf(stderr, "chdir(%s): %s\n", work_dir, kbox_err_text(ret));
        goto err_post_boot;
    }

    /* Identity. */
    if (args->change_id) {
        if (kbox_parse_change_id(args->change_id, &override_uid,
                                 &override_gid) < 0)
            goto err_post_boot;
    }

    {
        int root_id = args->root_id || args->system_root;
        if (kbox_apply_guest_identity(sysnrs, root_id, override_uid,
                                      override_gid) < 0)
            goto err_post_boot;
    }

keeper_booted:
    ;
    /* Probe host features.  Rewrite mode skips seccomp-specific probes. */
    double t_boot = kbox_timing_now();
    if (kbox_probe_host_features(probe_mode) < 0)
        goto err_post_boot;

    /* Networking: configure interface (optional). */
    if (args->net && !shared_keeper) {
        if (kbox_net_configure(sysnrs) < 0) {
            kbox_net_cleanup();
            goto err_post_boot;
        }
        if (getenv("KBOX_NET_NS_TEST")) {
            if (kbox_net_attach_slot_current_ns(1, sysnrs) < 0) {
                kbox_net_cleanup();
                goto err_post_boot;
            }
        }
    }    KBOX_TIMING_MARK("probes", t_boot);


    /* Web observatory (optional). */
    struct kbox_web_ctx *web_ctx = NULL;
#ifdef KBOX_HAS_WEB
    if (args->web || args->trace_format) {
        struct kbox_web_config wcfg;
        memset(&wcfg, 0, sizeof(wcfg));
        wcfg.enable_web = args->web;
        wcfg.port = args->web_port;
        wcfg.bind = args->web_bind;
        wcfg.guest_name = command;
        if (args->trace_format) {
            wcfg.enable_trace = 1;
            wcfg.trace_fd = STDERR_FILENO;
        }
        web_ctx = kbox_web_init(&wcfg, sysnrs);
        if (!web_ctx) {
            fprintf(stderr, "warning: failed to initialize web observatory\n");
            /* Non-fatal: continue without telemetry */
        }
    }
#endif

    /* Extract binary from LKL into memfd.
     *
     * The child process will exec via fexecve(memfd), because the binary lives
     * inside the LKL-mounted filesystem and does not exist on the host.
     *
     * For dynamically-linked binaries, ELF contains a PT_INTERP segment naming
     * the interpreter (e.g. /lib/ld-musl-x86_64.so.1). The host kernel resolves
     * PT_INTERP from the host VFS, not the LKL image, so the interpreter cannot
     * be found. Fix: extract the interpreter into a second memfd and patch
     * PT_INTERP in the main binary to /proc/self/fd/<interp_fd>. The kernel
     * opens /proc/self/fd/N during load_elf_binary (before close-on-exec), so
     * both memfds can keep MFD_CLOEXEC.
     */
    {
        long lkl_fd;
        int exec_memfd;
        int interp_memfd = -1;
        int rc = -1;
        struct kbox_loader_launch launch;

        memset(&launch, 0, sizeof(launch));

        if (kbox_supervisor_vm_prepare(args) < 0)
            goto err_net;

        lkl_fd = kbox_lkl_openat(sysnrs, AT_FDCWD_LINUX, command, O_RDONLY, 0);
        if (lkl_fd < 0) {
            fprintf(stderr, "cannot open %s in image: %s\n", command,
                    kbox_err_text(lkl_fd));
            goto err_net;
        }

        exec_memfd = kbox_shadow_create(sysnrs, lkl_fd);
        kbox_lkl_close(sysnrs, lkl_fd);

        if (exec_memfd < 0) {
            fprintf(stderr, "cannot create memfd for %s: %s\n", command,
                    strerror(-exec_memfd));
            goto err_net;
        }

        /* Check for PT_INTERP (dynamic binary). */
        {
            struct kbox_rewrite_report exec_report;
            struct kbox_rewrite_trampoline_probe exec_probe;
            const struct kbox_host_nrs *host_nrs = select_host_nrs();
            int scan_path_wrapper_candidates =
                args->verbose &&
                (rewrite_requested ||
                 args->syscall_mode == KBOX_SYSCALL_MODE_AUTO);
            int exec_report_ok = 0;
            int exec_has_stat_wrapper_fast_candidates = 0;
            int exec_has_open_wrapper_fast_candidates = 0;
            size_t exec_stat_wrapper_candidate_count = 0;
            size_t exec_open_wrapper_candidate_count = 0;
            size_t exec_stat_wrapper_direct_count = 0;
            size_t exec_open_wrapper_direct_count = 0;
            size_t exec_open_wrapper_cancel_count = 0;
            size_t exec_phase1_path_candidate_count = 0;
            unsigned char *elf_buf = NULL;
            size_t elf_buf_len = 0;
#if KBOX_AUTO_ENABLE_USERSPACE_FAST_PATH
            struct kbox_rewrite_report interp_report_outer;
            int interp_report_ok = 0;
#endif
            int interp_has_stat_wrapper_fast_candidates = 0;
            int interp_has_open_wrapper_fast_candidates = 0;
            size_t interp_stat_wrapper_candidate_count = 0;
            size_t interp_open_wrapper_candidate_count = 0;
            size_t interp_stat_wrapper_direct_count = 0;
            size_t interp_open_wrapper_direct_count = 0;
            size_t interp_open_wrapper_cancel_count = 0;
            size_t interp_phase1_path_candidate_count = 0;

            if (rewrite_requested &&
                kbox_rewrite_analyze_memfd(exec_memfd, &exec_report) == 0) {
                exec_report_ok = 1;

                if (args->verbose) {
                    fprintf(stderr,
                            "kbox: syscall rewrite analysis: %s: arch=%s "
                            "exec-segments=%zu candidates=%zu\n",
                            command, kbox_rewrite_arch_name(exec_report.arch),
                            exec_report.exec_segment_count,
                            exec_report.candidate_count);
                    if (kbox_rewrite_probe_trampoline(exec_report.arch,
                                                      &exec_probe) == 0) {
                        fprintf(stderr,
                                "kbox: rewrite trampoline probe: %s: "
                                "feasible=%s reason=%s\n",
                                kbox_rewrite_arch_name(exec_probe.arch),
                                exec_probe.feasible ? "yes" : "no",
                                exec_probe.reason ? exec_probe.reason : "?");
                    }
                }
            }
            if (scan_path_wrapper_candidates) {
                exec_has_stat_wrapper_fast_candidates =
                    memfd_has_stat_wrapper_fast_candidates(exec_memfd,
                                                           host_nrs);
                exec_has_open_wrapper_fast_candidates =
                    memfd_has_open_wrapper_fast_candidates(exec_memfd,
                                                           host_nrs);
                exec_stat_wrapper_candidate_count =
                    memfd_count_wrapper_family_candidates(
                        exec_memfd, host_nrs, KBOX_REWRITE_WRAPPER_FAMILY_STAT);
                exec_stat_wrapper_direct_count =
                    memfd_count_wrapper_family_candidates_by_kind(
                        exec_memfd, host_nrs, KBOX_REWRITE_WRAPPER_FAMILY_STAT,
                        KBOX_REWRITE_WRAPPER_CANDIDATE_DIRECT);
                exec_open_wrapper_candidate_count =
                    memfd_count_wrapper_family_candidates(
                        exec_memfd, host_nrs, KBOX_REWRITE_WRAPPER_FAMILY_OPEN);
                exec_open_wrapper_direct_count =
                    memfd_count_wrapper_family_candidates_by_kind(
                        exec_memfd, host_nrs, KBOX_REWRITE_WRAPPER_FAMILY_OPEN,
                        KBOX_REWRITE_WRAPPER_CANDIDATE_DIRECT);
                exec_open_wrapper_cancel_count =
                    memfd_count_wrapper_family_candidates_by_kind(
                        exec_memfd, host_nrs, KBOX_REWRITE_WRAPPER_FAMILY_OPEN,
                        KBOX_REWRITE_WRAPPER_CANDIDATE_SYSCALL_CANCEL);
                exec_phase1_path_candidate_count =
                    memfd_count_phase1_path_candidates(exec_memfd, host_nrs);
                maybe_log_wrapper_family_candidates(
                    command, exec_memfd, host_nrs,
                    KBOX_REWRITE_WRAPPER_FAMILY_STAT, "stat", args->verbose);
                maybe_log_wrapper_family_candidates(
                    command, exec_memfd, host_nrs,
                    KBOX_REWRITE_WRAPPER_FAMILY_OPEN, "open", args->verbose);
                maybe_log_phase1_path_candidates(command, exec_memfd, host_nrs,
                                                 args->verbose);
            }

            if (kbox_read_elf_header_window_fd(exec_memfd, &elf_buf,
                                               &elf_buf_len) == 0) {
                char interp_path[256];
                uint64_t pt_offset, pt_filesz;
                int ilen;
                ilen = kbox_find_elf_interp_loc(
                    elf_buf, elf_buf_len, interp_path, sizeof(interp_path),
                    &pt_offset, &pt_filesz);
                munmap(elf_buf, elf_buf_len);

                if (ilen < 0) {
                    fprintf(stderr,
                            "kbox: malformed ELF: cannot parse "
                            "program headers for %s\n",
                            command);
                    close(exec_memfd);
                    goto err_net;
                }

                if (ilen > 0) {
                    struct kbox_rewrite_report interp_report;
                    /* Dynamic binary: extract the interpreter from LKL. */
                    long interp_lkl_fd = kbox_lkl_openat(
                        sysnrs, AT_FDCWD_LINUX, interp_path, O_RDONLY, 0);
                    if (interp_lkl_fd < 0) {
                        fprintf(stderr,
                                "cannot open interpreter %s in image: %s\n",
                                interp_path, kbox_err_text(interp_lkl_fd));
                        close(exec_memfd);
                        goto err_net;
                    }

                    interp_memfd = kbox_shadow_create(sysnrs, interp_lkl_fd);
                    kbox_lkl_close(sysnrs, interp_lkl_fd);

                    if (interp_memfd < 0) {
                        fprintf(stderr,
                                "cannot create memfd for interpreter %s: %s\n",
                                interp_path, strerror(-interp_memfd));
                        close(exec_memfd);
                        goto err_net;
                    }

                    /* Patch PT_INTERP in the main binary memfd to point to
                     * /proc/self/fd/<interp_memfd>. The child inherits both
                     * memfds via fork; the kernel resolves the patched path
                     * during exec.
                     */
                    char new_interp[64];
                    int new_len = snprintf(new_interp, sizeof(new_interp),
                                           "/proc/self/fd/%d", interp_memfd);

                    if ((uint64_t) (new_len + 1) > pt_filesz) {
                        fprintf(stderr,
                                "PT_INTERP segment too small for "
                                "patched path (%d+1 > %lu)\n",
                                new_len, (unsigned long) pt_filesz);
                        close(interp_memfd);
                        close(exec_memfd);
                        goto err_net;
                    }

                    /* Write the new path, zero-filling the rest of the
                     * PT_INTERP segment. pwrite does not change the file
                     * offset.
                     */
                    char patch[256];
                    size_t patch_len = (size_t) pt_filesz;
                    if (patch_len > sizeof(patch))
                        patch_len = sizeof(patch);
                    memset(patch, 0, patch_len);
                    memcpy(patch, new_interp, (size_t) new_len);

                    if (pwrite(exec_memfd, patch, patch_len,
                               (off_t) pt_offset) != (ssize_t) patch_len) {
                        fprintf(stderr, "failed to patch PT_INTERP: %s\n",
                                strerror(errno));
                        close(interp_memfd);
                        close(exec_memfd);
                        goto err_net;
                    }

                    if (args->verbose) {
                        fprintf(stderr,
                                "kbox: dynamic binary %s: "
                                "interpreter %s -> /proc/self/fd/%d\n",
                                command, interp_path, interp_memfd);
                    }

                    if (rewrite_requested &&
                        kbox_rewrite_analyze_memfd(interp_memfd,
                                                   &interp_report) == 0) {
#if KBOX_AUTO_ENABLE_USERSPACE_FAST_PATH
                        interp_report_outer = interp_report;
                        interp_report_ok = 1;
#endif
                        if (args->verbose) {
                            fprintf(stderr,
                                    "kbox: syscall rewrite analysis: %s: "
                                    "arch=%s exec-segments=%zu "
                                    "candidates=%zu\n",
                                    interp_path,
                                    kbox_rewrite_arch_name(interp_report.arch),
                                    interp_report.exec_segment_count,
                                    interp_report.candidate_count);
                        }
                    }
                    if (scan_path_wrapper_candidates) {
                        interp_has_stat_wrapper_fast_candidates =
                            memfd_has_stat_wrapper_fast_candidates(interp_memfd,
                                                                   host_nrs);
                        interp_has_open_wrapper_fast_candidates =
                            memfd_has_open_wrapper_fast_candidates(interp_memfd,
                                                                   host_nrs);
                        interp_stat_wrapper_candidate_count =
                            memfd_count_wrapper_family_candidates(
                                interp_memfd, host_nrs,
                                KBOX_REWRITE_WRAPPER_FAMILY_STAT);
                        interp_stat_wrapper_direct_count =
                            memfd_count_wrapper_family_candidates_by_kind(
                                interp_memfd, host_nrs,
                                KBOX_REWRITE_WRAPPER_FAMILY_STAT,
                                KBOX_REWRITE_WRAPPER_CANDIDATE_DIRECT);
                        interp_open_wrapper_candidate_count =
                            memfd_count_wrapper_family_candidates(
                                interp_memfd, host_nrs,
                                KBOX_REWRITE_WRAPPER_FAMILY_OPEN);
                        interp_open_wrapper_direct_count =
                            memfd_count_wrapper_family_candidates_by_kind(
                                interp_memfd, host_nrs,
                                KBOX_REWRITE_WRAPPER_FAMILY_OPEN,
                                KBOX_REWRITE_WRAPPER_CANDIDATE_DIRECT);
                        interp_open_wrapper_cancel_count =
                            memfd_count_wrapper_family_candidates_by_kind(
                                interp_memfd, host_nrs,
                                KBOX_REWRITE_WRAPPER_FAMILY_OPEN,
                                KBOX_REWRITE_WRAPPER_CANDIDATE_SYSCALL_CANCEL);
                        interp_phase1_path_candidate_count =
                            memfd_count_phase1_path_candidates(interp_memfd,
                                                               host_nrs);
                        maybe_log_wrapper_family_candidates(
                            interp_path, interp_memfd, host_nrs,
                            KBOX_REWRITE_WRAPPER_FAMILY_STAT, "stat",
                            args->verbose);
                        maybe_log_wrapper_family_candidates(
                            interp_path, interp_memfd, host_nrs,
                            KBOX_REWRITE_WRAPPER_FAMILY_OPEN, "open",
                            args->verbose);
                        maybe_log_phase1_path_candidates(
                            interp_path, interp_memfd, host_nrs, args->verbose);
                    }
                }
            }

            if (args->verbose && (exec_has_stat_wrapper_fast_candidates ||
                                  exec_has_open_wrapper_fast_candidates ||
                                  interp_has_stat_wrapper_fast_candidates ||
                                  interp_has_open_wrapper_fast_candidates)) {
                fprintf(stderr,
                        "kbox: path-wrapper fast-path candidates: "
                        "exec(stat=%s/%zu direct=%zu "
                        "open=%s/%zu direct=%zu cancel=%zu) "
                        "interp(stat=%s/%zu direct=%zu "
                        "open=%s/%zu direct=%zu cancel=%zu)\n",
                        exec_has_stat_wrapper_fast_candidates ? "yes" : "no",
                        exec_stat_wrapper_candidate_count,
                        exec_stat_wrapper_direct_count,
                        exec_has_open_wrapper_fast_candidates ? "yes" : "no",
                        exec_open_wrapper_candidate_count,
                        exec_open_wrapper_direct_count,
                        exec_open_wrapper_cancel_count,
                        interp_has_stat_wrapper_fast_candidates ? "yes" : "no",
                        interp_stat_wrapper_candidate_count,
                        interp_stat_wrapper_direct_count,
                        interp_has_open_wrapper_fast_candidates ? "yes" : "no",
                        interp_open_wrapper_candidate_count,
                        interp_open_wrapper_direct_count,
                        interp_open_wrapper_cancel_count);
                fprintf(stderr,
                        "kbox: phase1 direct path-wrapper targets: "
                        "exec=%zu interp=%zu\n",
                        exec_phase1_path_candidate_count,
                        interp_phase1_path_candidate_count);
            }

            /* Trap fast path: 3x faster than seccomp (3.5us vs 10.8us
             * per syscall with FSGSBASE).
             *
             * Limitation: fork in trap mode duplicates the in-process
             * LKL state, so child processes see their own filesystem
             * copy.  Shell scripts that fork+exec (e.g., sh -c 'mkdir
             * /tmp/x && ls /tmp/x') lose cross-process filesystem
             * coherence.  AUTO uses trap only for direct commands
             * (no shell wrapper).  Shell invocations fall back to
             * seccomp where the supervisor is a separate process and
             * all children share one LKL instance.
             */
            {
                int use_trap = (args->syscall_mode == KBOX_SYSCALL_MODE_TRAP);
                if (args->syscall_mode == KBOX_SYSCALL_MODE_AUTO) {
                    if (!is_shell_command(command)) {
#if !KBOX_AUTO_ENABLE_USERSPACE_FAST_PATH
                        use_trap = 0;
#else
                        int fork_sites = 0;

                        /* Scan the main binary for fork/clone wrappers.
                         * Do NOT scan the interpreter: libc always
                         * contains fork wrappers regardless of whether
                         * the specific program uses them. Scanning it
                         * would reject every dynamic binary.
                         */
                        if (exec_report_ok) {
                            const struct kbox_host_nrs *hnrs =
                                select_host_nrs();
                            if (hnrs)
                                fork_sites = kbox_rewrite_has_fork_sites_memfd(
                                                 exec_memfd, hnrs) > 0;
                        }
                        use_trap = auto_prefers_userspace_fast_path(
                            exec_report_ok ? &exec_report : NULL,
                            interp_report_ok ? &interp_report_outer : NULL,
                            fork_sites);
                        /* Cancel-style open wrappers are now handled
                         * correctly: all LKL-touching dispatches go through
                         * the service thread, so no aarch64 override needed.
                         */
#endif
                        if (args->verbose && !use_trap) {
                            fprintf(stderr,
                                    "kbox: --syscall-mode=auto: preferring "
                                    "seccomp for this executable\n");
                        }
                    }
                }
                if (!use_trap) {
                    if (args->syscall_mode == KBOX_SYSCALL_MODE_AUTO)
                        launch_strategy_transition(&launch_strategy,
                                                   KBOX_LAUNCH_SECCOMP_FALLBACK);
                    goto skip_trap;
                }
                launch_strategy_transition(&launch_strategy,
                                           KBOX_LAUNCH_TRAP_ATTEMPTING);
            }
            {
                int prep_ok;

                maybe_apply_virtual_procinfo_fast_path(exec_memfd, command,
                                                       args->verbose);
                maybe_apply_virtual_procinfo_fast_path(
                    interp_memfd, "PT_INTERP", args->verbose);

                prep_ok = prepare_userspace_launch(args, command, exec_memfd,
                                                   interp_memfd, override_uid,
                                                   override_gid, &launch) == 0;
                if (!prep_ok) {
                    if (args->syscall_mode == KBOX_SYSCALL_MODE_TRAP) {
                        fprintf(stderr,
                                "kbox: --syscall-mode=trap launch preparation "
                                "failed.\n");
                        kbox_loader_launch_reset(&launch);
                        if (interp_memfd >= 0)
                            close(interp_memfd);
                        close(exec_memfd);
                        goto err_net;
                    }

                    launch_strategy_transition(&launch_strategy,
                                               KBOX_LAUNCH_SECCOMP_FALLBACK);
                    if (args->verbose) {
                        fprintf(
                            stderr,
                            "kbox: --syscall-mode=auto: trap launch "
                            "preparation failed, falling back to seccomp\n");
                    }
                } else {
                    if (args->syscall_mode == KBOX_SYSCALL_MODE_AUTO) {
                        if (exec_report_ok &&
                            kbox_rewrite_probe_trampoline(exec_report.arch,
                                                          &exec_probe) == 0 &&
                            exec_probe.feasible) {
                            launch_strategy_transition(
                                &launch_strategy,
                                KBOX_LAUNCH_REWRITE_ATTEMPTING);
                            if (args->verbose) {
                                fprintf(stderr,
                                        "kbox: --syscall-mode=auto: trying "
                                        "rewrite fast path\n");
                            }
                            /* run_rewrite_launch is noreturn on success.
                             * If it returns, the install failed before any
                             * irreversible process state changes (the first
                             * fallible step is kbox_rewrite_runtime_install,
                             * which cleans up on failure). Fall through to
                             * seccomp -- skipping trap because the loader
                             * layout was prepared for rewrite mode and may
                             * not be reusable as-is for a plain trap launch.
                             */
                            (void) run_rewrite_launch(args, sysnrs, &launch,
                                                      web_ctx);
                            launch_strategy_transition(
                                &launch_strategy,
                                KBOX_LAUNCH_REWRITE_FALLBACK);
                            launch_strategy_transition(
                                &launch_strategy,
                                KBOX_LAUNCH_SECCOMP_FALLBACK);
                            if (args->verbose) {
                                fprintf(stderr,
                                        "kbox: --syscall-mode=auto: rewrite "
                                        "failed, falling back to seccomp\n");
                            }
                            kbox_loader_launch_reset(&launch);
                            goto skip_trap;
                        }
                        if (args->verbose) {
                            fprintf(stderr,
                                    "kbox: --syscall-mode=auto: selecting trap "
                                    "fast path\n");
                        }
                    }

                    /* run_trap_launch is noreturn on success.  Only returns
                     * on failure.  For explicit --syscall-mode=trap, this is
                     * a hard error.  For AUTO, we already handled rewrite
                     * fallback above; trap failure here also falls through
                     * to seccomp.
                     */
                    (void) run_trap_launch(args, sysnrs, &launch, web_ctx);
                    if (args->syscall_mode == KBOX_SYSCALL_MODE_AUTO) {
                        launch_strategy_transition(&launch_strategy,
                                                   KBOX_LAUNCH_TRAP_FALLBACK);
                        launch_strategy_transition(&launch_strategy,
                                                   KBOX_LAUNCH_SECCOMP_FALLBACK);
                    }

                    if (args->syscall_mode != KBOX_SYSCALL_MODE_AUTO) {
                        if (interp_memfd >= 0)
                            close(interp_memfd);
                        close(exec_memfd);
                        kbox_loader_launch_reset(&launch);
                        goto err_net;
                    }
                    if (args->verbose) {
                        fprintf(stderr,
                                "kbox: --syscall-mode=auto: trap failed, "
                                "falling back to seccomp\n");
                    }
                    kbox_loader_launch_reset(&launch);
                }
            }

        skip_trap:
            /* AUTO reaching here means the trap fast path was skipped
             * (shell command) and seccomp will be used.  Verify the
             * supervisor features are available before proceeding.
             */
            if (args->syscall_mode == KBOX_SYSCALL_MODE_AUTO &&
                probe_mode != KBOX_SYSCALL_MODE_SECCOMP &&
                kbox_probe_host_features(KBOX_SYSCALL_MODE_SECCOMP) < 0) {
                close(exec_memfd);
                if (interp_memfd >= 0)
                    close(interp_memfd);
                goto err_net;
            }
            if (args->syscall_mode == KBOX_SYSCALL_MODE_TRAP) {
                /* Unreachable: trap is handled above. */
                close(exec_memfd);
                if (interp_memfd >= 0)
                    close(interp_memfd);
                goto err_net;
            }

            if (args->syscall_mode == KBOX_SYSCALL_MODE_REWRITE) {
                maybe_apply_virtual_procinfo_fast_path(exec_memfd, command,
                                                       args->verbose);
                maybe_apply_virtual_procinfo_fast_path(
                    interp_memfd, "PT_INTERP", args->verbose);
                int prep_ok = prepare_userspace_launch(
                                  args, command, exec_memfd, interp_memfd,
                                  override_uid, override_gid, &launch) == 0;

                if (!prep_ok) {
                    fprintf(stderr,
                            "kbox: --syscall-mode=rewrite launch preparation "
                            "failed.\n");
                } else {
                    if (!exec_report_ok) {
                        fprintf(stderr,
                                "kbox: --syscall-mode=rewrite executable "
                                "analysis failed.\n");
                    } else if (kbox_rewrite_probe_trampoline(
                                   exec_report.arch, &exec_probe) == 0 &&
                               !exec_probe.feasible) {
                        fprintf(stderr,
                                "kbox: --syscall-mode=rewrite trampoline probe "
                                "failed for %s: %s\n",
                                kbox_rewrite_arch_name(exec_probe.arch),
                                exec_probe.reason ? exec_probe.reason : "?");
                    } else {
                        if (interp_memfd >= 0)
                            close(interp_memfd);
                        close(exec_memfd);
                        launch_strategy_transition(
                            &launch_strategy,
                            KBOX_LAUNCH_REWRITE_ATTEMPTING);
                        rc = run_rewrite_launch(args, sysnrs, &launch, web_ctx);
                        launch_strategy_transition(
                            &launch_strategy,
                            KBOX_LAUNCH_REWRITE_FALLBACK);
                        kbox_loader_launch_reset(&launch);
                        goto err_net;
                    }
                }
                kbox_loader_launch_reset(&launch);
                if (interp_memfd >= 0)
                    close(interp_memfd);
                close(exec_memfd);
                goto err_net;
            }

            launch_strategy_transition(&launch_strategy,
                                       KBOX_LAUNCH_SELECTED_SUPERVISOR);
            if (args->syscall_mode == KBOX_SYSCALL_MODE_AUTO && args->verbose) {
                fprintf(stderr,
                        "kbox: --syscall-mode=auto: falling back to seccomp\n");
            }
        }

        /* Seccomp supervisor resolves PID 1 for the root and host-assigned
         * PIDs for forked children dynamically in dispatch; do not patch
         * getpid/getppid wrappers to constants on this path. */

        /* Fork, seccomp, exec, supervise. */
        int vpid_interp_fd = -1;
        (void) kbox_vpid_prepare_root_static(sysnrs, exec_memfd,
                                             args->verbose, &vpid_interp_fd);
        if (vpid_interp_fd >= 0)
            kbox_vpid_direct_prepare_plan(exec_memfd, args->verbose);
        launch_strategy_transition(&launch_strategy,
                                   KBOX_LAUNCH_SELECTED_SUPERVISOR);
        rc = kbox_run_supervisor(
            sysnrs, command, args->extra_args, args->extra_argc, NULL,
            exec_memfd, args->verbose, args->root_id || args->system_root,
            args->normalize, web_ctx);
        if (kbox_lkl_shared_active() &&
            (kbox_lkl_shared_keeper_active() ||
             getenv("KBOX_SHARED_KEEPER_CHILD"))) {
            extern int kbox_net_leave_isolated_slot(void);
            (void) kbox_net_leave_isolated_slot();
            kbox_lkl_shared_retire_host_task();
            kbox_lkl_shared_release_stack();
        }
        if (vpid_interp_fd >= 0)
            close(vpid_interp_fd);
        if (interp_memfd >= 0)
            close(interp_memfd);
        close(exec_memfd);

    err_net:
        if (shared_keeper) {
            /* The keeper owns LKL kernel threads and cleanup; closing the
             * last lifetime write end makes it flush and halt the kernel. */
            if (keeper_life_w >= 0)
                (void) close(keeper_life_w);
            keeper_life_w = -1;
        } else {
            /* Flush LKL's dirty pages to the image before halting:
             * lkl_sys_halt() stops the kernel without writing back the page
             * cache, so every file the guest created was silently lost on
             * exit. */
            if (sysnrs)
                (void) kbox_lkl_sync(sysnrs);
            kbox_halt_kernel();
        }
#ifdef KBOX_HAS_WEB
        if (web_ctx)
            kbox_web_shutdown(web_ctx);
#endif
        if (args->net && !shared_keeper)
            kbox_net_cleanup();
        return rc;
    }

err_post_boot:
    if (shared_keeper) {
        if (keeper_life_w >= 0)
            (void) close(keeper_life_w);
        return -1;
    }
    if (sysnrs)
        (void) kbox_lkl_sync(sysnrs);
    kbox_halt_kernel();
    if (args->net)
        kbox_net_cleanup();
    return -1;
}
