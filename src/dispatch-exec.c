/* SPDX-License-Identifier: MIT */

/* Exec, mmap, mprotect, and clone3 handlers for the seccomp dispatch engine.
 *
 * trap_userspace_exec performs in-process binary replacement for trap/rewrite
 * mode. forward_execve handles both seccomp-unotify pathname rewriting and
 * trap-mode userspace exec.
 */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "dispatch-internal.h"
#include "kbox/elf.h"
#include "kbox/path.h"
#include "loader-launch.h"
#include "procmem.h"
#include "rewrite.h"
#include "shadow-fd.h"
#include "state-slot.h"
#include "syscall-nr.h"
#include "vpid.h"
#include "syscall-trap-signal.h"
#include "syscall-trap.h"


static void kbox_dump_transfer(const char *tag,
                               const struct kbox_loader_transfer_state *t)
{
    const unsigned char *code = (const unsigned char *) (uintptr_t) t->pc;
    const unsigned long *words = (const unsigned long *) (uintptr_t) t->sp;
    int i;

    fprintf(stderr, "DUMP %s code:", tag);
    for (i = 0; i < 16; i++)
        fprintf(stderr, " %02x", code[i]);
    fprintf(stderr, "\nDUMP %s stack:", tag);
    for (i = 0; i < 6; i++)
        fprintf(stderr, " %#lx", words[i]);
    fprintf(stderr, "\n");
}


/* AT_EMPTY_PATH flag for execveat: indicates fexecve() usage. Defined here to
 * avoid pulling in the full linux/fcntl.h.
 */
#define KBOX_AT_EMPTY_PATH 0x1000

/* Load biases for the userspace ELF loader. Must match
 * prepare_userspace_launch. The loader places main and interpreter ELFs at
 * these fixed virtual addresses, and the stack just below stack_top.
 * Defaults can be overridden through KBOX_EXEC_* environment variables.
 */
#include "kbox/exec-addr.h"

static uintptr_t exec_addr_env(const char *name, uintptr_t def)
{
    const char *v = getenv(name);
    char *end = NULL;
    unsigned long long x;

    if (!v || !*v)
        return def;
    x = strtoull(v, &end, 0);
    if (end == v)
        return def;
    return (uintptr_t) x;
}

uintptr_t kbox_exec_main_load_bias(void)
{
    static uintptr_t v;
    if (!v)
        v = exec_addr_env("KBOX_EXEC_MAIN_LOAD_BIAS", 0x600000000000ULL);
    return v;
}

uintptr_t kbox_exec_interp_load_bias(void)
{
    static uintptr_t v;
    if (!v)
        v = exec_addr_env("KBOX_EXEC_INTERP_LOAD_BIAS", 0x610000000000ULL);
    return v;
}

uintptr_t kbox_exec_stack_top(void)
{
    static uintptr_t v;
    if (!v)
        v = exec_addr_env("KBOX_EXEC_STACK_TOP", 0x700000010000ULL);
    return v;
}

uintptr_t kbox_exec_reexec_stack_top(void)
{
    static uintptr_t v;
    if (!v)
        v = exec_addr_env("KBOX_EXEC_REEXEC_STACK_TOP", 0x6F0000010000ULL);
    return v;
}

uintptr_t kbox_exec_launch_main_load_bias(void)
{
    static uintptr_t v;
    if (!v)
        v = exec_addr_env("KBOX_EXEC_LAUNCH_LOAD_BIAS", 0x400000000000ULL);
    return v;
}

/* Alternate stack region for userspace re-exec. During re-exec SIGSYS handler
 * is running on the old guest stack, so we cannot unmap it until after
 * transferring to the new binary. Place the new stack at a different address;
 * the old stack region is reclaimed by the subsequent munmap in
 * teardown_old_guest_mappings during the NEXT re-exec.
 */

/* Maximum entries in argv or envp for userspace exec. */
#define KBOX_EXEC_MAX_ARGS 4096

/* Track which stack region is in use by the current guest. The initial launch
 * uses KBOX_EXEC_STACK_TOP; re-exec alternates between the two addresses. The
 * signal handler runs on the current guest's stack, so we must not unmap it
 * during re-exec.
 */
enum kbox_reexec_state {
    KBOX_REEXEC_IDLE = 0,
    KBOX_REEXEC_PREPARING,
    KBOX_REEXEC_JUMPING,
};
static uint64_t reexec_current_stack_top;
static enum kbox_reexec_state reexec_state = KBOX_REEXEC_IDLE;

static inline void reexec_transition(enum kbox_reexec_state next)
{
    reexec_state = next;
}

/* mmap dispatch: if the FD is a virtual FD with no host shadow, create the
 * shadow on demand (lazy shadow) and inject it into the tracee at the same FD
 * number, then CONTINUE so the host kernel mmaps the real fd.
 *
 * Lazy shadow creation avoids the memfd_create + file-copy cost at every open.
 * The shadow is only materialized when the guest actually mmaps.
 */
struct kbox_dispatch forward_mmap(const struct kbox_syscall_request *req,
                                  struct kbox_supervisor_ctx *ctx)
{
    /* W^X enforcement for mmap in trap/rewrite mode. */
    if (request_uses_trap_signals(req)) {
        int prot = (int) kbox_syscall_request_arg(req, 2);
        int mmap_flags = (int) kbox_syscall_request_arg(req, 3);
        long mmap_fd = to_dirfd_arg(kbox_syscall_request_arg(req, 4));
        if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: mmap denied: "
                        "W^X violation (prot=0x%x, pid=%u)\n",
                        prot, kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EACCES);
        }
        if (mmap_fd != -1 && (mmap_flags & MAP_SHARED) != 0 &&
            (prot & PROT_EXEC) != 0) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: mmap denied: shared executable file mapping "
                        "(prot=0x%x flags=0x%x fd=%ld pid=%u)\n",
                        prot, mmap_flags, mmap_fd,
                        kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EACCES);
        }
    }

    long fd = to_dirfd_arg(kbox_syscall_request_arg(req, 4));

    if (fd == -1)
        return kbox_dispatch_continue();

    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (lkl_fd >= 0) {
        long host = kbox_fd_table_get_host_fd(ctx->fd_table, fd);
        if (host == KBOX_FD_LOCAL_ONLY_SHADOW) {
            /* A lazy read shadow lives only in the supervisor: the guest FD
             * is still an LKL virtual FD, so CONTINUE would have the host
             * mmap something that is not a valid host descriptor and fail
             * with EBADF.  musl's ld.so does exactly read(64) then mmap(),
             * which is why dynamically linked binaries could not load their
             * DT_NEEDED libraries.  Inject the memfd we already hold at the
             * guest FD so the mapping is served from it.
             */
            struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
            int memfd = entry ? entry->shadow_sp : -1;
            int injected;

            if (memfd < 0)
                return kbox_dispatch_errno(ENODEV);
            injected = request_addfd_at(ctx, req, memfd, (int) fd, 0);
            if (injected < 0)
                return kbox_dispatch_errno(ENODEV);
            kbox_fd_table_set_host_fd(ctx->fd_table, fd,
                                      KBOX_FD_HOST_SAME_FD_SHADOW);
            if (entry) {
                kbox_fd_shadow_transition(entry, KBOX_SHADOW_MAT_SAME_FD);
                kbox_fd_entry_sync_lifecycle(entry);
            }
            return kbox_dispatch_continue();
        }
        if (host == -1) {
            /* Only create lazy shadows for read-only/private mappings.
             * Writable MAP_SHARED mappings on LKL files cannot be supported
             * via memfd (writes would go to the copy, not LKL).
             */
            int mmap_flags = (int) kbox_syscall_request_arg(req, 3);
            int mmap_prot = (int) kbox_syscall_request_arg(req, 2);

            long acc_flags = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, F_GETFL, 0);
            long acc = acc_flags < 0 ? -1 : (acc_flags & O_ACCMODE);
            int writable_shadow = (acc == O_RDWR);

            if (acc != O_RDONLY && acc != O_RDWR)
                return kbox_dispatch_errno(ENODEV);
            if ((mmap_flags & MAP_SHARED) && (mmap_prot & PROT_WRITE) &&
                !writable_shadow)
                return kbox_dispatch_errno(EACCES);
            kbox_shadow_sync_lkl_file(ctx, lkl_fd);
            int memfd;
            if (writable_shadow && (mmap_flags & MAP_SHARED))
                memfd = kbox_shadow_create_shared(ctx->sysnrs, lkl_fd,
                                                   ctx->shadow_share_key);
            else
                memfd = kbox_shadow_create(ctx->sysnrs, lkl_fd);
            if (memfd < 0)
                return kbox_dispatch_errno(ENODEV);
            /* Read-only descriptors get a sealed snapshot.  An O_RDWR fd must
             * keep accepting writes: leave the shadow writable and register
             * it for writeback on close, otherwise later writes CONTINUE to a
             * sealed memfd and fail with EPERM (measured: ld's output file,
             * "s: final close failed: Operation not permitted").
             */
            if (!writable_shadow)
                kbox_shadow_seal(memfd);
            /* kbox_shadow_create() fills the copy with pread64+write, so the
             * memfd's own offset ends at EOF.  Keep it in step with the LKL
             * descriptor: a caller that mmap()s mid-stream and then keeps
             * reading the same fd (measured: bfd's ld mmapping libc.a while
             * scanning the archive) would otherwise read at EOF and report
             * "malformed archive".
             */
            {
                long cur_off = kbox_lkl_lseek(ctx->sysnrs, lkl_fd, 0, SEEK_CUR);
                if (cur_off > 0 && lseek(memfd, (off_t) cur_off, SEEK_SET) < 0) {
                    close(memfd);
                    return kbox_dispatch_errno(ENODEV);
                }
            }
            int injected = request_addfd_at(ctx, req, memfd, (int) fd, 0);
            if (injected < 0) {
                close(memfd);
                return kbox_dispatch_errno(ENODEV);
            }
            /* Mark that a shadow was injected so repeated mmaps do not
             * re-create it. Use -2 as a sentinel: host_fd >= 0 means
             * "supervisor-owned shadow fd" (closed on remove). host_fd == -2
             * means "tracee-owned shadow, don't close in supervisor."
             * fd_table_remove only closes host_fd when host_fd >= 0 AND
             * shadow_sp < 0, so -2 is safe.
             */
            kbox_fd_table_set_host_fd(ctx->fd_table, fd,
                                      KBOX_FD_HOST_SAME_FD_SHADOW);
            {
                struct kbox_fd_entry *entry = fd_table_entry(ctx->fd_table, fd);
                if (entry) {
                    entry->shadow_sp = memfd;
                    kbox_fd_shadow_transition(
                        entry,
                        writable_shadow
                            ? KBOX_SHADOW_MAT_WRITABLE_WRITEBACK
                            : KBOX_SHADOW_MAT_READ_ONLY_SEALED);
                    kbox_fd_entry_sync_lifecycle(entry);
                    if (writable_shadow)
                        note_shadow_writeback_open(ctx, entry);
                }
            }
        }
    }

    return kbox_dispatch_continue();
}

static uint64_t shadow_map_lookup_inode(pid_t pid, uint64_t addr)
{
    char path[64];
    int fd;
    static char buf[131072];
    size_t total = 0;

    snprintf(path, sizeof(path), "/proc/%d/maps", (int) pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n <= 0)
            break;
        total += (size_t) n;
    }
    close(fd);
    buf[total] = '\0';
    char *p = buf;
    while (*p) {
        char *le = strchr(p, '\n');
        if (!le)
            le = p + strlen(p);
        /* parse start-end */
        uint64_t s = 0, e = 0;
        char *q = p;
        int d = 0;
        while (q < le && *q != '-') {
            int v = (*q >= '0' && *q <= '9') ? *q - '0'
                    : (*q >= 'a' && *q <= 'f') ? *q - 'a' + 10
                    : (*q >= 'A' && *q <= 'F') ? *q - 'A' + 10 : -1;
            if (v < 0) break;
            s = (s << 4) | (uint64_t) v; q++; d++;
        }
        if (q >= le || *q != '-' || d == 0) { p = (*le) ? le + 1 : le; continue; }
        q++; d = 0;
        while (q < le && *q != ' ') {
            int v = (*q >= '0' && *q <= '9') ? *q - '0'
                    : (*q >= 'a' && *q <= 'f') ? *q - 'a' + 10
                    : (*q >= 'A' && *q <= 'F') ? *q - 'A' + 10 : -1;
            if (v < 0) break;
            e = (e << 4) | (uint64_t) v; q++; d++;
        }
        if (d == 0) { p = (*le) ? le + 1 : le; continue; }
        if (addr >= s && addr < e) {
            int found = 0;
            for (char *t = p; t < le; t++) {
                if (t + 11 <= le && memcmp(t, "kbox-shadow", 11) == 0) {
                    found = 1; break;
                }
                if (t + 16 <= le && memcmp(t, "kbox-mmap-shadow", 16) == 0) {
                    found = 1; break;
                }
            }
            if (found) {
                char *r = q;
                for (int tok = 0; tok < 3; tok++) {
                    while (r < le && *r == ' ') r++;
                    while (r < le && *r != ' ') r++;
                }
                while (r < le && *r == ' ') r++;
                uint64_t ino = 0;
                while (r < le && *r >= '0' && *r <= '9') {
                    ino = ino * 10 + (uint64_t) (*r - '0'); r++;
                }
                if (ino)
                    return ino;
            }
        }
        p = (*le) ? le + 1 : le;
    }
    return 0;
}

static struct kbox_fd_entry *shadow_sync_for_addr(
    struct kbox_supervisor_ctx *ctx,
    const struct kbox_syscall_request *req,
    uint64_t addr)
{
    pid_t pid;
    uint64_t ino;
    struct kbox_fd_entry *entry;
    if (!ctx || !req || !ctx->fd_table)
        return NULL;
    pid = request_uses_trap_signals(req) ? getpid()
                                          : kbox_syscall_request_pid(req);
    ino = shadow_map_lookup_inode(pid, addr);
    if (!ino)
        return NULL;
    entry = kbox_fd_table_find_shadow_ino(ctx->fd_table, ino);
    if (entry && entry->shadow_writeback)
        (void) sync_shadow_writeback(ctx, entry);
    return entry;
}

static void shadow_sync_all_for_entry(struct kbox_supervisor_ctx *ctx,
                                      struct kbox_fd_entry *entry)
{
    if (!ctx || !entry || entry->lkl_fd < 0)
        return;
    kbox_shadow_sync_lkl_file(ctx, entry->lkl_fd);
    (void) sync_shadow_writeback(ctx, entry);
}

struct kbox_dispatch forward_msync(const struct kbox_syscall_request *req,
                                   struct kbox_supervisor_ctx *ctx)
{
    struct kbox_fd_entry *e =
        shadow_sync_for_addr(ctx, req, kbox_syscall_request_arg(req, 0));
    if (e)
        shadow_sync_all_for_entry(ctx, e);
    return kbox_dispatch_continue();
}

struct kbox_dispatch forward_munmap(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    uint64_t addr = kbox_syscall_request_arg(req, 0);
    uint64_t len = kbox_syscall_request_arg(req, 1);
    if (len > 0) {
        struct kbox_fd_entry *e = shadow_sync_for_addr(ctx, req, addr);
        if (e)
            shadow_sync_all_for_entry(ctx, e);
    }
    return kbox_dispatch_continue();
}

/* W^X enforcement for mprotect in trap/rewrite mode.
 *
 * Reject simultaneous PROT_WRITE|PROT_EXEC to prevent JIT spray attacks.
 * On writable->executable transitions in trap/rewrite mode, scan the promoted
 * region and fail closed if it contains syscall instructions.
 *
 * In seccomp mode, this is a no-op: CONTINUE lets the host kernel handle it.
 */
struct kbox_dispatch forward_mprotect(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    uint64_t addr = kbox_syscall_request_arg(req, 0);
    uint64_t len = kbox_syscall_request_arg(req, 1);
    int prot = (int) kbox_syscall_request_arg(req, 2);

    /* In seccomp mode (supervisor), just pass through. */
    if (!request_uses_trap_signals(req))
        return kbox_dispatch_continue();

    /* W^X enforcement: reject PROT_WRITE | PROT_EXEC. */
    if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: mprotect denied: W^X violation at 0x%llx len=%llu "
                    "(pid=%u)\n",
                    (unsigned long long) addr, (unsigned long long) len,
                    kbox_syscall_request_pid(req));
        return kbox_dispatch_errno(EACCES);
    }

    if ((prot & PROT_EXEC) != 0) {
        int shared_rc = guest_range_has_shared_file_mapping(
            kbox_syscall_request_pid(req), addr, len);

        if (shared_rc < 0) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: mprotect denied: cannot inspect mapping state at "
                        "0x%llx len=%llu (pid=%u)\n",
                        (unsigned long long) addr, (unsigned long long) len,
                        kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EACCES);
        }
        if (shared_rc > 0) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: mprotect denied: shared file mapping cannot "
                        "become executable at 0x%llx len=%llu (pid=%u)\n",
                        (unsigned long long) addr, (unsigned long long) len,
                        kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EACCES);
        }

        int alias_rc = guest_range_has_shared_file_write_mapping(
            kbox_syscall_request_pid(req), addr, len);
        if (alias_rc < 0) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: mprotect denied: cannot inspect shared "
                        "mapping state at 0x%llx len=%llu (pid=%u)\n",
                        (unsigned long long) addr, (unsigned long long) len,
                        kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EACCES);
        }
        if (alias_rc > 0) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: mprotect denied: executable promotion of "
                        "shared writable file mapping at 0x%llx len=%llu "
                        "(pid=%u)\n",
                        (unsigned long long) addr, (unsigned long long) len,
                        kbox_syscall_request_pid(req));
            return kbox_dispatch_errno(EACCES);
        }
        {
            struct kbox_rewrite_runtime *runtime =
                kbox_rewrite_runtime_active();

            if (kbox_rewrite_runtime_promote_exec_region(runtime, addr, len) <
                0) {
                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: mprotect denied: scan-on-X failed at "
                            "0x%llx len=%llu (pid=%u)\n",
                            (unsigned long long) addr, (unsigned long long) len,
                            kbox_syscall_request_pid(req));
                return kbox_dispatch_errno(EACCES);
            }
        }
    }

    /* Clean pages can proceed. Pages with runtime-emitted syscall sites are
     * denied by scan-on-X above.
     */
    return kbox_dispatch_continue();
}

/* clone3 namespace-flag sanitization. */

/* CLONE_NEW* flags that clone3 can smuggle in via clone_args.flags. The BPF
 * deny-list blocks unshare/setns, but clone3 bypasses it unless we check here.
 */
struct kbox_dispatch forward_clone3(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    uint64_t flags;
    int rc;

    /* clone3(struct clone_args *args, size_t size). flags is the first uint64_t
     * field in clone_args. We only need to read the first 8 bytes.
     */
    rc =
        guest_mem_read(ctx, kbox_syscall_request_pid(req),
                       kbox_syscall_request_arg(req, 0), &flags, sizeof(flags));
    if (rc < 0) {
        /* Can't read tracee memory; fail closed with EPERM.
         *
         * CONTINUE is unsafe here: a tracee can clear dumpability via
         * prctl(PR_SET_DUMPABLE, 0), causing process_vm_readv to fail with
         * EPERM. If we CONTINUE, clone3 reaches host kernel with unchecked
         * namespace flags: a sandbox escape. Returning EPERM is the only safe
         * option.
         */
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: clone3 denied: cannot read clone_args "
                    "(pid=%u, rc=%d)\n",
                    kbox_syscall_request_pid(req), rc);
        return kbox_dispatch_errno(EPERM);
    }

    if (flags & CLONE_NEW_MASK) {
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: clone3 denied: namespace flags 0x%llx "
                    "(pid=%u)\n",
                    (unsigned long long) (flags & CLONE_NEW_MASK),
                    kbox_syscall_request_pid(req));
        return kbox_dispatch_errno(EPERM);
    }

    /* CLONE_THREAD is allowed in in-process trap/rewrite mode now. */
    /* A process clone is a fork; the in-process runtimes cannot host the child. */
    if (request_uses_trap_signals(req) && !kbox_lkl_shared_active() &&
        !(flags & CLONE_THREAD)) {
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: clone3 denied: fork is unsupported in trap/rewrite "
                    "mode (pid=%u, use --syscall-mode=seccomp)\n",
                    kbox_syscall_request_pid(req));
        return kbox_dispatch_errno(EPERM);
    }

#if defined(__x86_64__)
    /* Shared-LKL vfork-style clone3 (glibc posix_spawn uses CLONE_VM |
     * CLONE_VFORK): let the kernel run it would share the kbox address space
     * with an unattached guest thread.  Emulate it with our fork+suspend
     * helper instead; inline dispatch means the fork returns in the guest
     * thread and the dispatch value carries pid (parent) / 0 (child). */
    if (request_uses_trap_signals(req) && kbox_lkl_shared_active() &&
        (flags & CLONE_VFORK) && !(flags & CLONE_THREAD)) {
        uint64_t child_stack = 0;
        uint64_t child_stack_size = 0;
        int64_t vf;

        if (guest_mem_read(ctx, kbox_syscall_request_pid(req),
                           kbox_syscall_request_arg(req, 0) + 40, &child_stack,
                           sizeof(child_stack)) < 0)
            child_stack = 0;
        if (guest_mem_read(ctx, kbox_syscall_request_pid(req),
                           kbox_syscall_request_arg(req, 0) + 48,
                           &child_stack_size,
                           sizeof(child_stack_size)) < 0)
            child_stack_size = 0;
        /* clone3's stack field is the stack base when stack_size is set;
         * the child starts at stack + stack_size. */
        if (child_stack && child_stack_size) {
            uint64_t top;

            if (__builtin_add_overflow(child_stack, child_stack_size, &top))
                child_stack = 0;
            else
                child_stack = top;
        }
        vf = kbox_syscall_trap_host_vfork_suspended_now(
            child_stack, child_stack && child_stack_size &&
                            child_stack_size < 256UL * 1024UL);
        if (vf < 0)
            return kbox_dispatch_errno((int) -vf);
        {
            struct kbox_dispatch d = kbox_dispatch_value(vf);
            if (vf == 0) {
                /* A small clone3 stack cannot hold kbox's C dispatch frames
                 * (glibc posix_spawn passes 36 KB).  Keep the guest RSP
                 * exact and move kbox dispatch onto the dedicated stack. */
                if (child_stack && child_stack_size &&
                    child_stack_size < 256UL * 1024UL)
                    __atomic_store_n(&kbox_dispatch_alt_required, 1,
                                     __ATOMIC_RELEASE);
                d.child_stack = child_stack;
            }
            return d;
        }
    }
#endif

    /* Write the validated flags back to the guest's clone_args struct to
     * narrow the TOCTOU window: if a sibling thread mutated the flags between
     * our read and the host kernel's re-read, this overwrites the mutation.
     *
     * A residual race remains (sibling writes after our write-back but before
     * the host kernel reads), but for single-threaded guests -- kbox's normal
     * mode -- the risk is zero.
     */
    int wrc = guest_mem_write(ctx, kbox_syscall_request_pid(req),
                              kbox_syscall_request_arg(req, 0), &flags,
                              sizeof(flags));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    if (flags & CLONE_THREAD)
        kbox_syscall_trap_note_thread_created();
    struct kbox_dispatch d = kbox_dispatch_continue();
    if ((flags & CLONE_THREAD) &&
        (req->source == KBOX_SYSCALL_SOURCE_TRAP ||
         req->source == KBOX_SYSCALL_SOURCE_REWRITE))
        d.thread_clone = 1;
    if (!(flags & CLONE_THREAD))
        d.creates_process = 1;
    return d;
}

/* Safely count a null-terminated pointer array in guest address space.
 * Uses process_vm_readv to avoid SIGSEGV on bad guest pointers.
 * Returns the count (not including the final NULL), or -EFAULT on bad memory.
 */
static long count_user_ptrs_safe(uint64_t arr_addr, size_t max_count)
{
    size_t n = 0;
    uint64_t ptr;

    if (arr_addr == 0)
        return -EFAULT;

    while (n < max_count) {
        uint64_t offset, probe_addr;
        int rc;
        if (__builtin_mul_overflow((uint64_t) n, sizeof(uint64_t), &offset) ||
            __builtin_add_overflow(arr_addr, offset, &probe_addr))
            return -EFAULT;
        rc = kbox_current_read(probe_addr, &ptr, sizeof(ptr));
        if (rc < 0)
            return -EFAULT;
        if (ptr == 0)
            return (long) n;
        n++;
    }

    return -E2BIG;
}

/* Safely measure the length of a guest string.
 * Returns the length (not including NUL), or -EFAULT on bad memory.
 */
static long strlen_user_safe(uint64_t str_addr)
{
    char buf[256];
    size_t total = 0;

    if (str_addr == 0)
        return -EFAULT;

    for (;;) {
        /* Never read across a page boundary: the tail of a string usually sits
         * at the end of a page, and a 256-byte read ran into the unmapped page
         * after it, so the fault handler reported -EFAULT for a perfectly good
         * argument vector (a shell couldn't exec anything: "Bad address"). */
        size_t chunk = 4096 - ((str_addr + total) & 4095);

        if (chunk > sizeof(buf))
            chunk = sizeof(buf);
        if (chunk == 0)
            chunk = 1;

        int rc = kbox_current_read(str_addr + total, buf, chunk);
        if (rc < 0)
            return -EFAULT;
        for (size_t i = 0; i < chunk; i++) {
            if (buf[i] == '\0')
                return (long) (total + i);
        }
        total += chunk;
        if (total > (size_t) (256 * 1024))
            return -ENAMETOOLONG;
    }
}

/* Safely read a single guest pointer (8 bytes). */
static int read_user_ptr(uint64_t addr, uint64_t *out)
{
    return kbox_current_read(addr, out, sizeof(*out));
}

/* Safely copy a guest string into a destination buffer.
 * Returns the string length (not including NUL), or -EFAULT.
 */
static long copy_user_string(uint64_t str_addr, char *dst, size_t dst_size)
{
    return kbox_current_read_string(str_addr, dst, dst_size);
}

/* Tear down old guest code/data mappings and the stale stack at the
 * new stack address.  The current guest stack (which the SIGSYS
 * handler is running on) is at the OTHER address and left alone.
 * It leaks one stack-sized region until the next re-exec cycle.
 */
static void teardown_old_guest_mappings(uint64_t new_stack_top)
{
    /* Main binary region: up to 256 MB from the load bias. */
    munmap((void *) (uintptr_t) kbox_exec_main_load_bias(), 256UL * 1024 * 1024);
    /* Interpreter region: up to 256 MB from the load bias. */
    munmap((void *) (uintptr_t) kbox_exec_interp_load_bias(),
           256UL * 1024 * 1024);
    /* Unmap any stale stack at the new stack address.  On the first
     * re-exec (new = REEXEC), this is a no-op (nothing mapped there).
     * On the second re-exec (new = STACK_TOP), this unmaps the
     * initial launch stack.  Subsequent cycles alternate and reclaim.
     */
    munmap((void *) (uintptr_t) (new_stack_top - 16UL * 1024 * 1024),
           16UL * 1024 * 1024 + 0x10000UL);
}

/* Perform userspace exec for trap mode.  Called from inside the SIGSYS
 * handler when the guest calls execve/execveat.  This replaces the
 * current process image without a real exec syscall, preserving the
 * SIGSYS handler and seccomp filter chain.
 *
 * The function is noreturn on success: it transfers control to the new
 * binary's entry point.  On failure, it returns a dispatch with errno.
 */



static int exec_memfd_is_script(int memfd);
static int exec_script_wrapper_memfd(struct kbox_supervisor_ctx *ctx);

static struct kbox_dispatch trap_userspace_exec(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int exec_memfd,
    const char *pathname,
    int is_execveat)
{
    reexec_transition(KBOX_REEXEC_PREPARING);
    /* Userspace exec loads an ELF directly, so a #! script must first be
     * replaced by the freestanding guest script wrapper.  The wrapper keeps
     * the original argv and resolves the shebang chain through guest syscalls,
     * then execve()s the final interpreter back into this path. */
    if (exec_memfd_is_script(exec_memfd)) {
        int wmemfd = exec_script_wrapper_memfd(ctx);
        if (wmemfd < 0) {
            close(exec_memfd);
            reexec_transition(KBOX_REEXEC_IDLE);
            return kbox_dispatch_errno(ENOENT);
        }
        close(exec_memfd);
        exec_memfd = wmemfd;
    }
    unsigned char *elf_buf = NULL;
    size_t elf_buf_len = 0;
    char interp_path[256];
    int interp_memfd = -1;
    int ilen = 0;
    struct kbox_loader_launch_spec spec;
    struct kbox_loader_launch launch = {0};
    struct kbox_syscall_trap_ip_range ranges[KBOX_LOADER_MAX_MAPPINGS];
    struct kbox_loader_exec_range exec_ranges[KBOX_LOADER_MAX_MAPPINGS];
    size_t exec_count = 0;
    size_t range_count = 0;
    unsigned char random_bytes[KBOX_LOADER_RANDOM_SIZE];

    /* execve(path, argv, envp): argv=args[1], envp=args[2]
     * execveat(dirfd, path, argv, envp, flags): argv=args[2], envp=args[3]
     *
     * In trap mode these are guest pointers in our address space, but still
     * guest-controlled.  All accesses must use safe reads (process_vm_readv)
     * so bad pointers yield -EFAULT instead of crashing the SIGSYS handler.
     */
    uint64_t argv_addr = kbox_syscall_request_arg(req, is_execveat ? 2 : 1);
    uint64_t envp_addr = kbox_syscall_request_arg(req, is_execveat ? 3 : 2);
    long argc_long = count_user_ptrs_safe(argv_addr, KBOX_EXEC_MAX_ARGS);
    long envc_long = count_user_ptrs_safe(envp_addr, KBOX_EXEC_MAX_ARGS);
    size_t argc, envc;

    if (getenv("KBOX_EXEC_DEBUG")) {
        uint64_t argv0 = 0;
        int r0 = read_user_ptr(argv_addr, &argv0);

        fprintf(stderr,
                "EXECDBG argv_addr=%llx argc=%ld envp_addr=%llx envc=%ld "
                "argv0_rc=%d argv0=%llx\n",
                (unsigned long long) argv_addr, argc_long,
                (unsigned long long) envp_addr, envc_long, r0,
                (unsigned long long) argv0);
    }

    if (argc_long < 0) {
        close(exec_memfd);
        return kbox_dispatch_errno(argc_long == -E2BIG ? EINVAL : EFAULT);
    }
    if (envc_long < 0) {
        close(exec_memfd);
        return kbox_dispatch_errno(envc_long == -E2BIG ? EINVAL : EFAULT);
    }
    argc = (size_t) argc_long;
    envc = (size_t) envc_long;
    if (argc == 0) {
        close(exec_memfd);
        return kbox_dispatch_errno(EINVAL);
    }

    /* Deep-copy argv and envp into a single mmap'd arena. Using mmap instead of
     * malloc/strdup because we are inside the SIGSYS handler and glibc's
     * allocator is not async-signal-safe.
     *
     * Two passes: first measure total size (via safe string length reads), then
     * copy. All guest pointer reads use process_vm_readv.
     */
    size_t arena_size = (argc + envc) * sizeof(char *);
    for (size_t i = 0; i < argc; i++) {
        uint64_t str_addr;
        long slen;
        if (read_user_ptr(argv_addr + i * sizeof(uint64_t), &str_addr) < 0) {
            close(exec_memfd);
            return kbox_dispatch_errno(EFAULT);
        }
        slen = strlen_user_safe(str_addr);
        if (slen < 0) {
            close(exec_memfd);
            return kbox_dispatch_errno(EFAULT);
        }
        arena_size += (size_t) slen + 1;
    }
    for (size_t i = 0; i < envc; i++) {
        uint64_t str_addr;
        long slen;
        if (read_user_ptr(envp_addr + i * sizeof(uint64_t), &str_addr) < 0) {
            close(exec_memfd);
            return kbox_dispatch_errno(EFAULT);
        }
        slen = strlen_user_safe(str_addr);
        if (slen < 0) {
            close(exec_memfd);
            return kbox_dispatch_errno(EFAULT);
        }
        arena_size += (size_t) slen + 1;
    }
    arena_size = (arena_size + 4095) & ~(size_t) 4095;

    char *arena = mmap(NULL, arena_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) {
        close(exec_memfd);
        return kbox_dispatch_errno(ENOMEM);
    }
    size_t arena_used = 0;
    char **argv_copy = (char **) (arena + arena_used);
    arena_used += argc * sizeof(char *);
    char **envp_copy = (char **) (arena + arena_used);
    arena_used += envc * sizeof(char *);
    for (size_t i = 0; i < argc; i++) {
        uint64_t str_addr;
        long slen;
        if (read_user_ptr(argv_addr + i * sizeof(uint64_t), &str_addr) < 0)
            goto fail_arena;
        slen = copy_user_string(str_addr, arena + arena_used,
                                arena_size - arena_used);
        if (slen < 0) {
            if (getenv("KBOX_EXEC_DEBUG"))
                fprintf(stderr,
                        "EXECDBG argv[%zu] addr=%llx slen=%ld used=%zu size=%zu\n",
                        i, (unsigned long long) str_addr, slen, arena_used,
                        arena_size);
            goto fail_arena;
        }
        argv_copy[i] = arena + arena_used;
        arena_used += (size_t) slen + 1;
    }
    for (size_t i = 0; i < envc; i++) {
        uint64_t str_addr;
        long slen;
        if (read_user_ptr(envp_addr + i * sizeof(uint64_t), &str_addr) < 0)
            goto fail_arena;
        slen = copy_user_string(str_addr, arena + arena_used,
                                arena_size - arena_used);
        if (slen < 0) {
            if (getenv("KBOX_EXEC_DEBUG"))
                fprintf(stderr,
                        "EXECDBG envp[%zu] addr=%llx slen=%ld used=%zu size=%zu\n",
                        i, (unsigned long long) str_addr, slen, arena_used,
                        arena_size);
            goto fail_arena;
        }
        envp_copy[i] = arena + arena_used;
        arena_used += (size_t) slen + 1;
    }

    /* Check for PT_INTERP (dynamic binary needing an interpreter). */
    if (kbox_read_elf_header_window_fd(exec_memfd, &elf_buf, &elf_buf_len) ==
        0) {
        uint64_t pt_offset, pt_filesz;

        ilen = kbox_find_elf_interp_loc(elf_buf, elf_buf_len, interp_path,
                                        sizeof(interp_path), &pt_offset,
                                        &pt_filesz);
        munmap(elf_buf, elf_buf_len);
        elf_buf = NULL;

        if (ilen < 0) {
            ilen = -ENOEXEC;
            goto fail_early;
        }

        if (ilen > 0) {
            long interp_lkl = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX,
                                              interp_path, O_RDONLY, 0);
            if (interp_lkl < 0) {
                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: trap exec %s: cannot open "
                            "interpreter %s: %s\n",
                            pathname, interp_path, kbox_err_text(interp_lkl));
                ilen = (int) interp_lkl;
                goto fail_early;
            }

            interp_memfd = kbox_shadow_create(ctx->sysnrs, interp_lkl);
            lkl_close_and_invalidate(ctx, interp_lkl);

            if (interp_memfd < 0) {
                ilen = interp_memfd;
                goto fail_early;
            }
        }
    }
    /* else: kbox_read_elf_header_window_fd failed, elf_buf is still NULL.
     * Nothing to unmap. Treat as static binary (no interpreter).
     */

    /* Generate random bytes for AT_RANDOM auxv entry. Use the raw syscall to
     * avoid depending on sys/random.h availability.
     */
    memset(random_bytes, 0x42, sizeof(random_bytes));
#ifdef __NR_getrandom
    {
        long gr =
            syscall(__NR_getrandom, random_bytes, sizeof(random_bytes), 0);
        (void) gr;
    }
#endif

    /* Pick a stack address that does not collide with old guest stack (which we
     * are currently running on from inside the SIGSYS handler).
     * Alternate between two stack tops so the old one survives until the next
     * re-exec reclaims it.
     */
    uint64_t new_stack_top =
        (reexec_current_stack_top == kbox_exec_reexec_stack_top())
            ? kbox_exec_stack_top()
            : kbox_exec_reexec_stack_top();

    /* Build the loader launch spec. Use the same load biases as initial launch
     * so the address space layout is consistent.
     */
    memset(&spec, 0, sizeof(spec));
    spec.exec_fd = exec_memfd;
    spec.interp_fd = interp_memfd;
    spec.argv = (const char *const *) argv_copy;
    spec.argc = argc;
    spec.envp = (const char *const *) envp_copy;
    spec.envc = envc;
    spec.execfn = pathname;
    spec.random_bytes = random_bytes;
    spec.page_size = (uint64_t) sysconf(_SC_PAGESIZE);
    spec.stack_top = new_stack_top;
    spec.main_load_bias = kbox_exec_main_load_bias();
    spec.interp_load_bias = kbox_exec_interp_load_bias();
    spec.uid = ctx->root_identity ? 0 : (uint32_t) getuid();
    spec.euid = ctx->root_identity ? 0 : (uint32_t) getuid();
    spec.gid = ctx->root_identity ? 0 : (uint32_t) getgid();
    spec.egid = ctx->root_identity ? 0 : (uint32_t) getgid();
    spec.secure = 0;
    spec.replace_target_mappings = 1;

    /* Tear down old guest code/data mappings BEFORE materializing new ones
     * (MAP_FIXED_NOREPLACE requires the addresses to be free). But do NOT
     * teardown before reading the memfds; the reads use pread which doesn't
     * depend on the old mappings.
     */
    teardown_old_guest_mappings(new_stack_top);

    {
        if (getenv("KBOX_EXEC_DEBUG"))
            fprintf(stderr, "EXECDBG prepare_launch enter\n");
        int launch_rc = kbox_loader_prepare_launch(&spec, &launch);
        if (getenv("KBOX_EXEC_DEBUG"))
            fprintf(stderr, "EXECDBG prepare_launch rc=%d\n",
                    launch_rc);
        if (launch_rc < 0) {
            const char msg[] = "kbox: trap exec: loader prepare failed\n";
            ssize_t n = write(STDERR_FILENO, msg, sizeof(msg) - 1);
            (void) n;
            _exit(127);
        }
    }

    /* The memfds have been read into launch buffers; close them. */
    close(exec_memfd);
    if (interp_memfd >= 0)
        close(interp_memfd);

    /* Collect executable ranges from the new layout for the BPF filter. The new
     * filter is appended to the filter chain; old filter is harmless (matches
     * unmapped addresses).
     */
    if (kbox_loader_collect_exec_ranges(
            &launch, exec_ranges, KBOX_LOADER_MAX_MAPPINGS, &exec_count) < 0) {
        if (ctx->verbose)
            fprintf(stderr, "kbox: trap exec %s: cannot collect exec ranges\n",
                    pathname);
        kbox_loader_launch_reset(&launch);
        _exit(127);
    }
    for (size_t i = 0; i < exec_count; i++) {
        ranges[i].start = (uintptr_t) exec_ranges[i].start;
        ranges[i].end = (uintptr_t) exec_ranges[i].end;
    }
    range_count = exec_count;

    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG ranges collected=%zu\n", range_count);
    if (getenv("KBOX_EXEC_DEBUG"))
        for (size_t ri = 0; ri < range_count; ri++)
            fprintf(stderr, "EXECDBG range[%zu] %llx-%llx\n", ri,
                    (unsigned long long) ranges[ri].start,
                    (unsigned long long) ranges[ri].end);

    /* Install a new BPF RET_TRAP filter covering the new binary's executable
     * ranges. seccomp filters form a chain; calling seccomp(SET_MODE_FILTER)
     * adds to it rather than replacing.
     */
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG seccomp install enter\n");
    /* The initial launch installs one filter covering the three fixed guest
     * mapping windows (initial image, exec image, exec interpreter).  Any
     * userspace exec maps into those same windows, so the handler/state stays
     * valid and no per-exec BPF filter append is needed.  Fall back to the
     * old append only if the launch windows were not fully covered. */
    {
        extern int kbox_trap_windows_covered;

        if (getenv("KBOX_EXEC_DEBUG"))
            fprintf(stderr, "EXECDBG windows_covered=%d\n", kbox_trap_windows_covered);
        if (kbox_trap_windows_covered || getenv("KBOX_SKIP_EXEC_FILTER"))
            goto filter_done;
    }

    if (kbox_install_seccomp_trap_ranges(ctx->host_nrs, ranges, range_count) <
        0) {
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: trap exec %s: cannot install new BPF filter\n",
                    pathname);
        kbox_loader_launch_reset(&launch);
        _exit(127);
    }

filter_done:
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG seccomp install done\n");

    /* Clean up CLOEXEC entries from the FD table, matching what a
     * real exec would do.
     */
    close_cloexec_with_writeback(ctx, kbox_syscall_request_pid(req));

    /* If the original launch used rewrite mode, re-apply binary rewriting to
     * the new binary. This patches syscall instructions in the newly loaded
     * executable segments and sets up trampoline regions, promoting the new
     * binary from Tier 1 (SIGSYS ~3us) to Tier 2 (~41ns) for rewritten sites.
     *
     * If rewrite installation fails (e.g., trampoline allocation), the binary
     * still works correctly via the SIGSYS handler (Tier 1).
     */
    if (req->source == KBOX_SYSCALL_SOURCE_REWRITE) {
        /* Static: runtime is stored globally via store_active_rewrite_runtime
         * and must survive past the noreturn transfer_to_guest. Single-threaded
         * trap mode guarantees no concurrent re-exec.
         */
        static struct kbox_rewrite_runtime rewrite_rt;
        kbox_rewrite_runtime_reset(&rewrite_rt);
        if (kbox_rewrite_runtime_install(&rewrite_rt, ctx, &launch) == 0) {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: trap exec %s: rewrite installed "
                        "(%zu trampoline regions)\n",
                        pathname, rewrite_rt.trampoline_region_count);
        } else {
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: trap exec %s: rewrite failed, "
                        "falling back to SIGSYS\n",
                        pathname);
        }
    }

#if defined(__x86_64__)
    /* Reset the guest FS base to the host (kbox) FS base. We are inside the
     * SIGSYS handler where FS already points to kbox's TLS. The new binary
     * starts with no TLS set up; it will call arch_prctl(ARCH_SET_FS) during
     * libc init to establish its own. Until then, SIGSYS handler entry should
     * see FS == host FS and the save/restore becomes a no-op, which is correct.
     */
    {
        uint64_t host_fs = 0;

        kbox_syscall_trap_host_arch_prctl_get_fs(&host_fs);
        kbox_syscall_trap_set_guest_fs(host_fs);
    }
#endif

    if (ctx->verbose)
        fprintf(stderr,
                "kbox: trap exec %s: transferring to new image "
                "pc=0x%llx sp=0x%llx\n",
                pathname, (unsigned long long) launch.transfer.pc,
                (unsigned long long) launch.transfer.sp);

    /* Record which stack the new guest is using. The next re-exec will pick the
     * other address and reclaim this one.
     */
    reexec_transition(KBOX_REEXEC_JUMPING);
    reexec_current_stack_top = new_stack_top;

    /* Free staging buffers before transferring. The image regions (mmap'd guest
     * code/data/stack) must survive.
     */
    munmap(arena, arena_size);
    if (launch.main_elf && launch.main_elf_len > 0)
        munmap(launch.main_elf, launch.main_elf_len);
    launch.main_elf = NULL;
    if (launch.interp_elf && launch.interp_elf_len > 0)
        munmap(launch.interp_elf, launch.interp_elf_len);
    launch.interp_elf = NULL;
    kbox_loader_stack_image_reset(&launch.layout.stack);

    /* Unblock SIGSYS before transferring. We are inside the SIGSYS handler,
     * which runs with SIGSYS blocked (SA_SIGINFO default).
     * Since we jump to the new entry point instead of returning from the
     * handler, the kernel never restores the pre-handler signal mask. The new
     * binary needs SIGSYS unblocked so the BPF RET_TRAP filter can deliver it.
     */
    {
        uint64_t mask[2] = {0, 0};
        unsigned int signo = SIGSYS - 1;
        mask[signo / 64] = 1ULL << (signo % 64);
        kbox_syscall_trap_host_rt_sigprocmask_unblock(mask,
                                                      8 /* kernel sigset_t */);
    }

    /* Transfer control to the new binary.  This is noreturn. */
    __atomic_store_n(&kbox_dispatch_alt_required, 0, __ATOMIC_RELEASE);
    kbox_syscall_trap_vfork_child_exec();
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG transfer now\n");
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr,
                "TRANSFER exec pc=%#lx sp=%#lx entry=[%#lx,%#lx) stack=[%#lx,%#lx)"
                " pc_in=%d sp_in=%d\n",
                (unsigned long) launch.transfer.pc,
                (unsigned long) launch.transfer.sp,
                (unsigned long) launch.transfer.entry_map_start,
                (unsigned long) launch.transfer.entry_map_end,
                (unsigned long) launch.transfer.stack_map_start,
                (unsigned long) launch.transfer.stack_map_end,
                launch.transfer.pc >= launch.transfer.entry_map_start &&
                    launch.transfer.pc < launch.transfer.entry_map_end,
                launch.transfer.sp >= launch.transfer.stack_map_start &&
                    launch.transfer.sp < launch.transfer.stack_map_end);
        if (getenv("KBOX_EXEC_DEBUG"))
        kbox_dump_transfer("exec", &launch.transfer);
    kbox_loader_transfer_to_guest(&launch.transfer);

fail_arena:
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG fail_arena\n");
    munmap(arena, arena_size);
    close(exec_memfd);
    return kbox_dispatch_errno(EFAULT);

fail_early:
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG fail_early ilen=%d\n", ilen);
    munmap(arena, arena_size);
    close(exec_memfd);
    if (interp_memfd >= 0)
        close(interp_memfd);
    return kbox_dispatch_errno((int) (-ilen));
}

/* Handle execve/execveat from inside the image.
 *
 * For fexecve (execveat with AT_EMPTY_PATH on a host memfd): CONTINUE, the host
 * kernel handles it directly. This is the initial exec path from image.c.
 *
 * For in-image exec (e.g. shell runs /bin/ls):
 *   1. Read the pathname from tracee memory
 *   2. Open the binary from LKL, create a memfd
 *   3. Check for PT_INTERP; if dynamic, extract interpreter into a second memfd
 *      and patch PT_INTERP to /proc/self/fd/N
 *   4. Inject memfds into the tracee via ADDFD
 *   5. Overwrite the pathname in tracee memory with /proc/self/fd/N
 *   6. CONTINUE: kernel re-reads the rewritten path and execs
 *
 * The seccomp-unotify guarantees the tracee is blocked during steps 1-5, and
 * the kernel has not yet copied the pathname (getname happens after the seccomp
 * check), so the overwrite is race-free.
 */

/* --- exec pathname rewrite helpers (supervisor mode) ---------------------- */

/* Stack pointer of a tracee blocked in the seccomp notification.
 * /proc/<pid>/syscall can transiently report "running" right after the
 * notification is delivered, before the tracee sleeps.  Under concurrent
 * supervisors that made exec_guest_sp() return 0 ~0.3% of the time and
 * disabled argv/env relocation, corrupting busybox applet names ("14: applet
 * not found").  Retry briefly instead of falling back to an unsafe write. */
static uint64_t exec_guest_sp(pid_t pid)
{
    char path[64];
    unsigned long nr;
    unsigned long long a0, a1, a2, a3, a4, a5, sp, pc;
    int n;

    snprintf(path, sizeof(path), "/proc/%d/syscall", (int) pid);
    for (int attempt = 0; attempt < 20; attempt++) {
        FILE *fp = fopen(path, "re");
        if (fp) {
            n = fscanf(fp, "%lu %llx %llx %llx %llx %llx %llx %llx %llx",
                       &nr, &a0, &a1, &a2, &a3, &a4, &a5, &sp, &pc);
            fclose(fp);
            if (n >= 8)
                return (uint64_t) sp;
        }
        usleep(200);
    }
    return 0;
}

/* Is [addr, addr+len) inside a writable mapping of the tracee? */
static int exec_region_writable(pid_t pid, uint64_t addr, uint64_t len)
{
    char path[64];
    char line[512];
    FILE *fp;
    int ok = 0;

    snprintf(path, sizeof(path), "/proc/%d/maps", (int) pid);
    fp = fopen(path, "re");
    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long long start, end;
        char perms[8];

        if (sscanf(line, "%llx-%llx %7s", &start, &end, perms) != 3)
            continue;
        if (addr >= start && len <= end - start && perms[1] == 'w') {
            ok = 1;
            break;
        }
    }
    fclose(fp);
    return ok;
}

/* Copy every argv/envp string into scratch stack space below SP and repoint the
 * arrays at the copies.  Returns the number of strings moved, or -1 when no safe
 * scratch region could be found (caller then rewrites in place).
 */
/* True when pid is a vfork-style child: its parent is blocked in clone/vfork,
 * so both share one address space and writes would corrupt the parent. */
static int exec_is_vfork_child(pid_t pid)
{
    char path[64], line[512];
    FILE *fp;
    int ppid = 0;
    long nr = -1;
    char *rp;

    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    fp = fopen(path, "re");
    if (!fp)
        return 0;
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return 0;
    }
    fclose(fp);
    rp = strrchr(line, ')');
    if (!rp || sscanf(rp + 2, "%*c %d", &ppid) != 1 || ppid <= 0)
        return 0;

    snprintf(path, sizeof(path), "/proc/%d/syscall", ppid);
    fp = fopen(path, "re");
    if (!fp)
        return 0;
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return 0;
    }
    fclose(fp);
    if (sscanf(line, "%ld", &nr) != 1)
        return 0;
    /* clone(56), vfork(58), clone3(435) on x86_64 */
    return (nr == 56 || nr == 58 || nr == 435);
}

static long relocate_exec_strings(struct kbox_supervisor_ctx *ctx,
                                  pid_t pid,
                                  uint64_t argv_addr,
                                  uint64_t envp_addr)
{
    uint64_t arrays[2];
    size_t counts[2] = {0, 0};
    uint64_t sp, scratch, cursor;
    size_t total = 0;
    size_t moved = 0;
    char buf[KBOX_MAX_PATH];

    arrays[0] = argv_addr;
    arrays[1] = envp_addr;

    for (int a = 0; a < 2; a++) {
        if (arrays[a] == 0)
            continue;
        for (size_t i = 0; i < 4096; i++) {
            uint64_t p = 0;

            if (guest_mem_read(ctx, pid, arrays[a] + i * sizeof(uint64_t), &p,
                               sizeof(p)) < 0)
                return -1;
            if (p == 0)
                break;
            if (guest_mem_read_string(ctx, pid, p, buf, sizeof(buf)) < 0)
                return -1;
            total += strlen(buf) + 1;
            counts[a] = i + 1;
        }
    }
    if (total == 0)
        return 0;
    if (total > 65536)
        return -1;

    sp = exec_guest_sp(pid);
    if (sp == 0 || sp < total + 1024)
        return -1;
    scratch = (sp - total - 512) & ~(uint64_t) 15;
    if (!exec_region_writable(pid, scratch, total))
        return -1;

    cursor = scratch;
    for (int a = 0; a < 2; a++) {
        for (size_t i = 0; i < counts[a]; i++) {
            uint64_t p = 0;
            uint64_t copy_addr;
            size_t len;

            if (guest_mem_read(ctx, pid, arrays[a] + i * sizeof(uint64_t), &p,
                               sizeof(p)) < 0)
                return -1;
            if (guest_mem_read_string(ctx, pid, p, buf, sizeof(buf)) < 0)
                return -1;
            len = strlen(buf) + 1;
            if (guest_mem_write(ctx, pid, cursor, buf, len) < 0)
                return -1;
            copy_addr = cursor;
            if (guest_mem_write(ctx, pid, arrays[a] + i * sizeof(uint64_t),
                                &copy_addr, sizeof(copy_addr)) < 0)
                return -1;
            cursor += len;
            moved++;
        }
    }
    return (long) moved;
}

/* Inject a supervisor FD into the tracee and keep the kbox FD table in sync
 * so /dev/fd/N aliases can find it and close() can drop the marker. */
static int exec_addfd_tracked(struct kbox_supervisor_ctx *ctx,
                              const struct kbox_syscall_request *req,
                              int fd,
                              uint32_t flags)
{
    int tfd = request_addfd(ctx, req, fd, flags);
    if (tfd >= 0) {
        track_host_passthrough_fd(ctx->fd_table, tfd);
        if (flags & O_CLOEXEC)
            kbox_fd_table_set_cloexec(ctx->fd_table, tfd, 1);
    }
    return tfd;
}

static int exec_addfd_tracked_at(struct kbox_supervisor_ctx *ctx,
                                 const struct kbox_syscall_request *req,
                                 int fd,
                                 int target_fd,
                                 uint32_t flags)
{
    int tfd = request_addfd_at(ctx, req, fd, target_fd, flags);
    if (tfd >= 0) {
        track_host_passthrough_fd(ctx->fd_table, tfd);
        if (flags & O_CLOEXEC)
            kbox_fd_table_set_cloexec(ctx->fd_table, tfd, 1);
    }
    return tfd;
}

static void exec_tmp_unlink_one(struct kbox_supervisor_ctx *ctx,
                                const char *path)
{
    if (!path || !*path)
        return;
    (void) unlink(path);
    if (ctx->sysnrs)
        (void) kbox_lkl_unlinkat(ctx->sysnrs, AT_FDCWD_LINUX, path, 0);
}

void kbox_exec_tmp_cleanup_pid(struct kbox_supervisor_ctx *ctx, pid_t pid)
{
    char linkdir[64];
    if (!ctx || pid <= 0)
        return;
    snprintf(linkdir, sizeof(linkdir), "/tmp/.kbxs%d", (int) pid);
    unsigned out = 0;
    for (unsigned i = 0; i < ctx->exec_tmp_count; i++) {
        if (ctx->exec_tmps[i].pid == pid) {
            exec_tmp_unlink_one(ctx, ctx->exec_tmps[i].path);
        } else {
            if (out != i)
                ctx->exec_tmps[out] = ctx->exec_tmps[i];
            out++;
        }
    }
    ctx->exec_tmp_count = out;
    (void) rmdir(linkdir);
    if (ctx->sysnrs)
        (void) kbox_lkl_unlinkat(ctx->sysnrs, AT_FDCWD_LINUX, linkdir, 0x200);
}

static void exec_tmp_track(struct kbox_supervisor_ctx *ctx, pid_t pid,
                           const char *path)
{
    if (!ctx || !path || !*path)
        return;
    for (unsigned i = 0; i < ctx->exec_tmp_count; i++) {
        if (ctx->exec_tmps[i].pid == pid &&
            strcmp(ctx->exec_tmps[i].path, path) == 0)
            return;
    }
    if (ctx->exec_tmp_count >= KBOX_EXEC_TMP_MAX) {
        /* Bound memory for persistent supervisors: evict the oldest entry. */
        exec_tmp_unlink_one(ctx, ctx->exec_tmps[0].path);
        memmove(&ctx->exec_tmps[0], &ctx->exec_tmps[1],
                (KBOX_EXEC_TMP_MAX - 1) * sizeof(ctx->exec_tmps[0]));
        ctx->exec_tmp_count = KBOX_EXEC_TMP_MAX - 1;
    }
    ctx->exec_tmps[ctx->exec_tmp_count].pid = pid;
    snprintf(ctx->exec_tmps[ctx->exec_tmp_count].path,
             sizeof(ctx->exec_tmps[0].path), "%s", path);
    ctx->exec_tmp_count++;
}

/* ---- shebang (script) support --------------------------------------- */

static int exec_memfd_is_script(int memfd)
{
    char b[2];

    return pread(memfd, b, 2, 0) == 2 && b[0] == '#' && b[1] == '!';
}

static int exec_redirect_script(struct kbox_supervisor_ctx *ctx,
                                const struct kbox_syscall_request *req,
                                int memfd, int depth);

/* Supervisor-wide cache for the static guest vpid interpreter memfd.  The
 * file is fixed inside the guest image, while opening it from LKL and copying
 * it into a fresh memfd on every static exec cost ~0.2-0.3 ms on the single
 * shot path.  Callers must not close the returned fd. */
static pthread_mutex_t g_vpid_interp_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_vpid_interp_cache_fd = -1;
static char g_vpid_interp_cache_path[256];

static int exec_vpid_interp_memfd(struct kbox_supervisor_ctx *ctx,
                                  const char *guest_interp)
{
    int fd = -1;
    long ilkl;
    int memfd;

    pthread_mutex_lock(&g_vpid_interp_cache_mu);
    if (g_vpid_interp_cache_fd >= 0 &&
        strcmp(g_vpid_interp_cache_path, guest_interp) == 0) {
        fd = g_vpid_interp_cache_fd;
        pthread_mutex_unlock(&g_vpid_interp_cache_mu);
        return fd;
    }
    ilkl = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, guest_interp,
                           O_RDONLY, 0);
    if (ilkl >= 0) {
        memfd = kbox_shadow_create(ctx->sysnrs, ilkl);
        kbox_lkl_close(ctx->sysnrs, ilkl);
        if (memfd >= 0) {
            if (g_vpid_interp_cache_fd >= 0)
                close(g_vpid_interp_cache_fd);
            g_vpid_interp_cache_fd = memfd;
            snprintf(g_vpid_interp_cache_path,
                     sizeof(g_vpid_interp_cache_path), "%s", guest_interp);
            fd = memfd;
        } else {
            fd = memfd;
        }
    } else {
        fd = (int) ilkl;
    }
    pthread_mutex_unlock(&g_vpid_interp_cache_mu);
    return fd;
}

/* Static guest executable template cache.  Static binaries need the vpid
 * interpreter appended as PT_INTERP; the path contains the tracee FD number,
 * so use a fixed high FD for the interpreter and cache a sealed memfd keyed by
 * the guest inode.  Repeated single-shot commands then skip the LKL->memfd
 * copy and ELF header rewrite completely.  A busy/occupied fixed FD simply
 * falls back to the per-exec path. */
#define KBOX_EXEC_FIXED_INTERP_FD 1000
#define KBOX_EXEC_TEMPLATE_MAX 8

struct exec_template_entry {
    int used;
    int fd;
    int interp_fd;
    uint64_t dev;
    uint64_t ino;
    int64_t size;
    int64_t mtime_sec;
    uint64_t mtime_nsec;
    int64_t ctime_sec;
    uint64_t ctime_nsec;
};

static pthread_mutex_t g_exec_template_mu = PTHREAD_MUTEX_INITIALIZER;
static struct exec_template_entry g_exec_templates[KBOX_EXEC_TEMPLATE_MAX];
static unsigned g_exec_template_next;

static const char *exec_default_interp_path(void)
{
    const char *guest_interp = getenv("KBOX_VPID_INTERP");
    if (!guest_interp || !*guest_interp)
        guest_interp = "/usr/lib/libkbox_vpid_interp";
    return guest_interp;
}

static int exec_template_try_hit(struct kbox_supervisor_ctx *ctx,
                                 const struct kbox_syscall_request *req,
                                 const struct kbox_lkl_stat *kst,
                                 int *out_tfd)
{
    int hit = 0;

    pthread_mutex_lock(&g_exec_template_mu);
    for (int i = 0; i < KBOX_EXEC_TEMPLATE_MAX; i++) {
        struct exec_template_entry *e = &g_exec_templates[i];
        if (!e->used)
            continue;
        if (e->dev != kst->st_dev || e->ino != kst->st_ino ||
            e->size != kst->st_size ||
            e->mtime_sec != kst->st_mtime_sec ||
            e->mtime_nsec != kst->st_mtime_nsec ||
            e->ctime_sec != kst->st_ctime_sec ||
            e->ctime_nsec != kst->st_ctime_nsec)
            continue;
        int itfd = exec_addfd_tracked_at(ctx, req, e->interp_fd,
                                         KBOX_EXEC_FIXED_INTERP_FD,
                                         O_CLOEXEC);
        if (itfd == KBOX_EXEC_FIXED_INTERP_FD) {
            int tfd = exec_addfd_tracked(ctx, req, e->fd, O_CLOEXEC);
            if (tfd >= 0) {
                *out_tfd = tfd;
                hit = 1;
            }
        }
        break;
    }
    pthread_mutex_unlock(&g_exec_template_mu);
    return hit;
}

static void exec_template_store(int exec_memfd,
                                const struct kbox_lkl_stat *kst,
                                int interp_memfd)
{
    int fd = fcntl(exec_memfd, F_DUPFD_CLOEXEC, 0);
    int ifd = fcntl(interp_memfd, F_DUPFD_CLOEXEC, 0);
    if (fd < 0 || ifd < 0) {
        if (fd >= 0)
            close(fd);
        if (ifd >= 0)
            close(ifd);
        return;
    }
    pthread_mutex_lock(&g_exec_template_mu);
    int slot = -1;
    for (int i = 0; i < KBOX_EXEC_TEMPLATE_MAX; i++) {
        struct exec_template_entry *e = &g_exec_templates[i];
        if (!e->used) {
            if (slot < 0)
                slot = i;
            continue;
        }
        if (e->dev == kst->st_dev && e->ino == kst->st_ino &&
            e->size == kst->st_size &&
            e->mtime_sec == kst->st_mtime_sec &&
            e->mtime_nsec == kst->st_mtime_nsec &&
            e->ctime_sec == kst->st_ctime_sec &&
            e->ctime_nsec == kst->st_ctime_nsec) {
            close(e->fd);
            close(e->interp_fd);
            e->used = 0;
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        slot = (int) (g_exec_template_next % KBOX_EXEC_TEMPLATE_MAX);
        g_exec_template_next++;
        if (g_exec_templates[slot].used) {
            close(g_exec_templates[slot].fd);
            close(g_exec_templates[slot].interp_fd);
        }
    }
    struct exec_template_entry *e = &g_exec_templates[slot];
    e->used = 1;
    e->fd = fd;
    e->interp_fd = ifd;
    e->dev = kst->st_dev;
    e->ino = kst->st_ino;
    e->size = kst->st_size;
    e->mtime_sec = kst->st_mtime_sec;
    e->mtime_nsec = kst->st_mtime_nsec;
    e->ctime_sec = kst->st_ctime_sec;
    e->ctime_nsec = kst->st_ctime_nsec;
    pthread_mutex_unlock(&g_exec_template_mu);
}

/* Memfd holding the guest interpreter at interp_path.  When that interpreter
 * is itself dynamic, its PT_INTERP is patched to another injected memfd, so
 * the kernel can load the whole chain without touching the host root.
 * Nested script interpreters (multi-level #!) are rewritten recursively up to
 * Linux binfmt_script's 4-level limit, and a matching guest-visible copy is
 * materialized at the symlink path so the final shell can open it. */
static int exec_interp_memfd(struct kbox_supervisor_ctx *ctx,
                             const struct kbox_syscall_request *req,
                             const char *interp_path, int depth)
{
    long lkl = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, interp_path,
                               O_RDONLY, 0);
    int memfd;
    unsigned char *buf = NULL;
    size_t len = 0;

    if (lkl < 0)
        return (int) lkl;
    memfd = kbox_shadow_create(ctx->sysnrs, lkl);
    lkl_close_and_invalidate(ctx, lkl);
    if (memfd < 0)
        return memfd;

    if (exec_memfd_is_script(memfd)) {
        int rc;
        if (depth >= 4) {
            close(memfd);
            return -ELOOP;
        }
        rc = exec_redirect_script(ctx, req, memfd, depth + 1);
        if (rc < 0) {
            close(memfd);
            return rc;
        }
        return memfd;
    }

    if (kbox_read_elf_header_window_fd(memfd, &buf, &len) == 0) {
        char ldpath[256];
        uint64_t pt_off = 0, pt_sz = 0;
        int ilen = kbox_find_elf_interp_loc(buf, len, ldpath, sizeof(ldpath),
                                            &pt_off, &pt_sz);

        munmap(buf, len);
        if (ilen > 0) {
            int ld_memfd = exec_interp_memfd(ctx, req, ldpath, depth + 1);
            int ld_fd;
            char newp[64];
            int nlen;
            char patchb[256];
            size_t plen = (size_t) pt_sz;

            if (ld_memfd < 0) {
                close(memfd);
                return ld_memfd;
            }
            ld_fd = exec_addfd_tracked(ctx, req, ld_memfd, O_CLOEXEC);
            close(ld_memfd);
            if (ld_fd < 0) {
                close(memfd);
                return ld_fd;
            }
            nlen = snprintf(newp, sizeof(newp), "/proc/self/fd/%d", ld_fd);
            if ((uint64_t) (nlen + 1) > pt_sz || plen > sizeof(patchb)) {
                close(memfd);
                return -ENOMEM;
            }
            memset(patchb, 0, plen);
            memcpy(patchb, newp, (size_t) nlen);
            if (pwrite(memfd, patchb, plen, (off_t) pt_off) != (ssize_t) plen) {
                close(memfd);
                return -EIO;
            }
        }
    }
    return memfd;
}

/* Read the freestanding guest script wrapper from the guest image.  When
 * available it preserves native argv/$0 paths by resolving the #! chain in the
 * guest process (fallback: exec_redirect_script). */
static int exec_script_wrapper_memfd(struct kbox_supervisor_ctx *ctx)
{
    long lkl = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX,
                               "/usr/lib/libkbox_scriptwrap", O_RDONLY, 0);
    if (lkl < 0)
        return -1;
    int memfd = kbox_shadow_create(ctx->sysnrs, lkl);
    lkl_close_and_invalidate(ctx, lkl);
    if (memfd < 0)
        return -1;
    unsigned char hdr[4];
    if (pread(memfd, hdr, sizeof(hdr), 0) != (ssize_t) sizeof(hdr) ||
        hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
        close(memfd);
        return -1;
    }
    return memfd;
}

/* Cached script wrapper template.  The freestanding wrapper is fixed in the
 * guest image; its ELF PT_INTERP is patched once to /proc/self/fd/1000 and the
 * resulting memfd is reused with the supervisor-wide vpid interpreter cache.
 * A busy FD 1000 or template build failure falls back to the per-exec path. */
static pthread_mutex_t g_scriptwrap_template_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_scriptwrap_template_fd = -1;

static int exec_script_wrapper_template(struct kbox_supervisor_ctx *ctx,
                                        const struct kbox_syscall_request *req,
                                        int *ok)
{
    int fd = -1;
    int im;
    int tfd;

    *ok = 0;
    pthread_mutex_lock(&g_scriptwrap_template_mu);
    if (g_scriptwrap_template_fd < 0) {
        int w = exec_script_wrapper_memfd(ctx);
        if (w >= 0) {
            im = exec_vpid_interp_memfd(ctx, exec_default_interp_path());
            if (im >= 0 && kbox_vpid_elf_add_interp(w, "/proc/self/fd/1000") == 0)
                g_scriptwrap_template_fd = w;
            else
                close(w);
        }
    }
    if (g_scriptwrap_template_fd >= 0)
        fd = fcntl(g_scriptwrap_template_fd, F_DUPFD_CLOEXEC, 0);
    pthread_mutex_unlock(&g_scriptwrap_template_mu);
    if (fd < 0)
        return -1;

    im = exec_vpid_interp_memfd(ctx, exec_default_interp_path());
    if (im < 0) {
        close(fd);
        return -1;
    }
    tfd = exec_addfd_tracked_at(ctx, req, im, KBOX_EXEC_FIXED_INTERP_FD,
                                O_CLOEXEC);
    if (tfd != KBOX_EXEC_FIXED_INTERP_FD) {
        close(fd);
        return -1;
    }
    *ok = 1;
    return fd;
}

/* Rewrite the script's first line so the kernel starts the injected guest
 * interpreter instead of resolving the shebang against the host root. */
static int exec_redirect_script(struct kbox_supervisor_ctx *ctx,
                                const struct kbox_syscall_request *req,
                                int memfd, int depth)
{
    struct stat st;
    char line[512];
    char interp[256];
    char arg[256];
    char newline[600];
    char buf[8192];
    size_t n, i = 2, ilen = 0, alen = 0, k = 0;
    int interp_memfd, interp_fd, newlen, tmpfd;
    off_t rest_off, rest_len, done;

    if (fstat(memfd, &st) != 0)
        return -errno;
    if (st.st_size <= 0)
        return -ENOEXEC;
    n = (size_t) pread(memfd, line, sizeof(line), 0);
    if (n < 3 || line[0] != '#' || line[1] != '!')
        return -ENOEXEC;

    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    while (i < n && line[i] != '\n' && line[i] != ' ' && line[i] != '\t') {
        if (ilen + 1 < sizeof(interp))
            interp[ilen++] = line[i];
        i++;
    }
    interp[ilen] = 0;
    if (ilen == 0)
        return -ENOEXEC;
    while (i < n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    while (i < n && line[i] != '\n') {
        if (alen + 1 < sizeof(arg))
            arg[alen++] = line[i];
        i++;
    }
    while (alen > 0 && (arg[alen - 1] == ' ' || arg[alen - 1] == '\t'))
        alen--;
    arg[alen] = 0;

    while (k < n && line[k] != '\n')
        k++;
    if (k >= n)
        return -ENOEXEC;
    rest_off = (off_t) (k + 1);
    rest_len = st.st_size - rest_off;

    interp_memfd = exec_interp_memfd(ctx, req, interp, depth);
    if (interp_memfd < 0)
        return interp_memfd;
    int interp_is_script = exec_memfd_is_script(interp_memfd);
    interp_fd = exec_addfd_tracked(ctx, req, interp_memfd, O_CLOEXEC);
    if (interp_fd < 0) {
        close(interp_memfd);
        return interp_fd;
    }

    /* busybox picks the applet from basename(argv[0]); /proc/self/fd/N would
     * give "N".  Use a host-side symlink named after the interpreter instead. */
    char linkdir[128], linkpath[192], target[64], shebang_path[192];
    const char *base = strrchr(interp, '/');
    int linked = 0;

    base = base ? base + 1 : interp;
    snprintf(target, sizeof(target), "/proc/self/fd/%d", interp_fd);
    snprintf(linkdir, sizeof(linkdir), "/tmp/.kbxs%d",
             (int) kbox_syscall_request_pid(req));
    snprintf(linkpath, sizeof(linkpath), "%s/%s", linkdir, base);
    snprintf(shebang_path, sizeof(shebang_path), "%s", target);
    if (mkdir(linkdir, 0700) == 0 || errno == EEXIST) {
        (void) unlink(linkpath);
        if (symlink(target, linkpath) == 0) {
            snprintf(shebang_path, sizeof(shebang_path), "%s", linkpath);
            linked = 1;
            exec_tmp_track(ctx, kbox_syscall_request_pid(req), linkpath);
        }
    }

    if (interp_is_script) {
        /* The final shell receives the intermediate script's pathname as an
         * argument and opens it through the guest VFS.  Mirror the rewritten
         * script memfd at the same textual path inside LKL so it is openable,
         * while the host symlink above lets the kernel resolve the chain. */
        if (!linked) {
            close(interp_memfd);
            return -ENOENT;
        }
        (void) kbox_lkl_mkdir(ctx->sysnrs, linkdir, 0700);
        int glkl = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, linkpath,
                                   O_WRONLY | O_CREAT | O_TRUNC, 0755);
        if (glkl < 0) {
            close(interp_memfd);
            return (int) glkl;
        }
        struct stat ist;
        if (fstat(interp_memfd, &ist) != 0) {
            kbox_lkl_close(ctx->sysnrs, glkl);
            close(interp_memfd);
            return -EIO;
        }
        char cbuf[8192];
        off_t off = 0;
        while (off < ist.st_size) {
            ssize_t r = pread(interp_memfd, cbuf, sizeof(cbuf), off);
            if (r <= 0)
                break;
            ssize_t w = 0;
            while (w < r) {
                long wr = kbox_lkl_write(ctx->sysnrs, glkl, cbuf + w,
                                         (long) (r - w));
                if (wr <= 0) {
                    kbox_lkl_close(ctx->sysnrs, glkl);
                    close(interp_memfd);
                    return wr < 0 ? (int) wr : -EIO;
                }
                w += wr;
            }
            off += r;
        }
        kbox_lkl_close(ctx->sysnrs, glkl);
        if (off != ist.st_size) {
            close(interp_memfd);
            return -EIO;
        }
    }
    close(interp_memfd);

    if (alen > 0)
        newlen = snprintf(newline, sizeof(newline), "#!%s %s\n", shebang_path,
                          arg);
    else
        newlen = snprintf(newline, sizeof(newline), "#!%s\n", shebang_path);
    if (newlen <= 0 || newlen >= (int) sizeof(newline))
        return -ENOMEM;

    tmpfd = memfd_create("kbox-script", MFD_CLOEXEC);
    if (tmpfd < 0)
        return -errno;
    if (ftruncate(tmpfd, (off_t) newlen + rest_len) != 0) {
        int e = errno;
        close(tmpfd);
        return -e;
    }
    if (pwrite(tmpfd, newline, (size_t) newlen, 0) != newlen) {
        close(tmpfd);
        return -EIO;
    }
    for (done = 0; done < rest_len;) {
        ssize_t r = pread(memfd, buf, sizeof(buf), rest_off + done);

        if (r <= 0)
            break;
        if (pwrite(tmpfd, buf, (size_t) r, (off_t) newlen + done) != r) {
            close(tmpfd);
            return -EIO;
        }
        done += r;
    }
    if (ftruncate(memfd, (off_t) newlen + rest_len) != 0) {
        int e = errno;
        close(tmpfd);
        return -e;
    }
    for (done = 0; done < (off_t) newlen + rest_len;) {
        ssize_t r = pread(tmpfd, buf, sizeof(buf), done);

        if (r <= 0)
            break;
        if (pwrite(memfd, buf, (size_t) r, done) != r) {
            close(tmpfd);
            return -EIO;
        }
        done += r;
    }
    close(tmpfd);

    if (ctx->verbose)
        fprintf(stderr,
                "kbox: exec script: interpreter %s -> %s%s%s\n", interp,
                shebang_path, alen ? " arg " : "", alen ? arg : "");
    return 0;
}

static int exec_script_interp_from_memfd(int memfd, char *out, size_t cap)
{
    char line[512];
    ssize_t n = pread(memfd, line, sizeof(line), 0);
    size_t i = 2, len = 0;

    if (n < 3 || line[0] != '#' || line[1] != '!')
        return 0;
    while (i < (size_t) n && (line[i] == ' ' || line[i] == '\t'))
        i++;
    while (i < (size_t) n && line[i] != '\n' && line[i] != ' ' &&
           line[i] != '\t') {
        if (len + 1 < cap)
            out[len++] = line[i];
        i++;
    }
    if (len == 0)
        return 0;
    out[len] = '\0';
    return out[0] == '/';
}

static int exec_supervisor_vm_enabled(void)
{
    const char *v = getenv("KBOX_SUPERVISOR_VM");
    return v && *v && strcmp(v, "0") != 0 && strcmp(v, "off") != 0;
}

static int exec_pid_has_vpid_interp(pid_t pid)
{
    char path[64];
    char line[512];
    FILE *fp;
    int found = 0;

    snprintf(path, sizeof(path), "/proc/%d/maps", (int) pid);
    fp = fopen(path, "re");
    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, "6a0000000000-")) {
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

static int exec_handoff_eligible(pid_t pid)
{
    return exec_supervisor_vm_enabled() && exec_is_vfork_child(pid) &&
           exec_pid_has_vpid_interp(pid);
}

struct kbox_dispatch forward_execve(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx,
                                    int is_execveat)
{
    pid_t pid = kbox_syscall_request_pid(req);
    struct kbox_lkl_stat exec_kst;
    int exec_have_kst = 0;
    int tracee_exec_fd = -1;
    if (kbox_state_slot_get()->clone_vm_child) {
        fprintf(stderr,
                "kbox: %s in CLONE_VM vfork child is unsupported in "
                "trap/rewrite runtime; use KBOX_CLONE_VM=auto|off (COW+exec "
                "fallback), --syscall-mode seccomp (supervisor-VM), or "
                "KBOX_CLONE_VM=require only for exit-only true-VM workloads\n",
                is_execveat ? "execveat" : "execve");
        return kbox_dispatch_errno(ENOTSUP);
    }
    kbox_exec_tmp_cleanup_pid(ctx, pid);
    /* A shared-LKL vfork child is about to replace the guest image.  Sync its
     * writable ELF data/bss pages into the suspended parent first (before any
     * old mapping is torn down) so parent-visible memory keeps the child's
     * pre-exec writes. */
    kbox_syscall_trap_vfork_child_sync();

    /* Detect fexecve: execveat(fd, "", argv, envp, AT_EMPTY_PATH). This is the
     * initial exec from image.c on the host memfd. Let the kernel handle it
     * directly.
     */
    if (is_execveat) {
        long flags = to_c_long_arg(kbox_syscall_request_arg(req, 4));
        if (flags & KBOX_AT_EMPTY_PATH)
            return kbox_dispatch_continue();
    }

    /* Guest-initiated exec in the in-process runtimes.  Trap and rewrite both
     * dispatch inline on the guest thread (no_service=1), making the noreturn
     * userspace loader transfer safe.  Only a runtime backed by the separate
     * service thread cannot perform the transfer inline and stays EPERM.
     * Note rewrite patches only hot syscall sites, so unpatched execve sites
     * arrive through the SIGSYS trap handler with source=TRAP; test the active
     * dispatch mode rather than req->source. */
    if (request_uses_trap_signals(req) &&
        kbox_syscall_trap_active_service_running()) {
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: exec denied in trap/rewrite mode (pid=%u, use "
                    "--syscall-mode seccomp)\n",
                    kbox_syscall_request_pid(req));
        return kbox_dispatch_errno(EPERM);
    }

    /* Read pathname from tracee memory. */
    uint64_t path_addr = is_execveat ? kbox_syscall_request_arg(req, 1)
                                     : kbox_syscall_request_arg(req, 0);
    char pathbuf[KBOX_MAX_PATH];
    int rc =
        guest_mem_read_string(ctx, pid, path_addr, pathbuf, sizeof(pathbuf));

    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG pid=%d path_addr=%llx rc=%d path=%s\n",
                (int) pid, (unsigned long long) path_addr, rc,
                rc == 0 ? pathbuf : "?");
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    /* Translate path for LKL. */
    char translated[KBOX_MAX_PATH];
    char exe_record[KBOX_MAX_PATH];
    rc = kbox_translate_path_for_lkl(pid, pathbuf, ctx->host_root, translated,
                                     sizeof(translated));
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG translate rc=%d -> %s\n", rc,
                rc >= 0 ? translated : "?");
    if (rc < 0)
        return kbox_dispatch_errno(-rc);

    /* Virtual paths (/proc, /sys, /dev) are not executable binaries.
     * Return ENOENT/EACCES rather than CONTINUE to avoid a TOCTOU window
     * where a sibling thread could swap the path after validation.
     */
    if (kbox_is_lkl_virtual_path(translated))
        return kbox_dispatch_errno(EACCES);

    /* Open the binary from LKL. */
    long lkl_fd =
        kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX, translated, O_RDONLY, 0);
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG open lkl_fd=%ld\n", lkl_fd);
    if (lkl_fd < 0)
        return kbox_dispatch_errno((int) (-lkl_fd));

    if (!request_uses_trap_signals(req)) {
        const char *vpid_env = getenv("KBOX_VPID");
        if (!(vpid_env && strcmp(vpid_env, "0") == 0) &&
            kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &exec_kst) == 0) {
            exec_have_kst = 1;
            if (exec_template_try_hit(ctx, req, &exec_kst,
                                      &tracee_exec_fd)) {
                lkl_close_and_invalidate(ctx, lkl_fd);
                snprintf(exe_record, sizeof(exe_record), "%s", translated);
                goto exec_ready;
            }
        }
    }

    /* Create a memfd with the binary contents. */
    int exec_memfd = kbox_shadow_create(ctx->sysnrs, lkl_fd);
    if (getenv("KBOX_EXEC_DEBUG"))
        fprintf(stderr, "EXECDBG shadow_create memfd=%d\n",
                exec_memfd);
    lkl_close_and_invalidate(ctx, lkl_fd);

    if (exec_memfd < 0)
        return kbox_dispatch_errno(-exec_memfd);

    /* Trap mode: the SIGSYS handler and BPF filter do not survive a real exec,
     * so perform a userspace exec instead. This replaces the process image
     * in-place (unmap old, map new, jump to entry) without invoking kernel's
     * execve. On success the function does not return.
     */
    if (request_uses_trap_signals(req)) {
        struct kbox_dispatch exec_dispatch =
            trap_userspace_exec(req, ctx, exec_memfd, pathbuf, is_execveat);
        reexec_transition(KBOX_REEXEC_IDLE);
        return exec_dispatch;
    }

    /* Check for PT_INTERP (dynamic binary). */
    {
        unsigned char *elf_buf = NULL;
        size_t elf_buf_len = 0;

        if (kbox_read_elf_header_window_fd(exec_memfd, &elf_buf,
                                           &elf_buf_len) == 0) {
            char interp_path[256];
            uint64_t pt_offset, pt_filesz;
            int ilen = kbox_find_elf_interp_loc(
                elf_buf, elf_buf_len, interp_path, sizeof(interp_path),
                &pt_offset, &pt_filesz);

            munmap(elf_buf, elf_buf_len);

            if (ilen < 0) {
                close(exec_memfd);
                return kbox_dispatch_errno(ENOEXEC);
            }

            if (ilen > 0) {
                /* Dynamic binary. Extract the interpreter from LKL and inject
                 * it into the tracee.
                 */
                long interp_lkl = kbox_lkl_openat(ctx->sysnrs, AT_FDCWD_LINUX,
                                                  interp_path, O_RDONLY, 0);
                if (interp_lkl < 0) {
                    if (ctx->verbose)
                        fprintf(stderr,
                                "kbox: exec %s: cannot open "
                                "interpreter %s: %s\n",
                                pathbuf, interp_path,
                                kbox_err_text(interp_lkl));
                    close(exec_memfd);
                    return kbox_dispatch_errno((int) (-interp_lkl));
                }

                int interp_memfd = kbox_shadow_create(ctx->sysnrs, interp_lkl);
                lkl_close_and_invalidate(ctx, interp_lkl);

                if (interp_memfd < 0) {
                    close(exec_memfd);
                    return kbox_dispatch_errno(-interp_memfd);
                }

                /* Inject the interpreter memfd first so we know its FD number
                 * in the tracee for the PT_INTERP patch. O_CLOEXEC is safe: the
                 * kernel resolves /proc/self/fd/N via open_exec() before
                 * begin_new_exec() closes CLOEXEC descriptors.
                 */
                int fixed_interp = 0;
                int tracee_interp_fd = exec_addfd_tracked_at(
                    ctx, req, interp_memfd, KBOX_EXEC_FIXED_INTERP_FD,
                    O_CLOEXEC);
                if (tracee_interp_fd == KBOX_EXEC_FIXED_INTERP_FD) {
                    fixed_interp = 1;
                } else {
                    tracee_interp_fd = exec_addfd_tracked(ctx, req,
                                                          interp_memfd,
                                                          O_CLOEXEC);
                }

                if (tracee_interp_fd < 0) {
                    close(interp_memfd);
                    close(exec_memfd);
                    return kbox_dispatch_errno(-tracee_interp_fd);
                }

                /* Patch PT_INTERP in the exec memfd to point at the injected
                 * interpreter: /proc/self/fd/<N>.
                 */
                char new_interp[64];
                int new_len = snprintf(new_interp, sizeof(new_interp),
                                       "/proc/self/fd/%d", tracee_interp_fd);

                if ((uint64_t) (new_len + 1) > pt_filesz) {
                    close(interp_memfd);
                    close(exec_memfd);
                    return kbox_dispatch_errno(ENOMEM);
                }

                char patch[256];
                size_t patch_len = (size_t) pt_filesz;
                if (patch_len > sizeof(patch))
                    patch_len = sizeof(patch);
                memset(patch, 0, patch_len);
                memcpy(patch, new_interp, (size_t) new_len);

                if (pwrite(exec_memfd, patch, patch_len, (off_t) pt_offset) !=
                    (ssize_t) patch_len) {
                    close(interp_memfd);
                    close(exec_memfd);
                    return kbox_dispatch_errno(EIO);
                }

                if (fixed_interp && exec_have_kst)
                    exec_template_store(exec_memfd, &exec_kst, interp_memfd);
                close(interp_memfd);

                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: exec %s: interpreter %s "
                            "-> /proc/self/fd/%d\n",
                            pathbuf, interp_path, tracee_interp_fd);
            } else if (ilen == 0) {
                /* Static binary: inject the kbox vpid interpreter and add a
                 * PT_INTERP program header pointing at it.  The interpreter
                 * installs the SIGSYS handler/filter itself at startup. */
                const char *vpid_env = getenv("KBOX_VPID");
                if (!(vpid_env && strcmp(vpid_env, "0") == 0)) {
                    const char *guest_interp = exec_default_interp_path();
                    int imemfd;
                    int tfd;
                    int fixed_tfd = -1;
                    char ipath[64];

                    imemfd = exec_vpid_interp_memfd(ctx, guest_interp);
                    if (imemfd >= 0) {
                        tfd = exec_addfd_tracked_at(ctx, req, imemfd,
                                                    KBOX_EXEC_FIXED_INTERP_FD,
                                                    O_CLOEXEC);
                        if (tfd == KBOX_EXEC_FIXED_INTERP_FD) {
                            fixed_tfd = tfd;
                        } else {
                            tfd = exec_addfd_tracked(ctx, req, imemfd,
                                                     O_CLOEXEC);
                        }
                        if (tfd >= 0) {
                            snprintf(ipath, sizeof(ipath),
                                     "/proc/self/fd/%d", tfd);
                            int prc = kbox_vpid_elf_add_interp(exec_memfd,
                                                               ipath);
                            if (prc == 0 && fixed_tfd >= 0 && exec_have_kst)
                                exec_template_store(exec_memfd, &exec_kst,
                                                    imemfd);
                            if (prc < 0 && ctx->verbose)
                                fprintf(stderr,
                                        "kbox: exec %s: cannot add vpid "
                                        "PT_INTERP: %d\n",
                                        pathbuf, prc);
                        }
                    } else if (ctx->verbose) {
                        fprintf(stderr,
                                "kbox: exec %s: vpid interpreter %s: %s\n",
                                pathbuf, guest_interp,
                                kbox_err_text(imemfd));
                    }
                }
            }
        } else {
            munmap(elf_buf, elf_buf_len);
        }
    }

    /* Shebang script: the kernel resolves the interpreter path against the
     * host root, so the guest script ran the host's /bin/sh and failed on the
     * (CLOEXEC) /dev/fd/N.  Redirect it to an injected guest interpreter. */
    int exec_is_script = exec_memfd_is_script(exec_memfd);
    snprintf(exe_record, sizeof(exe_record), "%s", translated);
    if (exec_is_script) {
        char interp[256];
        if (exec_script_interp_from_memfd(exec_memfd, interp, sizeof(interp)))
            snprintf(exe_record, sizeof(exe_record), "%s", interp);
    }

    int script_uses_wrapper = 0;
    if (exec_is_script) {
        int wmemfd = -1;
        int wrapper_ready = 0;
        const char *vpid_env = getenv("KBOX_VPID");
        int vpid_on = !(vpid_env && strcmp(vpid_env, "0") == 0);
        if (vpid_on) {
            int tpl_ok = 0;
            int tpl = exec_script_wrapper_template(ctx, req, &tpl_ok);
            if (tpl >= 0 && tpl_ok) {
                wmemfd = tpl;
                wrapper_ready = 1;
            } else if (tpl >= 0) {
                close(tpl);
            }
        }
        if (!wrapper_ready) {
            wmemfd = exec_script_wrapper_memfd(ctx);
            if (wmemfd >= 0) {
                if (!vpid_on) {
                    wrapper_ready = 1;
                } else {
                    /* A static guest process runs under the vpid SIGSYS interp;
                     * the wrapper inherits that filter after fork+exec, so attach
                     * the same interpreter to install a handler for trapped calls. */
                    const char *guest_interp = exec_default_interp_path();
                    int imemfd = exec_vpid_interp_memfd(ctx, guest_interp);
                    if (imemfd >= 0) {
                        int tfd = exec_addfd_tracked(ctx, req, imemfd, O_CLOEXEC);
                        if (tfd >= 0) {
                            char ipath[64];
                            snprintf(ipath, sizeof(ipath), "/proc/self/fd/%d",
                                     tfd);
                            if (kbox_vpid_elf_add_interp(wmemfd, ipath) == 0)
                                wrapper_ready = 1;
                        }
                    }
                }
            }
        }
        if (wrapper_ready) {
            close(exec_memfd);
            exec_memfd = wmemfd;
            script_uses_wrapper = 1;
        } else {
            if (wmemfd >= 0)
                close(wmemfd);
            int sres = exec_redirect_script(ctx, req, exec_memfd, 1);
            if (sres < 0) {
                close(exec_memfd);
                return kbox_dispatch_errno(-sres);
            }
        }
    }

    /* Inject the exec memfd into the tracee.  O_CLOEXEC keeps the tracee's FD
     * table clean after exec succeeds, but a script's interpreter reopens its
     * argv[1] (/dev/fd/N) after exec - that fd has to survive.
     */
    tracee_exec_fd =
        exec_addfd_tracked(ctx, req, exec_memfd,
                           (exec_is_script && !script_uses_wrapper) ? 0
                                                                    : O_CLOEXEC);
    close(exec_memfd);

    if (tracee_exec_fd < 0)
        return kbox_dispatch_errno(-tracee_exec_fd);

exec_ready:
    if (exec_handoff_eligible(pid)) {
        /* Stack-safe supervisor exec handoff: do not touch the shared parent
         * address space (pathname/argv/envp).  Return a private token carrying
         * the injected memfd number; the guest vpid interp retries with
         * execveat(fd, "", argv, envp, AT_EMPTY_PATH), which the supervisor
         * handles via the AT_EMPTY_PATH CONTINUE fast path. */
        kbox_dispatch_record_exe(ctx, exe_record);
        close_cloexec_with_writeback(ctx, pid);
        kbox_proc_mem_fd_invalidate(ctx);
        if (ctx->verbose)
            fprintf(stderr,
                    "kbox: exec %s: vfork-shared supervisor handoff fd=%d\n",
                    pathbuf, tracee_exec_fd);
        return kbox_dispatch_value(-(KBOX_EXEC_HANDOFF_BASE + tracee_exec_fd));
    }

    /* Overwrite the pathname in the tracee's memory with /proc/self/fd/<N>.
     * The kernel has not yet copied the pathname (getname happens after the
     * seccomp check), so when we CONTINUE, it reads our rewritten path.
     *
     * argv[0] aliasing: some shells pass the same pointer for pathname and
     * argv[0]. If we overwrite the pathname, we corrupt argv[0]. Detect this
     * and fix it by writing the original path right after the new path in the
     * same buffer, then updating the argv[0] pointer in the argv array.
     *
     * Try process_vm_writev first (fast path). If that fails (e.g. pathname
     * is in .rodata), fall back to /proc/pid/mem which can write through page
     * protections.
     */
    char new_path[64];
    int new_path_len = snprintf(new_path, sizeof(new_path), "/dev/fd/%d",
                                tracee_exec_fd);
    /* /dev/fd is a symlink to /proc/self/fd: 5 bytes shorter, which lets the
     * rewrite fit inside short original paths like /usr/bin/ld (measured:
     * an overflowing rewrite clobbered the next argv string). */
    if ((size_t) (new_path_len + 1) > strlen(pathbuf) + 1)
        new_path_len = snprintf(new_path, sizeof(new_path), "/proc/self/fd/%d",
                                tracee_exec_fd);

    /* The kernel reads the pathname from this address when the syscall resumes,
     * so the rewrite has to happen in place.  /proc/self/fd/N is longer than most
     * guest paths, and writing it over a shorter string runs into whatever
     * follows - busybox's env packs the path and its arguments tightly on the
     * stack, so `env -i /bin/echo hi` printed "/fd/5" and
     * `env -i /bin/busybox uname -r` died with "5: applet not found" (measured).
     *
     * Move the argv/envp strings to scratch stack space first and repoint the
     * arrays; the kernel copies them out of guest memory after this rewrite.
     */
    {
        uint64_t argv_addr = is_execveat ? kbox_syscall_request_arg(req, 2)
                                         : kbox_syscall_request_arg(req, 1);
        uint64_t envp_addr = is_execveat ? kbox_syscall_request_arg(req, 3)
                                         : kbox_syscall_request_arg(req, 2);
        int need_relocate = (size_t) (new_path_len + 1) > strlen(pathbuf) + 1;

        /* argv[0] aliased with the pathname also has to move: the rewrite would
         * otherwise destroy the only copy of the original path. */
        if (!need_relocate && argv_addr != 0) {
            uint64_t argv0_ptr = 0;
            uint64_t path_len = strlen(pathbuf);

            /* A literal tail-merged into the pathname ("busybox" inside
             * "/bin/busybox" at +5) aliases it without being equal: an
             * in-place rewrite then lands inside argv[0] and busybox prints
             * "12: applet not found".  Treat any pointer inside the buffer
             * as an alias so the strings get relocated. */
            if (guest_mem_read(ctx, pid, argv_addr, &argv0_ptr,
                               sizeof(argv0_ptr)) == 0 &&
                argv0_ptr >= path_addr && argv0_ptr < path_addr + path_len + 1)
                need_relocate = 1;
        }

        if (need_relocate && exec_is_vfork_child(pid)) {
            /* Shared address space with the parent: rewriting the argv array
             * or copying strings below SP would corrupt the parent (it is
             * blocked inside clone() and resumes after our writes).  Leave the
             * arrays alone and let the in-place pathname write below do the
             * job; the caller already sized the path buffer for us. */
            if (ctx->verbose)
                fprintf(stderr,
                        "kbox: exec %s: vfork-shared child, skipping argv "
                        "relocation\n",
                        pathbuf);
            need_relocate = 0;
        }

        if (need_relocate) {
            long moved = relocate_exec_strings(ctx, pid, argv_addr, envp_addr);

            if (moved < 0) {
                if (ctx->verbose)
                    fprintf(stderr,
                            "kbox: exec %s: no scratch space for argv/envp; "
                            "rewriting the path in place\n",
                            pathbuf);
            } else if (ctx->verbose) {
                fprintf(stderr,
                        "kbox: exec %s: relocated %ld argv/envp strings\n",
                        pathbuf, moved);
            }
        }
    }

    rc = guest_mem_write(ctx, pid, path_addr, new_path,
                         (size_t) (new_path_len + 1));
    if (rc < 0) {
        rc = guest_mem_write_force(ctx, pid, path_addr, new_path,
                                   (size_t) (new_path_len + 1));
        if (rc < 0) {
            if (ctx->verbose)
                fprintf(stderr, "kbox: exec %s: cannot rewrite pathname: %s\n",
                        pathbuf, strerror(-rc));
            return kbox_dispatch_errno(ENOEXEC);
        }
    }

    if (ctx->verbose)
        fprintf(stderr, "kbox: exec %s -> /proc/self/fd/%d\n", pathbuf,
                tracee_exec_fd);

    /* Clean up CLOEXEC entries from the FD table, matching what a successful
     * exec will do in the kernel.  The table is shared by the whole guest
     * process tree, so only entries owned by this pid
     * (kbox_fd_entry.owner_pid) are purged: purging everything also dropped
     * the parent's descriptors (measured: apk's O_CLOEXEC root_fd vanished
     * after its fork+exec of a script, and openat(root_fd, ...) then fell
     * into the host-dirfd branch and returned EBADF).
     */
    kbox_dispatch_record_exe(ctx, exe_record);
    close_cloexec_with_writeback(ctx, pid);

    /* Invalidate the cached /proc/pid/mem FD. After exec, the kernel may revoke
     * access to the old FD even though the PID is the same (credential check
     * against the new binary). Forcing a reopen on the next write ensures we
     * have valid access. Serialized with concurrent worker metadata writes.
     */
    kbox_proc_mem_fd_invalidate(ctx);

    return kbox_dispatch_continue();
}
