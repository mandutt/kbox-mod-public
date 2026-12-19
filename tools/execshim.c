/* execshim: LD_PRELOAD shim with two jobs.
 *
 * 1. Route libc execve() through execveat(2).
 *    The kernel evaluates seccomp *after* the ptrace syscall-enter stop, so an
 *    outer tracer (proot) that handles execve by skipping the syscall hides it
 *    from kbox's filter.  Measured on proot sandbox: a guest execve() never notifies kbox
 *    (no nr=59), while execveat(AT_FDCWD, ...) does (nr=322) and runs.
 *
 * 2. Absolutise dirfd-relative path calls from an fd -> path table.
 *    Under proot such calls never reach kbox: proot resolves the dirfd against its
 *    own table, does not know kbox's virtual FDs (32768+) and answers EBADF.  apk
 *    opens its database root once and then uses openat(root_fd, "lib/apk/db/..."),
 *    so it could not even lock its database.  readlink("/proc/self/fd/N") is not an
 *    option - virtual FDs do not exist in the guest's procfs (measured ENOENT on
 *    both WSL and proot sandbox), hence the table: every open this program makes is
 *    recorded, and a later dirfd-relative call is rewritten to an absolute path
 *    with AT_FDCWD, which proot passes through and kbox resolves.
 *
 * Sticky: the shim also re-injects itself into the environment it passes on, so a
 * program that clears its environment (env -i, a fresh login shell) cannot
 * silently drop the hook.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef O_TMPFILE
#define O_TMPFILE 020000000
#endif

#define SHIM_PATH "/usr/lib/libexecshim.so"
#define PRELOAD_ENV "LD_PRELOAD=" SHIM_PATH

#define MAP_MAX 512
#define SHIM_PATH_MAX 1024

/* --- fd -> absolute path table ------------------------------------------- */

enum kbox_fdpath_state {
    KBOX_FDPATH_FREE = 0,
    KBOX_FDPATH_DIR,
};

struct fdpath {
    enum kbox_fdpath_state state;
    int fd;
    char path[SHIM_PATH_MAX];
};

static struct fdpath g_map[MAP_MAX];

static const char *map_get(int fd)
{
    if (fd < 0)
        return NULL;
    for (int i = 0; i < MAP_MAX; i++)
        if (g_map[i].state == KBOX_FDPATH_DIR && g_map[i].fd == fd)
            return g_map[i].path;
    return NULL;
}

static void map_set(int fd, const char *path)
{
    int slot = -1;

    if (fd < 0 || !path || path[0] != '/')
        return;
    for (int i = 0; i < MAP_MAX; i++) {
        if (g_map[i].state == KBOX_FDPATH_DIR && g_map[i].fd == fd) {
            slot = i;
            break;
        }
        if (slot < 0 && g_map[i].state == KBOX_FDPATH_FREE)
            slot = i;
    }
    if (slot < 0)
        return;
    g_map[slot].state = KBOX_FDPATH_DIR;
    g_map[slot].fd = fd;
    snprintf(g_map[slot].path, sizeof(g_map[slot].path), "%s", path);
}

static void map_remove(int fd)
{
    for (int i = 0; i < MAP_MAX; i++)
        if (g_map[i].state == KBOX_FDPATH_DIR && g_map[i].fd == fd) {
            g_map[i].state = KBOX_FDPATH_FREE;
            g_map[i].path[0] = '\0';
            g_map[i].fd = -1;
        }
}

static void note_open(int fd, const char *abs_path)
{
    struct stat st;

    if (fd < 0 || !abs_path || abs_path[0] != '/')
        return;
    if (syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH) < 0)
        return;
    if (S_ISDIR(st.st_mode))
        map_set(fd, abs_path);
}

/* Rewrite a dirfd-relative path into an absolute one when the dirfd is known.
 * Returns either `path` (unchanged) or a pointer to `buf`. */
static const char *absolutise(int dirfd, const char *path, char *buf,
                              size_t bufsz)
{
    const char *dir;

    if (!path || path[0] == '/')
        return path;
    if (dirfd == AT_FDCWD)
        return path;
    dir = map_get(dirfd);
    if (!dir)
        return path;
    /* "/" + "etc/passwd" must not become "//etc/passwd": a leading double slash
     * is implementation-defined and proot answers it with EPERM (measured). */
    if (dir[0] == '/' && dir[1] == 0) {
        if ((size_t) snprintf(buf, bufsz, "/%s", path) >= bufsz)
            return path;
        return buf;
    }
    if ((size_t) snprintf(buf, bufsz, "%s/%s", dir, path) >= bufsz)
        return path;
    return buf;
}


/* --- optional tracing (KBOX_SHIM_DEBUG=1) -------------------------------- */

static void shim_dbg(const char *what, const char *path, long a, long rc,
                     int err)
{
    char buf[512];
    int n;

    if (!getenv("KBOX_SHIM_DEBUG"))
        return;
    n = snprintf(buf, sizeof(buf), "SHIMDBG %s a=%ld rc=%ld errno=%d path=%s\n",
                 what, a, rc, err, path ? path : "-");
    if (n > 0)
        syscall(SYS_write, 2, buf, (size_t) n);
}

/* --- exec hook ----------------------------------------------------------- */

/* Copy envp, replacing any LD_PRELOAD entry with our own (or appending one). */
static char **sticky_env(char *const envp[])
{
    extern char **environ;
    char *const *src = envp ? envp : environ;
    size_t n = 0, out = 0;
    char **dst;

    while (src && src[n])
        n++;
    dst = malloc((n + 2) * sizeof(*dst));
    if (!dst)
        return NULL;
    for (size_t i = 0; i < n; i++) {
        if (strncmp(src[i], "LD_PRELOAD=", 11) == 0)
            continue;
        dst[out++] = src[i];
    }
    dst[out++] = (char *) PRELOAD_ENV;
    dst[out] = NULL;
    return dst;
}

int execve(const char *path, char *const argv[], char *const envp[])
{
    char **env = sticky_env(envp);
    long rc = syscall(SYS_execveat, AT_FDCWD, path, argv, env ? env : envp, 0);

    if (rc < 0) {
        errno = (int) -rc;
        free(env);
        return -1;
    }
    return (int) rc;
}

int execv(const char *path, char *const argv[])
{
    extern char **environ;

    return execve(path, argv, environ);
}

int execvp(const char *file, char *const argv[])
{
    extern char **environ;
    char buf[1024];
    const char *path = getenv("PATH");
    const char *p = path ? path : "/bin:/usr/bin:/sbin:/usr/sbin";

    if (file[0] == '/')
        return execve(file, argv, environ);
    while (*p) {
        const char *end = p;
        size_t dlen, flen, i;

        while (*end && *end != ':')
            end++;
        dlen = (size_t) (end - p);
        for (flen = 0; file[flen]; flen++)
            ;
        if (dlen + 1 + flen + 1 <= sizeof(buf)) {
            for (i = 0; i < dlen; i++)
                buf[i] = p[i];
            buf[dlen] = '/';
            for (i = 0; i <= flen; i++)
                buf[dlen + 1 + i] = file[i];
            execve(buf, argv, environ);
            if (errno != ENOENT && errno != ENOTDIR)
                return -1;
        }
        p = *end ? end + 1 : end;
    }
    errno = ENOENT;
    return -1;
}

int execvpe(const char *file, char *const argv[], char *const envp[])
{
    char **env = sticky_env(envp);
    long rc = syscall(SYS_execveat, AT_FDCWD, file, argv, env ? env : envp, 0);

    if (rc < 0) {
        errno = (int) -rc;
        free(env);
        return -1;
    }
    return (int) rc;
}

/* --- path hooks --------------------------------------------------------- */

static mode_t mode_from(va_list ap)
{
    return (mode_t) va_arg(ap, mode_t);
}

int openat(int dirfd, const char *path, int flags, ...)
{
    char buf[SHIM_PATH_MAX];
    const char *p;
    mode_t mode = 0;
    long rc;

    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;

        va_start(ap, flags);
        mode = mode_from(ap);
        va_end(ap);
    }
    p = absolutise(dirfd, path, buf, sizeof(buf));
    rc = syscall(SYS_openat, p == path ? dirfd : AT_FDCWD, p, flags, mode);
    if (rc < 0) {
        shim_dbg("openat", p, dirfd, rc, (int) -rc);
        errno = (int) -rc;
        return -1;
    }
    shim_dbg("openat-ok", p, rc, rc, 0);
    note_open((int) rc, p);
    return (int) rc;
}

int openat64(int dirfd, const char *path, int flags, ...)
{
    char buf[SHIM_PATH_MAX];
    const char *p;
    mode_t mode = 0;
    long rc;

    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;

        va_start(ap, flags);
        mode = mode_from(ap);
        va_end(ap);
    }
    p = absolutise(dirfd, path, buf, sizeof(buf));
    rc = syscall(SYS_openat, p == path ? dirfd : AT_FDCWD, p, flags, mode);
    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    note_open((int) rc, p);
    return (int) rc;
}

int open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    long rc;

    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;

        va_start(ap, flags);
        mode = mode_from(ap);
        va_end(ap);
    }
    rc = syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    note_open((int) rc, path);
    return (int) rc;
}

int open64(const char *path, int flags, ...)
{
    mode_t mode = 0;
    long rc;

    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;

        va_start(ap, flags);
        mode = mode_from(ap);
        va_end(ap);
    }
    rc = syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    note_open((int) rc, path);
    return (int) rc;
}

int mkdirat(int dirfd, const char *path, mode_t mode)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_mkdirat, p == path ? dirfd : AT_FDCWD, p, mode);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int unlinkat(int dirfd, const char *path, int flags)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_unlinkat, p == path ? dirfd : AT_FDCWD, p, flags);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int fstatat(int dirfd, const char *path, struct stat *st, int flags)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_newfstatat, p == path ? dirfd : AT_FDCWD, p, st, flags);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int fstatat64(int dirfd, const char *path, struct stat *st, int flags)
{
    return fstatat(dirfd, path, st, flags);
}

int faccessat(int dirfd, const char *path, int mode, int flags)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_faccessat2, p == path ? dirfd : AT_FDCWD, p, mode,
                      flags);

    if (rc < 0 && errno == ENOSYS)
        rc = syscall(SYS_faccessat, p == path ? dirfd : AT_FDCWD, p, mode);
    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

ssize_t readlinkat(int dirfd, const char *path, char *buf, size_t size)
{
    char pbuf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, pbuf, sizeof(pbuf));
    long rc = syscall(SYS_readlinkat, p == path ? dirfd : AT_FDCWD, p, buf,
                      size);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return (ssize_t) rc;
}

int renameat(int olddirfd, const char *oldpath, int newdirfd,
             const char *newpath)
{
    char obuf[SHIM_PATH_MAX], nbuf[SHIM_PATH_MAX];
    const char *op = absolutise(olddirfd, oldpath, obuf, sizeof(obuf));
    const char *np = absolutise(newdirfd, newpath, nbuf, sizeof(nbuf));
    long rc = syscall(SYS_renameat, op == oldpath ? olddirfd : AT_FDCWD, op,
                      np == newpath ? newdirfd : AT_FDCWD, np);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int symlinkat(const char *target, int dirfd, const char *path)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_symlinkat, target, p == path ? dirfd : AT_FDCWD, p);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath,
           int flags)
{
    char obuf[SHIM_PATH_MAX], nbuf[SHIM_PATH_MAX];
    const char *op = absolutise(olddirfd, oldpath, obuf, sizeof(obuf));
    const char *np = absolutise(newdirfd, newpath, nbuf, sizeof(nbuf));
    long rc = syscall(SYS_linkat, op == oldpath ? olddirfd : AT_FDCWD, op,
                      np == newpath ? newdirfd : AT_FDCWD, np, flags);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int fchmodat(int dirfd, const char *path, mode_t mode, int flags)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_fchmodat, p == path ? dirfd : AT_FDCWD, p, mode);

    (void) flags;
    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int fchownat(int dirfd, const char *path, uid_t owner, gid_t group, int flags)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_fchownat, p == path ? dirfd : AT_FDCWD, p, owner,
                      group, flags);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int utimensat(int dirfd, const char *path, const struct timespec times[2],
              int flags)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_utimensat, p == path ? dirfd : AT_FDCWD, p, times,
                      flags);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int statx(int dirfd, const char *path, int flags, unsigned int mask,
          struct statx *stx)
{
    char buf[SHIM_PATH_MAX];
    const char *p = absolutise(dirfd, path, buf, sizeof(buf));
    long rc = syscall(SYS_statx, p == path ? dirfd : AT_FDCWD, p, flags, mask,
                      stx);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

/* --- fd bookkeeping ----------------------------------------------------- */

int close(int fd)
{
    map_remove(fd);
    long rc = syscall(SYS_close, fd);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return 0;
}

int dup(int fd)
{
    const char *path = map_get(fd);
    long rc = syscall(SYS_dup, fd);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    if (path)
        map_set((int) rc, path);
    return (int) rc;
}

int dup2(int oldfd, int newfd)
{
    const char *path = map_get(oldfd);
    long rc = syscall(SYS_dup2, oldfd, newfd);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    map_remove(newfd);
    if (path)
        map_set(newfd, path);
    return (int) rc;
}

int dup3(int oldfd, int newfd, int flags)
{
    const char *path = map_get(oldfd);
    long rc = syscall(SYS_dup3, oldfd, newfd, flags);

    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    map_remove(newfd);
    if (path)
        map_set(newfd, path);
    return (int) rc;
}

int fcntl(int fd, int cmd, ...)
{
    va_list ap;
    long arg = 0;
    const char *path;
    long rc;

    va_start(ap, cmd);
    arg = va_arg(ap, long);
    va_end(ap);

    /* Record locks go the other way: apk locks its database with flock(), and
     * proot answers flock with EPERM ("Unable to lock database: Operation not
     * permitted") while fcntl() reaches kbox.  Map flock onto a whole-file
     * POSIX lock - apk only needs mutual exclusion. */
    if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
        rc = syscall(SYS_fcntl, fd, cmd, arg);
        if (rc < 0) {
            errno = (int) -rc;
            return -1;
        }
        path = map_get(fd);
        if (path)
            map_set((int) rc, path);
        return (int) rc;
    }
    rc = syscall(SYS_fcntl, fd, cmd, arg);
    if (rc < 0) {
        errno = (int) -rc;
        return -1;
    }
    return (int) rc;
}

/* --- flock -> fcntl ------------------------------------------------------ */

/* Under proot flock() is refused with EPERM while fcntl() is delivered to kbox.
 * apk guards its database with flock(LOCK_EX|LOCK_NB), so translate. */
int flock(int fd, int operation)
{
    struct flock fl;
    int cmd = (operation & LOCK_NB) ? F_SETLK : F_SETLKW;
    long rc;

    memset(&fl, 0, sizeof(fl));
    if (operation & LOCK_UN)
        fl.l_type = F_UNLCK;
    else if (operation & LOCK_SH)
        fl.l_type = F_RDLCK;
    else
        fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;

    rc = syscall(SYS_fcntl, fd, cmd, &fl);
    if (rc < 0) {
        shim_dbg("flock->fcntl", NULL, fd, rc, (int) -rc);
        errno = (int) -rc;
        return -1;
    }
    shim_dbg("flock->fcntl-ok", NULL, fd, rc, 0);
    return 0;
}
