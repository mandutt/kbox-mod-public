#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

static int link_is(int fd, const char *want)
{
    char b[512];
    ssize_t n = readlinkat(fd, "", b, sizeof(b) - 1);
    if (n < 0) return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

static int fd_path_is(int fd, const char *want)
{
    char p[64], b[512];
    snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(p, b, sizeof(b) - 1);
    if (n < 0) return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

static int io_ebadf(int fd)
{
    char c = 0;
    char buf[64];
    struct iovec iov = { .iov_base = &c, .iov_len = 1 };
    ssize_t r;
    errno = 0;
    r = read(fd, &c, 1);
    if (!(r < 0 && errno == EBADF)) return 0;
    errno = 0;
    r = write(fd, &c, 1);
    if (!(r < 0 && errno == EBADF)) return 0;
    errno = 0;
    r = readv(fd, &iov, 1);
    if (!(r < 0 && errno == EBADF)) return 0;
    errno = 0;
    r = writev(fd, &iov, 1);
    if (!(r < 0 && errno == EBADF)) return 0;
    errno = 0;
    r = syscall(SYS_getdents64, fd, buf, sizeof(buf));
    if (!(r < 0 && errno == EBADF)) return 0;
    errno = 0;
    if (!(ioctl(fd, 0, 0) < 0 && errno == EBADF)) return 0;
    return 1;
}

static int io_extra_ebadf(int fd)
{
    char c = 0;
    ssize_t r;
    int p[2];
    errno = 0;
    r = sendto(fd, &c, 1, 0, NULL, 0);
    if (!(r < 0 && errno == EBADF)) return 0;
    errno = 0;
    r = recvfrom(fd, &c, 1, 0, NULL, NULL);
    if (!(r < 0 && errno == EBADF)) return 0;
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    errno = 0;
    r = recvmsg(fd, &mh, 0);
    if (!(r < 0 && errno == EBADF)) return 0;
    if (pipe(p) == 0) {
        errno = 0;
        r = splice(fd, NULL, p[1], NULL, 1, 0);
        if (!(r < 0 && errno == EBADF)) { close(p[0]); close(p[1]); return 0; }
        errno = 0;
        r = splice(p[0], NULL, fd, NULL, 1, 0);
        if (!(r < 0 && errno == EBADF)) { close(p[0]); close(p[1]); return 0; }
        errno = 0;
        r = tee(p[0], fd, 1, 0);
        if (!(r < 0 && errno == EBADF)) { close(p[0]); close(p[1]); return 0; }
        close(p[0]);
        close(p[1]);
    }
    return 1;
}

static int read_all_fd(int fd, char *b, size_t cap, ssize_t *out)
{
    ssize_t n = read(fd, b, cap - 1);
    if (n < 0) return -1;
    b[n] = '\0';
    if (out) *out = n;
    return 0;
}

int main(void)
{
    struct stat st, st2;
    char b[512];

    unlink("/tmp/opath-sym");
    unlink("/tmp/opath-file");
    int tf = open("/tmp/opath-file", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(tf >= 0 && write(tf, "opath-data", 10) == 10, "create file");
    close(tf);
    CHECK(symlink("/tmp/opath-file", "/tmp/opath-sym") == 0, "symlink");

    int fd = open("/tmp/opath-sym", O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode),
          "symlink O_PATH|NOFOLLOW fstat");
    CHECK(link_is(fd, "/tmp/opath-file"), "symlink readlinkat");
    CHECK(openat(fd, "", O_RDONLY) < 0, "symlink empty reopen fails");
    close(fd);
    fd = open("/tmp/opath-sym", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
          st.st_size == 10, "symlink O_PATH follow");

    char exe[512];
    ssize_t el = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    CHECK(el > 0, "readlink exe");
    exe[el] = '\0';
    fd = open("/proc/self/exe", O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode),
          "exe O_PATH|NOFOLLOW symlink");
    CHECK(link_is(fd, exe), "exe O_PATH readlinkat target");
    CHECK(fd_path_is(fd, "/proc/self/exe"), "exe O_PATH path");
    CHECK(openat(fd, "", O_RDONLY) < 0, "exe O_PATH empty reopen fails");
    close(fd);
    fd = open("/proc/self/exe", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode),
          "exe O_PATH follow regular");
    close(fd);

    fd = open("/proc/self/root", O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode) &&
          link_is(fd, "/"), "root O_PATH|NOFOLLOW");
    close(fd);
    CHECK(chdir("/tmp") == 0, "chdir /tmp");
    fd = open("/proc/self/cwd", O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode) &&
          link_is(fd, "/tmp"), "cwd O_PATH|NOFOLLOW");
    close(fd);
    fd = open("/proc/self/cwd", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode),
          "cwd O_PATH follow dir");
    close(fd);

    int nf = open("/proc/version", O_RDONLY);
    CHECK(nf >= 0, "normal /proc/version open");
    char norm[256];
    ssize_t nn = 0;
    CHECK(read_all_fd(nf, norm, sizeof(norm), &nn) == 0, "read version norm");
    close(nf);
    fd = open("/proc/version", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
          (st.st_mode & 0777) == 0444 && st.st_size > 0,
          "version O_PATH fstat");
    CHECK((fcntl(fd, F_GETFL, 0) & O_PATH) != 0, "version O_PATH F_GETFL");
    CHECK(io_ebadf(fd), "version O_PATH I/O EBADF");
    CHECK(io_extra_ebadf(fd), "version O_PATH extra I/O EBADF");
    CHECK(readlinkat(fd, "", b, sizeof(b)) < 0,
          "version readlinkat fails");
    CHECK(fd_path_is(fd, "/proc/version"), "version O_PATH fd path");
    int rfd = open((snprintf(b, sizeof(b), "/proc/self/fd/%d", fd), b),
                   O_RDONLY);
    CHECK(rfd >= 0, "version reopen via proc fd");
    char re[256];
    ssize_t rn = 0;
    CHECK(read_all_fd(rfd, re, sizeof(re), &rn) == 0 && rn == nn &&
          memcmp(re, norm, (size_t) nn) == 0, "version reopen content");
    close(rfd);
    close(fd);

    fd = open("/proc/self/status", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
          st.st_size > 0, "status O_PATH fstat");
    CHECK(io_ebadf(fd), "status O_PATH I/O EBADF");
    close(fd);

    fd = open("/dev/null", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISCHR(st.st_mode),
          "devnull O_PATH fstat");
    CHECK((fcntl(fd, F_GETFL, 0) & O_PATH) != 0, "devnull O_PATH F_GETFL");
    CHECK(io_ebadf(fd), "devnull O_PATH I/O EBADF");
    CHECK(io_extra_ebadf(fd), "devnull O_PATH extra I/O EBADF");
    CHECK(fd_path_is(fd, "/dev/null"), "devnull O_PATH fd path");
    snprintf(b, sizeof(b), "/proc/self/fd/%d", fd);
    rfd = open(b, O_RDONLY);
    CHECK(rfd >= 0, "devnull reopen");
    char c = 1;
    CHECK(read(rfd, &c, 1) == 0, "devnull reopen read EOF");
    close(rfd);
    close(fd);

    fd = open("/dev/stdin", O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode),
          "stdin O_PATH|NOFOLLOW symlink");
    CHECK(link_is(fd, "/proc/self/fd/0"), "stdin readlinkat target");
    CHECK(io_ebadf(fd), "stdin O_PATH I/O EBADF");
    close(fd);
    fd = open("/dev/stdin", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0, "stdin O_PATH follow");
    CHECK(fstat(0, &st2) == 0 && (st.st_mode & S_IFMT) == (st2.st_mode & S_IFMT),
          "stdin O_PATH follow type");
    CHECK(io_ebadf(fd), "stdin follow I/O EBADF");
    close(fd);

    unlink("/tmp/opath-df");
    int df = open("/tmp/opath-df", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(df >= 0 && write(df, "alias-content", 13) == 13, "create alias file");
    close(df);
    df = open("/tmp/opath-df", O_RDONLY);
    CHECK(df >= 0, "open alias file");
    char ap[64];
    snprintf(ap, sizeof(ap), "/proc/self/fd/%d", df);
    fd = open(ap, O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode),
          "procfd O_PATH|NOFOLLOW symlink");
    CHECK(link_is(fd, "/tmp/opath-df"), "procfd readlinkat guest target");
    CHECK(fd_path_is(fd, ap), "procfd O_PATH magic path");
    CHECK(io_ebadf(fd), "procfd O_PATH I/O EBADF");
    close(fd);
    fd = open(ap, O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
          st.st_size == 13, "procfd O_PATH follow regular");
    CHECK((fcntl(fd, F_GETFL, 0) & O_PATH) != 0, "procfd follow F_GETFL");
    CHECK(io_ebadf(fd), "procfd follow I/O EBADF");
    snprintf(b, sizeof(b), "/proc/self/fd/%d", fd);
    rfd = open(b, O_RDONLY);
    CHECK(rfd >= 0, "procfd follow reopen");
    char ab[64];
    ssize_t an = 0;
    CHECK(read_all_fd(rfd, ab, sizeof(ab), &an) == 0 &&
          strcmp(ab, "alias-content") == 0, "procfd follow reopen content");
    close(rfd);
    close(fd);
    close(df);

    char dp[64];
    snprintf(dp, sizeof(dp), "/dev/fd/%d", 0);
    fd = open(dp, O_PATH | O_NOFOLLOW);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode),
          "devfd0 O_PATH|NOFOLLOW symlink");
    CHECK(io_ebadf(fd), "devfd0 O_PATH I/O EBADF");
    close(fd);

    fd = open("/proc/self/fd", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode),
          "proc fd dir O_PATH fstat");
    CHECK((fcntl(fd, F_GETFL, 0) & O_PATH) != 0,
          "proc fd dir O_PATH F_GETFL");
    CHECK(io_ebadf(fd), "proc fd dir O_PATH I/O EBADF");
    CHECK(fd_path_is(fd, "/proc/self/fd"), "proc fd dir O_PATH path");
    close(fd);

    fd = open("/dev/ptmx", O_PATH);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISCHR(st.st_mode),
          "ptmx O_PATH fstat char");
    CHECK((fcntl(fd, F_GETFL, 0) & O_PATH) != 0, "ptmx O_PATH F_GETFL");
    CHECK(io_ebadf(fd), "ptmx O_PATH I/O EBADF");
    CHECK(fd_path_is(fd, "/dev/ptmx"), "ptmx O_PATH path");
    close(fd);

    unlink("/tmp/opath-sym");
    unlink("/tmp/opath-file");
    unlink("/tmp/opath-df");
    printf("opath ok\n");
    return 0;
}
