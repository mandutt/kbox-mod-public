#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

static int read_file(const char *path, char *buf, size_t cap, ssize_t *len_out)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, cap);
    close(fd);
    if (n < 0)
        return -1;
    if (len_out)
        *len_out = n;
    return 0;
}

static int link_is(const char *path, const char *want)
{
    char b[512];
    ssize_t n = readlink(path, b, sizeof(b) - 1);
    if (n < 0)
        return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

static int fd_alias_works(long fd, const char *prefix)
{
    char p[128], a[64], b[64];
    snprintf(p, sizeof(p), "%s%ld", prefix, fd);
    ssize_t na = 0, nb = 0;
    char want[64];
    int src = open("/etc/os-release", O_RDONLY);
    if (src < 0)
        return 0;
    /* Read expected content fresh from the source fd. */
    char e[256];
    ssize_t ne = read(src, e, sizeof(e));
    close(src);
    if (ne <= 0)
        return 0;
    if (read_file("/etc/os-release", a, sizeof(a), &na) != 0)
        return 0;
    /* Open via alias and compare the full os-release content. */
    int afd = open(p, O_RDONLY);
    if (afd < 0)
        return 0;
    (void) nb;
    char got[256];
    ssize_t ng = read(afd, got, sizeof(got));
    close(afd);
    if (ng != ne || memcmp(got, e, (size_t) ne) != 0)
        return 0;
    (void) a; (void) b; (void) want;
    return 1;
}

int main(void)
{
    struct stat lst, est, tst;
    char exe[512];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    CHECK(n > 0, "readlink /proc/self/exe");
    exe[n] = '\0';
    CHECK(exe[0] == '/', "exe absolute");

    CHECK(lstat("/proc/self/exe", &lst) == 0 && S_ISLNK(lst.st_mode),
          "lstat exe symlink");
    CHECK(stat("/proc/self/exe", &est) == 0, "stat exe");
    CHECK(stat(exe, &tst) == 0, "stat target exe");
    CHECK(est.st_size == tst.st_size && est.st_mode == tst.st_mode,
          "stat exe matches target");

    int exfd = open("/proc/self/exe", O_RDONLY);
    CHECK(exfd >= 0, "open exe");
    char e1[64], e2[64];
    ssize_t n1 = read(exfd, e1, sizeof(e1));
    int tfd = open(exe, O_RDONLY);
    CHECK(tfd >= 0, "open target exe");
    ssize_t n2 = read(tfd, e2, sizeof(e2));
    close(tfd);
    CHECK(n1 == n2 && n1 > 0 && memcmp(e1, e2, (size_t) n1) == 0,
          "exe content matches target");
    char p[64];
    snprintf(p, sizeof(p), "/proc/self/fd/%d", exfd);
    CHECK(link_is(p, exe), "opened exe fd path");
    close(exfd);
    CHECK(access("/proc/self/exe", R_OK) == 0, "access exe");
    errno = 0;
    int wr = open("/proc/self/exe", O_WRONLY);
    CHECK(wr < 0 && errno == ETXTBSY, "open exe O_WRONLY ETXTBSY");
    CHECK(link_is("/proc/self/root", "/"), "readlink root");
    CHECK(link_is("/proc/thread-self/exe", exe), "readlink thread-self exe");
    {
        char p1[512];
        ssize_t l = readlink("/proc/1/exe", p1, sizeof(p1) - 1);
        CHECK(l > 0 && p1[0] == '/', "readlink pid1 exe");
        p1[l] = '\0';
        if (getpid() == 1)
            CHECK(strcmp(p1, exe) == 0, "pid1 exe self in one-shot");
    }

    struct stat osst, rost, cst;
    CHECK(stat("/etc/os-release", &osst) == 0, "stat /etc/os-release");
    CHECK(stat("/proc/self/root/etc/os-release", &rost) == 0 &&
          rost.st_size == osst.st_size, "stat root suffix");
    char b1[256], b2[256];
    ssize_t l1 = 0, l2 = 0;
    CHECK(read_file("/etc/os-release", b1, sizeof(b1), &l1) == 0,
          "read /etc/os-release");
    CHECK(read_file("/proc/self/root/etc/os-release", b2, sizeof(b2), &l2) ==
              0, "read root suffix");
    CHECK(l1 == l2 && memcmp(b1, b2, (size_t) l1) == 0, "root content");
    int rfd = open("/proc/self/root", O_RDONLY | O_DIRECTORY);
    CHECK(rfd >= 0, "open root dir");
    close(rfd);

    CHECK(chdir("/tmp") == 0, "chdir /tmp");
    CHECK(link_is("/proc/self/cwd", "/tmp"), "readlink cwd /tmp");
    int cf = open("/tmp/pm-cwd-file", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(cf >= 0 && write(cf, "cwd-ok", 6) == 6, "create cwd file");
    close(cf);
    CHECK(stat("/proc/self/cwd", &cst) == 0 && S_ISDIR(cst.st_mode),
          "stat cwd dir");
    char cb[16] = {0};
    ssize_t cl = 0;
    CHECK(read_file("/proc/self/cwd/pm-cwd-file", cb, sizeof(cb), &cl) == 0 &&
          cl == 6 && memcmp(cb, "cwd-ok", 6) == 0, "cwd suffix read");
    int cfd = open("/proc/self/cwd", O_RDONLY | O_DIRECTORY);
    CHECK(cfd >= 0, "open cwd dir");
    close(cfd);
    CHECK(stat("/proc/self/root/tmp/pm-cwd-file", &cst) == 0,
          "root suffix tmp file");
    unlink("/tmp/pm-cwd-file");
    CHECK(chdir("/") == 0, "chdir back /");

    CHECK(stat("/proc/thread-self/exe", &est) == 0 &&
          est.st_size == tst.st_size, "stat thread-self exe");
    CHECK(stat("/proc/1/exe", &est) == 0 && est.st_size > 0,
          "stat pid1 exe");
    if (getpid() == 1)
        CHECK(est.st_size == tst.st_size, "stat pid1 exe self in one-shot");

    int ofd = open("/etc/os-release", O_RDONLY);
    CHECK(ofd >= 0, "open os-release");
    CHECK(fd_alias_works(ofd, "/proc/self/fd/"), "self fd alias open");
    CHECK(fd_alias_works(ofd, "/proc/thread-self/fd/"),
          "thread-self fd alias open");
    close(ofd);
    errno = 0;
    CHECK(open("/proc/self/fd/999", O_RDONLY) < 0 && errno == ENOENT,
          "closed self fd ENOENT");
    errno = 0;
    CHECK(open("/proc/thread-self/fd/999", O_RDONLY) < 0 && errno == ENOENT,
          "closed thread-self fd ENOENT");
    errno = 0;
    CHECK(open("/proc/self/fd/abc", O_RDONLY) < 0 && errno == ENOENT,
          "non-numeric fd ENOENT");

    printf("procmagic ok exe=%s\n", exe);
    return 0;
}
