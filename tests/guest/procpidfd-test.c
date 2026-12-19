#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

int main(void)
{
    int ready[2], go[2];
    CHECK(pipe(ready) == 0 && pipe(go) == 0, "pipes");
    unlink("/tmp/pp-target");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(ready[0]);
        close(go[1]);
        int f = open("/tmp/pp-target", O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (f < 0 || write(f, "pidfd-data", 10) != 10) _exit(1);
        int p[2];
        if (pipe(p) != 0) _exit(2);
        if (write(p[1], "pipe-ok", 7) != 7) _exit(3);
        int dn = open("/dev/null", O_RDONLY);
        if (dn < 0) _exit(4);
        int msg[4] = { f, p[0], p[1], dn };
        if (write(ready[1], msg, sizeof(msg)) != (ssize_t) sizeof(msg))
            _exit(5);
        char c;
        if (read(go[0], &c, 1) != 1) _exit(6);
        _exit(0);
    }
    close(ready[1]);
    close(go[0]);
    int msg[4];
    CHECK(read(ready[0], msg, sizeof(msg)) == (ssize_t) sizeof(msg),
          "child fds");
    char path[64];
    char buf[64];
    struct stat st, tpst;
    CHECK(stat("/tmp/pp-target", &tpst) == 0, "stat target");

    snprintf(path, sizeof(path), "/proc/%d/fd/%d", (int) pid, msg[0]);
    CHECK(stat(path, &st) == 0 && st.st_size == 10, "proc pid fd stat");
    int f = open(path, O_RDONLY);
    CHECK(f >= 0, "open regular proc pid fd");
    ssize_t n = read(f, buf, sizeof(buf) - 1);
    CHECK(n == 10 && memcmp(buf, "pidfd-data", 10) == 0,
          "read regular proc pid fd");
    close(f);
    f = open(path, O_PATH | O_NOFOLLOW);
    CHECK(f >= 0 && fstat(f, &st) == 0 && S_ISLNK(st.st_mode) &&
          link_is(f, "/tmp/pp-target"), "O_PATH NOFOLLOW proc pid fd");
    close(f);
    f = open(path, O_PATH);
    CHECK(f >= 0 && fstat(f, &st) == 0 && S_ISREG(st.st_mode) &&
          st.st_size == 10, "O_PATH follow proc pid fd");
    errno = 0;
    CHECK(read(f, buf, 1) < 0 && errno == EBADF, "O_PATH read EBADF");
    close(f);

    snprintf(path, sizeof(path), "/proc/%d/fd/%d", (int) pid, msg[1]);
    f = open(path, O_RDONLY);
    CHECK(f >= 0, "open child pipe read fd");
    memset(buf, 0, sizeof(buf));
    n = read(f, buf, sizeof(buf) - 1);
    CHECK(n == 7 && memcmp(buf, "pipe-ok", 7) == 0, "read child pipe");
    close(f);
    snprintf(path, sizeof(path), "/proc/%d/fd/%d", (int) pid, msg[2]);
    f = open(path, O_WRONLY);
    CHECK(f >= 0 && write(f, "x", 1) == 1, "open/write child pipe write");
    close(f);

    snprintf(path, sizeof(path), "/proc/%d/fd/%d", (int) pid, msg[3]);
    f = open(path, O_RDONLY);
    CHECK(f >= 0 && read(f, buf, 1) == 0, "open child /dev/null fd");
    close(f);

    snprintf(path, sizeof(path), "/proc/%d/fd/99999", (int) pid);
    errno = 0;
    CHECK(open(path, O_RDONLY) < 0 && errno == ENOENT,
          "missing fd ENOENT");

    char c = 'g';
    CHECK(write(go[1], &c, 1) == 1, "release child");
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0, "child exit");
    unlink("/tmp/pp-target");
    printf("procpidfd ok\n");
    return 0;
}
