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

int main(void)
{
    int fd = open("/tmp/del-self", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && write(fd, "self-del", 8) == 8, "self setup");
    unlink("/tmp/del-self");
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    int f2 = open(path, O_RDONLY);
    CHECK(f2 >= 0, "self deleted proc reopen");
    char b[32] = {0};
    CHECK(read(f2, b, 8) == 8 && memcmp(b, "self-del", 8) == 0,
          "self deleted content");
    close(f2);

    int ready[2], go[2];
    CHECK(pipe(ready) == 0 && pipe(go) == 0, "pipes");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(ready[0]);
        close(go[1]);
        int cf = open("/tmp/del-child", O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (cf < 0 || write(cf, "child-del", 9) != 9) _exit(1);
        if (unlink("/tmp/del-child") != 0) _exit(2);
        char cp[64];
        snprintf(cp, sizeof(cp), "/proc/self/fd/%d", cf);
        int c2 = open(cp, O_RDONLY);
        char cb[16] = {0};
        if (c2 < 0 || read(c2, cb, 9) != 9 || memcmp(cb, "child-del", 9) != 0)
            _exit(3);
        close(c2);
        if (write(ready[1], &cf, sizeof(cf)) != (ssize_t) sizeof(cf))
            _exit(4);
        char c;
        if (read(go[0], &c, 1) != 1) _exit(5);
        _exit(0);
    }
    close(ready[1]);
    close(go[0]);
    int cf = -1;
    CHECK(read(ready[0], &cf, sizeof(cf)) == (ssize_t) sizeof(cf),
          "child deleted fd");
    char cp[64];
    snprintf(cp, sizeof(cp), "/proc/%d/fd/%d", (int) pid, cf);
    int f3 = open(cp, O_RDONLY);
    CHECK(f3 >= 0, "numeric deleted proc reopen");
    memset(b, 0, sizeof(b));
    CHECK(read(f3, b, 9) == 9 && memcmp(b, "child-del", 9) == 0,
          "numeric deleted content");
    close(f3);
    int p3 = open(cp, O_PATH | O_NOFOLLOW);
    struct stat st;
    char lb[128] = {0};
    CHECK(p3 >= 0 && fstat(p3, &st) == 0 && S_ISLNK(st.st_mode),
          "deleted O_PATH symlink");
    ssize_t l = readlinkat(p3, "", lb, sizeof(lb) - 1);
    CHECK(l > 0 && strstr(lb, "/tmp/del-child") != NULL &&
          strstr(lb, " (deleted)") != NULL, "deleted symlink target");
    close(p3);
    char c = 'g';
    CHECK(write(go[1], &c, 1) == 1, "release child");
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0, "child exit");
    close(fd);
    printf("procdeleted ok\n");
    return 0;
}
