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

static int cwd_is(const char *want)
{
    char b[512];
    if (!getcwd(b, sizeof(b)) || strcmp(b, want) != 0)
        return 0;
    return 1;
}

static int link_is(const char *path, const char *want)
{
    char b[512];
    ssize_t n = readlink(path, b, sizeof(b) - 1);
    if (n < 0) return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

int main(void)
{
    int p2c[2], c2p[2];
    char c;
    mkdir("/tmp/cc_a", 0755);
    mkdir("/tmp/cc_b", 0755);
    unlink("/tmp/cc_a/rel");
    unlink("/tmp/cc_a/pfile");
    CHECK(pipe(p2c) == 0 && pipe(c2p) == 0, "pipes");
    CHECK(chdir("/tmp") == 0, "chdir /tmp");
    CHECK(cwd_is("/tmp") && link_is("/proc/self/cwd", "/tmp"), "parent cwd /tmp");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(p2c[1]);
        close(c2p[0]);
        if (chdir("/tmp/cc_a") != 0) _exit(11);
        if (!cwd_is("/tmp/cc_a")) _exit(12);
        if (!link_is("/proc/self/cwd", "/tmp/cc_a")) _exit(13);
        int f = open("rel", O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (f < 0 || write(f, "a", 1) != 1) _exit(14);
        close(f);
        c = 'A';
        if (write(c2p[1], &c, 1) != 1) _exit(15);
        if (read(p2c[0], &c, 1) != 1) _exit(16);
        if (!cwd_is("/tmp/cc_a") || !link_is("/proc/self/cwd", "/tmp/cc_a"))
            _exit(17);
        if (chdir("/tmp/cc_b") != 0) _exit(18);
        if (!cwd_is("/tmp/cc_b")) _exit(19);
        c = 'B';
        if (write(c2p[1], &c, 1) != 1) _exit(20);
        if (read(p2c[0], &c, 1) != 1) _exit(21);
        _exit(0);
    }
    close(p2c[0]);
    close(c2p[1]);
    CHECK(read(c2p[0], &c, 1) == 1 && c == 'A', "child reached cc_a");
    CHECK(cwd_is("/tmp") && link_is("/proc/self/cwd", "/tmp"),
          "parent cwd unaffected by child chdir");
    int pf = open("pfile", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(pf >= 0 && write(pf, "p", 1) == 1, "parent relative open");
    close(pf);
    struct stat st;
    CHECK(stat("/tmp/pfile", &st) == 0, "parent file in /tmp");
    char cp[64];
    snprintf(cp, sizeof(cp), "/proc/%d/cwd", (int) pid);
    CHECK(link_is(cp, "/tmp/cc_a"), "/proc/<child>/cwd cc_a");
    CHECK(link_is("/proc/self/cwd", "/tmp"), "self cwd still /tmp");
    c = 'x';
    CHECK(write(p2c[1], &c, 1) == 1, "release child");
    CHECK(read(c2p[0], &c, 1) == 1 && c == 'B', "child reached cc_b");
    CHECK(cwd_is("/tmp") && link_is("/proc/self/cwd", "/tmp"),
          "parent cwd unaffected after child cc_b");
    CHECK(link_is(cp, "/tmp/cc_b"), "/proc/<child>/cwd cc_b");
    c = 'y';
    CHECK(write(p2c[1], &c, 1) == 1, "release child 2");
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0, "child exit");
    unlink("/tmp/cc_a/rel");
    unlink("/tmp/cc_a/pfile");
    unlink("/tmp/pfile");
    printf("proccwd ok\n");
    return 0;
}
