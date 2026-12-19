#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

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
    char exe[512];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    CHECK(n > 0, "readlink self exe");
    exe[n] = '\0';
    CHECK(strcmp(exe, "/opt/tests/procexe-test") == 0, "self exe is test binary");
    {
        char p1[512];
        ssize_t l = readlink("/proc/1/exe", p1, sizeof(p1) - 1);
        CHECK(l > 0, "pid1 exe readable");
        p1[l] = '\0';
    }

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        execl("/bin/busybox", "busybox", "sleep", "5", (char *) NULL);
        _exit(127);
    }
    char cp[64];
    snprintf(cp, sizeof(cp), "/proc/%d/exe", (int) pid);
    int ok = 0;
    for (int i = 0; i < 200; i++) {
        char b[512];
        ssize_t l = readlink(cp, b, sizeof(b) - 1);
        if (l > 0) {
            b[l] = '\0';
            if (strcmp(b, "/bin/busybox") == 0) { ok = 1; break; }
        }
        usleep(10000);
    }
    CHECK(ok, "/proc/<child>/exe busybox");
    struct stat bst, pst;
    CHECK(stat("/bin/busybox", &bst) == 0, "stat busybox");
    CHECK(stat(cp, &pst) == 0 && pst.st_size == bst.st_size &&
          pst.st_mode == bst.st_mode, "stat proc exe matches busybox");
    int f = open(cp, O_RDONLY);
    CHECK(f >= 0, "open proc exe");
    unsigned char magic[4] = {0};
    CHECK(read(f, magic, 4) == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
          magic[2] == 'L' && magic[3] == 'F', "proc exe ELF content");
    close(f);
    kill(pid, SIGKILL);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("procexe ok self=%s child=%s\n", exe, "/bin/busybox");
    return 0;
}
