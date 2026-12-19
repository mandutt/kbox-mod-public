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

int main(void)
{
    const char *script = "/tmp/se_test.sh";
    int sf = open(script, O_CREAT | O_RDWR | O_TRUNC, 0755);
    CHECK(sf >= 0, "create script");
    const char *body = "#!/bin/sh\nsleep 5\n";
    CHECK(write(sf, body, strlen(body)) == (ssize_t) strlen(body),
          "write script");
    close(sf);

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        execl(script, script, (char *) NULL);
        _exit(127);
    }
    char cp[64];
    snprintf(cp, sizeof(cp), "/proc/%d/exe", (int) pid);
    int ok = 0;
    char got[512] = {0};
    for (int i = 0; i < 200; i++) {
        char b[512];
        ssize_t l = readlink(cp, b, sizeof(b) - 1);
        if (l > 0) {
            b[l] = '\0';
            if (strstr(b, "busybox") || strcmp(b, "/bin/sh") == 0) {
                ok = 1;
                snprintf(got, sizeof(got), "%s", b);
                break;
            }
        }
        usleep(10000);
    }
    CHECK(ok, "script proc exe is interpreter");
    CHECK(strcmp(got, script) != 0 && strncmp(got, "/tmp/.kbxs", 10) != 0,
          "script exe not wrapper/script");
    int f = open(cp, O_RDONLY);
    CHECK(f >= 0, "open script interpreter exe");
    unsigned char magic[4] = {0};
    CHECK(read(f, magic, 4) == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
          magic[2] == 'L' && magic[3] == 'F', "interpreter ELF");
    close(f);
    kill(pid, SIGKILL);
    int status = 0;
    waitpid(pid, &status, 0);
    unlink(script);
    printf("scriptexe ok interp=%s\n", got);
    return 0;
}
