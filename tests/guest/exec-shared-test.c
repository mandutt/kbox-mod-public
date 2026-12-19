/* SPDX-License-Identifier: MIT */
/* Guest test: fork+exec and shebang exec work in shared-LKL trap/rewrite. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define OUTFILE "/tmp/exec-shared-test.out"
#define SCRIPT "/tmp/exec-shared-test.sh"

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);           \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static int read_out(char *buf, size_t cap)
{
    int fd = open(OUTFILE, O_RDONLY);
    ssize_t n;
    if (fd < 0)
        return -1;
    n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = '\0';
    return (int) n;
}

int main(void)
{
    char buf[128];
    int status = 0;
    pid_t pid;

    unlink(OUTFILE);
    unlink(SCRIPT);

    /* Fork child execs a shell and redirects into a guest file. */
    pid = fork();
    CHECK(pid >= 0, "fork exec");
    if (pid == 0) {
        char *argv[] = {"/bin/sh", "-c",
                        "echo EXEC_OK > " OUTFILE, NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};
        execve("/bin/sh", argv, envp);
        _exit(127);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
          "fork+exec child");
    CHECK(read_out(buf, sizeof(buf)) > 0 && strcmp(buf, "EXEC_OK\n") == 0,
          "exec output");

    /* Shebang script launched via execve from a forked child. */
    {
        int fd = open(SCRIPT, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        static const char body[] =
            "#!/bin/sh\n"
            "printf '%s' \"$1\" > " OUTFILE "\n";
        CHECK(fd >= 0, "create script");
        CHECK(write(fd, body, sizeof(body) - 1) ==
                  (ssize_t) (sizeof(body) - 1),
              "write script");
        close(fd);
        CHECK(chmod(SCRIPT, 0755) == 0, "chmod script");
    }
    unlink(OUTFILE);
    pid = fork();
    CHECK(pid >= 0, "fork script");
    if (pid == 0) {
        char *argv[] = {SCRIPT, "ARG42", NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};
        execve(SCRIPT, argv, envp);
        _exit(127);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
          "script child");
    CHECK(read_out(buf, sizeof(buf)) > 0 && strcmp(buf, "ARG42") == 0,
          "script output");

    unlink(OUTFILE);
    unlink(SCRIPT);
    printf("PASS: shared exec and shebang\n");
    return 0;
}
