/* SPDX-License-Identifier: MIT */
/* Guest test: a shebang script runs with the guest interpreter and receives
 * its arguments.
 *
 * Regression: the kernel resolved the shebang interpreter against the host
 * root, so a guest script started the host's /bin/sh and failed to open its
 * (CLOEXEC) /dev/fd/N argument.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define SCRIPT "/tmp/shebang-guest-test.sh"
#define OUTFILE "/tmp/shebang-guest-test.out"

#define CHECK(cond, msg)                    \
    do {                                    \
        if (!(cond)) {                      \
            fprintf(stderr, "FAIL: %s\n", msg); \
            exit(1);                        \
        }                                   \
    } while (0)

int main(void)
{
    static const char body[] =
        "#!/bin/sh\n"
        "echo \"$1\" > " OUTFILE "\n";
    int fd;
    pid_t pid;
    int status;
    char buf[64];
    ssize_t n;

    unlink(SCRIPT);
    unlink(OUTFILE);
    fd = open(SCRIPT, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    CHECK(fd >= 0, "create script");
    CHECK(write(fd, body, sizeof(body) - 1) == (ssize_t) (sizeof(body) - 1),
          "write script");
    close(fd);
    CHECK(chmod(SCRIPT, 0755) == 0, "chmod script");

    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        char *argv[] = {SCRIPT, "ARG42", NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};

        execve(SCRIPT, argv, envp);
        _exit(127);
    }
    CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
        fprintf(stderr, "FAIL: script exit status=0x%x\n", status);
        return 1;
    }

    fd = open(OUTFILE, O_RDONLY);
    CHECK(fd >= 0, "open script output");
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    CHECK(n > 0, "read script output");
    buf[n] = 0;
    if (strcmp(buf, "ARG42\n") != 0) {
        fprintf(stderr, "FAIL: script output was [%s]\n", buf);
        return 1;
    }
    printf("PASS: shebang script ran on the guest interpreter\n");
    return 0;
}
