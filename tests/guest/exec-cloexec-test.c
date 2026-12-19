/* SPDX-License-Identifier: MIT */
/* Guest test: an exec in a forked child must not drop the parent's O_CLOEXEC
 * descriptor from kbox's shared FD table.
 *
 * Regression: forward_execve purged every CLOEXEC entry of the (tree-wide) FD
 * table, so when apk forked a child to run a pre-install script the parent's
 * O_CLOEXEC root_fd vanished and the next openat(root_fd, ...) hit the
 * "host dirfd" branch and failed with EBADF.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond, msg)                    \
    do {                                    \
        if (!(cond)) {                      \
            fprintf(stderr, "FAIL: %s\n", msg); \
            exit(1);                        \
        }                                   \
    } while (0)

int main(void)
{
    int root_fd, sub;
    pid_t pid;
    int status;

    root_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(root_fd >= 0, "open(\"/\", O_CLOEXEC)");

    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        char *argv[] = {"/bin/busybox", "true", NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};

        execve("/bin/busybox", argv, envp);
        _exit(127);
    }
    CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "child exec of /bin/busybox true");

    sub = openat(root_fd, "etc", O_RDONLY | O_DIRECTORY);
    if (sub < 0) {
        fprintf(stderr,
                "FAIL: openat(root_fd, \"etc\") after child exec: %s\n",
                strerror(errno));
        return 1;
    }
    close(sub);
    close(root_fd);
    printf("PASS: parent CLOEXEC fd survives a child exec\n");
    return 0;
}
