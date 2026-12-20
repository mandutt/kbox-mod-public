/* SPDX-License-Identifier: MIT */
/* Guest test: vfork child exec failure returns -errno and child keeps running
 * in the shared parent address space (true CLONE_VM supervisor-VM path). */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int g_shared;

int main(void)
{
    char *argv[] = { "/no/such/kbox-exec-target", NULL };
    char *envp[] = { NULL };
    pid_t p;
    int status = 0;

    g_shared = 1;
    p = vfork();
    if (p < 0) {
        perror("vfork");
        return 2;
    }
    if (p == 0) {
        int err;
        errno = 0;
        execve(argv[0], argv, envp);
        err = errno;
        g_shared = (err == ENOENT) ? 42 : -1;
        _exit(err == ENOENT ? 0 : 7);
    }
    if (waitpid(p, &status, 0) <= 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL wait status=%x\n", status);
        return 3;
    }
    if (g_shared != 42) {
        fprintf(stderr, "FAIL shared=%d (errno not ENOENT or not shared)\n",
                g_shared);
        return 4;
    }
    printf("vfork-exec-fail ok\n");
    return 0;
}
