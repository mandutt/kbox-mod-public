/* SPDX-License-Identifier: MIT */
/* Guest test: posix_spawn (glibc uses clone3 CLONE_VM|CLONE_VFORK). */
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(void)
{
    pid_t p;
    int status = 0;

    char *argv[] = {"/bin/true", NULL};
    int rc = posix_spawn(&p, "/bin/true", NULL, NULL, argv, environ);
    if (rc != 0) {
        fprintf(stderr, "FAIL: posix_spawn rc=%d\n", rc);
        return 1;
    }
    if (waitpid(p, &status, 0) <= 0) {
        perror("waitpid");
        return 2;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: posix_spawn status=0x%x\n", status);
        return 3;
    }
    printf("posix_spawn ok\n");
    return 0;
}
