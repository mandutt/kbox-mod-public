/* SPDX-License-Identifier: MIT */
/* Guest test: a main-process execve is replaced in place and runs to exit. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    char *argv[] = {"/bin/sh", "-c",
                    "printf 'exec-replace ok\\n'", NULL};
    char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};

    execve("/bin/sh", argv, envp);
    perror("execve");
    return 127;
}
