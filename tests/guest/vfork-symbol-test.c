#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    pid_t p = vfork();
    if (p < 0) {
        perror("vfork");
        return 1;
    }
    if (p == 0) {
        char *argv[] = {"/bin/echo", "vfork-symbol-ok", NULL};
        char *envp[] = {"PATH=/bin:/usr/bin", NULL};
        execve("/bin/echo", argv, envp);
        _exit(127);
    }
    int st = 0;
    if (waitpid(p, &st, 0) <= 0) {
        perror("waitpid");
        return 2;
    }
    printf("status=%x\n", st);
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 3;
}
