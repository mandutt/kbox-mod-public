#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int shared_var = 1;
int main(void) {
    pid_t p = vfork();
    if (p < 0) { perror("vfork"); return 1; }
    if (p == 0) { shared_var = 42; _exit(0); }
    int st = 0;
    if (waitpid(p, &st, 0) <= 0) return 2;
    printf("shared_var=%d (true CLONE_VM expects 42)\n", shared_var);
    return shared_var == 42 ? 0 : 3;
}
