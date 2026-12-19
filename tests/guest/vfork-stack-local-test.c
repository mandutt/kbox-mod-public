#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int *g_local;
int main(void) {
    volatile int local = 0;
    g_local = &local;
    pid_t p = vfork();
    if (p < 0) { perror("vfork"); return 1; }
    if (p == 0) { *g_local = 77; _exit(0); }
    int st = 0;
    if (waitpid(p, &st, 0) <= 0) return 2;
    printf("stack_local=%d (expect 77)\n", local);
    return local == 77 ? 0 : 3;
}
