#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_VM
#define CLONE_VM 0x100
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x4000
#endif

struct clone3_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size;
    uint64_t tls, set_tid, set_tid_size, cgroup;
};

static int *g_heap, *g_map, *g_new, *g_stack;

static int child_stack_fn(void *arg)
{
    (void) arg;
    g_stack[0] = 55;
    g_stack[1] = 56;
    _exit(99);
}

int main(void)
{
    int status = 0;
    pid_t p;

    g_heap = malloc(4096);
    if (!g_heap) return 1;
    *g_heap = 1;
    g_map = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_map == MAP_FAILED) return 2;
    g_map[0] = 2;
    g_map[1024] = 3;
    g_new = NULL;
    void *unm = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unm == MAP_FAILED) return 3;

    p = vfork();
    if (p < 0) { perror("vfork"); return 4; }
    if (p == 0) {
        *g_heap = 11;
        g_map[0] = 22;
        g_new = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g_new == MAP_FAILED) _exit(5);
        *g_new = 33;
        munmap(unm, 8192);
        mprotect(g_map + 1024, 4096, PROT_READ);
        _exit(0);
    }
    if (waitpid(p, &status, 0) <= 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "wait failed status=%x\n", status);
        return 5;
    }
    if (*g_heap != 11 || g_map[0] != 22 || !g_new || *g_new != 33) {
        fprintf(stderr, "FAIL heap=%d map=%d new=%p val=%d\n",
                *g_heap, g_map[0], (void *) g_new, g_new ? *g_new : -1);
        return 6;
    }

    /* Separate clone3 vfork stack mapping: child writes into it. */
    size_t ssz = 1024 * 1024;
    char *st = mmap(NULL, ssz, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (st == MAP_FAILED) return 7;
    g_stack = (int *) st;
    g_stack[0] = 0;
    p = clone(child_stack_fn, st + ssz, CLONE_VM | CLONE_VFORK | SIGCHLD,
              NULL);
    if (p < 0) { perror("clone"); return 8; }
    if (waitpid(p, &status, 0) <= 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 99) {
        fprintf(stderr, "stack wait status=%x\n", status);
        return 9;
    }
    if (g_stack[0] != 55 || g_stack[1] != 56) {
        fprintf(stderr, "FAIL stack=%d,%d\n", g_stack[0], g_stack[1]);
        return 10;
    }
    printf("vfork-mm ok heap=%d map=%d new=%d stack=%d\n",
           *g_heap, g_map[0], *g_new, g_stack[0]);
    return 0;
}
