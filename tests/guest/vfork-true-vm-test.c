#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_VM
#define CLONE_VM 0x100
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x4000
#endif

static int *g_heap;
static int *g_shared;
static int *g_stack;

static int child_stack_fn(void *arg)
{
    (void) arg;
    g_stack[0] = 55;
    g_stack[1] = 56;
    *g_shared = 0x5a;
    _exit(77);
}

int main(void)
{
    const char *path = "/tmp/vfork-true-vm-map";
    int fd, status = 0;
    pid_t p;
    volatile int stack_local = 3;
    void *st;
    size_t ssz = 1024 * 1024;

    g_heap = malloc(4096);
    if (!g_heap) return 1;
    *g_heap = 1;
    fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) { perror("open"); return 2; }
    if (ftruncate(fd, 4096) != 0) { perror("ftruncate"); return 3; }
    g_shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (g_shared == MAP_FAILED) { perror("mmap shared"); return 4; }
    *g_shared = 2;

    p = vfork();
    if (p < 0) { perror("vfork"); return 5; }
    if (p == 0) {
        *g_heap = 11;
        *g_shared = 0x33;
        stack_local = 33;
        _exit(0);
    }
    if (waitpid(p, &status, 0) <= 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        fprintf(stderr, "vfork wait status=%x\n", status);
        return 6;
    }
    if (*g_heap != 11 || *g_shared != 0x33 || stack_local != 33) {
        fprintf(stderr, "FAIL vfork heap=%d shared=%x stack_local=%d\n",
                *g_heap, *g_shared, stack_local);
        return 7;
    }

    st = mmap(NULL, ssz, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (st == MAP_FAILED) { perror("mmap stack"); return 8; }
    g_stack = (int *) st;
    g_stack[0] = 0;
    p = clone(child_stack_fn, (char *) st + ssz,
              CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
    if (p < 0) { perror("clone"); return 9; }
    if (waitpid(p, &status, 0) <= 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 77) {
        fprintf(stderr, "clone wait status=%x\n", status);
        return 10;
    }
    if (g_stack[0] != 55 || g_stack[1] != 56 || *g_shared != 0x5a) {
        fprintf(stderr, "FAIL clone stack=%d,%d shared=%x\n",
                g_stack[0], g_stack[1], *g_shared);
        return 11;
    }
    close(fd);
    unlink(path);
    printf("vfork-true-vm ok heap=%d shared=%x local=%d clone=%d\n",
           *g_heap, *g_shared, stack_local, g_stack[0]);
    return 0;
}
