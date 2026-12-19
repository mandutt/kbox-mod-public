/* SPDX-License-Identifier: MIT */
/* Guest test: raw clone/clone3 CLONE_VM|CLONE_VFORK suspension semantics. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLONE_VM
#define CLONE_VM 0x00000100
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x00004000
#endif

struct clone3_args {
    uint64_t flags;
    uint64_t pidfd;
    uint64_t child_tid;
    uint64_t parent_tid;
    uint64_t exit_signal;
    uint64_t stack;
    uint64_t stack_size;
    uint64_t tls;
    uint64_t set_tid;
    uint64_t set_tid_size;
    uint64_t cgroup;
};

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);           \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static long clone3_child_stack_check(struct clone3_args *args,
                                     uintptr_t stack_base,
                                     uintptr_t stack_top)
{
    long ret;

    __asm__ volatile(
        "movq %[base], %%r8\n\t"
        "movq %[top], %%r9\n\t"
        "syscall\n\t"
        "test %%rax, %%rax\n\t"
        "jnz 1f\n\t"
        "mov %%rsp, %%r10\n\t"
        "cmp %%r8, %%r10\n\t"
        "jbe 2f\n\t"
        "cmp %%r9, %%r10\n\t"
        "ja 2f\n\t"
        "mov $60, %%eax\n\t"
        "mov $33, %%edi\n\t"
        "syscall\n\t"
        "2:\n\t"
        "mov $60, %%eax\n\t"
        "mov $34, %%edi\n\t"
        "syscall\n\t"
        "1:\n\t"
        : "=a"(ret)
        : "a"((long) __NR_clone3), "D"(args), "S"((long) sizeof(*args)),
          [base] "m"(stack_base), [top] "m"(stack_top)
        : "rcx", "r11", "r10", "r8", "r9", "memory");
    return ret;
}

static void child_sleep_exit(int code)
{
    struct timespec ts = {0, 200 * 1000 * 1000};
    nanosleep(&ts, NULL);
    _exit(code);
}

int main(void)
{
    long t0, elapsed;
    pid_t p;
    int status = 0;

#if defined(__x86_64__)
    /* clone(CLONE_VM|CLONE_VFORK|SIGCHLD) */
    t0 = now_ms();
    p = (pid_t) syscall(__NR_clone, CLONE_VM | CLONE_VFORK | SIGCHLD,
                        (void *) 0, (pid_t *) 0, (pid_t *) 0, (void *) 0);
    CHECK(p >= 0, "clone vfork");
    if (p == 0)
        child_sleep_exit(31);
    elapsed = now_ms() - t0;
    CHECK(elapsed >= 120, "clone vfork returned early");
    CHECK(waitpid(p, &status, 0) > 0, "clone waitpid");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 31,
          "clone status");

    /* clone3(CLONE_VM|CLONE_VFORK|SIGCHLD) with a small (36 KB) stack, like
     * glibc posix_spawn.  The child checks its exact RSP via an asm child
     * path that exits without touching the C frame (kbox dispatch must run
     * on its own stack, not the 36 KB guest stack). */
    {
        size_t stack_size = 0x9000;
        char *stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
        struct clone3_args args;

        CHECK(stack != MAP_FAILED, "mmap child stack");
        memset(&args, 0, sizeof(args));
        args.flags = CLONE_VM | CLONE_VFORK;
        args.exit_signal = SIGCHLD;
        args.stack = (uint64_t) (uintptr_t) stack;
        args.stack_size = stack_size;
        p = (pid_t) clone3_child_stack_check(
            &args, (uintptr_t) stack, (uintptr_t) stack + stack_size);
        CHECK(p >= 0, "clone3 stack vfork");
        CHECK(waitpid(p, &status, 0) > 0, "clone3 stack waitpid");
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 33,
              "clone3 stack status/rsp");
    }
#endif
    printf("clone-vfork ok\n");
    return 0;
}
