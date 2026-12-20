/* SPDX-License-Identifier: MIT */
/* Guest test: nested SA_ONSTACK self-signals must eventually overflow a small
 * guarded guest alt stack and terminate the process with SIGSEGV, not hang or
 * return as if delivery succeeded. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile sig_atomic_t g_depth;
static volatile sig_atomic_t g_max_depth;
static volatile sig_atomic_t g_use_raise;

static void handler(int sig, siginfo_t *si, void *uc)
{
    volatile char pad[2048];

    (void) si;
    (void) uc;
    pad[0] = (char) g_depth;
    pad[sizeof(pad) - 1] = (char) (g_depth + 1);
    g_depth++;
    if (g_depth > g_max_depth)
        g_max_depth = g_depth;
    if (g_depth < 1000) {
        if (g_use_raise)
            (void) raise(sig);
        else
            (void) kill(getpid(), sig);
    }
    g_depth--;
}

int main(int argc, char **argv)
{
    const size_t size = 8192;
    char *mem, *base;
    stack_t ss;
    struct sigaction sa;

    if (argc > 1 && strcmp(argv[1], "raise") == 0)
        g_use_raise = 1;

    mem = mmap(NULL, size + 4096, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    /* Guard page below the guest alt stack so overflow faults deterministically. */
    if (mprotect(mem, 4096, PROT_NONE) != 0) {
        perror("mprotect");
        return 1;
    }
    base = mem + 4096;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = base;
    ss.ss_size = size;
    if (sigaltstack(&ss, NULL) != 0) {
        perror("sigaltstack");
        return 1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK | SA_SIGINFO | SA_NODEFER;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    (void) write(STDOUT_FILENO, "signal_altstack_overflow:armed\n", 31);
    if (g_use_raise)
        (void) raise(SIGUSR1);
    else
        (void) kill(getpid(), SIGUSR1);
    printf("FAIL: overflow did not terminate (max depth=%d)\n",
           (int) g_max_depth);
    return 1;
}
