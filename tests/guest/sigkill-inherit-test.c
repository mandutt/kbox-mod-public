/* SPDX-License-Identifier: MIT */
/* Verify post-fork child table pre-clone survives parent SIGKILL:
 * M opens a file (high virtual FD), forks P; P forks G and signals forked=1,
 * then spins without syscalls.  M observes forked, SIGKILLs P (no exit
 * syscall), then releases G (shared go flag).  G's first syscall (write to the
 * inherited high virtual FD) must still resolve through P's cloned table.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    volatile int *flags = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (flags == MAP_FAILED)
        return 2;
    volatile int *forked = &flags[0];
    volatile int *go = &flags[1];
    *forked = 0;
    *go = 0;

    const char *path = "/tmp/sigkill-inherit.out";
    const char *want = "GRANDCHILD_OK\n";
    int f = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (f < 0)
        return 3;
    int target = f;

    pid_t p = fork();
    if (p < 0)
        return 5;
    if (p == 0) {
        pid_t g = fork();
        if (g < 0)
            _exit(6);
        if (g == 0) {
            while (!*go) {
                /* no syscalls: wait for M after P is SIGKILLed */
            }
            ssize_t n = write(target, want, strlen(want));
            _exit(n == (ssize_t) strlen(want) ? 0 : 7);
        }
        *forked = 1;
        volatile unsigned long spin;
        for (spin = 0; spin < 100000000UL; spin++) {
            /* give supervisor time to observe G while P is alive */
        }
        _exit(0);
    }

    while (!*forked) {
        /* spin without syscalls */
    }
    if (kill(p, SIGKILL) != 0)
        return 8;
    int st = 0;
    if (waitpid(p, &st, 0) != p)
        return 9;
    *go = 1;
    usleep(200000);

    char buf[64];
    int rf = open(path, O_RDONLY);
    if (rf < 0)
        return 10;
    ssize_t n = read(rf, buf, sizeof(buf) - 1);
    close(rf);
    if (n < 0)
        n = 0;
    buf[n] = 0;
    if (strcmp(buf, want) != 0) {
        fprintf(stderr, "FAIL: sigkill_inherit got=[%s]\n", buf);
        return 1;
    }
    fprintf(stderr, "PASS: sigkill_inherit\n");
    return 0;
}
