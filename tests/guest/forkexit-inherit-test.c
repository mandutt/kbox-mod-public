/* SPDX-License-Identifier: MIT */
/* Verify exit/exit_group pre-exit FD-table inheritance:
 * M redirects fd1 to a file, forks P; P forks G then exits immediately.
 * G performs no syscall until M observes P's exit and sets a shared flag.
 * G's first syscall (write) must still use P's inherited fd1 -> file mapping.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    volatile int *go = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (go == MAP_FAILED)
        return 2;
    *go = 0;

    const char *path = "/tmp/forkexit-inherit.out";
    const char *want = "GRANDCHILD_OK\n";
    int f = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (f < 0)
        return 3;
    if (dup2(f, 1) != 1)
        return 4;
    close(f);

    pid_t p = fork();
    if (p < 0)
        return 5;
    if (p == 0) {
        pid_t g = fork();
        if (g < 0)
            _exit(6);
        if (g == 0) {
            while (!*go) {
                /* no syscalls: wait for M after P has exited */
            }
            ssize_t n = write(1, want, strlen(want));
            _exit(n == (ssize_t) strlen(want) ? 0 : 7);
        }
        _exit(0);
    }

    int st = 0;
    if (waitpid(p, &st, 0) != p)
        return 8;
    *go = 1;
    usleep(200000);

    char buf[64];
    int rf = open(path, O_RDONLY);
    if (rf < 0)
        return 9;
    ssize_t n = read(rf, buf, sizeof(buf) - 1);
    close(rf);
    if (n < 0)
        n = 0;
    buf[n] = 0;
    if (strcmp(buf, want) != 0) {
        fprintf(stderr, "FAIL: forkexit_inherit got=[%s]\n", buf);
        return 1;
    }
    fprintf(stderr, "PASS: forkexit_inherit\n");
    return 0;
}
