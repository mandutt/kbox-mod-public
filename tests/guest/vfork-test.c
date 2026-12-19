/* SPDX-License-Identifier: MIT */
/* Guest test: vfork parent must stay suspended until child execs or exits. */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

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

int main(void)
{
    long t0, elapsed;
    pid_t pid;
    int status = 0;

    /* Case 1: child sleeps then _exit(23).  Parent must not return early. */
    t0 = now_ms();
    pid = vfork();
    CHECK(pid >= 0, "vfork");
    if (pid == 0) {
        struct timespec ts = {0, 200 * 1000 * 1000};
        nanosleep(&ts, NULL);
        _exit(23);
    }
    elapsed = now_ms() - t0;
    CHECK(elapsed >= 120, "vfork returned before child exit");
    {
        int wr = waitpid(pid, &status, 0);
        CHECK(wr > 0, "waitpid");
    }
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 23,
          "child exit status");
    /* Case 2: child execs immediately; parent returns after exec. */
    t0 = now_ms();
    pid = vfork();
    CHECK(pid >= 0, "vfork exec");
    if (pid == 0) {
        char *argv[] = {"/bin/sh", "-c", "exit 7", NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};
        execve("/bin/sh", argv, envp);
        _exit(127);
    }
    elapsed = now_ms() - t0;
    CHECK(elapsed < 1500, "vfork exec blocked too long");
    CHECK(waitpid(pid, &status, 0) > 0, "waitpid exec");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7,
          "exec child status");

    /* Case 3: parent must return at exec, not wait for the new program exit. */
    t0 = now_ms();
    pid = vfork();
    CHECK(pid >= 0, "vfork long exec");
    if (pid == 0) {
        char *argv[] = {"/bin/sh", "-c", "sleep 1", NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};
        execve("/bin/sh", argv, envp);
        _exit(127);
    }
    elapsed = now_ms() - t0;
    CHECK(elapsed < 700, "vfork blocked until child program exit");
    CHECK(waitpid(pid, &status, 0) > 0, "waitpid long exec");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "long exec child status");

    printf("vfork ok\n");
    return 0;
}
