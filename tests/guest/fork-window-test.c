/* SPDX-License-Identifier: MIT */
/* Guest test: external SIGKILL on a fork parent must not lose the child's
 * inherited FD table.  The runner sets KBOX_TEST_FORK_KILL_NTH=2 and
 * KBOX_PTRACE_FORK=require; the supervisor kills q right after its fork
 * CONTINUE.  With automatic ptrace fork tracking, the event stop clones q's
 * table to r before q is allowed to die. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_fd(int fd, const char *want)
{
    char p[64], b[256];
    ssize_t n;

    snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
    n = readlink(p, b, sizeof(b) - 1);
    if (n < 0)
        return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

int main(void)
{
    int fd = open("/etc/hostname", O_RDONLY);
    int res[2];
    pid_t q;
    int st = 0;
    char b = 0;
    ssize_t n;

    if (fd < 0 || pipe(res) != 0) {
        perror("setup");
        return 1;
    }
    q = fork();
    if (q < 0) {
        perror("fork1");
        return 2;
    }
    if (q == 0) {
        pid_t r;

        close(res[0]);
        r = fork();
        if (r < 0)
            _exit(10);
        if (r == 0) {
            int ok = check_fd(fd, "/etc/hostname");
            ssize_t w = write(res[1], ok ? "1" : "0", 1);
            _exit(w == 1 && ok ? 0 : 11);
        }
        pause();
        _exit(12);
    }
    close(res[1]);
    if (waitpid(q, &st, 0) != q) {
        perror("waitpid");
        return 3;
    }
    n = read(res[0], &b, 1);
    close(res[0]);
    if (n != 1 || b != '1') {
        fprintf(stderr, "child fd result n=%zd b=%c st=%d\n", n, b, st);
        return 4;
    }
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) {
        fprintf(stderr, "parent not externally killed st=%d\n", st);
        return 5;
    }
    printf("PASS: fork_window\n");
    return 0;
}
