#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_restart_syscall
#if defined(__x86_64__)
#define __NR_restart_syscall 219
#endif
#endif

int main(void) {
#ifdef __NR_restart_syscall
    errno = 0;
    long rr = syscall(__NR_restart_syscall);
    if (rr != -1 || errno != EINTR) {
        fprintf(stderr, "FAIL restart_syscall ret=%ld errno=%d (%s) want EINTR\n",
                rr, errno, strerror(errno));
        return 1;
    }
#endif
    int p[2];
    if (pipe(p) != 0) { perror("pipe"); return 2; }
    int eintr = 0;
    for (int i = 0; i < 10; i++) {
        signal(SIGCHLD, SIG_DFL);
        pid_t c = fork();
        if (c < 0) { perror("fork"); return 3; }
        if (c == 0) {
            usleep(20000);
            _exit(0);
        }
        struct pollfd pfd;
        pfd.fd = p[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        errno = 0;
        int pr = poll(&pfd, 1, 250);
        int e = errno;
        int st = 0;
        waitpid(c, &st, 0);
        if (pr < 0 && e == ENOSYS) {
            fprintf(stderr, "FAIL poll returned ENOSYS (restart_syscall leaked)\n");
            return 4;
        }
        if (pr < 0 && e == EINTR)
            eintr++;
    }
    if (eintr == 0) {
        fprintf(stderr, "FAIL no EINTR observed for SIGCHLD-interrupted poll\n");
        return 5;
    }
    printf("restart-eintr ok eintr=%d/10\n", eintr);
    return 0;
}
