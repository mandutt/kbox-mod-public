#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef KBOX_PRCTL_PTRACE_FORK
#define KBOX_PRCTL_PTRACE_FORK 0x4B42
#endif

static int check_fd(int fd, const char *want)
{
    char p[64], b[256];
    snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(p, b, sizeof(b) - 1);
    if (n < 0)
        return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

static void *thread_fn(void *arg)
{
    int fd = (int) (intptr_t) arg;
    return (void *) (intptr_t) check_fd(fd, "/etc/hostname");
}

int main(void)
{
    int fd = open("/etc/hostname", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open failed errno=%d\n", errno);
        return 1;
    }
    errno = 0;
    long rc = syscall(SYS_prctl, KBOX_PRCTL_PTRACE_FORK, 0, 0, 0, 0);
    if (rc != 0) {
        fprintf(stderr, "marker rc=%ld errno=%d\n", rc, errno);
        return 2;
    }

    pid_t p = fork();
    if (p < 0) {
        fprintf(stderr, "fork1 failed errno=%d\n", errno);
        return 3;
    }
    if (p == 0) {
        if (!check_fd(fd, "/etc/hostname"))
            _exit(11);
        pid_t q = fork();
        if (q < 0)
            _exit(12);
        if (q == 0)
            _exit(check_fd(fd, "/etc/hostname") ? 0 : 13);
        int st = 0;
        if (waitpid(q, &st, 0) != q || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
            _exit(14);
        _exit(0);
    }
    int st = 0;
    if (waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "child1 status=%d\n", st);
        return 4;
    }

    pthread_t th;
    if (pthread_create(&th, NULL, thread_fn, (void *) (intptr_t) fd) != 0) {
        fprintf(stderr, "pthread_create failed\n");
        return 5;
    }
    void *tret = NULL;
    if (pthread_join(th, &tret) != 0 || tret == NULL) {
        fprintf(stderr, "thread check failed\n");
        return 6;
    }

    close(fd);
    printf("ptrace fork ok\n");
    return 0;
}
