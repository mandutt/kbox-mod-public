#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef KBOX_PRCTL_PTRACE_FORK
#define KBOX_PRCTL_PTRACE_FORK 0x4B42
#endif

static int g_fd;
static int g_out;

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

static void *worker(void *arg)
{
    (void) arg;
    pid_t p = fork();
    if (p == 0) {
        int ok = check_fd(g_fd, "/etc/hostname");
        ssize_t wr = write(g_out, ok ? "1" : "0", 1);
        _exit(wr == 1 && ok ? 0 : 11);
    }
    if (p < 0) {
        ssize_t wr = write(g_out, "E", 1);
        return (void *) (intptr_t) wr;
    }
    int st = 0;
    if (waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        ssize_t wr = write(g_out, "W", 1);
        return (void *) (intptr_t) wr;
    }
    return NULL;
}

int main(void)
{
    int fds[2];
    g_fd = open("/etc/hostname", O_RDONLY);
    if (g_fd < 0 || pipe(fds) != 0)
        return 1;
    g_out = fds[1];
    long rc = syscall(SYS_prctl, KBOX_PRCTL_PTRACE_FORK, 0, 0, 0, 0);
    if (rc != 0) {
        fprintf(stderr, "marker rc=%ld errno=%d\n", rc, errno);
        return 2;
    }
    pthread_t th;
    if (pthread_create(&th, NULL, worker, NULL) != 0)
        return 3;
    pthread_join(th, NULL);
    char b = 0;
    ssize_t n = read(fds[0], &b, 1);
    if (n != 1 || b != '1') {
        fprintf(stderr, "thread fork check failed n=%zd b=%c\n", n, b);
        return 4;
    }
    close(g_fd);
    printf("ptrace threadfork ok\n");
    return 0;
}
