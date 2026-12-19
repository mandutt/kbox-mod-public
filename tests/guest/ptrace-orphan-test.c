#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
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

int main(void)
{
    int fd = open("/etc/hostname", O_RDONLY);
    int death[2], result[2];
    if (fd < 0 || pipe(death) != 0 || pipe(result) != 0)
        return 1;
    pid_t q = fork();
    if (q < 0)
        return 2;
    if (q == 0) {
        close(death[0]);
        close(result[0]);
        long rc = syscall(SYS_prctl, KBOX_PRCTL_PTRACE_FORK, 0, 0, 0, 0);
        if (rc != 0)
            _exit(21);
        pid_t r = fork();
        if (r < 0)
            _exit(22);
        if (r == 0) {
            close(death[1]);
            char c;
            while (read(death[0], &c, 1) > 0)
                ;
            int ok = check_fd(fd, "/etc/hostname");
            ssize_t wr = write(result[1], ok ? "1" : "0", 1);
            _exit(wr == 1 && ok ? 0 : 23);
        }
        close(death[0]);
        close(result[1]);
        syscall(SYS_kill, getpid(), SIGKILL);
        pause();
        _exit(24);
    }
    close(death[0]);
    close(death[1]);
    close(result[1]);
    int st = 0;
    if (waitpid(q, &st, 0) != q || !WIFSIGNALED(st))
        return 3;
    char b = 0;
    ssize_t n = read(result[0], &b, 1);
    if (n != 1 || b != '1') {
        fprintf(stderr, "orphan child check failed n=%zd b=%c st=%d\n", n, b, st);
        return 4;
    }
    printf("ptrace orphan ok\n");
    return 0;
}
