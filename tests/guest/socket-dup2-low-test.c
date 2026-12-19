#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* Run socketpair() inside a forked child (non-root per-process FD table),
 * redirect one end to low fd 1 with dup2(), exec /bin/echo, and verify the
 * parent side receives the data.  Regression for child_fd_is_open() probing
 * the root pid and injecting both ends at the same fd (512,512). */
int main(void)
{
    int outer[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, outer) < 0) {
        perror("outer socketpair");
        return 1;
    }
    pid_t job = fork();
    if (job == 0) {
        close(outer[0]);
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
            dprintf(outer[1], "FAIL socketpair errno=%d\n", errno);
            _exit(1);
        }
        dprintf(2, "job fds=%d,%d\n", sv[0], sv[1]);
        if (sv[0] == sv[1]) {
            dprintf(outer[1], "FAIL duplicate fd %d\n", sv[0]);
            _exit(2);
        }
        pid_t p = fork();
        if (p == 0) {
            if (dup2(sv[1], 1) != 1) {
                dprintf(2, "dup2=%d errno=%d\n", 0, errno);
                _exit(3);
            }
            execl("/bin/echo", "echo", "socket-low", (char *) 0);
            _exit(127);
        }
        char buf[64];
        memset(buf, 0, sizeof(buf));
        ssize_t n = read(sv[0], buf, sizeof(buf) - 1);
        int st = 0;
        waitpid(p, &st, 0);
        if (n <= 0 || strstr(buf, "socket-low") == NULL || st != 0) {
            dprintf(outer[1], "FAIL read n=%zd '%s' st=%x errno=%d\n", n,
                    buf, st, errno);
            _exit(4);
        }
        dprintf(outer[1], "job ok\n");
        _exit(0);
    }
    close(outer[1]);
    char buf[128];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(outer[0], buf, sizeof(buf) - 1);
    int st = 0;
    waitpid(job, &st, 0);
    if (n <= 0 || strstr(buf, "job ok") == NULL || st != 0) {
        fprintf(stderr, "FAIL: child n=%zd '%s' st=%x\n", n, buf, st);
        return 1;
    }
    printf("socket-dup2-low ok\n");
    return 0;
}
