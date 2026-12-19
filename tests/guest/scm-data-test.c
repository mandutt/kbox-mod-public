/* SPDX-License-Identifier: MIT */
/* Guest test: SCM_RIGHTS host-passthrough fd transfer and data-plane I/O. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int ctl[2], p[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ctl) != 0) {
        printf("FAIL socketpair errno=%d\n", errno);
        return 1;
    }
    if (pipe(p) != 0) {
        printf("FAIL pipe errno=%d\n", errno);
        return 1;
    }
    pid_t r = fork();
    if (r == 0) {
        close(ctl[1]);
        close(p[0]);
        close(p[1]);
        int rx = -1;
        char cbuf[CMSG_SPACE(sizeof(int) * 2)];
        char payload[16];
        struct iovec iov = { payload, sizeof(payload) };
        struct msghdr m;
        memset(&m, 0, sizeof(m));
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf;
        m.msg_controllen = sizeof(cbuf);
        ssize_t n = recvmsg(ctl[0], &m, 0);
        if (n <= 0) {
            printf("FAIL receiver recvmsg errno=%d\n", errno);
            _exit(2);
        }
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&m); cm;
             cm = CMSG_NXTHDR(&m, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                memcpy(&rx, CMSG_DATA(cm), sizeof(int));
            }
        }
        if (rx < 0) {
            printf("FAIL receiver no fd\n");
            _exit(3);
        }
        const char *msg = "DATA_PLANE_OK\n";
        ssize_t w = write(rx, msg, strlen(msg));
        if (w != (ssize_t) strlen(msg)) {
            printf("FAIL receiver write rx=%d n=%zd errno=%d\n", rx, w, errno);
            _exit(4);
        }
        close(rx);
        close(ctl[0]);
        _exit(0);
    }
    close(ctl[0]);
    usleep(50000); /* ensure the receiver is already deferred in recvmsg */
    {
        char cbuf[CMSG_SPACE(sizeof(int))];
        char payload[16];
        memset(payload, 0, sizeof(payload));
        strcpy(payload, "HELLO");
        struct iovec iov = { payload, sizeof(payload) };
        struct msghdr m;
        memset(&m, 0, sizeof(m));
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf;
        m.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &p[1], sizeof(int));
        if (sendmsg(ctl[1], &m, 0) < 0) {
            printf("FAIL sender sendmsg errno=%d\n", errno);
            return 1;
        }
    }
    close(ctl[1]);
    close(p[1]);
    char buf[64] = {0};
    ssize_t n = read(p[0], buf, sizeof(buf) - 1);
    close(p[0]);
    int st = 0;
    if (waitpid(r, &st, 0) != r || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("FAIL receiver status=%d\n", st);
        return 1;
    }
    if (n != (ssize_t) strlen("DATA_PLANE_OK\n") ||
        strcmp(buf, "DATA_PLANE_OK\n") != 0) {
        printf("FAIL pipe data n=%zd buf=[%s]\n", n, buf);
        return 1;
    }
    printf("PASS scm-data fd transfer and I/O\n");
    return 0;
}
