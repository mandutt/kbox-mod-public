/* SPDX-License-Identifier: MIT */
/* Guest test: virtual fd SCM_RIGHTS after dup2 shadow socket to a low FD. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    const char *path = "/tmp/kbox-scm-lowdup";
    const char msg[] = "lowfd-vfd";
    int vfd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (vfd < 0 || write(vfd, msg, sizeof(msg) - 1) != (ssize_t) (sizeof(msg) - 1)) {
        fprintf(stderr, "FAIL open/write errno=%d\n", errno);
        return 1;
    }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        fprintf(stderr, "FAIL socketpair errno=%d\n", errno);
        return 1;
    }
    const int low = 10; /* below the reserved shadow-socket range */
    if (dup2(sv[0], low) != low) {
        fprintf(stderr, "FAIL dup2 errno=%d\n", errno);
        return 1;
    }
    if (sv[0] != low)
        close(sv[0]);

    char data = 'd';
    struct iovec iov = {&data, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr m;
    memset(cbuf, 0, sizeof(cbuf));
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &vfd, sizeof(vfd));
    if (sendmsg(low, &m, 0) != 1) {
        fprintf(stderr, "FAIL sendmsg low-fd errno=%d\n", errno);
        return 1;
    }
    close(vfd);

    char rdata = 0;
    struct iovec riov = {&rdata, 1};
    char rcbuf[CMSG_SPACE(2 * sizeof(int))];
    struct msghdr rm;
    memset(&rm, 0, sizeof(rm));
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = rcbuf;
    rm.msg_controllen = sizeof(rcbuf);
    if (recvmsg(sv[1], &rm, 0) != 1) {
        fprintf(stderr, "FAIL recvmsg errno=%d\n", errno);
        return 1;
    }
    int rx = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&rm); c;
         c = CMSG_NXTHDR(&rm, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
            memcpy(&rx, CMSG_DATA(c), sizeof(rx));
    }
    if (rx < 0) {
        fprintf(stderr, "FAIL no recv fd\n");
        return 1;
    }
    if (lseek(rx, 0, SEEK_SET) != 0) {
        fprintf(stderr, "FAIL lseek errno=%d\n", errno);
        return 1;
    }
    char b[32];
    ssize_t n = read(rx, b, sizeof(b) - 1);
    if (n != (ssize_t) (sizeof(msg) - 1) || memcmp(b, msg, (size_t) n) != 0) {
        fprintf(stderr, "FAIL read n=%zd\n", n);
        return 1;
    }
    close(rx);
    close(low);
    close(sv[1]);
    unlink(path);
    printf("PASS: SCM_RIGHTS virtual fd after dup2 to low FD\n");
    return 0;
}
