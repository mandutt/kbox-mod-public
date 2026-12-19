/* SPDX-License-Identifier: MIT */
/* Guest test: SCM_RIGHTS virtual fd over LKL AF_UNIX datagram sendmsg/recvmsg. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(void)
{
    const char *path = "/tmp/kbox-scm-lkl";
    const char *p1 = "/tmp/kbox-scm-lkl1.sock";
    const char *p2 = "/tmp/kbox-scm-lkl2.sock";
    const char vmsg[] = "lkl-vfd";
    unlink(p1);
    unlink(p2);
    int vfd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (vfd < 0 || write(vfd, vmsg, sizeof(vmsg) - 1) != (ssize_t) (sizeof(vmsg) - 1)) {
        fprintf(stderr, "FAIL open/write errno=%d\n", errno);
        return 1;
    }
    int s1 = socket(AF_UNIX, SOCK_DGRAM, 0);
    int s2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (s1 < 0 || s2 < 0) {
        fprintf(stderr, "FAIL socket errno=%d\n", errno);
        return 1;
    }
    struct sockaddr_un a1, a2;
    memset(&a1, 0, sizeof(a1));
    memset(&a2, 0, sizeof(a2));
    a1.sun_family = AF_UNIX;
    a2.sun_family = AF_UNIX;
    if (strlen(p1) >= sizeof(a1.sun_path) || strlen(p2) >= sizeof(a2.sun_path)) {
        fprintf(stderr, "FAIL sockpath len\n");
        return 1;
    }
    strcpy(a1.sun_path, p1);
    strcpy(a2.sun_path, p2);
    if (bind(s1, (struct sockaddr *) &a1, sizeof(a1)) != 0 ||
        bind(s2, (struct sockaddr *) &a2, sizeof(a2)) != 0) {
        fprintf(stderr, "FAIL bind errno=%d\n", errno);
        return 1;
    }
    char data = 'L';
    struct iovec iov = {&data, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr m;
    memset(cbuf, 0, sizeof(cbuf));
    memset(&m, 0, sizeof(m));
    m.msg_name = &a2;
    m.msg_namelen = sizeof(a2);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &vfd, sizeof(vfd));
    if (sendmsg(s1, &m, 0) != 1) {
        fprintf(stderr, "FAIL lkl sendmsg errno=%d\n", errno);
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
    if (recvmsg(s2, &rm, 0) != 1) {
        fprintf(stderr, "FAIL lkl recvmsg errno=%d\n", errno);
        return 1;
    }
    int rx = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&rm); c;
         c = CMSG_NXTHDR(&rm, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
            memcpy(&rx, CMSG_DATA(c), sizeof(rx));
    }
    if (rx < 0) {
        fprintf(stderr, "FAIL lkl no recv fd\n");
        return 1;
    }
    if (lseek(rx, 0, SEEK_SET) != 0) {
        fprintf(stderr, "FAIL lkl lseek errno=%d\n", errno);
        return 1;
    }
    char b[32];
    ssize_t n = read(rx, b, sizeof(b) - 1);
    if (n != (ssize_t) (sizeof(vmsg) - 1) || memcmp(b, vmsg, (size_t) n) != 0) {
        fprintf(stderr, "FAIL lkl read n=%zd\n", n);
        return 1;
    }
    close(rx);
    close(s1);
    close(s2);
    unlink(p1);
    unlink(p2);
    unlink(path);
    printf("PASS: LKL datagram socket SCM_RIGHTS virtual fd\n");
    return 0;
}
