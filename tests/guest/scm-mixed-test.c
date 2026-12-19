/* SPDX-License-Identifier: MIT */
/* Guest test: mixed SCM_RIGHTS with an LKL virtual fd and a host pipe fd. */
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
    const char *path = "/tmp/kbox-scm-mixed";
    const char vmsg[] = "mixed-vfd";
    int vfd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (vfd < 0 || write(vfd, vmsg, sizeof(vmsg) - 1) != (ssize_t) (sizeof(vmsg) - 1)) {
        fprintf(stderr, "FAIL open/write vfd errno=%d\n", errno);
        return 1;
    }
    int p[2];
    if (pipe(p) != 0) {
        fprintf(stderr, "FAIL pipe errno=%d\n", errno);
        return 1;
    }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        fprintf(stderr, "FAIL socketpair errno=%d\n", errno);
        return 1;
    }
    int sendfds[2] = {vfd, p[1]};
    char data = 'm';
    struct iovec iov = {&data, 1};
    char cbuf[CMSG_SPACE(2 * sizeof(int))];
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
    cm->cmsg_len = CMSG_LEN(2 * sizeof(int));
    memcpy(CMSG_DATA(cm), sendfds, sizeof(sendfds));
    if (sendmsg(sv[0], &m, 0) != 1) {
        fprintf(stderr, "FAIL mixed sendmsg errno=%d\n", errno);
        return 1;
    }
    close(vfd);
    close(p[1]);

    char rdata = 0;
    struct iovec riov = {&rdata, 1};
    char rcbuf[CMSG_SPACE(4 * sizeof(int))];
    struct msghdr rm;
    memset(&rm, 0, sizeof(rm));
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = rcbuf;
    rm.msg_controllen = sizeof(rcbuf);
    if (recvmsg(sv[1], &rm, 0) != 1) {
        fprintf(stderr, "FAIL mixed recvmsg errno=%d\n", errno);
        return 1;
    }
    int rxv = -1, rxp = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&rm); c;
         c = CMSG_NXTHDR(&rm, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int n = (int) ((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            int *f = (int *) CMSG_DATA(c);
            for (int i = 0; i < n && i < 4; i++) {
                struct stat st;
                if (fstat(f[i], &st) == 0 && S_ISFIFO(st.st_mode))
                    rxp = f[i];
                else
                    rxv = f[i];
            }
        }
    }
    if (rxv < 0 || rxp < 0) {
        fprintf(stderr, "FAIL recv fds v=%d p=%d\n", rxv, rxp);
        return 1;
    }
    if (lseek(rxv, 0, SEEK_SET) != 0) {
        fprintf(stderr, "FAIL lseek vfd errno=%d\n", errno);
        return 1;
    }
    char b[32];
    ssize_t n = read(rxv, b, sizeof(b) - 1);
    if (n != (ssize_t) (sizeof(vmsg) - 1) || memcmp(b, vmsg, (size_t) n) != 0) {
        fprintf(stderr, "FAIL read vfd n=%zd\n", n);
        return 1;
    }
    if (write(rxp, "PING", 4) != 4) {
        fprintf(stderr, "FAIL write pipe errno=%d\n", errno);
        return 1;
    }
    char pb[8] = {0};
    if (read(p[0], pb, 4) != 4 || memcmp(pb, "PING", 4) != 0) {
        fprintf(stderr, "FAIL read pipe [%s]\n", pb);
        return 1;
    }
    close(rxv);
    close(rxp);
    close(p[0]);
    close(sv[0]);
    close(sv[1]);
    unlink(path);
    printf("PASS: mixed SCM_RIGHTS virtual fd + host pipe\n");
    return 0;
}
