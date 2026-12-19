/* SPDX-License-Identifier: MIT */
/* Guest test: pass an LKL virtual file FD over a host socketpair SCM_RIGHTS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int send_fd(int sock, int fd)
{
    char data = 'v';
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
    memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
    ssize_t r = sendmsg(sock, &m, 0);
    return r < 0 ? -errno : 0;
}

static int recv_fd(int sock)
{
    char data = 0;
    struct iovec iov = {&data, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof(cbuf);
    ssize_t r = recvmsg(sock, &m, 0);
    if (r <= 0)
        return -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&m); cm;
         cm = CMSG_NXTHDR(&m, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            int fd;
            memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
            return fd;
        }
    }
    return -1;
}

int main(void)
{
    const char *path = "/tmp/kbox-scm-vfd";
    const char msg[] = "hello-vfd";
    char buf[32];
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fprintf(stderr, "FAIL open errno=%d\n", errno);
        return 1;
    }
    if (write(fd, msg, sizeof(msg) - 1) != (ssize_t) (sizeof(msg) - 1)) {
        fprintf(stderr, "FAIL write\n");
        return 1;
    }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        fprintf(stderr, "FAIL socketpair errno=%d\n", errno);
        return 1;
    }
    int se = send_fd(sv[0], fd);
    if (se != 0) {
        fprintf(stderr, "FAIL sendmsg virtual fd errno=%d\n", -se);
        return 1;
    }
    close(fd); /* transferred FD must survive sender close */
    int rx = recv_fd(sv[1]);
    if (rx < 0) {
        fprintf(stderr, "FAIL recvmsg virtual fd errno=%d\n", errno);
        return 1;
    }
    if (lseek(rx, 0, SEEK_SET) != 0) {
        fprintf(stderr, "FAIL lseek rx errno=%d\n", errno);
        return 1;
    }
    ssize_t n = read(rx, buf, sizeof(buf) - 1);
    if (n != (ssize_t) (sizeof(msg) - 1) ||
        memcmp(buf, msg, (size_t) n) != 0) {
        fprintf(stderr, "FAIL read rx n=%zd\n", n);
        return 1;
    }
    buf[n] = 0;
    close(rx);
    close(sv[0]);
    close(sv[1]);

    /* Cross-process variant: child receives the transferred virtual FD. */
    int fd2 = open(path, O_RDWR | O_TRUNC);
    if (fd2 < 0) {
        fprintf(stderr, "FAIL reopen errno=%d\n", errno);
        return 1;
    }
    if (write(fd2, msg, sizeof(msg) - 1) != (ssize_t) (sizeof(msg) - 1)) {
        fprintf(stderr, "FAIL write2\n");
        return 1;
    }
    int sv2[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) != 0) {
        fprintf(stderr, "FAIL socketpair2 errno=%d\n", errno);
        return 1;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(sv2[0]);
        int rx2 = recv_fd(sv2[1]);
        if (rx2 < 0 || lseek(rx2, 0, SEEK_SET) != 0) {
            fprintf(stderr, "FAIL child recv/lseek errno=%d\n", errno);
            _exit(2);
        }
        char b2[32];
        ssize_t n2 = read(rx2, b2, sizeof(b2) - 1);
        if (n2 != (ssize_t) (sizeof(msg) - 1) ||
            memcmp(b2, msg, (size_t) n2) != 0) {
            fprintf(stderr, "FAIL child read n=%zd\n", n2);
            _exit(3);
        }
        close(rx2);
        close(sv2[1]);
        _exit(0);
    }
    close(sv2[1]);
    int se2 = send_fd(sv2[0], fd2);
    close(fd2);
    close(sv2[0]);
    int st = 0;
    if (se2 != 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) ||
        WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL cross-process se=%d status=0x%x\n", se2, st);
        return 1;
    }
    unlink(path);
    printf("PASS: SCM_RIGHTS LKL virtual fd (%s, cross-process)\n", buf);
    return 0;
}
