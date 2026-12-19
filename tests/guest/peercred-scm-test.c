/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int get_cred(const char *tag, int fd, struct ucred *cr)
{
    socklen_t len = sizeof(*cr);
    memset(cr, 0, sizeof(*cr));
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, cr, &len) != 0) {
        printf("FAIL %s getsockopt errno=%d\n", tag, errno);
        return -1;
    }
    printf("RESULT %s len=%u pid=%d uid=%u gid=%u\n", tag,
           (unsigned) len, (int) cr->pid, (unsigned) cr->uid,
           (unsigned) cr->gid);
    return 0;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *path = "/tmp/peercred-extra.sock";
    unlink(path);

    int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof(sa.sun_path) - 1);
    if (ls < 0 || bind(ls, (struct sockaddr *) &sa, sizeof(sa)) != 0 ||
        listen(ls, 4) != 0) {
        printf("FAIL listen errno=%d\n", errno);
        return 1;
    }
    struct ucred lcr;
    int fail = 0;
    if (get_cred("listener", ls, &lcr) == 0) {
        if (lcr.pid != getpid() || lcr.uid != getuid() ||
            lcr.gid != getgid()) {
            printf("FAIL listener cred mismatch self=%d uid=%u gid=%u\n",
                   (int) getpid(), (unsigned) getuid(), (unsigned) getgid());
            fail = 1;
        } else {
            printf("PASS listener cred\n");
        }
    } else {
        fail = 1;
    }

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        printf("FAIL socketpair sv errno=%d\n", errno);
        return 1;
    }
    int sigp[2];
    if (pipe(sigp) != 0) {
        printf("FAIL pipe errno=%d\n", errno);
        return 1;
    }
    pid_t a = fork();
    if (a == 0) {
        close(ls);
        close(sv[0]);
        close(sv[1]);
        close(sigp[1]);
        int cs = socket(AF_UNIX, SOCK_STREAM, 0);
        if (cs < 0 ||
            connect(cs, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
            printf("FAIL A connect errno=%d\n", errno);
            _exit(2);
        }
        char ch;
        (void) read(sigp[0], &ch, 1);
        close(cs);
        close(sigp[0]);
        _exit(0);
    }
    close(sigp[0]);
    int as = accept(ls, NULL, NULL);
    if (as < 0) {
        printf("FAIL accept errno=%d\n", errno);
        return 1;
    }
    struct ucred acr;
    if (get_cred("accepted-in-server", as, &acr) == 0) {
        if (acr.pid != a) {
            printf("FAIL accepted pid=%d want=%d\n", (int) acr.pid, (int) a);
            fail = 1;
        }
    } else {
        fail = 1;
    }

    pid_t b = fork();
    if (b == 0) {
        close(ls);
        close(sv[1]);
        close(as);
        int rx = -1;
        pid_t expect = -1;
        char cbuf[CMSG_SPACE(sizeof(int))];
        char payload[64];
        struct iovec iov = { payload, sizeof(payload) };
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        ssize_t n = recvmsg(sv[0], &msg, 0);
        if (n <= 0) {
            printf("FAIL B recvmsg errno=%d\n", errno);
            _exit(3);
        }
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm;
             cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET &&
                cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                memcpy(&rx, CMSG_DATA(cm), sizeof(int));
            }
        }
        memcpy(&expect, payload, sizeof(expect));
        printf("B pid=%d expected_peer=%d rx=%d\n", (int) getpid(),
               (int) expect, rx);
        int rc = 0;
        if (rx < 0) {
            printf("FAIL B no SCM_RIGHTS fd\n");
            rc = 4;
        } else {
            struct ucred bcr;
            if (get_cred("scm-received", rx, &bcr) != 0) {
                rc = 5;
            } else if (bcr.pid != expect || bcr.uid != getuid() ||
                       bcr.gid != getgid()) {
                printf("FAIL scm-received pid=%d want=%d\n",
                       (int) bcr.pid, (int) expect);
                rc = 6;
            } else if (bcr.pid == getpid()) {
                printf("FAIL scm-received fell back to receiver pid\n");
                rc = 7;
            } else {
                printf("PASS scm-received peer preserved\n");
            }
            close(rx);
        }
        close(sv[0]);
        _exit(rc);
    }
    close(sv[0]);

    {
        char cbuf[CMSG_SPACE(sizeof(int))];
        char payload[64];
        memset(payload, 0, sizeof(payload));
        memcpy(payload, &a, sizeof(a));
        struct iovec iov = { payload, sizeof(payload) };
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &as, sizeof(as));
        if (sendmsg(sv[1], &msg, 0) < 0) {
            printf("FAIL sendmsg errno=%d\n", errno);
            fail = 1;
        }
    }
    close(sv[1]);
    close(as);
    int st = 0;
    if (waitpid(b, &st, 0) != b || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("FAIL B wait status=%d\n", st);
        fail = 1;
    }
    (void) write(sigp[1], "x", 1);
    close(sigp[1]);
    if (waitpid(a, &st, 0) != a || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("FAIL A wait status=%d\n", st);
        fail = 1;
    }
    close(ls);
    unlink(path);
    printf("%s peercred_extra\n", fail ? "FAIL" : "PASS");
    return fail ? 1 : 0;
}
