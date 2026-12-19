/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_cred(const char *tag, int fd, pid_t want_pid)
{
    struct ucred cr;
    socklen_t len = sizeof(cr);
    memset(&cr, 0, sizeof(cr));
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0) {
        printf("FAIL %s getsockopt errno=%d\n", tag, errno);
        return -1;
    }
    if (len != sizeof(cr) || cr.pid != want_pid || cr.uid != getuid() ||
        cr.gid != getgid()) {
        printf("FAIL %s len=%u pid=%d(want %d) uid=%u(want %u) "
               "gid=%u(want %u)\n",
               tag, (unsigned) len, (int) cr.pid, (int) want_pid,
               (unsigned) cr.uid, (unsigned) getuid(), (unsigned) cr.gid,
               (unsigned) getgid());
        return -1;
    }
    printf("PASS %s pid=%d uid=%u gid=%u\n", tag, (int) cr.pid,
           (unsigned) cr.uid, (unsigned) cr.gid);
    return 0;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    pid_t self = getpid();
    int fail = 0;

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
        printf("FAIL socketpair errno=%d\n", errno);
        return 1;
    }
    fail |= check_cred("socketpair[0]", sp[0], self);
    fail |= check_cred("socketpair[1]", sp[1], self);
    close(sp[0]);
    close(sp[1]);

    const char *path = "/tmp/peercred-test.sock";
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
    pid_t c = fork();
    if (c == 0) {
        int cs = socket(AF_UNIX, SOCK_STREAM, 0);
        if (cs < 0 ||
            connect(cs, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
            printf("FAIL child connect errno=%d\n", errno);
            _exit(2);
        }
        int rc = check_cred("client", cs, self);
        close(cs);
        _exit(rc == 0 ? 0 : 3);
    }
    int as = accept(ls, NULL, NULL);
    if (as < 0) {
        printf("FAIL accept errno=%d\n", errno);
        fail = 1;
    } else {
        fail |= check_cred("server-accepted", as, c);
        close(as);
    }
    int st = 0;
    if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("FAIL child wait status=%d\n", st);
        fail = 1;
    }
    close(ls);
    unlink(path);
    if (fail) {
        printf("FAIL peercred_test\n");
        return 1;
    }
    printf("PASS peercred_test\n");
    return 0;
}
