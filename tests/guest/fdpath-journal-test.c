/* SPDX-License-Identifier: MIT */
/* Guest test: shared-fork fd path journal (cross-process rename/unlink). */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2
#endif

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL: %s (errno=%d)\n", msg, errno);           \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static int readlink_is(int fd, const char *want)
{
    char ep[64], lb[512];
    ssize_t n;
    size_t len;

    snprintf(ep, sizeof(ep), "/proc/self/fd/%d", fd);
    n = readlink(ep, lb, sizeof(lb) - 1);
    if (n <= 0)
        return 0;
    len = strlen(want);
    if ((size_t) n != len)
        return 0;
    return memcmp(lb, want, len) == 0;
}

int main(void)
{
    int fa, fd, fp;
    int p2c[2], c2p[2];
    pid_t pid;
    int status = 0;

    unlink("/tmp/kbox-j-a");
    unlink("/tmp/kbox-j-b");
    unlink("/tmp/kbox-j-d");
    unlink("/tmp/kbox-j-p");
    unlink("/tmp/kbox-j-q");

    /* Child -> parent: rename and unlink must propagate to parent's fds. */
    fa = open("/tmp/kbox-j-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
    fd = open("/tmp/kbox-j-d", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fa >= 0 && fd >= 0, "open child->parent fds");
    pid = fork();
    CHECK(pid >= 0, "fork child->parent");
    if (pid == 0) {
        if (rename("/tmp/kbox-j-a", "/tmp/kbox-j-b") != 0)
            _exit(1);
        if (unlink("/tmp/kbox-j-d") != 0)
            _exit(2);
        _exit(0);
    }
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
          "child rename/unlink");
    CHECK(readlink_is(fa, "/tmp/kbox-j-b"), "child rename propagated");
    CHECK(readlink_is(fd, "/tmp/kbox-j-d (deleted)"),
          "child unlink propagated");
    close(fa);
    close(fd);

    /* Parent -> child: rename after fork must propagate to child's fd. */
    fp = open("/tmp/kbox-j-p", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fp >= 0, "open parent->child fd");
    CHECK(pipe(p2c) == 0 && pipe(c2p) == 0, "pipes");
    pid = fork();
    CHECK(pid >= 0, "fork parent->child");
    if (pid == 0) {
        char c, ok;
        close(p2c[1]);
        close(c2p[0]);
        if (read(p2c[0], &c, 1) != 1)
            _exit(1);
        ok = readlink_is(fp, "/tmp/kbox-j-q") ? 1 : 0;
        (void) write(c2p[1], &ok, 1);
        _exit(0);
    }
    close(p2c[0]);
    close(c2p[1]);
    CHECK(rename("/tmp/kbox-j-p", "/tmp/kbox-j-q") == 0,
          "parent rename");
    CHECK(write(p2c[1], "x", 1) == 1, "signal child");
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
          "child wait");
    {
        char ok = 0;
        CHECK(read(c2p[0], &ok, 1) == 1 && ok == 1,
              "parent rename propagated to child");
    }
    close(p2c[1]);
    close(c2p[0]);
    CHECK(readlink_is(fp, "/tmp/kbox-j-q"), "parent fd path");
    close(fp);

    unlink("/tmp/kbox-j-b");
    unlink("/tmp/kbox-j-q");

    /* Exchange from parent must propagate to a child that inherited both fds. */
    {
        int fx, fy;
        int q[2], r[2];
        unlink("/tmp/kbox-j-x");
        unlink("/tmp/kbox-j-y");
        fx = open("/tmp/kbox-j-x", O_CREAT | O_RDWR | O_TRUNC, 0644);
        fy = open("/tmp/kbox-j-y", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(fx >= 0 && fy >= 0, "open exchange fds");
        CHECK(pipe(q) == 0 && pipe(r) == 0, "exchange pipes");
        pid = fork();
        CHECK(pid >= 0, "fork exchange");
        if (pid == 0) {
            char c, ok = 0;
            close(q[1]);
            close(r[0]);
            if (read(q[0], &c, 1) != 1)
                _exit(1);
            if (readlink_is(fx, "/tmp/kbox-j-y") &&
                readlink_is(fy, "/tmp/kbox-j-x"))
                ok = 1;
            (void) write(r[1], &ok, 1);
            _exit(0);
        }
        close(q[0]);
        close(r[1]);
        CHECK(syscall(SYS_renameat2, AT_FDCWD, "/tmp/kbox-j-x",
                      AT_FDCWD, "/tmp/kbox-j-y", RENAME_EXCHANGE) == 0,
              "renameat2 exchange");
        CHECK(write(q[1], "x", 1) == 1, "signal exchange child");
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                  WEXITSTATUS(status) == 0,
              "exchange child wait");
        {
            char ok = 0;
            CHECK(read(r[0], &ok, 1) == 1 && ok == 1,
                  "exchange propagated to child");
        }
        close(q[1]);
        close(r[0]);
        close(fx);
        close(fy);
        unlink("/tmp/kbox-j-x");
        unlink("/tmp/kbox-j-y");
    }

    /* Overwrite rename: child inherits old and overwritten dest fds. */
    {
        int fo, fdist;
        int q[2], r[2];
        unlink("/tmp/kbox-j-o");
        unlink("/tmp/kbox-j-dst");
        fo = open("/tmp/kbox-j-o", O_CREAT | O_RDWR | O_TRUNC, 0644);
        fdist = open("/tmp/kbox-j-dst", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(fo >= 0 && fdist >= 0, "open overwrite fds");
        CHECK(pipe(q) == 0 && pipe(r) == 0, "overwrite pipes");
        pid = fork();
        CHECK(pid >= 0, "fork overwrite");
        if (pid == 0) {
            char c, ok = 0;
            close(q[1]);
            close(r[0]);
            if (read(q[0], &c, 1) != 1)
                _exit(1);
            if (readlink_is(fo, "/tmp/kbox-j-dst") &&
                readlink_is(fdist, "/tmp/kbox-j-dst (deleted)"))
                ok = 1;
            (void) write(r[1], &ok, 1);
            _exit(0);
        }
        close(q[0]);
        close(r[1]);
        CHECK(rename("/tmp/kbox-j-o", "/tmp/kbox-j-dst") == 0,
              "overwrite rename");
        CHECK(write(q[1], "x", 1) == 1, "signal overwrite child");
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                  WEXITSTATUS(status) == 0,
              "overwrite child wait");
        {
            char ok = 0;
            CHECK(read(r[0], &ok, 1) == 1 && ok == 1,
                  "overwrite propagated to child");
        }
        close(q[1]);
        close(r[0]);
        close(fo);
        close(fdist);
        unlink("/tmp/kbox-j-dst");
    }

    /* Many rename events in one gap must all replay (capacity regression). */
    {
        int fm;
        int q[2], r[2];
        char from[64], to[64];
        int i;
        unlink("/tmp/kbox-j-many");
        fm = open("/tmp/kbox-j-many", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(fm >= 0, "open many fd");
        CHECK(pipe(q) == 0 && pipe(r) == 0, "many pipes");
        pid = fork();
        CHECK(pid >= 0, "fork many");
        if (pid == 0) {
            char c, ok = 0;
            close(q[1]);
            close(r[0]);
            if (read(q[0], &c, 1) != 1)
                _exit(1);
            if (readlink_is(fm, "/tmp/kbox-j-many-17000"))
                ok = 1;
            (void) write(r[1], &ok, 1);
            _exit(0);
        }
        close(q[0]);
        close(r[1]);
        snprintf(from, sizeof(from), "/tmp/kbox-j-many");
        for (i = 1; i <= 17000; i++) {
            snprintf(to, sizeof(to), "/tmp/kbox-j-many-%05d", i);
            if (rename(from, to) != 0)
                break;
            snprintf(from, sizeof(from), "%s", to);
        }
        CHECK(i == 17001, "many renames");
        CHECK(write(q[1], "x", 1) == 1, "signal many child");
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                  WEXITSTATUS(status) == 0,
              "many child wait");
        {
            char ok = 0;
            CHECK(read(r[0], &ok, 1) == 1 && ok == 1,
                  "many rename events propagated");
        }
        close(q[1]);
        close(r[0]);
        CHECK(readlink_is(fm, "/tmp/kbox-j-many-17000"), "many fd path");
        close(fm);
        unlink("/tmp/kbox-j-many-17000");
    }

    printf("fdpath-journal ok\n");
    return 0;
}