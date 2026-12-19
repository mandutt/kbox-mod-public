/* SPDX-License-Identifier: MIT */
/* Guest probe: gap batch A syscalls - signalfd4, inotify (init1/add_watch/
 * rm_watch + event delivery), xattr round trip (set/get/list/remove).
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(cond, msg)                        \
    do {                                        \
        if (!(cond)) {                          \
            fprintf(stderr, "FAIL: %s\n", msg); \
            return 1;                           \
        }                                       \
    } while (0)

int main(void)
{
    int fd, r;

    /* signalfd4 */
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    int sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(sfd >= 0, "signalfd create");
    sigprocmask(SIG_BLOCK, &mask, NULL);
    raise(SIGUSR1);
    struct signalfd_siginfo si;
    ssize_t n = read(sfd, &si, sizeof(si));
    CHECK(n == (ssize_t) sizeof(si), "signalfd read size");
    CHECK(si.ssi_signo == SIGUSR1, "signalfd ssi_signo");
    close(sfd);

    /* inotify: create file, watch MODIFY, write, read event */
    fd = open("/root/gap-in", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open watched file");
    close(fd);
    int ifd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    CHECK(ifd >= 0, "inotify_init1");
    int wd = inotify_add_watch(ifd, "/root/gap-in", IN_MODIFY);
    CHECK(wd >= 0, "inotify_add_watch");
    fd = open("/root/gap-in", O_WRONLY | O_APPEND);
    CHECK(fd >= 0, "reopen watched file");
    CHECK(write(fd, "x", 1) == 1, "write to watched file");
    close(fd);
    char buf[4096];
    int got = 0;
    for (int i = 0; i < 100 && !got; i++) {
        ssize_t ev = read(ifd, buf, sizeof(buf));
        if (ev > 0) {
            struct inotify_event *ie = (struct inotify_event *) buf;
            CHECK(ie->wd == wd, "inotify event wd");
            CHECK(ie->mask & IN_MODIFY, "inotify event mask IN_MODIFY");
            got = 1;
        } else {
            usleep(5000);
        }
    }
    CHECK(got, "inotify event delivered");
    CHECK(inotify_rm_watch(ifd, wd) == 0, "inotify_rm_watch");
    close(ifd);

    /* xattr round trip on the same file */
    CHECK(setxattr("/root/gap-in", "user.gap", "hello", 5, 0) == 0, "setxattr");
    char vbuf[16] = {0};
    r = (int) getxattr("/root/gap-in", "user.gap", vbuf, sizeof(vbuf));
    CHECK(r == 5 && memcmp(vbuf, "hello", 5) == 0, "getxattr");
    char lbuf[128];
    CHECK(listxattr("/root/gap-in", lbuf, sizeof(lbuf)) > 0, "listxattr");
    CHECK(removexattr("/root/gap-in", "user.gap") == 0, "removexattr");
    errno = 0;
    CHECK(getxattr("/root/gap-in", "user.gap", vbuf, sizeof(vbuf)) < 0 &&
              errno == ENODATA,
          "getxattr after remove -> ENODATA");

    printf("PASS: signalfd/inotify/xattr\n");

    /* /tmp is a tmpfs mounted by kbox: xattr must work there too
     * (requires CONFIG_TMPFS_XATTR in the LKL kernel). */
    fd = open("/tmp/gap-x", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open /tmp file");
    close(fd);
    CHECK(setxattr("/tmp/gap-x", "user.gap", "v", 1, 0) == 0,
          "tmpfs setxattr");
    CHECK(getxattr("/tmp/gap-x", "user.gap", vbuf, sizeof(vbuf)) == 1,
          "tmpfs getxattr");
    CHECK(removexattr("/tmp/gap-x", "user.gap") == 0, "tmpfs removexattr");
    printf("PASS: tmpfs xattr\n");
    return 0;
}
