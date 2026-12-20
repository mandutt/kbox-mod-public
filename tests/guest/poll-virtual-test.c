/* SPDX-License-Identifier: MIT */
/* Guest probe: poll()/ppoll() on LKL virtual FDs must be forwarded to LKL.
 *
 * Virtual FDs live at 32768+, which the host kernel cannot see; before the
 * forwarding fix poll() returned ENOSYS/-1 for them.  A regular file in the
 * LKL file system is always readable, so poll() must report POLLIN.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <time.h>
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
    struct pollfd p;
    struct timespec ts = {0, 0};
    int fd;
    int r;

    fd = open("/etc/hostname", O_RDONLY);
    CHECK(fd >= 0, "open /etc/hostname");

    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    errno = 0;
    r = poll(&p, 1, 0);
    CHECK(r == 1, "poll on virtual fd should report 1 ready fd");
    CHECK(p.revents & POLLIN, "virtual file should be POLLIN ready");

    p.revents = 0;
    r = ppoll(&p, 1, &ts, NULL);
    CHECK(r == 1, "ppoll on virtual fd should report 1 ready fd");
    CHECK(p.revents & POLLIN, "ppoll revents should include POLLIN");

    /* Negative fds are ignored and their revents cleared. */
    struct pollfd two[2] = {{-1, POLLIN, 0x7}, {fd, POLLIN, 0}};
    r = poll(two, 2, 0);
    CHECK(r == 1, "poll should count only the valid fd");
    CHECK(two[0].revents == 0, "negative fd revents must be zero");
    CHECK(two[1].revents & POLLIN, "second entry should be POLLIN ready");

    close(fd);
    printf("PASS: poll/ppoll forwarded to LKL\n");
    return 0;
}
