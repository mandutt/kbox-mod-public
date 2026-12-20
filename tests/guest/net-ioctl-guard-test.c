/* SPDX-License-Identifier: MIT */
/* Guest test: keeper-private LKL netns ioctls must be rejected for guests.
 *
 * Run with --net so one socket takes the LKL virtual-fd path (UDP) and the
 * other takes the shadow socket bridge (TCP).
 */
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(cond, msg)                                    \
    do {                                                    \
        if (!(cond)) {                                      \
            fprintf(stderr, "FAIL: %s (%s)\n", msg, #cond); \
            exit(1);                                        \
        }                                                   \
    } while (0)

static void check_ioctl_eperm(int fd, unsigned long cmd, const char *label)
{
    struct ifreq ifr;
    int rc;

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "eth0");

    errno = 0;
    rc = (int) syscall(SYS_ioctl, fd, cmd, &ifr);
    CHECK(rc == -1, label);
    CHECK(errno == EPERM, label);

    errno = 0;
    rc = ioctl(fd, cmd, &ifr);
    CHECK(rc == -1, label);
    CHECK(errno == EPERM, label);
}

static void check_socket(const char *kind, int fd)
{
    static const unsigned long cmds[] = { 0x89fdUL, 0x89feUL, 0x89ffUL };
    static const char *names[] = { "netns_reclaim", "netns_release",
                                   "netns_attach" };
    size_t i;

    for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        char label[96];
        snprintf(label, sizeof(label), "%s %s", kind, names[i]);
        check_ioctl_eperm(fd, cmds[i], label);
    }

    errno = 0;
    int one = 1;
    CHECK(ioctl(fd, FIONBIO, &one) == 0, "FIONBIO should still work");
    CHECK(fcntl(fd, F_GETFD) >= 0, "socket should remain usable");
}

int main(void)
{
    int udp, tcp;

    udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp < 0) {
        fprintf(stderr, "FAIL: UDP socket creation: %s (run with --net)\n",
                strerror(errno));
        return 1;
    }
    tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (tcp < 0) {
        fprintf(stderr, "FAIL: TCP socket creation: %s\n", strerror(errno));
        close(udp);
        return 1;
    }

    check_socket("udp-vfd", udp);
    check_socket("tcp-shadow", tcp);

    close(tcp);
    close(udp);
    printf("PASS: net_ioctl_guard\n");
    return 0;
}
