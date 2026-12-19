#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    int fd = open("/etc/hostname", O_RDONLY); /* LKL virtual fd */
    int sv[2];
    if (fd < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        printf("setup failed\n");
        return 1;
    }
    /* mixed: virtual file (always readable) + host socketpair end (idle) */
    struct pollfd p[2] = {{fd, POLLIN, 0}, {sv[0], POLLIN, 0}};
    int r = poll(p, 2, 0);
    printf("mixed0 r=%d virt=%x host=%x\n", r, p[0].revents, p[1].revents);

    /* mixed with timeout: only the host end becomes readable after a write */
    p[0].fd = sv[1]; /* host, writable */
    p[0].events = POLLOUT;
    p[0].revents = 0;
    p[1].fd = fd; /* virtual file */
    p[1].events = POLLIN;
    p[1].revents = 0;
    r = poll(p, 2, 50);
    printf("mixed1 r=%d hostout=%x virtin=%x\n", r, p[0].revents, p[1].revents);

    /* pure host still works */
    struct pollfd h[1] = {{sv[0], POLLIN, 0}};
    int r2 = poll(h, 1, 0);
    printf("host r=%d rev=%x\n", r2, h[0].revents);
    write(sv[1], "x", 1);
    r2 = poll(h, 1, 100);
    printf("host after write r=%d rev=%x\n", r2, h[0].revents);

    close(fd);
    close(sv[0]);
    close(sv[1]);
    return 0;
}
