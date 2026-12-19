/* bench2: separate CPU cost from syscall cost, so "native vs kbox" is measurable
 * per axis instead of as one number.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static unsigned long cpu_work(unsigned long n)
{
    unsigned long x = 12345;

    for (unsigned long i = 0; i < n; i++)
        x = x * 1103515245UL + 12345UL + (x >> 7);
    return x;
}

int main(int argc, char **argv)
{
    double t0, t1;
    unsigned long n = (argc > 1) ? strtoul(argv[1], NULL, 10) : 20000000UL;
    int iters = (argc > 2) ? atoi(argv[2]) : 20000;
    unsigned long sink = 0;
    char buf[4096];

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(buf, 'x', sizeof(buf));

    t0 = now_ms();
    sink += cpu_work(n);
    t1 = now_ms();
    printf("cpu_%lu_Mops_ms=%.1f\n", n / 1000000UL, t1 - t0);

    t0 = now_ms();
    for (int i = 0; i < iters; i++)
        sink += (unsigned long) getpid();
    t1 = now_ms();
    printf("syscall_getpid_%d_ms=%.1f\n", iters, t1 - t0);

    t0 = now_ms();
    for (int i = 0; i < iters / 20; i++) {
        int fd = open("/tmp/bench.tmp", O_CREAT | O_WRONLY | O_TRUNC, 0600);

        if (fd >= 0) {
            write(fd, buf, sizeof(buf));
            close(fd);
        }
    }
    t1 = now_ms();
    printf("syscall_open_write_%d_ms=%.1f\n", iters / 20, t1 - t0);

    t0 = now_ms();
    {
        int fd = open("/tmp/bench.big", O_CREAT | O_WRONLY | O_TRUNC, 0600);
        long total = 0;

        while (total < 64L * 1024 * 1024) {
            ssize_t w = write(fd, buf, sizeof(buf));

            if (w <= 0)
                break;
            total += w;
        }
        if (fd >= 0)
            close(fd);
    }
    t1 = now_ms();
    printf("io_write_64M_ms=%.1f\n", t1 - t0);

    unlink("/tmp/bench.big");
    unlink("/tmp/bench.tmp");
    printf("sink=%lu\n", sink);
    return 0;
}
