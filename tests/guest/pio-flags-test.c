#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef RWF_HIPRI
#define RWF_HIPRI 0x1
#endif
#ifndef RWF_DSYNC
#define RWF_DSYNC 0x2
#endif
#ifndef RWF_SYNC
#define RWF_SYNC 0x4
#endif
#ifndef RWF_NOWAIT
#define RWF_NOWAIT 0x8
#endif
#ifndef RWF_APPEND
#define RWF_APPEND 0x10
#endif
#ifndef RWF_NOAPPEND
#define RWF_NOAPPEND 0x20
#endif
#ifndef SPLICE_F_NONBLOCK
#define SPLICE_F_NONBLOCK 2
#endif
#ifndef SPLICE_F_MORE
#define SPLICE_F_MORE 4
#endif
#ifndef SPLICE_F_GIFT
#define SPLICE_F_GIFT 8
#endif

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

static int read_file(const char *path, char *buf, size_t cap)
{
    int f = open(path, O_RDONLY);
    if (f < 0) return -1;
    ssize_t n = read(f, buf, cap - 1);
    close(f);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int) n;
}

int main(void)
{
    const char *path = "/tmp/pio-flags-file";
    unlink(path);
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && write(fd, "abc", 3) == 3, "setup");
    char b[64] = {0};
    char xy[2] = "XY";
    struct iovec w = { xy, 2 };
    CHECK(pwritev2(fd, &w, 1, 0, RWF_APPEND) == 2, "RWF_APPEND write");
    CHECK(read_file(path, b, sizeof(b)) == 5 && strcmp(b, "abcXY") == 0,
          "RWF_APPEND content");
    CHECK(lseek(fd, 0, SEEK_CUR) == 3, "RWF_APPEND offset preserved");

    char z[1] = "Z";
    struct iovec wz = { z, 1 };
    CHECK(pwritev2(fd, &wz, 1, 0, RWF_NOWAIT | RWF_HIPRI) == 1,
          "RWF_NOWAIT|HIPRI write");
    char d[1] = "D";
    struct iovec wd = { d, 1 };
    CHECK(pwritev2(fd, &wd, 1, 1, RWF_DSYNC) == 1, "RWF_DSYNC write");
    char s[1] = "S";
    struct iovec ws = { s, 1 };
    CHECK(pwritev2(fd, &ws, 1, 2, RWF_SYNC) == 1, "RWF_SYNC write");
    CHECK(read_file(path, b, sizeof(b)) == 5 && strcmp(b, "ZDSXY") == 0,
          "flag writes content");

    memset(b, 0, sizeof(b));
    struct iovec r = { b, 3 };
    CHECK(preadv2(fd, &r, 1, 0, RWF_NOWAIT | RWF_HIPRI) == 3 &&
          strcmp(b, "ZDS") == 0, "preadv2 NOWAIT|HIPRI");

    errno = 0;
    CHECK(pwritev2(fd, &ws, 1, 0, 0x40) < 0 && errno == EOPNOTSUPP,
          "unsupported pwritev2 flag");
    errno = 0;
    CHECK(preadv2(fd, &r, 1, 0, 0x40) < 0 && errno == EOPNOTSUPP,
          "unsupported preadv2 flag");
    errno = 0;
    CHECK(preadv2(fd, &r, 1, 0, RWF_APPEND) < 0 && errno == EOPNOTSUPP,
          "preadv2 RWF_APPEND unsupported");

    CHECK(lseek(fd, 1, SEEK_SET) == 1, "lseek for offset -1 read");
    memset(b, 0, sizeof(b));
    r.iov_len = 2;
    CHECK(preadv2(fd, &r, 1, -1, RWF_NOWAIT) == 2 &&
          memcmp(b, "DS", 2) == 0, "preadv2 offset -1 content");
    CHECK(lseek(fd, 0, SEEK_CUR) == 3, "preadv2 offset -1 advances");

    CHECK(lseek(fd, 4, SEEK_SET) == 4, "lseek for offset -1 write");
    char y[1] = "Y";
    struct iovec wy = { y, 1 };
    CHECK(pwritev2(fd, &wy, 1, -1, 0) == 1, "pwritev2 offset -1 write");
    CHECK(lseek(fd, 0, SEEK_CUR) == 5, "pwritev2 offset -1 advances");
    CHECK(read_file(path, b, sizeof(b)) == 5 && strcmp(b, "ZDSXY") == 0,
          "offset -1 write content");
    close(fd);

    int afd = open(path, O_RDWR | O_APPEND);
    CHECK(afd >= 0, "open O_APPEND");
    char m[1] = "M";
    struct iovec wm = { m, 1 };
    CHECK(pwritev2(afd, &wm, 1, 0, RWF_NOAPPEND) == 1, "RWF_NOAPPEND write");
    close(afd);
    CHECK(read_file(path, b, sizeof(b)) == 5 && strcmp(b, "MDSXY") == 0,
          "RWF_NOAPPEND honored offset");

    /* Early errors after the NOAPPEND flag manipulation must restore O_APPEND. */
    int afd2 = open(path, O_RDWR | O_APPEND);
    CHECK(afd2 >= 0, "open O_APPEND restore test");
    CHECK((fcntl(afd2, F_GETFL) & O_APPEND) != 0, "O_APPEND initially set");
    errno = 0;
    CHECK(pwritev2(afd2, NULL, -1, 0, RWF_NOAPPEND) < 0 && errno == EINVAL,
          "NOAPPEND invalid iovcnt EINVAL");
    CHECK((fcntl(afd2, F_GETFL) & O_APPEND) != 0,
          "O_APPEND restored after invalid iovcnt");
    errno = 0;
    CHECK(pwritev2(afd2, (void *) (uintptr_t) 8, 1, 0, RWF_NOAPPEND) < 0 &&
              errno == EFAULT,
          "NOAPPEND bad iov EFAULT");
    CHECK((fcntl(afd2, F_GETFL) & O_APPEND) != 0,
          "O_APPEND restored after EFAULT");
    CHECK(write(afd2, "Q", 1) == 1, "plain append after restore");
    close(afd2);
    CHECK(read_file(path, b, sizeof(b)) == 6 && strcmp(b, "MDSXYQ") == 0,
          "append restored content");

    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    CHECK(fcntl(p[1], F_SETFL, O_NONBLOCK) == 0, "nonblock pipe write");
    char fill[4096];
    memset(fill, 'x', sizeof(fill));
    int full = 0;
    for (int i = 0; i < 1000; i++) {
        ssize_t n = write(p[1], fill, sizeof(fill));
        if (n < 0 && errno == EAGAIN) { full = 1; break; }
        if (n <= 0) break;
    }
    CHECK(full, "fill pipe");
    char vv[2] = "v";
    struct iovec vi = { vv, 1 };
    errno = 0;
    CHECK(vmsplice(p[1], &vi, 1, SPLICE_F_NONBLOCK) < 0 && errno == EAGAIN,
          "vmsplice nonblock full EAGAIN");

    CHECK(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0, "nonblock pipe read");
    char drain[4096];
    while (read(p[0], drain, sizeof(drain)) > 0) {}
    char ok[2] = "ok";
    struct iovec vo = { ok, 2 };
    CHECK(vmsplice(p[1], &vo, 1,
                   SPLICE_F_GIFT | SPLICE_F_MORE | SPLICE_F_NONBLOCK) == 2,
          "vmsplice hints");
    char got[4] = {0};
    CHECK(read(p[0], got, 2) == 2 && memcmp(got, "ok", 2) == 0,
          "vmsplice hints data");
    close(p[0]);
    close(p[1]);

    unlink(path);
    printf("pio-flags ok\n");
    return 0;
}
