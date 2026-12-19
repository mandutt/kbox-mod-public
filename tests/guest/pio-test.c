#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

int main(void)
{
    int fd = open("/tmp/pio-file", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && write(fd, "0123456789", 10) == 10, "setup file");
    char ab[2] = "AB";
    struct iovec w = { ab, 2 };
    CHECK(pwritev(fd, &w, 1, 2) == 2, "pwritev offset 2");
    char b[16] = {0};
    struct iovec r = { b, 2 };
    CHECK(preadv(fd, &r, 1, 2) == 2 && memcmp(b, "AB", 2) == 0,
          "preadv offset 2");
    CHECK(lseek(fd, 0, SEEK_CUR) == 10, "preadv preserves file offset");
    char cd[2] = "CD";
    struct iovec w2 = { cd, 2 };
    CHECK(pwritev2(fd, &w2, 1, 4, 0) == 2, "pwritev2 offset 4");
    memset(b, 0, sizeof(b));
    CHECK(preadv2(fd, &r, 1, 4, 0) == 2 && memcmp(b, "CD", 2) == 0,
          "preadv2 offset 4");
    char whole[16] = {0};
    CHECK(pread(fd, whole, 10, 0) == 10 &&
          memcmp(whole, "01ABCD6789", 10) == 0, "file content");
    close(fd);

    int p[2];
    CHECK(pipe(p) == 0, "pipe");
    char hello[5] = "hello";
    struct iovec vi = { hello, 5 };
    CHECK(vmsplice(p[1], &vi, 1, 0) == 5, "vmsplice to pipe");
    char got[8] = {0};
    CHECK(read(p[0], got, 5) == 5 && memcmp(got, "hello", 5) == 0,
          "pipe read after vmsplice");
    close(p[0]);
    close(p[1]);

    int ofd = open("/dev/null", O_PATH);
    CHECK(ofd >= 0, "opath open");
    errno = 0;
    CHECK(preadv(ofd, &r, 1, 0) < 0 && errno == EBADF, "opath preadv EBADF");
    errno = 0;
    CHECK(pwritev(ofd, &w, 1, 0) < 0 && errno == EBADF,
          "opath pwritev EBADF");
    errno = 0;
    CHECK(vmsplice(ofd, &vi, 1, 0) < 0 && errno == EBADF,
          "opath vmsplice EBADF");
    close(ofd);

    fd = open("/tmp/pio-file", O_RDONLY);
    CHECK(fd >= 0, "reopen file");
    errno = 0;
    CHECK(vmsplice(fd, &vi, 1, 0) < 0 && errno == EBADF,
          "non-pipe vmsplice EBADF");
    close(fd);
    unlink("/tmp/pio-file");
    printf("pio ok\n");
    return 0;
}
