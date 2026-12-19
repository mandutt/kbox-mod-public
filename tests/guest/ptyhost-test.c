#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

int main(void)
{
    if (!isatty(0)) {
        printf("ptyhost skip (not tty)\n");
        return 0;
    }
    char name[256] = {0};
    errno = 0;
    int r = ttyname_r(0, name, sizeof(name));
    CHECK(r == 0 && name[0] == '/', "ttyname_r(0)");
    CHECK(strncmp(name, "/dev/", 5) == 0, "ttyname path");

    struct stat fst, pst;
    CHECK(fstat(0, &fst) == 0 && S_ISCHR(fst.st_mode), "fstat(0) char");
    CHECK(stat(name, &pst) == 0 && S_ISCHR(pst.st_mode), "stat(ttyname) char");
    CHECK(fst.st_rdev == pst.st_rdev, "ttyname rdev matches fstat(0)");

    int fd = open(name, O_RDONLY | O_NOCTTY | O_NONBLOCK);
    CHECK(fd >= 0, "open(ttyname)");
    close(fd);

    printf("ptyhost ok tty=%s\n", name);
    return 0;
}
