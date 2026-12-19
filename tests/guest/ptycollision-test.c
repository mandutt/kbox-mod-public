#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

int main(void)
{
    if (!isatty(0)) {
        printf("ptycollision skip (not tty)\n");
        return 0;
    }
    struct stat hst, pst;
    CHECK(fstat(0, &hst) == 0 && S_ISCHR(hst.st_mode), "fstat host tty");
    int want = -1;
    for (int i = 0; i < 32; i++) {
        char cand[64];
        struct stat cst;
        snprintf(cand, sizeof(cand), "/dev/pts/%d", i);
        if (stat(cand, &cst) == 0 && S_ISCHR(cst.st_mode) &&
            cst.st_rdev == hst.st_rdev) {
            want = i;
            break;
        }
    }
    CHECK(want >= 0, "host pty number");
    char orig[256] = {0};
    int tr = ttyname_r(0, orig, sizeof(orig));
    CHECK(tr == 0 && orig[0] == '/', "ttyname_r");

    int masters[64];
    int nm = 0;
    int got = -1;
    for (int i = 0; i <= want && nm < 64; i++) {
        int m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (m < 0)
            break;
        int n = -1;
        unsigned int unlock = 0;
        if (ioctl(m, TIOCSPTLCK, &unlock) != 0) {
            close(m);
            break;
        }
        if (ioctl(m, TIOCGPTN, &n) == 0) {
            masters[nm++] = m;
            if (n == want) {
                got = n;
                break;
            }
        } else {
            close(m);
            break;
        }
    }
    CHECK(got == want, "allocate colliding LKL pty");

    char name[256] = {0};
    tr = ttyname_r(0, name, sizeof(name));
    CHECK(tr == 0 && name[0] == '/', "ttyname_r after collision");
    CHECK(stat(name, &pst) == 0 && S_ISCHR(pst.st_mode), "stat ttyname");
    CHECK(hst.st_rdev == pst.st_rdev, "host tty rdev preserved");
    int af = open(name, O_RDONLY | O_NOCTTY | O_NONBLOCK);
    struct stat ast;
    CHECK(af >= 0 && fstat(af, &ast) == 0 && ast.st_rdev == hst.st_rdev &&
          ast.st_dev == pst.st_dev && ast.st_ino == pst.st_ino,
          "open ttyname alias");
    close(af);

    char slave[64];
    snprintf(slave, sizeof(slave), "/dev/pts/%d", want);
    int s = open(slave, O_RDWR | O_NOCTTY | O_NONBLOCK);
    CHECK(s >= 0, "open LKL slave");
    struct stat sst;
    CHECK(fstat(s, &sst) == 0 && S_ISCHR(sst.st_mode), "fstat LKL slave");
    CHECK(pst.st_ino != sst.st_ino || pst.st_dev != sst.st_dev,
          "LKL slave distinct from host tty");
    close(s);
    for (int i = 0; i < nm; i++)
        if (masters[i] != got)
            close(masters[i]);
    if (nm > 0)
        close(masters[nm - 1]);
    printf("ptycollision ok tty=%s host_rdev=%lx\n", name,
           (unsigned long) hst.st_rdev);
    return 0;
}
