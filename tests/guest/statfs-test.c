#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/vfs.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

int main(void)
{
    struct statfs sfs;
    CHECK(statfs("/sys", &sfs) == 0, "statfs /sys");
    CHECK((unsigned long) sfs.f_type == 0x62656572UL, "sysfs magic");
    CHECK(statfs("/etc", &sfs) == 0 && sfs.f_type != 0, "statfs /etc");
    CHECK(statfs("/tmp", &sfs) == 0 &&
          (unsigned long) sfs.f_type == 0x01021994UL, "tmpfs magic");
    printf("/tmp f_type=%lx\n", (unsigned long) sfs.f_type);
    CHECK(statfs("/proc", &sfs) == 0 &&
          (unsigned long) sfs.f_type == 0x9fa0UL, "proc magic");
    CHECK(statfs("/dev/null", &sfs) == 0 && sfs.f_type != 0,
          "statfs /dev/null");
    printf("statfs ok\n");
    return 0;
}
