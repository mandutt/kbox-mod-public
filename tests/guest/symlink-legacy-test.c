/* SPDX-License-Identifier: MIT */
/* Guest test: legacy symlink(2) (x86_64 nr 88) plus lstat/readlink round-trip.
 *
 * Regression: symlink(2) was not in kbox's dispatch table, so busybox
 * --install (the busybox apk trigger) failed with
 * "busybox: /usr/bin/xzcat: Function not implemented".
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LINK "/tmp/symlink-legacy-test-link"
#define TARGET "/bin/busybox"

#define CHECK(cond, msg)                    \
    do {                                    \
        if (!(cond)) {                      \
            fprintf(stderr, "FAIL: %s\n", msg); \
            exit(1);                        \
        }                                   \
    } while (0)

int main(void)
{
    struct stat st;
    char buf[128];
    ssize_t n;
    int rc;

    unlink(LINK);
#ifdef SYS_symlink
    rc = (int) syscall(SYS_symlink, TARGET, LINK);
#else
    rc = symlink(TARGET, LINK);
#endif
    if (rc != 0) {
        fprintf(stderr, "FAIL: symlink(2) rc=%d errno=%d (%s)\n", rc, errno,
                strerror(errno));
        return 1;
    }

    CHECK(lstat(LINK, &st) == 0, "lstat link");
    CHECK(S_ISLNK(st.st_mode), "link is a symlink");

    n = readlink(LINK, buf, sizeof(buf) - 1);
    CHECK(n > 0, "readlink");
    buf[n] = 0;
    if (strcmp(buf, TARGET) != 0) {
        fprintf(stderr, "FAIL: readlink -> [%s]\n", buf);
        return 1;
    }
    unlink(LINK);
    printf("PASS: legacy symlink(2) works\n");
    return 0;
}
