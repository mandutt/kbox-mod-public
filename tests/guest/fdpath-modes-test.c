#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

static int readlink_is(int fd, const char *want)
{
    char p[64], b[512];
    snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(p, b, sizeof(b) - 1);
    if (n < 0)
        return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

static int dir_has(const char *path, int fd)
{
    DIR *d = opendir(path);
    if (!d)
        return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (atoi(de->d_name) == fd)
            found = 1;
    }
    closedir(d);
    return found;
}

int main(void)
{
    char p[64], b[512], fb[512];
    struct stat st;

    int fd = open("/etc/hostname", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0, "open hostname");
    CHECK(readlink_is(fd, "/etc/hostname"), "readlink fd");
    snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
    CHECK(lstat(p, &st) == 0 && S_ISLNK(st.st_mode), "lstat fd link");
    CHECK(st.st_size == (off_t) strlen("/etc/hostname"), "lstat size");
    CHECK(stat(p, &st) == 0 && S_ISREG(st.st_mode), "stat follow");
#ifdef SYS_statx
    {
        uint8_t stx[256];
        memset(stx, 0, sizeof(stx));
        CHECK(syscall(SYS_statx, AT_FDCWD, p, AT_SYMLINK_NOFOLLOW, 0x7ffU,
                      stx) == 0, "statx nofollow");
        uint16_t mode = 0;
        memcpy(&mode, stx + 0x1c, sizeof(mode));
        CHECK((mode & S_IFMT) == S_IFLNK, "statx nofollow symlink");
        memset(stx, 0, sizeof(stx));
        CHECK(syscall(SYS_statx, AT_FDCWD, p, 0, 0x7ffU, stx) == 0,
              "statx follow");
        mode = 0;
        memcpy(&mode, stx + 0x1c, sizeof(mode));
        CHECK((mode & S_IFMT) == S_IFREG, "statx follow regular");
    }
#endif
    snprintf(p, sizeof(p), "/proc/self/fdinfo/%d", fd);
    int ffd = open(p, O_RDONLY);
    CHECK(ffd >= 0, "open fdinfo");
    ssize_t n = read(ffd, fb, sizeof(fb) - 1);
    CHECK(n > 0, "read fdinfo");
    fb[n] = '\0';
    CHECK(strstr(fb, "pos:\t") != NULL, "fdinfo pos");
    CHECK(strstr(fb, "flags:\t") != NULL, "fdinfo flags");
    CHECK(strstr(fb, "ino:\t") != NULL, "fdinfo ino");
    close(ffd);
    CHECK(dir_has("/proc/self/fd", fd), "fd dir entry");
    CHECK(dir_has("/proc/self/fdinfo", fd), "fdinfo dir entry");

    {
        int pp[2];
        CHECK(pipe(pp) == 0, "pipe");
        snprintf(p, sizeof(p), "/proc/self/fd/%d", pp[0]);
        n = readlink(p, b, sizeof(b) - 1);
        CHECK(n > 0, "pipe readlink");
        CHECK(lstat(p, &st) == 0, "pipe lstat");
        snprintf(p, sizeof(p), "/proc/self/fdinfo/%d", pp[0]);
        ffd = open(p, O_RDONLY);
        CHECK(ffd >= 0, "pipe fdinfo open");
        n = read(ffd, fb, sizeof(fb) - 1);
        CHECK(n > 0, "pipe fdinfo read");
        close(ffd);
        close(pp[0]);
        close(pp[1]);
    }

    unlink("/tmp/kbox-modes-target");
    unlink("/tmp/kbox-modes-link");
    unlink("/tmp/kbox-modes-ren-a");
    unlink("/tmp/kbox-modes-ren-b");
    unlink("/tmp/kbox-modes-del");
    int tf = open("/tmp/kbox-modes-target", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(tf >= 0, "symlink target create");
    close(tf);
    CHECK(symlink("/tmp/kbox-modes-target", "/tmp/kbox-modes-link") == 0,
          "symlink create");
    int lf = open("/tmp/kbox-modes-link", O_RDONLY);
    CHECK(lf >= 0, "symlink open");
    CHECK(readlink_is(lf, "/tmp/kbox-modes-target"), "symlink canonical");
    close(lf);
    unlink("/tmp/kbox-modes-link");
    unlink("/tmp/kbox-modes-target");

    int rf = open("/tmp/kbox-modes-ren-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(rf >= 0, "rename create");
    CHECK(rename("/tmp/kbox-modes-ren-a", "/tmp/kbox-modes-ren-b") == 0,
          "rename");
    CHECK(readlink_is(rf, "/tmp/kbox-modes-ren-b"), "rename path");
    close(rf);
    unlink("/tmp/kbox-modes-ren-b");

    int df = open("/tmp/kbox-modes-del", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(df >= 0, "delete create");
    CHECK(unlink("/tmp/kbox-modes-del") == 0, "unlink");
    CHECK(readlink_is(df, "/tmp/kbox-modes-del (deleted)"), "deleted suffix");
    close(df);
    close(fd);
    printf("fdpath modes ok\n");
    return 0;
}
