#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

static int link_is(const char *path, const char *want)
{
    char b[512];
    ssize_t n = readlink(path, b, sizeof(b) - 1);
    if (n < 0)
        return 0;
    b[n] = '\0';
    return strcmp(b, want) == 0;
}

static int dir_has(const char *path, const char *name)
{
    DIR *d = opendir(path);
    if (!d)
        return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (strcmp(de->d_name, name) == 0)
            found = 1;
    }
    closedir(d);
    return found;
}

int main(void)
{
    struct stat st;
    char buf[64];

    CHECK(stat("/sys", &st) == 0 && S_ISDIR(st.st_mode), "stat /sys");
    CHECK(stat("/sys/kernel/uevent_seqnum", &st) == 0, "stat /sys uevent");
    CHECK(stat("/sys/class", &st) == 0 && S_ISDIR(st.st_mode), "stat /sys/class");
    {
        DIR *d = opendir("/sys/class");
        CHECK(d != NULL, "opendir /sys/class");
        int n = 0;
        struct dirent *de;
        while ((de = readdir(d))) {
            if (de->d_name[0] != '.')
                n++;
        }
        closedir(d);
        CHECK(n > 0, "sys/class entries");
    }

    CHECK(stat("/dev", &st) == 0 && S_ISDIR(st.st_mode), "stat /dev");
    CHECK(stat("/dev/null", &st) == 0, "stat /dev/null");
    CHECK(stat("/dev/shm", &st) == 0 && S_ISDIR(st.st_mode), "stat /dev/shm");
    CHECK(lstat("/dev/autofs", &st) < 0 && errno == ENOENT,
          "host-only /dev/autofs hidden");

    CHECK(link_is("/dev/fd", "/proc/self/fd"), "readlink /dev/fd");
    CHECK(link_is("/dev/stdin", "/proc/self/fd/0"), "readlink /dev/stdin");
    CHECK(link_is("/dev/stdout", "/proc/self/fd/1"), "readlink /dev/stdout");
    CHECK(link_is("/dev/stderr", "/proc/self/fd/2"), "readlink /dev/stderr");
    CHECK(lstat("/dev/stdout", &st) == 0 && S_ISLNK(st.st_mode),
          "lstat /dev/stdout");
    CHECK(stat("/dev/stdout", &st) == 0 && !S_ISLNK(st.st_mode),
          "stat /dev/stdout follows");

    CHECK(dir_has("/dev", "null"), "/dev has null");
    CHECK(dir_has("/dev", "shm"), "/dev has shm");
    CHECK(dir_has("/dev", "fd"), "/dev has fd");

    int fd = open("/dev/null", O_WRONLY);
    CHECK(fd >= 0 && write(fd, "discard", 7) == 7, "write /dev/null");
    close(fd);
    fd = open("/dev/zero", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof(buf)) == (ssize_t) sizeof(buf),
          "read /dev/zero");
    for (size_t i = 0; i < sizeof(buf); i++)
        CHECK(buf[i] == 0, "zero content");
    close(fd);
    fd = open("/dev/urandom", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, 4) == 4, "read /dev/urandom");
    close(fd);

    fd = open("/dev/shm/kbox-sysdev", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0 && write(fd, "shmok", 5) == 5, "write /dev/shm");
    CHECK(lseek(fd, 0, SEEK_SET) == 0, "lseek /dev/shm");
    memset(buf, 0, sizeof(buf));
    CHECK(read(fd, buf, 5) == 5 && memcmp(buf, "shmok", 5) == 0,
          "read /dev/shm");
    close(fd);
    CHECK(unlink("/dev/shm/kbox-sysdev") == 0, "unlink /dev/shm");

    int hostfd = open("/etc/hostname", O_RDONLY);
    CHECK(hostfd >= 0, "open /etc/hostname");
    char p[64];
    snprintf(p, sizeof(p), "/dev/fd/%d", hostfd);
    int dupfd = open(p, O_RDONLY);
    CHECK(dupfd >= 0, "open /dev/fd/N");
    char hb[32], db[32];
    ssize_t hn = read(hostfd, hb, sizeof(hb));
    ssize_t dn = read(dupfd, db, sizeof(db));
    CHECK(hn > 0 && dn == hn && memcmp(hb, db, (size_t) hn) == 0,
          "/dev/fd/N content");
    close(dupfd);
    close(hostfd);

    int outfd = open("/dev/stdout", O_WRONLY);
    CHECK(outfd >= 0 && write(outfd, "sysdev ok\n", 10) == 10,
          "write /dev/stdout");
    close(outfd);
    return 0;
}
