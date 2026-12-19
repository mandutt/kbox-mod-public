#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifndef TIOCGPTN
#define TIOCGPTN 0x80045430
#endif
#ifndef TIOCSPTLCK
#define TIOCSPTLCK 0x40045431
#endif

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s (errno=%d)\n", msg, errno); return 1; } \
} while (0)

static int link_is(const char *path, const char *want)
{
    char b[256];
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

static int open_pty(int *master_out, int *slave_out, unsigned *num_out,
                    char *spath, size_t scap)
{
    int m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    CHECK(m >= 0, "open /dev/ptmx");
    int unlock = 0;
    CHECK(ioctl(m, TIOCSPTLCK, &unlock) == 0, "TIOCSPTLCK unlock");
    unsigned n = 0;
    CHECK(ioctl(m, TIOCGPTN, &n) == 0, "TIOCGPTN");
    CHECK(snprintf(spath, scap, "/dev/pts/%u", n) < (int) scap, "ptsname");
    int s = open(spath, O_RDWR | O_NOCTTY);
    CHECK(s >= 0, "open /dev/pts/N");
    *master_out = m;
    *slave_out = s;
    *num_out = n;
    return 0;
}

static int run_basic(void)
{
    int m = -1, s = -1;
    unsigned n = 0;
    char spath[64];
    CHECK(open_pty(&m, &s, &n, spath, sizeof(spath)) == 0, "open_pty");

    CHECK(isatty(m) == 1 && isatty(s) == 1, "isatty");
    struct stat fm, fs, st;
    CHECK(fstat(m, &fm) == 0 && fstat(s, &fs) == 0, "fstat");
    CHECK(S_ISCHR(fs.st_mode) == 1, "slave is char device");
    CHECK(stat(spath, &st) == 0 && st.st_rdev == fs.st_rdev, "stat slave");
    CHECK(S_ISCHR(st.st_mode) == 1, "stat slave char");

    char p[64];
    snprintf(p, sizeof(p), "/proc/self/fd/%d", m);
    CHECK(link_is(p, "/dev/ptmx"), "readlink master fd");
    snprintf(p, sizeof(p), "/proc/self/fd/%d", s);
    CHECK(link_is(p, spath), "readlink slave fd");
    CHECK(dir_has("/dev/pts", strrchr(spath, '/') + 1), "dev/pts listing");

    char *tn = ttyname(s);
    CHECK(tn != NULL && strcmp(tn, spath) == 0, "ttyname(slave)");

    struct termios tio;
    CHECK(tcgetattr(s, &tio) == 0, "tcgetattr");
    tio.c_lflag &= ~(ECHO | ICANON);
    CHECK(tcsetattr(s, TCSANOW, &tio) == 0, "tcsetattr");
    struct winsize ws = {24, 80, 0, 0}, wm;
    CHECK(ioctl(s, TIOCSWINSZ, &ws) == 0, "TIOCSWINSZ");
    CHECK(ioctl(m, TIOCGWINSZ, &wm) == 0 && wm.ws_row == 24 &&
          wm.ws_col == 80, "TIOCGWINSZ");

    const char *msg = "hello-pty";
    CHECK(write(m, msg, 9) == 9, "write master");
    struct pollfd pfd = { .fd = s, .events = POLLIN };
    CHECK(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN), "poll slave");
    char b[32] = {0};
    CHECK(read(s, b, 9) == 9 && memcmp(b, msg, 9) == 0, "read slave");

    CHECK(write(s, "reply", 5) == 5, "write slave");
    pfd.fd = m;
    pfd.events = POLLIN;
    CHECK(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN), "poll master");
    memset(b, 0, sizeof(b));
    CHECK(read(m, b, 5) == 5 && memcmp(b, "reply", 5) == 0, "read master");

    close(s);
    close(m);
    printf("pty ok pts=%u\n", n);
    return 0;
}

static int run_fork(void)
{
    int m = -1, s = -1;
    unsigned n = 0;
    char spath[64];
    CHECK(open_pty(&m, &s, &n, spath, sizeof(spath)) == 0, "fork open_pty");
    struct termios tio;
    CHECK(tcgetattr(s, &tio) == 0, "fork tcgetattr");
    tio.c_lflag &= ~(ECHO | ICANON);
    CHECK(tcsetattr(s, TCSANOW, &tio) == 0, "fork tcsetattr");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        /* Data written to the slave is read from the master; data written to
         * the master is read from the slave.  Avoid having the child consume
         * its own input by reading the reply from the slave only after the
         * parent has consumed the child's slave write. */
        if (write(s, "child", 5) != 5)
            _exit(2);
        char b[8] = {0};
        if (read(s, b, 5) != 5 || memcmp(b, "reply", 5) != 0)
            _exit(3);
        char p[64];
        snprintf(p, sizeof(p), "/proc/self/fd/%d", s);
        if (!link_is(p, spath))
            _exit(4);
        _exit(0);
    }
    char b[8] = {0};
    CHECK(read(m, b, 5) == 5 && memcmp(b, "child", 5) == 0,
          "parent read child pty");
    CHECK(write(m, "reply", 5) == 5, "parent write pty");
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "pty fork child");
    close(s);
    close(m);
    printf("pty fork ok pts=%u\n", n);
    return 0;
}


static int run_bigio(void)
{
    int m = -1, s = -1;
    unsigned n = 0;
    char spath[64];
    CHECK(open_pty(&m, &s, &n, spath, sizeof(spath)) == 0, "bigio open_pty");
    struct termios tio;
    CHECK(tcgetattr(s, &tio) == 0, "bigio tcgetattr");
    tio.c_iflag = 0;
    tio.c_oflag = 0;
    tio.c_lflag = 0;
    CHECK(tcsetattr(s, TCSANOW, &tio) == 0, "bigio tcsetattr");

    const size_t total = 100000;
    pid_t pid = fork();
    CHECK(pid >= 0, "bigio fork");
    if (pid == 0) {
        size_t got = 0;
        char b[4096];
        struct iovec riov[2] = {{b, 2048}, {b + 2048, 2048}};
        while (got < total) {
            ssize_t r = readv(m, riov, 2);
            if (r <= 0)
                _exit(2);
            for (ssize_t i = 0; i < r; i++) {
                if (b[i] != 'x')
                    _exit(3);
            }
            got += (size_t) r;
        }
        _exit(0);
    }
    static char out[4096];
    memset(out, 'x', sizeof(out));
    struct iovec wiov[2] = {{out, 2048}, {out + 2048, 2048}};
    size_t sent = 0;
    while (sent < total) {
        size_t rem = total - sent;
        wiov[0].iov_len = rem > 2048 ? 2048 : rem;
        rem -= wiov[0].iov_len;
        wiov[1].iov_len = rem > 2048 ? 2048 : rem;
        ssize_t w = writev(s, wiov, wiov[1].iov_len ? 2 : 1);
        if (w <= 0)
            CHECK(0, "bigio parent writev");
        sent += (size_t) w;
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "bigio child");
    close(s);
    close(m);
    printf("pty bigio ok pts=%u bytes=%zu\n", n, sent);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "fork") == 0)
        return run_fork();
    if (argc > 1 && strcmp(argv[1], "bigio") == 0)
        return run_bigio();
    return run_basic();
}
