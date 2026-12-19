#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <stdint.h>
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

static int test_closed_mode(const char *arg)
{
    int fd = atoi(arg);
    if (fcntl(fd, F_GETFD) >= 0)
        return 1;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "closed") == 0)
        return test_closed_mode(argv[2]);

    int fd = open("/etc/hostname", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0, "open /etc/hostname");
    CHECK(readlink_is(fd, "/etc/hostname"), "readlink abs");
    {
        char cp[64], cb[256];
        if (getpid() == 1) {
            snprintf(cp, sizeof(cp), "/proc/1/fd/%d", fd);
            ssize_t n = readlink(cp, cb, sizeof(cb) - 1);
            CHECK(n > 0, "readlink /proc/1/fd");
            cb[n] = '\0';
            CHECK(strcmp(cb, "/etc/hostname") == 0,
                  "readlink /proc/1/fd path");
        }
        snprintf(cp, sizeof(cp), "/proc/thread-self/fd/%d", fd);
        ssize_t n = readlink(cp, cb, sizeof(cb) - 1);
        CHECK(n > 0, "readlink thread-self fd");
        cb[n] = '\0';
        CHECK(strcmp(cb, "/etc/hostname") == 0, "readlink thread-self path");
    }

    struct stat st;
    char p[64];
    snprintf(p, sizeof(p), "/proc/self/fd/%d", fd);
    CHECK(lstat(p, &st) == 0, "lstat fd link");
    CHECK(S_ISLNK(st.st_mode), "lstat is symlink");
    CHECK(st.st_size == (off_t) strlen("/etc/hostname"), "lstat size");
    CHECK(stat(p, &st) == 0, "stat fd follow");
    CHECK(S_ISREG(st.st_mode), "stat follow regular");

#ifdef SYS_statx
    {
        uint8_t stx[256];
        memset(stx, 0, sizeof(stx));
        long r = syscall(SYS_statx, AT_FDCWD, p,
                         AT_SYMLINK_NOFOLLOW, 0x7ffU, stx);
        CHECK(r == 0, "statx fd link");
        uint16_t mode = 0;
        uint64_t size = 0;
        memcpy(&mode, stx + 0x1c, sizeof(mode));
        memcpy(&size, stx + 0x28, sizeof(size));
        CHECK((mode & S_IFMT) == S_IFLNK, "statx symlink mode");
        CHECK(size == strlen("/etc/hostname"), "statx size");

        memset(stx, 0, sizeof(stx));
        r = syscall(SYS_statx, AT_FDCWD, p, 0, 0x7ffU, stx);
        CHECK(r == 0, "statx follow fd link");
        mode = 0;
        size = 0;
        memcpy(&mode, stx + 0x1c, sizeof(mode));
        memcpy(&size, stx + 0x28, sizeof(size));
        CHECK((mode & S_IFMT) == S_IFREG, "statx follow regular mode");
        CHECK(size == (uint64_t) st.st_size, "statx follow size");
    }
#endif

    int fd2 = dup(fd);
    CHECK(fd2 >= 0 && readlink_is(fd2, "/etc/hostname"), "dup path");
    CHECK(dup2(fd, 19) == 19 && readlink_is(19, "/etc/hostname"), "dup2 path");
    int fd3 = fcntl(fd, F_DUPFD, 30);
    CHECK(fd3 >= 30 && readlink_is(fd3, "/etc/hostname"), "fcntl dup path");

    char cwd[256];
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL, "getcwd");
    CHECK(chdir("/etc") == 0, "chdir /etc");
    int rfd = open("hostname", O_RDONLY);
    CHECK(rfd >= 0, "open relative");
    CHECK(readlink_is(rfd, "/etc/hostname"), "readlink relative");

    int dfd = open("/etc", O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0, "open dir");
    int afd = openat(dfd, "passwd", O_RDONLY);
    CHECK(afd >= 0 && readlink_is(afd, "/etc/passwd"), "openat dirfd path");

    char aliasp[64];
    snprintf(aliasp, sizeof(aliasp), "/proc/self/fd/%d", fd);
    int al = open(aliasp, O_RDONLY);
    CHECK(al >= 0 && readlink_is(al, "/etc/hostname"), "proc alias open path");
    snprintf(aliasp, sizeof(aliasp), "/dev/fd/%d", fd);
    int al2 = open(aliasp, O_RDONLY);
    CHECK(al2 >= 0 && readlink_is(al2, "/etc/hostname"), "dev/fd alias path");

    pid_t child = fork();
    if (child == 0)
        _exit(readlink_is(fd, "/etc/hostname") ? 0 : 7);
    CHECK(child > 0, "fork");
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0, "fork child inherits path");

    child = fork();
    if (child == 0) {
        char arg[32];
        snprintf(arg, sizeof(arg), "%d", fd);
        execl(argv[0], argv[0], "closed", arg, (char *) NULL);
        _exit(9);
    }
    CHECK(child > 0, "fork exec");
    status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0, "CLOEXEC clears fd");

    {
        int rf = open("/tmp/kbox-ren-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(rf >= 0, "rename create");
        CHECK(readlink_is(rf, "/tmp/kbox-ren-a"), "rename old path");
        CHECK(rename("/tmp/kbox-ren-a", "/tmp/kbox-ren-b") == 0, "rename file");
        CHECK(readlink_is(rf, "/tmp/kbox-ren-b"), "rename new path");
        close(rf);
        unlink("/tmp/kbox-ren-b");

        mkdir("/tmp/kbox-rda", 0755);
        int df = open("/tmp/kbox-rda/f", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(df >= 0, "rename dir create");
        close(df);
        df = open("/tmp/kbox-rda/f", O_RDONLY);
        CHECK(df >= 0, "rename dir open");
        CHECK(rename("/tmp/kbox-rda", "/tmp/kbox-rdb") == 0, "rename dir");
        CHECK(readlink_is(df, "/tmp/kbox-rdb/f"), "rename dir prefix");
        close(df);
        unlink("/tmp/kbox-rdb/f");
        rmdir("/tmp/kbox-rdb");

        int rr = open("/tmp/kbox-rel-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(rr >= 0, "rename rel create");
        CHECK(chdir("/tmp") == 0, "rename rel chdir");
        CHECK(rename("kbox-rel-a", "kbox-rel-b") == 0, "rename relative");
        CHECK(readlink_is(rr, "/tmp/kbox-rel-b"), "rename relative path");
        close(rr);
        unlink("/tmp/kbox-rel-b");

        int da = open("/tmp", O_RDONLY | O_DIRECTORY);
        CHECK(da >= 0, "renameat dir");
        int ra = open("/tmp/kbox-at-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(ra >= 0, "renameat create");
        CHECK(renameat(da, "kbox-at-a", da, "kbox-at-b") == 0, "renameat");
        CHECK(readlink_is(ra, "/tmp/kbox-at-b"), "renameat path");
        close(ra);
        close(da);
        unlink("/tmp/kbox-at-b");

        int ff = open("/tmp/kbox-fork-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(ff >= 0, "rename fork create");
        int pp[2];
        CHECK(pipe(pp) == 0, "rename fork pipe");
        pid_t fp = fork();
        if (fp == 0) {
            close(pp[1]);
            char c;
            ssize_t n = read(pp[0], &c, 1);
            _exit((n == 1 && readlink_is(ff, "/tmp/kbox-fork-b")) ? 0 : 13);
        }
        CHECK(fp > 0, "rename fork");
        close(pp[0]);
        CHECK(rename("/tmp/kbox-fork-a", "/tmp/kbox-fork-b") == 0, "rename fork file");
        CHECK(write(pp[1], "x", 1) == 1, "rename fork signal");
        close(pp[1]);
        int fst = 0;
        CHECK(waitpid(fp, &fst, 0) == fp && WIFEXITED(fst) &&
              WEXITSTATUS(fst) == 0, "rename fork child path");
        close(ff);
        unlink("/tmp/kbox-fork-b");
        CHECK(chdir("/etc") == 0, "rename restore cwd");
    }
    {
        unlink("/tmp/kbox-canon-target");
        unlink("/tmp/kbox-canon-target2");
        unlink("/tmp/kbox-canon-link");
        unlink("/tmp/kbox-rel-link");
        unlink("/tmp/kbox-canon-dir/f");
        rmdir("/tmp/kbox-canon-dir");
        unlink("/tmp/kbox-canon-dlink");
        int tf = open("/tmp/kbox-canon-target", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(tf >= 0, "canonical target create");
        close(tf);
        CHECK(symlink("/tmp/kbox-canon-target", "/tmp/kbox-canon-link") == 0,
              "canonical symlink create");
        int lf = open("/tmp/kbox-canon-link", O_RDONLY);
        CHECK(lf >= 0, "canonical symlink open");
        CHECK(readlink_is(lf, "/tmp/kbox-canon-target"), "canonical symlink path");
        char cp[64];
        snprintf(cp, sizeof(cp), "/proc/self/fd/%d", lf);
        CHECK(lstat(cp, &st) == 0, "canonical lstat");
        CHECK(st.st_size == (off_t) strlen("/tmp/kbox-canon-target"),
              "canonical lstat size");

        CHECK(symlink("kbox-canon-target", "/tmp/kbox-rel-link") == 0,
              "relative symlink create");
        int rlf = open("/tmp/kbox-rel-link", O_RDONLY);
        CHECK(rlf >= 0, "relative symlink open");
        CHECK(readlink_is(rlf, "/tmp/kbox-canon-target"),
              "relative symlink canonical path");
        close(rlf);
        unlink("/tmp/kbox-rel-link");

        mkdir("/tmp/kbox-canon-dir", 0755);
        int cdf = open("/tmp/kbox-canon-dir/f", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(cdf >= 0, "dir symlink target create");
        close(cdf);
        CHECK(symlink("/tmp/kbox-canon-dir", "/tmp/kbox-canon-dlink") == 0,
              "dir symlink create");
        int dlf = open("/tmp/kbox-canon-dlink/f", O_RDONLY);
        CHECK(dlf >= 0, "dir symlink open");
        CHECK(readlink_is(dlf, "/tmp/kbox-canon-dir/f"),
              "dir symlink canonical path");
        close(dlf);
        unlink("/tmp/kbox-canon-dlink");

        CHECK(rename("/tmp/kbox-canon-target", "/tmp/kbox-canon-target2") == 0,
              "canonical rename");
        CHECK(readlink_is(lf, "/tmp/kbox-canon-target2"),
              "canonical rename path");
        close(lf);
        unlink("/tmp/kbox-canon-link");
        unlink("/tmp/kbox-canon-target2");
        unlink("/tmp/kbox-canon-dir/f");
        rmdir("/tmp/kbox-canon-dir");

        int del = open("/tmp/kbox-del", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(del >= 0, "deleted create");
        CHECK(unlink("/tmp/kbox-del") == 0, "unlink file");
        CHECK(readlink_is(del, "/tmp/kbox-del (deleted)"), "deleted suffix");
        close(del);

        mkdir("/tmp/kbox-del-dir", 0755);
        int dd = open("/tmp/kbox-del-dir", O_RDONLY | O_DIRECTORY);
        CHECK(dd >= 0, "deleted rmdir open");
        CHECK(rmdir("/tmp/kbox-del-dir") == 0, "rmdir dir");
        CHECK(readlink_is(dd, "/tmp/kbox-del-dir (deleted)"),
              "rmdir deleted suffix");
        close(dd);

        int ud = open("/tmp", O_RDONLY | O_DIRECTORY);
        CHECK(ud >= 0, "deleted unlinkat dir");
        int uf = open("/tmp/kbox-del-at", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(uf >= 0, "deleted unlinkat create");
        CHECK(unlinkat(ud, "kbox-del-at", 0) == 0, "unlinkat file");
        CHECK(readlink_is(uf, "/tmp/kbox-del-at (deleted)"),
              "unlinkat deleted suffix");
        close(uf);
        close(ud);
    }
    {
        unlink("/tmp/kbox-ow-a");
        unlink("/tmp/kbox-ow-b");
        int oa = open("/tmp/kbox-ow-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
        int ob = open("/tmp/kbox-ow-b", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(oa >= 0 && ob >= 0, "overwrite create");
        CHECK(rename("/tmp/kbox-ow-a", "/tmp/kbox-ow-b") == 0, "overwrite rename");
        CHECK(readlink_is(oa, "/tmp/kbox-ow-b"), "overwrite source path");
        CHECK(readlink_is(ob, "/tmp/kbox-ow-b (deleted)"), "overwrite dest deleted");
        close(oa);
        close(ob);
        unlink("/tmp/kbox-ow-b");

        unlink("/tmp/kbox-symr-target");
        unlink("/tmp/kbox-symr-target2");
        unlink("/tmp/kbox-symr-link");
        int stf = open("/tmp/kbox-symr-target", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(stf >= 0, "symlink rename target create");
        close(stf);
        CHECK(symlink("/tmp/kbox-symr-target", "/tmp/kbox-symr-link") == 0,
              "symlink rename link create");
        int slf = open("/tmp/kbox-symr-link", O_RDONLY);
        CHECK(slf >= 0, "symlink rename open");
        CHECK(rename("/tmp/kbox-symr-target", "/tmp/kbox-symr-target2") == 0,
              "symlink target rename");
        CHECK(readlink_is(slf, "/tmp/kbox-symr-target2"),
              "symlink target rename canonical path");
        close(slf);
        unlink("/tmp/kbox-symr-link");
        unlink("/tmp/kbox-symr-target2");

        unlink("/tmp/kbox-dirsrc");
        unlink("/tmp/kbox-dirlink");
        unlink("/tmp/kbox-dirreal/dst");
        rmdir("/tmp/kbox-dirreal");
        mkdir("/tmp/kbox-dirreal", 0755);
        CHECK(symlink("/tmp/kbox-dirreal", "/tmp/kbox-dirlink") == 0,
              "dir symlink create");
        int dsf = open("/tmp/kbox-dirsrc", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(dsf >= 0, "dir symlink src create");
        close(dsf);
        int ddf = open("/tmp/kbox-dirreal/dst", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(ddf >= 0, "dir symlink dest create");
        CHECK(rename("/tmp/kbox-dirsrc", "/tmp/kbox-dirlink/dst") == 0,
              "dir symlink rename");
        CHECK(readlink_is(ddf, "/tmp/kbox-dirreal/dst (deleted)"),
              "dir symlink dest deleted");
        close(ddf);
        unlink("/tmp/kbox-dirlink");
        unlink("/tmp/kbox-dirreal/dst");
        rmdir("/tmp/kbox-dirreal");

        unlink("/tmp/kbox-hl-a");
        unlink("/tmp/kbox-hl-b");
        int hf = open("/tmp/kbox-hl-a", O_CREAT | O_RDWR | O_TRUNC, 0644);
        CHECK(hf >= 0, "hardlink create");
        close(hf);
        CHECK(link("/tmp/kbox-hl-a", "/tmp/kbox-hl-b") == 0, "hardlink link");
        int ha = open("/tmp/kbox-hl-a", O_RDONLY);
        int hb = open("/tmp/kbox-hl-b", O_RDONLY);
        CHECK(ha >= 0 && hb >= 0, "hardlink open");
        CHECK(rename("/tmp/kbox-hl-a", "/tmp/kbox-hl-b") == 0, "hardlink rename");
        CHECK(readlink_is(ha, "/tmp/kbox-hl-a"), "hardlink old path unchanged");
        CHECK(readlink_is(hb, "/tmp/kbox-hl-b"), "hardlink new path unchanged");
        close(ha);
        close(hb);
        unlink("/tmp/kbox-hl-a");
        unlink("/tmp/kbox-hl-b");
    }
    {
        char fip[64], fbuf[512];
        char rb[8];
        CHECK(read(fd, rb, sizeof(rb)) == (ssize_t) sizeof(rb), "read fd");
        snprintf(fip, sizeof(fip), "/proc/self/fdinfo/%d", fd);
        int fifd = open(fip, O_RDONLY);
        CHECK(fifd >= 0, "open fdinfo");
        ssize_t fn = read(fifd, fbuf, sizeof(fbuf) - 1);
        CHECK(fn > 0, "read fdinfo");
        fbuf[fn] = '\0';
        CHECK(strstr(fbuf, "pos:\t8\n") != NULL, "fdinfo pos");
        CHECK(strstr(fbuf, "flags:\t") != NULL, "fdinfo flags");
        CHECK(strstr(fbuf, "ino:\t") != NULL, "fdinfo ino");
        close(fifd);
        CHECK(stat(fip, &st) == 0, "stat fdinfo");
        CHECK(S_ISREG(st.st_mode), "stat fdinfo regular");
        CHECK(st.st_size > 0, "stat fdinfo size");
        DIR *fdid = opendir("/proc/self/fdinfo");
        CHECK(fdid != NULL, "opendir /proc/self/fdinfo");
        int fifound = 0;
        struct dirent *fde;
        while ((fde = readdir(fdid))) {
            if (atoi(fde->d_name) == fd)
                fifound = 1;
        }
        closedir(fdid);
        CHECK(fifound, "fdinfo listed");
    }
    {
        int pp[2];
        char ppath[64], label[512], fip[64], fbuf[512];
        CHECK(pipe(pp) == 0, "pipe");
        snprintf(ppath, sizeof(ppath), "/proc/self/fd/%d", pp[0]);
        ssize_t n = readlink(ppath, label, sizeof(label) - 1);
        CHECK(n > 0, "readlink pathless pipe fd");
        CHECK(lstat(ppath, &st) == 0, "lstat pathless pipe fd");
        CHECK(stat(ppath, &st) == 0, "stat pathless pipe fd");
        snprintf(fip, sizeof(fip), "/proc/self/fdinfo/%d", pp[0]);
        int fifd = open(fip, O_RDONLY);
        CHECK(fifd >= 0, "open pathless fdinfo");
        ssize_t fn = read(fifd, fbuf, sizeof(fbuf) - 1);
        CHECK(fn > 0, "read pathless fdinfo");
        fbuf[fn] = '\0';
        CHECK(strstr(fbuf, "pos:\t") != NULL, "pathless fdinfo pos");
        close(fifd);
        close(pp[0]);
        close(pp[1]);
    }

    DIR *d = opendir("/proc/self/fd");
    CHECK(d != NULL, "opendir /proc/self/fd");
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        char ep[64], lb[512];
        snprintf(ep, sizeof(ep), "/proc/self/fd/%s", de->d_name);
        ssize_t n = readlink(ep, lb, sizeof(lb) - 1);
        CHECK(n > 0, "readlink all fd entries");
        CHECK(lstat(ep, &st) == 0, "lstat all fd entries");
        if (atoi(de->d_name) == fd)
            found = 1;
    }
    closedir(d);
    CHECK(found, "fd listed in /proc/self/fd");

    close(al2);
    close(al);
    close(afd);
    close(dfd);
    close(rfd);
    close(fd3);
    close(19);
    close(fd2);
    close(fd);
    printf("fdpath ok\n");
    return 0;
}
