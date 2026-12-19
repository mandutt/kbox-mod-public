#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>
#define PATH "/tmp/lkl-mmap-shared-iov-test"
int main(void) {
    unlink(PATH);
    int fd1 = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd1 < 0) { perror("open1"); return 1; }
    char init[8192];
    memset(init, 'A', 4096); memset(init + 4096, 'B', 4096);
    if (write(fd1, init, sizeof(init)) != (ssize_t) sizeof(init)) return 2;
    char *m = mmap(NULL, sizeof(init), PROT_READ | PROT_WRITE, MAP_SHARED, fd1, 0);
    if (m == MAP_FAILED) { fprintf(stderr, "mmap errno=%d\n", errno); return 3; }
    memcpy(m, "111", 3);
    int fd2 = open(PATH, O_RDWR);
    if (fd2 < 0) { perror("open2"); return 4; }
    char b[8] = {0};
    struct iovec ri = { .iov_base = b, .iov_len = 3 };
    if (preadv(fd2, &ri, 1, 0) != 3 || memcmp(b, "111", 3) != 0) {
        fprintf(stderr, "FAIL preadv %.3s\n", b); return 5;
    }
    struct iovec wi = { .iov_base = "222", .iov_len = 3 };
    if (pwritev(fd2, &wi, 1, 4096) != 3) { perror("pwritev"); return 6; }
    if (memcmp(m + 4096, "222", 3) != 0) {
        fprintf(stderr, "FAIL map p1 %.3s\n", m + 4096); return 7;
    }
    if (lseek(fd2, 0, SEEK_SET) != 0) return 8;
    struct iovec wi2 = { .iov_base = "333", .iov_len = 3 };
    if (writev(fd2, &wi2, 1) != 3) { perror("writev"); return 9; }
    if (memcmp(m, "333", 3) != 0) {
        fprintf(stderr, "FAIL map p0 %.3s\n", m); return 10;
    }
    memset(b, 0, sizeof(b));
    if (lseek(fd2, 4096, SEEK_SET) != 4096) return 11;
    if (readv(fd2, &ri, 1) != 3 || memcmp(b, "222", 3) != 0) {
        fprintf(stderr, "FAIL readv %.3s\n", b); return 12;
    }
    munmap(m, sizeof(init));
    close(fd2);
    close(fd1);
    unlink(PATH);
    printf("lkl-mmap-shared-iov ok p0=333 p1=222\n");
    return 0;
}
