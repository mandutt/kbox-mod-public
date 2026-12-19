#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define PATH "/tmp/lkl-mmap-shared-live-test"
int main(void) {
    unlink(PATH);
    int fd1 = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd1 < 0) { perror("open1"); return 1; }
    char init[8192];
    memset(init, 'A', 4096); memset(init + 4096, 'B', 4096);
    if (write(fd1, init, sizeof(init)) != (ssize_t) sizeof(init)) return 2;
    char *m = mmap(NULL, sizeof(init), PROT_READ | PROT_WRITE, MAP_SHARED, fd1, 0);
    if (m == MAP_FAILED) { fprintf(stderr, "mmap errno=%d\n", errno); return 3; }
    memcpy(m, "111", 3); /* dirty shadow page0, no msync */
    int fd2 = open(PATH, O_RDWR);
    if (fd2 < 0) { perror("open2"); return 4; }
    char b[8] = {0};
    if (pread(fd2, b, 3, 0) != 3 || memcmp(b, "111", 3) != 0) {
        fprintf(stderr, "FAIL pread live %.3s\n", b); return 5;
    }
    if (pwrite(fd2, "222", 3, 4096) != 3) { perror("pwrite1"); return 6; }
    if (memcmp(m + 4096, "222", 3) != 0) {
        fprintf(stderr, "FAIL map live p1=%.3s\n", m + 4096); return 7;
    }
    if (pwrite(fd2, "333", 3, 0) != 3) { perror("pwrite2"); return 8; }
    if (memcmp(m, "333", 3) != 0) {
        fprintf(stderr, "FAIL map live p0=%.3s\n", m); return 9;
    }
    memset(b, 0, sizeof(b));
    if (pread(fd2, b, 3, 4096) != 3 || memcmp(b, "222", 3) != 0) {
        fprintf(stderr, "FAIL pread p1 %.3s\n", b); return 10;
    }
    munmap(m, sizeof(init));
    close(fd2);
    close(fd1);
    unlink(PATH);
    printf("lkl-mmap-shared-live ok p0=333 p1=222\n");
    return 0;
}
