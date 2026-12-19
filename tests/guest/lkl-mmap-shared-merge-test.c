#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define PATH "/tmp/lkl-mmap-shared-merge-test"
int main(void) {
    unlink(PATH);
    int fd1 = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd1 < 0) { perror("open1"); return 1; }
    char init[8192];
    memset(init, 'A', 4096); memset(init + 4096, 'B', 4096);
    if (write(fd1, init, sizeof(init)) != (ssize_t) sizeof(init)) return 2;
    char *m1 = mmap(NULL, sizeof(init), PROT_READ | PROT_WRITE, MAP_SHARED, fd1, 0);
    if (m1 == MAP_FAILED) { fprintf(stderr, "mmap1 errno=%d\n", errno); return 3; }
    int fd2 = open(PATH, O_RDWR);
    if (fd2 < 0) { perror("open2"); return 4; }
    char *m2 = mmap(NULL, sizeof(init), PROT_READ | PROT_WRITE, MAP_SHARED, fd2, 0);
    if (m2 == MAP_FAILED) { fprintf(stderr, "mmap2 errno=%d\n", errno); return 5; }
    memcpy(m1, "1111", 4);
    memcpy(m2 + 4, "2222", 4);
    if (msync(m1, sizeof(init), MS_SYNC) != 0) { fprintf(stderr, "msync1 errno=%d\n", errno); return 6; }
    if (memcmp(m1, "1111", 4) != 0) { fprintf(stderr, "FAIL m1 p0 %.8s\n", m1); return 7; }
    if (msync(m2, sizeof(init), MS_SYNC) != 0) { fprintf(stderr, "msync2 errno=%d\n", errno); return 8; }
    if (memcmp(m1, "11112222", 8) != 0) {
        fprintf(stderr, "FAIL merge m1 %.8s\n", m1); return 9;
    }
    if (memcmp(m2, "11112222", 8) != 0) {
        fprintf(stderr, "FAIL merge m2 %.8s\n", m2); return 10;
    }
    munmap(m2, sizeof(init));
    close(fd2);
    munmap(m1, sizeof(init));
    close(fd1);
    int fd3 = open(PATH, O_RDONLY);
    char b[9] = {0};
    if (fd3 < 0 || pread(fd3, b, 8, 0) != 8 || memcmp(b, "11112222", 8) != 0) {
        fprintf(stderr, "FAIL disk %.8s\n", b); return 11;
    }
    close(fd3);
    unlink(PATH);
    printf("lkl-mmap-shared-merge ok p0=11112222\n");
    return 0;
}
