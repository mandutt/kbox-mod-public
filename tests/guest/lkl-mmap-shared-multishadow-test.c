#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define PATH "/tmp/lkl-mmap-shared-multishadow-test"
int main(void) {
    unlink(PATH);
    int fd1 = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd1 < 0) { perror("open1"); return 1; }
    char init[8192];
    memset(init, 'A', 4096); memset(init + 4096, 'B', 4096);
    if (write(fd1, init, sizeof(init)) != (ssize_t) sizeof(init)) return 2;
    char *m1 = mmap(NULL, sizeof(init), PROT_READ | PROT_WRITE, MAP_SHARED, fd1, 0);
    if (m1 == MAP_FAILED) { fprintf(stderr, "mmap1 errno=%d\n", errno); return 3; }
    memcpy(m1, "111", 3); /* dirty shadow1 page0, no msync */
    int fd2 = open(PATH, O_RDWR);
    if (fd2 < 0) { perror("open2"); return 4; }
    char *m2 = mmap(NULL, sizeof(init), PROT_READ | PROT_WRITE, MAP_SHARED, fd2, 0);
    if (m2 == MAP_FAILED) { fprintf(stderr, "mmap2 errno=%d\n", errno); return 5; }
    if (memcmp(m2, "111", 3) != 0) {
        fprintf(stderr, "FAIL pre-mmap sync m2 p0=%.3s\n", m2); return 6;
    }
    memcpy(m2 + 4096, "222", 3);
    if (msync(m2, sizeof(init), MS_SYNC) != 0) { fprintf(stderr, "msync2 errno=%d\n", errno); return 7; }
    if (memcmp(m1 + 4096, "222", 3) != 0) {
        fprintf(stderr, "FAIL shadow1 refresh p1=%.3s\n", m1 + 4096); return 8;
    }
    if (memcmp(m1, "111", 3) != 0 || memcmp(m2, "111", 3) != 0) {
        fprintf(stderr, "FAIL p0 m1=%.3s m2=%.3s\n", m1, m2); return 9;
    }
    munmap(m2, sizeof(init));
    close(fd2);
    munmap(m1, sizeof(init));
    close(fd1);
    unlink(PATH);
    printf("lkl-mmap-shared-multishadow ok p0=111 p1=222\n");
    return 0;
}
