#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#define PATH "/tmp/lkl-map-shared-test"
static void fill(char *p, size_t n, char c) { memset(p, c, n); }
int main(void) {
    unlink(PATH);
    int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { perror("open"); return 1; }
    char *init = malloc(8192);
    if (!init) return 2;
    fill(init, 4096, 'A'); fill(init + 4096, 4096, 'B');
    if (write(fd, init, 8192) != 8192) { perror("write"); return 3; }
    free(init);
    if (lseek(fd, 0, SEEK_SET) < 0) return 4;
    char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { fprintf(stderr, "mmap0 failed errno=%d\n", errno); return 5; }
    if (memcmp(m, "AAAA", 4) != 0) { fprintf(stderr, "FAIL initial %.4s\n", m); return 6; }
    memcpy(m, "WXYZ", 4);
    if (msync(m, 4096, MS_SYNC) != 0) { fprintf(stderr, "msync errno=%d\n", errno); return 7; }
    char buf[8] = {0};
    if (pread(fd, buf, 4, 0) != 4 || memcmp(buf, "WXYZ", 4) != 0) {
        fprintf(stderr, "FAIL after msync %.4s\n", buf); return 8;
    }
    char *m2 = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 4096);
    if (m2 == MAP_FAILED) { fprintf(stderr, "mmap1 failed errno=%d\n", errno); return 9; }
    if (memcmp(m2, "BBBB", 4) != 0) { fprintf(stderr, "FAIL offset %.4s\n", m2); return 10; }
    memcpy(m2, "1234", 4);
    if (munmap(m2, 4096) != 0) { fprintf(stderr, "munmap errno=%d\n", errno); return 11; }
    memset(buf, 0, sizeof(buf));
    if (pread(fd, buf, 4, 4096) != 4 || memcmp(buf, "1234", 4) != 0) {
        fprintf(stderr, "FAIL after munmap %.4s\n", buf); return 12;
    }
    memcpy(m, "LAST", 4);
    if (munmap(m, 4096) != 0) return 13;
    if (close(fd) != 0) return 14;
    int fd2 = open(PATH, O_RDONLY);
    if (fd2 < 0) return 15;
    memset(buf, 0, sizeof(buf));
    if (pread(fd2, buf, 4, 0) != 4 || memcmp(buf, "LAST", 4) != 0) {
        fprintf(stderr, "FAIL after close %.4s\n", buf); return 16;
    }
    close(fd2);
    unlink(PATH);
    printf("lkl-mmap-shared ok p0=LAST p1=1234\n");
    return 0;
}
