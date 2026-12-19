#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define PATH "/tmp/lkl-mmap-shared-coherence-test"
int main(void) {
    unlink(PATH);
    int fd1 = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd1 < 0) { perror("open1"); return 1; }
    char initial[12288];
    memset(initial, 'A', 4096);
    memset(initial + 4096, 'B', 4096);
    memset(initial + 8192, 'C', 4096);
    if (write(fd1, initial, sizeof(initial)) != (ssize_t) sizeof(initial)) return 2;
    char *m = mmap(NULL, sizeof(initial), PROT_READ | PROT_WRITE, MAP_SHARED, fd1, 0);
    if (m == MAP_FAILED) { fprintf(stderr, "mmap errno=%d\n", errno); return 3; }
    memcpy(m, "111", 3);                 /* dirty shadow page0 */
    int fd2 = open(PATH, O_RDWR);
    if (fd2 < 0) { perror("open2"); return 4; }
    if (pwrite(fd2, "222", 3, 4096) != 3) { perror("pwrite1"); return 5; }
    if (pwrite(fd2, "333", 3, 8192) != 3) { perror("pwrite2"); return 6; }
    if (msync(m, sizeof(initial), MS_SYNC) != 0) { fprintf(stderr, "msync errno=%d\n", errno); return 7; }
    if (memcmp(m, "111", 3) != 0 || memcmp(m + 4096, "222", 3) != 0 ||
        memcmp(m + 8192, "333", 3) != 0) {
        fprintf(stderr, "FAIL map after msync p0=%.3s p1=%.3s p2=%.3s\n",
                m, m + 4096, m + 8192);
        return 8;
    }
    char b[8] = {0};
    if (pread(fd2, b, 3, 0) != 3 || memcmp(b, "111", 3) != 0) {
        fprintf(stderr, "FAIL lkl page0 %.3s\n", b); return 9;
    }
    memset(b, 0, sizeof(b));
    if (pread(fd2, b, 3, 4096) != 3 || memcmp(b, "222", 3) != 0) {
        fprintf(stderr, "FAIL lkl page1 %.3s\n", b); return 10;
    }
    if (pwrite(fd2, "444", 3, 4096) != 3) { perror("pwrite3"); return 11; }
    if (msync(m, sizeof(initial), MS_SYNC) != 0) return 12;
    if (memcmp(m + 4096, "444", 3) != 0) {
        fprintf(stderr, "FAIL map refresh p1=%.3s\n", m + 4096); return 13;
    }
    close(fd2);
    munmap(m, sizeof(initial));
    close(fd1);
    unlink(PATH);
    printf("lkl-mmap-shared-coherence ok p0=%s p1=%s p2=%s\n", "111", "444", "333");
    return 0;
}
