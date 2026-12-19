#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    char *p = mmap(NULL, 3*4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    memcpy(p, "AAA", 3); memcpy(p+4096, "BBB", 3); memcpy(p+8192, "CCC", 3);
    pid_t pid = vfork();
    if (pid < 0) return 2;
    if (pid == 0) {
        if (munmap(p+4096, 4096) != 0) _exit(3);
        memcpy(p, "111", 3);
        if (mprotect(p, 4096, PROT_READ) != 0) _exit(4);
        memcpy(p+8192, "333", 3);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "child failed %x\n", st); return 5;
    }
    if (memcmp(p, "111", 3) != 0 || memcmp(p+8192, "333", 3) != 0) {
        fprintf(stderr, "FAIL data p0=%.3s p2=%.3s\n", p, p+8192); return 6;
    }
    errno = 0;
    if (mprotect(p+4096, 4096, PROT_READ) != -1 || errno != ENOMEM) {
        fprintf(stderr, "FAIL hole still mapped errno=%d\n", errno); return 7;
    }
    printf("vfork-vma-split ok p0=%.3s p2=%.3s\n", p, p+8192);
    return 0;
}
