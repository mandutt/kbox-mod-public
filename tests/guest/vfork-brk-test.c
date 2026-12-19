#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static long raw_brk(long a) { return syscall(SYS_brk, a); }
int main(void) {
    long b0 = raw_brk(0);
    if (b0 <= 0) { fprintf(stderr, "FAIL brk0\n"); return 1; }
    long grown = b0 + 8192;
    if (raw_brk(grown) != grown) { fprintf(stderr, "FAIL grow %ld errno=%d\n", raw_brk(0), errno); return 2; }
    unsigned char *p = (unsigned char *) b0;
    memset(p, 0xAA, 8192);
    pid_t pid = vfork();
    if (pid < 0) return 3;
    if (pid == 0) {
        p[0] = 0x5A;
        long shr = b0 + 4096;
        if (raw_brk(shr) != shr) _exit(4);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "child failed %x\n", st); return 5;
    }
    if (p[0] != 0x5A) { fprintf(stderr, "FAIL data %x\n", p[0]); return 6; }
    if (raw_brk(0) != b0 + 4096) {
        fprintf(stderr, "FAIL brk cur=%lx expect=%lx\n", raw_brk(0), b0 + 4096); return 7;
    }
    printf("vfork-brk ok shrunk %lx->%lx data=%x\n", grown, raw_brk(0), p[0]);
    return 0;
}
