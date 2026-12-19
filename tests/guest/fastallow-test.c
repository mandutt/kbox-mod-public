#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/vfs.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sched.h>
#include <stdint.h>
#include <time.h>

#define FUTEX_WAKE 1

int main(void)
{
    volatile int word = 0;
    if (syscall(SYS_futex, &word, FUTEX_WAKE, 0, NULL, NULL, 0) != 0) {
        puts("FAIL: futex");
        return 1;
    }
    if (syscall(SYS_sched_yield) != 0) {
        puts("FAIL: sched_yield");
        return 1;
    }
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        puts("FAIL: mmap");
        return 1;
    }
    if (syscall(SYS_madvise, p, 4096, MADV_NORMAL) != 0) {
        puts("FAIL: madvise");
        return 1;
    }
    memset(p, 0x5a, 4096);
    if (*(volatile unsigned char *) p != 0x5a) {
        puts("FAIL: madvise data");
        return 1;
    }
    if (syscall(SYS_brk, 0) == 0) {
        puts("FAIL: brk");
        return 1;
    }
    unsigned long mask[16];
    if (syscall(SYS_sched_getaffinity, 0, sizeof(mask), mask) < 0) {
        puts("FAIL: sched_getaffinity");
        return 1;
    }
    struct rusage ru;
    if (syscall(SYS_getrusage, RUSAGE_SELF, &ru) != 0) {
        puts("FAIL: getrusage");
        return 1;
    }
    struct itimerval itv;
    if (syscall(SYS_getitimer, ITIMER_REAL, &itv) != 0) {
        puts("FAIL: getitimer");
        return 1;
    }
    if (syscall(SYS_getpgid, 0) < 0) {
        puts("FAIL: getpgid");
        return 1;
    }
    if (syscall(SYS_getsid, 0) < 0) {
        puts("FAIL: getsid");
        return 1;
    }
    struct statfs sfs;
    if (syscall(SYS_statfs, "/", &sfs) != 0) {
        puts("FAIL: statfs");
        return 1;
    }
    struct sysinfo si;
    if (syscall(SYS_sysinfo, &si) != 0) {
        puts("FAIL: sysinfo");
        return 1;
    }
    struct timespec ts;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts) != 0 ||
        ts.tv_sec <= 0) {
        puts("FAIL: clock_gettime");
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        puts("FAIL: fork");
        return 1;
    }
    if (pid == 0)
        _exit(7);
    int st = 0;
    if (syscall(SYS_wait4, pid, &st, 0, NULL) != pid || !WIFEXITED(st) ||
        WEXITSTATUS(st) != 7) {
        puts("FAIL: wait4");
        return 1;
    }
    puts("PASS: fastallow_host_syscalls");
    return 0;
}
