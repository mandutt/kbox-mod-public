#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int getmask(pid_t pid, unsigned int len, unsigned long *m) {
    memset(m, 0xff, 128);
    errno = 0;
    return (int) syscall(SYS_sched_getaffinity, pid, len, m);
}

static int setmask(unsigned int len, const unsigned long *m) {
    unsigned long value = *m;
    errno = 0;
    return (int) syscall(SYS_sched_setaffinity, 0, len, &value);
}

int main(void) {
    unsigned long m[16];
    int r = getmask(0, sizeof(m), m);
    if (r < 0) { perror("getaffinity"); return 1; }
    if (r != 8) { fprintf(stderr, "FAIL ret=%d want=8\n", r); return 1; }
    const unsigned long initial = m[0];
    if (!(initial & 1UL)) {
        fprintf(stderr, "FAIL mask=0x%lx has no cpu0\n", initial);
        return 1;
    }

    r = getmask((pid_t) getpid(), sizeof(m), m);
    if (r != 8 || m[0] != initial) {
        fprintf(stderr, "FAIL self pid r=%d mask=0x%lx want=0x%lx\n",
                r, m[0], initial);
        return 1;
    }

    unsigned long one = 1UL;
    if (setmask(sizeof(one), &one) != 0) {
        perror("setaffinity cpu0");
        return 1;
    }
    r = getmask(0, sizeof(m), m);
    if (r != 8 || m[0] != initial) {
        fprintf(stderr, "FAIL after set cpu0 r=%d mask=0x%lx want=0x%lx\n",
                r, m[0], initial);
        return 1;
    }

    unsigned long two = 2UL;
    errno = 0;
    int set_two = setmask(sizeof(two), &two);
    if (initial & 2UL) {
        if (set_two != 0) {
            fprintf(stderr, "FAIL cpu1 rejected errno=%d\n", errno);
            return 1;
        }
    } else if (set_two != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL cpu1 accepted or errno=%d\n", errno);
        return 1;
    }

    r = getmask(0, 4, m);
    if (r != -1 || errno != EINVAL) {
        fprintf(stderr, "FAIL short get r=%d errno=%d\n", r, errno);
        return 1;
    }
    r = getmask(999999, sizeof(m), m);
    if (r != -1 || errno != ESRCH) {
        fprintf(stderr, "FAIL bad pid r=%d errno=%d\n", r, errno);
        return 1;
    }
    printf("cpu-affinity ok mask=0x%lx ret=%d\n", initial, r);
    return 0;
}
