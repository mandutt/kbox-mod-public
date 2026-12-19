/* intercept_bench: native | seccomp-trap | sud  (no linux/* headers: musl) */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>

/* ---- minimal seccomp/BPF definitions ---- */
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_TRAP 0x00030000U
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define BPF_LD 0x00
#define BPF_W 0x00
#define BPF_ABS 0x20
#define BPF_JMP 0x05
#define BPF_JEQ 0x10
#define BPF_K 0x00
#define BPF_RET 0x06

struct sock_filter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};

struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};

#define BPF_STMT_(code_, k_) { (uint16_t) (code_), 0, 0, (uint32_t) (k_) }
#define BPF_JUMP_(code_, k_, jt_, jf_) \
    { (uint16_t) (code_), (uint8_t) (jt_), (uint8_t) (jf_), (uint32_t) (k_) }

/* ---- Syscall User Dispatch ---- */
#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_ON 1
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

#define LOOPS 200000
#define FAKE 1234

static volatile int8_t selector = SYSCALL_DISPATCH_FILTER_BLOCK;
static int use_sud;
static unsigned long traps;

static void handler(int sig, siginfo_t *info, void *ucontext)
{
    ucontext_t *uc = ucontext;

    (void) sig;
    (void) info;
    traps++;
    if (use_sud)
        selector = SYSCALL_DISPATCH_FILTER_ALLOW;
    uc->uc_mcontext.gregs[REG_RAX] = FAKE;
    if (use_sud)
        selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

static double now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec * 1e9 + (double) ts.tv_nsec;
}

static int own_code_range(unsigned long *off, unsigned long *size)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int found = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long s, e;
        char perms[8];

        if (sscanf(line, "%lx-%lx %7s", &s, &e, perms) != 3)
            continue;
        if (perms[2] != 'x')
            continue;
        /* first executable mapping is the binary itself */
        *off = s;
        *size = e - s;
        found = 1;
        break;
    }
    fclose(f);
    return found;
}

int main(int argc, char **argv)
{
    struct sigaction sa;
    const char *mode = argc > 1 ? argv[1] : "native";
    long acc = 0;
    double t0, dt;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL) < 0) {
        perror("sigaction");
        return 1;
    }

    if (!strcmp(mode, "seccomp")) {
        struct sock_filter filter[] = {
            BPF_STMT_(BPF_LD | BPF_W | BPF_ABS, 0),
            BPF_JUMP_(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
            BPF_STMT_(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
            BPF_STMT_(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {.len = 4, .filter = filter};

        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) < 0) {
            perror("seccomp");
            return 1;
        }
    } else if (!strcmp(mode, "sud")) {
        unsigned long off = 0, size = 0;

        if (!own_code_range(&off, &size)) {
            fprintf(stderr, "cannot locate own code mapping\n");
            return 1;
        }
        use_sud = 1;
        if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, off, size,
                  (char *) &selector) < 0) {
            perror("prctl(SUD)");
            return 1;
        }
        printf("sud range %#lx-%#lx\n", off, off + size);
    }

    t0 = now_ns();
    for (int i = 0; i < LOOPS; i++)
        acc += syscall(SYS_getuid);
    dt = now_ns() - t0;

    printf("%-8s %8.1f ns/call  traps=%lu acc=%ld\n", mode, dt / LOOPS, traps,
           acc);
    return 0;
}
