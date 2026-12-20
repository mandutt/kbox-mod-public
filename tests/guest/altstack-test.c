#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int *g_local;

static int fail(const char *what)
{
    printf("FAIL: %s (errno=%d)\n", what, errno);
    return 1;
}

int main(int argc, char **argv)
{
    stack_t got, ss, old, bad, dis;
    void *mem;
    int rc = 0;

    if (sigaltstack(NULL, &got) != 0)
        return fail("initial sigaltstack query");
    if (!(got.ss_flags & SS_DISABLE)) {
        printf("FAIL: initial altstack not disabled flags=%#x sp=%p size=%zu\n",
               (unsigned) got.ss_flags, got.ss_sp, got.ss_size);
        return 1;
    }

    mem = mmap(NULL, 64 * 1024, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return fail("mmap");
    memset(mem, 0, 64 * 1024);

    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = mem;
    ss.ss_size = 64 * 1024;
    ss.ss_flags = 0;
    if (sigaltstack(&ss, NULL) != 0)
        return fail("set sigaltstack");

    if (sigaltstack(NULL, &got) != 0)
        return fail("query after set");
    if (got.ss_sp != mem || got.ss_size != 64 * 1024 ||
        (got.ss_flags & SS_DISABLE)) {
        printf("FAIL: query mismatch sp=%p size=%zu flags=%#x\n",
               got.ss_sp, got.ss_size, (unsigned) got.ss_flags);
        return 1;
    }

    bad = ss;
    bad.ss_flags = 0x10;
    errno = 0;
    if (sigaltstack(&bad, NULL) != -1 || errno != EINVAL)
        return fail("bad flags must be EINVAL");

    bad = ss;
    bad.ss_size = 16;
    errno = 0;
    if (sigaltstack(&bad, NULL) != -1 || errno != ENOMEM)
        return fail("small altstack must be ENOMEM");

    memset(&dis, 0, sizeof(dis));
    dis.ss_flags = SS_DISABLE;
    if (sigaltstack(&dis, &old) != 0)
        return fail("disable sigaltstack");
    if (old.ss_sp != mem || old.ss_size != 64 * 1024) {
        printf("FAIL: old mismatch sp=%p size=%zu\n", old.ss_sp,
               old.ss_size);
        return 1;
    }
    if (sigaltstack(NULL, &got) != 0)
        return fail("query after disable");
    if (!(got.ss_flags & SS_DISABLE)) {
        printf("FAIL: not disabled flags=%#x\n", (unsigned) got.ss_flags);
        return 1;
    }

    /* The runtime's own SIGSYS alt stack must survive guest disable above.
     * Optional vfork sync check (shared trap/rewrite passes it when invoked
     * with "vfork"): a child modifying a parent stack local must sync back. */
    if (argc > 1 && strcmp(argv[1], "vfork") == 0) {
        volatile int local = 0;
        pid_t p;
        int st = 0;

        g_local = &local;
        p = vfork();
        if (p < 0) {
            if (errno == EPERM) {
                printf("vfork skipped (EPERM)\n");
            } else {
                return fail("vfork");
            }
        } else if (p == 0) {
            *g_local = 77;
            _exit(0);
        } else {
            if (waitpid(p, &st, 0) <= 0)
                return fail("waitpid");
            rc = local == 77 ? 0 : 1;
            printf("stack_local=%d (expect 77)\n", local);
        }
    }

    munmap(mem, 64 * 1024);
    if (rc == 0)
        printf("PASS: sigaltstack\n");
    return rc;
}
