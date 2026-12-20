/* SPDX-License-Identifier: MIT */
/* Guest test: SA_ONSTACK handler runs on the guest-visible alt stack. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <unistd.h>

static char *g_base;
static size_t g_size;
static volatile sig_atomic_t g_got;
static volatile sig_atomic_t g_in_range;
static volatile sig_atomic_t g_flags_ok;
static volatile sig_atomic_t g_eperm_ok;
static volatile sig_atomic_t g_siginfo_ok;
static volatile sig_atomic_t g_nest_limit;
static volatile sig_atomic_t g_nest_depth;
static volatile sig_atomic_t g_nest_max;
static volatile sig_atomic_t g_nest_use_raise;
static volatile sig_atomic_t g_nest_all_ok;
static volatile sig_atomic_t g_nest_alternate;

static void handler(int sig, siginfo_t *si, void *uc)
{
    char local;
    stack_t cur, nss;

    (void) uc;
    g_got++;
    g_in_range = (&local >= g_base && &local < g_base + g_size);
    g_siginfo_ok = si != NULL && si->si_signo == sig;
    memset(&cur, 0, sizeof(cur));
    if (sigaltstack(NULL, &cur) == 0) {
        g_flags_ok = (cur.ss_flags & SS_ONSTACK) != 0 &&
                     cur.ss_sp == g_base && cur.ss_size == g_size;
    }
    memset(&nss, 0, sizeof(nss));
    nss.ss_sp = g_base;
    nss.ss_size = g_size;
    nss.ss_flags = 0;
    errno = 0;
    g_eperm_ok = sigaltstack(&nss, NULL) == -1 && errno == EPERM;

    if (g_nest_limit > 0) {
        int d;

        if (!g_in_range || !g_flags_ok || !g_eperm_ok || !g_siginfo_ok)
            g_nest_all_ok = 0;
        d = g_nest_depth++;
        if (d > g_nest_max)
            g_nest_max = d;
        if (d + 1 < g_nest_limit) {
            int next_sig = sig;

            if (g_nest_alternate)
                next_sig = sig == SIGUSR1 ? SIGUSR2 : SIGUSR1;
            if (g_nest_use_raise)
                (void) raise(next_sig);
            else
                (void) kill(getpid(), next_sig);
        }
        g_nest_depth--;
    }
}

static void reset_state(void)
{
    g_got = 0;
    g_in_range = g_flags_ok = g_eperm_ok = g_siginfo_ok = 0;
}

static int run_sync_phase(int sig, int use_raise)
{
    struct sigaction sa, q, dfl;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK | SA_SIGINFO;
    if (sigaction(sig, &sa, NULL) != 0) {
        perror("sigaction install sync");
        return 1;
    }
    reset_state();
    if (use_raise)
        (void) raise(sig);
    else
        (void) kill(getpid(), sig);
    for (volatile unsigned long i = 0; i < 800000000UL && g_got == 0; i++) {
    }
    if (g_got != 1) {
        printf("FAIL: sync handler not run (sig=%d got=%d)\n", sig,
               (int) g_got);
        return 1;
    }
    if (!g_in_range || !g_flags_ok || !g_eperm_ok || !g_siginfo_ok) {
        printf("FAIL: sync checks sig=%d range=%d flags=%d eperm=%d "
               "siginfo=%d\n",
               sig, (int) g_in_range, (int) g_flags_ok, (int) g_eperm_ok,
               (int) g_siginfo_ok);
        return 1;
    }
    memset(&q, 0, sizeof(q));
    if (sigaction(sig, NULL, &q) != 0 || q.sa_sigaction != handler ||
        !(q.sa_flags & (SA_ONSTACK | SA_SIGINFO))) {
        printf("FAIL: sync sigaction query sig=%d\n", sig);
        return 1;
    }
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    if (sigaction(sig, &dfl, NULL) != 0) {
        perror("sigaction reset sync");
        return 1;
    }
    return 0;
}

static int run_nested_phase(int sig, int use_raise, int depth, int alternate)
{
    struct sigaction sa, q, dfl;
    int sigs[2] = { sig, sig == SIGUSR1 ? SIGUSR2 : SIGUSR1 };
    int nsig = alternate ? 2 : 1;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK | SA_SIGINFO | SA_NODEFER;
    for (int i = 0; i < nsig; i++) {
        if (sigaction(sigs[i], &sa, NULL) != 0) {
            perror("sigaction install nested");
            return 1;
        }
    }
    reset_state();
    g_nest_limit = depth;
    g_nest_depth = 0;
    g_nest_max = 0;
    g_nest_use_raise = use_raise;
    g_nest_all_ok = 1;
    g_nest_alternate = alternate;
    if (use_raise)
        (void) raise(sig);
    else
        (void) kill(getpid(), sig);
    for (volatile unsigned long i = 0;
         i < 1600000000UL && g_got < depth; i++) {
    }
    if (g_got != depth || g_nest_max != depth - 1 || g_nest_depth != 0 ||
        !g_nest_all_ok) {
        printf("FAIL: nested sig=%d raise=%d alt=%d got=%d max=%d depth=%d ok=%d\n",
               sig, use_raise, alternate, (int) g_got, (int) g_nest_max,
               (int) g_nest_depth, (int) g_nest_all_ok);
        g_nest_limit = 0;
        return 1;
    }
    for (int i = 0; i < nsig; i++) {
        memset(&q, 0, sizeof(q));
        if (sigaction(sigs[i], NULL, &q) != 0 || q.sa_sigaction != handler ||
            !(q.sa_flags & (SA_ONSTACK | SA_SIGINFO | SA_NODEFER))) {
            printf("FAIL: nested sigaction query sig=%d\n", sigs[i]);
            g_nest_limit = 0;
            return 1;
        }
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        if (sigaction(sigs[i], &dfl, NULL) != 0) {
            perror("sigaction reset nested");
            g_nest_limit = 0;
            return 1;
        }
    }
    g_nest_limit = 0;
    return 0;
}

int main(void)
{
    stack_t ss, cur;
    struct sigaction sa, old, q, dfl;
    int rc = 0;

    g_base = mmap(NULL, 64 * 1024, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_base == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    g_size = 64 * 1024;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_base;
    ss.ss_size = g_size;
    if (sigaltstack(&ss, NULL) != 0) {
        perror("sigaltstack set");
        return 1;
    }

    if (run_sync_phase(SIGUSR1, 0) != 0)
        rc = 1;
    if (run_sync_phase(SIGUSR2, 1) != 0)
        rc = 1;
    if (run_nested_phase(SIGUSR1, 0, 8, 0) != 0)
        rc = 1;
    if (run_nested_phase(SIGUSR2, 1, 8, 0) != 0)
    if (run_nested_phase(SIGUSR1, 0, 8, 1) != 0)
        rc = 1;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK | SA_SIGINFO;
    memset(&old, 0, sizeof(old));
    if (sigaction(SIGALRM, &sa, &old) != 0) {
        perror("sigaction install");
        return 1;
    }

    reset_state();
    {
        struct itimerval it;

        memset(&it, 0, sizeof(it));
        it.it_value.tv_usec = 20000;
        if (setitimer(ITIMER_REAL, &it, NULL) != 0) {
            perror("setitimer");
            return 1;
        }
    }
    for (volatile unsigned long i = 0; i < 800000000UL && g_got == 0; i++) {
    }

    if (g_got != 1) {
        printf("FAIL: handler not run (got=%d)\n", (int) g_got);
        return 1;
    }
    if (!g_in_range) {
        printf("FAIL: handler stack not in alt stack\n");
        rc = 1;
    }
    if (!g_flags_ok) {
        printf("FAIL: sigaltstack query inside handler wrong\n");
        rc = 1;
    }
    if (!g_eperm_ok) {
        printf("FAIL: sigaltstack change inside handler not EPERM\n");
        rc = 1;
    }
    if (!g_siginfo_ok) {
        printf("FAIL: siginfo signo wrong\n");
        rc = 1;
    }

    memset(&q, 0, sizeof(q));
    if (sigaction(SIGALRM, NULL, &q) != 0) {
        perror("sigaction query");
        return 1;
    }
    if (q.sa_sigaction != handler || !(q.sa_flags & SA_ONSTACK) ||
        !(q.sa_flags & SA_SIGINFO)) {
        printf("FAIL: sigaction query mismatch flags=%#lx\n",
               (unsigned long) q.sa_flags);
        rc = 1;
    }

    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    if (sigaction(SIGALRM, &dfl, NULL) != 0) {
        perror("sigaction reset");
        return 1;
    }

    memset(&cur, 0, sizeof(cur));
    if (sigaltstack(NULL, &cur) != 0 || cur.ss_sp != g_base ||
        cur.ss_size != g_size || (cur.ss_flags & SS_ONSTACK)) {
        printf("FAIL: after handler altstack state wrong flags=%#x\n",
               (unsigned) cur.ss_flags);
        rc = 1;
    }

    if (rc == 0)
        printf("PASS: signal_altstack\n");
    return rc;
}
