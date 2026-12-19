/* untraced-exec: run a program as a child the outer ptrace tracer cannot follow.
 *
 * Under proot every descendant is traced, and the tracer rewrites paths and skips
 * syscalls before seccomp sees them -- which is what broke kbox's guest (measured:
 * /lib/apk/db and /etc/apk/arch answered by proot, never reaching LKL).
 *
 * CLONE_UNTRACED makes the kernel refuse to force CLONE_PTRACE on the child, so the
 * child runs with no tracer at all (verified: TracerPid 0 vs 12577 for a plain
 * fork).  The child then gets native speed and its own syscall picture; a runtime
 * that carries its own root filesystem (kbox/LKL) needs nothing else.
 *
 * usage: untraced-exec <program> [args...]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static char **g_argv;
static pid_t g_parent_pid;
static volatile sig_atomic_t g_forward_signal;

static void forward_signal(int signo)
{
    g_forward_signal = signo;
}

static void alarm_signal(int signo)
{
    (void) signo;
    g_forward_signal = SIGKILL;
}

static int child_main(void *arg)
{
    (void) arg;
    /* If the wrapper (or whoever launched us) dies -- e.g. a timeout(1) that
     * only reaps the wrapper -- take the kbox child down with it.  A leftover
     * kbox keeps the ext4 image mounted and corrupts concurrent mounts. */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() != g_parent_pid)
        _exit(127);
    (void) setpgid(0, 0);
    execvp(g_argv[0], g_argv);
    fprintf(stderr, "untraced-exec: exec %s: %s\n", g_argv[0], strerror(errno));
    _exit(127);
}

int main(int argc, char **argv)
{
    static char stack[512 * 1024];
    pid_t pid;
    int st;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <program> [args...]\n", argv[0]);
        return 2;
    }
    g_argv = &argv[1];
    g_parent_pid = getpid();

    pid = clone(child_main, stack + sizeof(stack), CLONE_UNTRACED | SIGCHLD, NULL);
    if (pid < 0) {
        /* Fall back to a normal fork so callers still work where the flag is
         * unsupported; the caller can detect this by the TracerPid staying set. */
        pid = fork();
        if (pid == 0)
            child_main(NULL);
        if (pid < 0) {
            fprintf(stderr, "untraced-exec: clone/fork: %s\n", strerror(errno));
            return 1;
        }
    }

    (void) setpgid(pid, pid);
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sigemptyset(&sa.sa_mask);
        sa.sa_handler = forward_signal;
        sa.sa_flags = 0;
        (void) sigaction(SIGTERM, &sa, NULL);
        (void) sigaction(SIGINT, &sa, NULL);
        (void) sigaction(SIGHUP, &sa, NULL);
        (void) sigaction(SIGQUIT, &sa, NULL);
        sa.sa_handler = alarm_signal;
        (void) sigaction(SIGALRM, &sa, NULL);
    }

    for (;;) {
        int sig = (int) g_forward_signal;
        if (sig != 0) {
            g_forward_signal = 0;
            if (sig == SIGKILL) {
                kill(-pid, SIGKILL);
                kill(pid, SIGKILL);
            } else {
                kill(pid, sig);
                alarm(5);
            }
        }
        if (waitpid(pid, &st, 0) == pid)
            break;
        if (errno == EINTR)
            continue;
        return 1;
    }
    alarm(0);
    /* kbox exited (normally or via signal).  Without the shared-LKL keeper a
     * guest cannot fork, so sweeping the process group is harmless.  With the
     * keeper, a normal exit of the initial guest process must leave its
     * children alive until the keeper's lifetime pipe closes. */
    if (WIFSIGNALED(st) || !getenv("KBOX_SHARED_LKL"))
        kill(-pid, SIGKILL);
    if (WIFEXITED(st))
        return WEXITSTATUS(st);
    if (WIFSIGNALED(st))
        return 128 + WTERMSIG(st);
    return 1;
}
