/* untraced: can a child escape the outer ptrace tracer (proot)?
 *
 * CLONE_UNTRACED (2.5.46+) tells the kernel not to let a tracing process force
 * CLONE_PTRACE on the new child.  If proot respects it -- it must, the flag is
 * handled by the kernel -- the child runs untraced: no path rewriting, no syscall
 * skips, full speed.  That is the difference between "kbox works natively" and
 * "kbox must be emulated in QEMU".
 *
 * Prints the TracerPid of this process and of the untraced child.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int tracer_pid(void)
{
    char line[256];
    FILE *fp = fopen("/proc/self/status", "r");
    int pid = -1;

    if (!fp)
        return -1;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            pid = atoi(line + 10);
            break;
        }
    }
    fclose(fp);
    return pid;
}

static int child_main(void *arg)
{
    (void) arg;
    printf("child:  pid=%d tracer=%d\n", (int) getpid(), tracer_pid());
    /* Prove the child's view is intact: a path that only exists for us. */
    printf("child:  open(/etc/hostname)=%d\n", access("/etc/hostname", R_OK));
    _exit(0);
}

int main(void)
{
    static char stack[256 * 1024];
    pid_t pid;
    int st;

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("parent: pid=%d tracer=%d\n", (int) getpid(), tracer_pid());

    pid = clone(child_main, stack + sizeof(stack), CLONE_UNTRACED | SIGCHLD, NULL);
    if (pid < 0) {
        printf("clone(CLONE_UNTRACED) failed: %s\n", strerror(errno));
        return 1;
    }
    waitpid(pid, &st, 0);

    /* Control: a normal fork child, which proot should trace. */
    pid = fork();
    if (pid == 0) {
        printf("forked: pid=%d tracer=%d\n", (int) getpid(), tracer_pid());
        _exit(0);
    }
    waitpid(pid, &st, 0);
    return 0;
}
