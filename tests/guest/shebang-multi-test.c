/* SPDX-License-Identifier: MIT */
/* Guest test: multi-level #! scripts resolve entirely inside the guest. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define S1 "/tmp/kbox-shebang-m1"
#define S2 "/tmp/kbox-shebang-m2"
#define S3 "/tmp/kbox-shebang-m3"
#define OUT2 "/tmp/kbox-shebang-m.out2"
#define OUT3 "/tmp/kbox-shebang-m.out3"

static void write_line(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) {
        perror("open");
        exit(1);
    }
    if (write(fd, s, strlen(s)) != (ssize_t) strlen(s)) {
        perror("write");
        exit(1);
    }
    close(fd);
    if (chmod(path, 0755) != 0) {
        perror("chmod");
        exit(1);
    }
}

static void check_out(const char *path, const char *want)
{
    char buf[128] = {0};
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open %s\n", path);
        exit(1);
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0 || strcmp(buf, want) != 0) {
        fprintf(stderr, "FAIL: %s got [%s] want [%s]\n", path, buf, want);
        exit(1);
    }
}

static void run_script(const char *path)
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(1);
    }
    if (pid == 0) {
        char *argv[] = {(char *) path, NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};
        execve(path, argv, envp);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) {
        perror("waitpid");
        exit(1);
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: %s exit=0x%x\n", path, st);
        exit(1);
    }
}

int main(void)
{
    unlink(OUT2);
    unlink(OUT3);

    /* Two levels: S1 -> S2 -> /bin/sh */
    write_line(S1, "#!/" S2 "\n");
    write_line(S2, "#!/bin/sh\n"
                   "echo TWO > " OUT2 "\n");
    run_script(S1);
    check_out(OUT2, "TWO\n");

    /* Three levels: S1 -> S2 -> S3 -> /bin/sh */
    unlink(OUT2);
    write_line(S1, "#!/" S2 "\n");
    write_line(S2, "#!/" S3 "\n");
    write_line(S3, "#!/bin/sh\n"
                   "echo THREE > " OUT3 "\n");
    run_script(S1);
    check_out(OUT3, "THREE\n");

    /* Cycle / excessive recursion must fail, not hang. */
    write_line(S1, "#!/" S2 "\n");
    write_line(S2, "#!/" S1 "\n");
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = {(char *) S1, NULL};
        char *envp[] = {"PATH=/bin:/usr/bin", NULL};
        execve(S1, argv, envp);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) {
        perror("waitpid cycle");
        exit(1);
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        fprintf(stderr, "FAIL: cycle script unexpectedly succeeded\n");
        exit(1);
    }

    printf("PASS: multi-level shebang flattening\n");
    return 0;
}
