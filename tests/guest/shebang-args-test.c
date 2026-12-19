/* SPDX-License-Identifier: MIT */
/* Guest test: nested shebang optional argument propagation/argument order. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define S1 "/tmp/kbox-shebang-a1"
#define S2 "/tmp/kbox-shebang-a2"
#define OUT "/tmp/kbox-shebang-a.out"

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

static void run_script(const char *path)
{
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(1);
    }
    if (pid == 0) {
        char *argv[] = {(char *) path, "A", "B", NULL};
        char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};
        execve(path, argv, envp);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) ||
        WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: %s status=0x%x\n", path, st);
        exit(1);
    }
}

static void read_out(char *buf, size_t cap)
{
    int fd = open(OUT, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open output\n");
        exit(1);
    }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) {
        fprintf(stderr, "FAIL: read output\n");
        exit(1);
    }
    buf[n] = 0;
}

int main(void)
{
    char buf[256];
    char *f[6] = {0};

    unlink(OUT);
    write_line(S2,
               "#!/bin/sh\n"
               "printf '%s|%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" \"$4\" > " OUT "\n");
    write_line(S1, "#!/" S2 " ARG1\n");
    run_script(S1);
    read_out(buf, sizeof(buf));
    size_t nf = 0;
    for (char *p = buf; *p && nf < 6;) {
        f[nf++] = p;
        char *bar = strchr(p, '|');
        if (bar)
            *bar = 0, p = bar + 1;
        else {
            char *nl = strchr(p, '\n');
            if (nl)
                *nl = 0;
            p += strlen(p);
        }
    }
    if (nf < 4 || strcmp(f[0], "ARG1") != 0 || strcmp(f[2], "A") != 0 ||
        strcmp(f[3], "B") != 0) {
        fprintf(stderr, "FAIL: optional arg output [%s]\n", buf);
        return 1;
    }
    printf("PASS: nested shebang optional arg/order\n");
    return 0;
}
