/* SPDX-License-Identifier: MIT */
/* Guest test: shebang $0 and script-path argv must match native paths. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define P0 "/tmp/kbox-shebang-p0"
#define P1 "/tmp/kbox-shebang-p1"
#define P2 "/tmp/kbox-shebang-p2"
#define OUT "/tmp/kbox-shebang-p.out"

static void write_file(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t) strlen(s)) {
        perror("write_file");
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
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: %s status=0x%x\n", path, st);
        exit(1);
    }
}

static void read_out(char *buf, size_t cap)
{
    int fd = open(OUT, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open out\n");
        exit(1);
    }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) {
        fprintf(stderr, "FAIL: read out\n");
        exit(1);
    }
    buf[n] = 0;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = 0;
}

int main(void)
{
    char buf[256];
    unlink(OUT);
    write_file(P0,
               "#!/bin/sh\n"
               "printf '%s|%s|%s\\n' \"$0\" \"$1\" \"$2\" > " OUT "\n");
    run_script(P0);
    read_out(buf, sizeof(buf));
    if (strcmp(buf, P0 "|A|B") != 0) {
        fprintf(stderr, "FAIL: single $0 output [%s]\n", buf);
        return 1;
    }

    write_file(P2,
               "#!/bin/sh\n"
               "printf '%s|%s|%s|%s|%s\\n' \"$0\" \"$1\" \"$2\" \"$3\" \"$4\" > " OUT "\n");
    write_file(P1, "#!" P2 " ARG1\n");
    run_script(P1);
    read_out(buf, sizeof(buf));
    char expect[256];
    snprintf(expect, sizeof(expect), "%s|ARG1|%s|A|B", P2, P1);
    if (strcmp(buf, expect) != 0) {
        fprintf(stderr, "FAIL: nested path output [%s] want [%s]\n", buf,
                expect);
        return 1;
    }
    printf("PASS: shebang $0 and native script paths\n");
    return 0;
}
