#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(void)
{
    posix_spawn_file_actions_t fa;
    pid_t p;
    int st = 0;
    char buf[64] = {0};
    char *argv[] = {"/bin/echo", "spawn-actions-ok", NULL};

    posix_spawn_file_actions_init(&fa);
    if (posix_spawn_file_actions_addopen(&fa, 7, "/tmp/spawn-actions.out",
                                         O_WRONLY | O_CREAT | O_TRUNC, 0600) != 0) {
        fprintf(stderr, "FAIL: addopen\n");
        return 1;
    }
    if (posix_spawn_file_actions_adddup2(&fa, 7, 1) != 0) {
        fprintf(stderr, "FAIL: adddup2\n");
        return 2;
    }
    if (posix_spawn_file_actions_addclose(&fa, 7) != 0) {
        fprintf(stderr, "FAIL: addclose\n");
        return 3;
    }
    int rc = posix_spawn(&p, "/bin/echo", &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0 || p <= 0) {
        fprintf(stderr, "FAIL: posix_spawn rc=%d errno=%d\n", rc, errno);
        return 4;
    }
    if (waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: wait status=%x\n", st);
        return 5;
    }
    int fd = open("/tmp/spawn-actions.out", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open out errno=%d\n", errno);
        return 6;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0 || strstr(buf, "spawn-actions-ok") == NULL) {
        fprintf(stderr, "FAIL: content '%.*s'\n", n > 0 ? (int) n : 0, buf);
        return 7;
    }
    printf("posix_spawn actions ok\n");
    return 0;
}
