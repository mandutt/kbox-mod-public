#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
static char *g_buf;
int main(void) {
    g_buf = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (g_buf == MAP_FAILED) return 1;
    memcpy(g_buf, "DATA", 4);
    pid_t pid = vfork();
    if (pid < 0) return 2;
    if (pid == 0) {
        if (madvise(g_buf, 4096, MADV_WIPEONFORK) != 0) _exit(3);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "vfork child failed %x\n", st); return 4;
    }
    if (memcmp(g_buf, "DATA", 4) != 0) { fprintf(stderr, "FAIL parent lost data\n"); return 5; }
    pid_t c = fork();
    if (c < 0) return 6;
    if (c == 0) {
        int zero = (g_buf[0] == 0 && g_buf[1] == 0 && g_buf[2] == 0 && g_buf[3] == 0);
        _exit(zero ? 0 : 7);
    }
    if (waitpid(c, &st, 0) != c || !WIFEXITED(st)) { fprintf(stderr, "fork wait fail\n"); return 8; }
    if (WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL grandchild data=%.4s (WIPEONFORK not propagated)\n", g_buf); return 9;
    }
    printf("vfork-madvise ok wipeonfork data=%s\n", g_buf);
    return 0;
}
