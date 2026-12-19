#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static char *g_s, *g_v; static int g_mfd;
int main(void) {
    g_mfd = (int)syscall(SYS_memfd_create, "vfmapc", 0);
    if (g_mfd < 0) return 1;
    if (ftruncate(g_mfd, 8192)) return 2;
    if (pwrite(g_mfd, "ORIG", 4, 0) != 4 || pwrite(g_mfd, "ORIG", 4, 4096) != 4) return 3;
    pid_t pid = vfork();
    if (pid < 0) return 4;
    if (pid == 0) {
        g_s = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED, g_mfd, 0);
        g_v = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE, g_mfd, 4096);
        if (g_s == MAP_FAILED || g_v == MAP_FAILED) _exit(5);
        memcpy(g_s, "SHRD", 4); memcpy(g_v, "PRIV", 4);
        close(g_mfd);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "child failed %x\n", st); return 6;
    }
    char b[8] = {0};
    if (pread(g_mfd, b, 4, 0) != 4 || memcmp(b, "SHRD", 4) != 0) {
        fprintf(stderr, "FAIL shared file=%.4s s=%p\n", b, (void*)g_s); return 7;
    }
    if (!g_s || memcmp(g_s, "SHRD", 4) != 0) { fprintf(stderr, "FAIL shared map\n"); return 8; }
    memset(b, 0, sizeof b);
    if (pread(g_mfd, b, 4, 4096) != 4 || memcmp(b, "ORIG", 4) != 0) {
        fprintf(stderr, "FAIL private file=%.4s\n", b); return 9;
    }
    if (!g_v || memcmp(g_v, "PRIV", 4) != 0) { fprintf(stderr, "FAIL private map\n"); return 10; }
    printf("vfork-filemap-closed ok shared=%s private=%s file=%s\n", g_s, g_v, b);
    return 0;
}
