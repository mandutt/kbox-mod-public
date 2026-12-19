#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static char *g_shared_map;
static char *g_priv_map;
static int g_mfd;

int main(void)
{
    g_mfd = (int) syscall(SYS_memfd_create, "vfmap", 0);
    if (g_mfd < 0) { perror("memfd"); return 1; }
    if (ftruncate(g_mfd, 8192) != 0) return 2;
    if (pwrite(g_mfd, "ORIG", 4, 0) != 4) return 3;
    if (pwrite(g_mfd, "ORIG", 4, 4096) != 4) return 4;

    pid_t p = vfork();
    if (p < 0) { perror("vfork"); return 5; }
    if (p == 0) {
        char *s = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_SHARED, g_mfd, 0);
        char *v = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE, g_mfd, 4096);
        if (s == MAP_FAILED || v == MAP_FAILED) _exit(6);
        memcpy(s, "SHRD", 4);
        memcpy(v, "PRIV", 4);
        g_shared_map = s;
        g_priv_map = v;
        _exit(0);
    }
    int st = 0;
    if (waitpid(p, &st, 0) <= 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "wait failed %x\n", st);
        return 7;
    }
    char b[8];
    memset(b, 0, sizeof(b));
    if (pread(g_mfd, b, 4, 0) != 4) return 8;
    if (memcmp(b, "SHRD", 4) != 0) {
        fprintf(stderr, "FAIL shared file=%.4s\n", b);
        return 9;
    }
    if (!g_shared_map || memcmp(g_shared_map, "SHRD", 4) != 0) {
        fprintf(stderr, "FAIL shared map=%p\n", (void *) g_shared_map);
        return 10;
    }
    memset(b, 0, sizeof(b));
    if (pread(g_mfd, b, 4, 4096) != 4) return 11;
    if (memcmp(b, "ORIG", 4) != 0) {
        fprintf(stderr, "FAIL private modified file=%.4s\n", b);
        return 12;
    }
    if (!g_priv_map || memcmp(g_priv_map, "PRIV", 4) != 0) {
        fprintf(stderr, "FAIL private map=%p\n", (void *) g_priv_map);
        return 13;
    }
    printf("vfork-filemap ok shared=%s private=%s file=%s\n",
           g_shared_map, g_priv_map, b);
    return 0;
}
