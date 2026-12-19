#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
static char *g_old, *g_target, *g_new;
int main(void) {
    g_old = mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (g_old == MAP_FAILED) return 1;
    memcpy(g_old, "OLD0", 4); memcpy(g_old+4096, "OLD1", 4);
    g_target = mmap(NULL, 8192, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (g_target == MAP_FAILED) return 2;
    if (munmap(g_target, 8192) != 0) return 3;
    pid_t pid = vfork();
    if (pid < 0) return 4;
    if (pid == 0) {
        g_new = mremap(g_old, 8192, 8192, MREMAP_MAYMOVE|MREMAP_FIXED, g_target);
        if (g_new == MAP_FAILED) _exit(5);
        memcpy(g_new+4096, "NEW1", 4);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "child failed %x\n", st); return 6;
    }
    if (!g_new || memcmp(g_new, "OLD0", 4) != 0 || memcmp(g_new+4096, "NEW1", 4) != 0) {
        fprintf(stderr, "FAIL new=%p data=%.4s/%.4s\n", (void*)g_new, g_new?g_new:"?", g_new?g_new+4096:"?"); return 7;
    }
    errno = 0;
    if (mprotect(g_old, 4096, PROT_READ) != -1 || errno != ENOMEM) {
        fprintf(stderr, "FAIL old still mapped errno=%d\n", errno); return 8;
    }
    printf("vfork-mremap ok new=%p old=%p\n", (void*)g_new, (void*)g_old);
    return 0;
}
