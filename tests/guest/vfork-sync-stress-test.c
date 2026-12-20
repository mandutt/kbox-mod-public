#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define PGSZ 4096UL
#define NPAGES 4096UL          /* 16 MiB */
#define HEAP_PAGES 256UL       /* 1 MiB */
#define NEW_PAGES 512UL        /* 2 MiB */
#define ROUNDS 3

static unsigned char *g_map;
static unsigned char *g_heap;
static volatile unsigned char *g_new;
static int g_round;

static void child_body(void)
{
    int r = g_round + 1;
    const size_t scattered[] = { 0, 1, 17, 255, 1024, 1500, NPAGES - 1 };

    for (size_t i = 0; i < sizeof(scattered) / sizeof(scattered[0]); i++) {
        size_t p = scattered[i];
        g_map[p * PGSZ] = (unsigned char)(r * 11 + i);
        g_map[p * PGSZ + PGSZ - 1] = (unsigned char)(r * 13 + i);
    }
    g_map[100 * PGSZ + PGSZ - 1] = 0xAB;
    g_map[101 * PGSZ] = 0xCD;
    memset(g_map + 2000 * PGSZ, (int)(0x40 + r), 256 * PGSZ);

    g_heap[0] = (unsigned char)(0x80 + r);
    g_heap[100 * PGSZ + 7] = (unsigned char)(0x90 + r);
    g_heap[HEAP_PAGES * PGSZ - 1] = (unsigned char)(0xA0 + r);

    int pp[2];
    if (pipe(pp) != 0) _exit(10);
    if (write(pp[1], "KRNL", 4) != 4) _exit(11);
    if (read(pp[0], g_map + 500 * PGSZ, 4) != 4) _exit(12);
    close(pp[0]);
    close(pp[1]);

    if (madvise(g_map + 600 * PGSZ, 4 * PGSZ, MADV_DONTNEED) != 0)
        _exit(13);
    for (size_t p = 600; p < 604; p++)
        g_map[p * PGSZ] = (unsigned char)(0xC0 + p - 600);

    unsigned char *n = mmap(NULL, NEW_PAGES * PGSZ, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (n == MAP_FAILED) _exit(14);
    n[0] = (unsigned char)(0xD1 + r);
    n[7 * PGSZ + 3] = (unsigned char)(0xD2 + r);
    n[NEW_PAGES * PGSZ - 1] = (unsigned char)(0xD3 + r);
    g_new = n;
    _exit(0);
}

static int verify(int r)
{
    const size_t scattered[] = { 0, 1, 17, 255, 1024, 1500, NPAGES - 1 };
    int bad = 0;

    for (size_t i = 0; i < sizeof(scattered) / sizeof(scattered[0]); i++) {
        size_t p = scattered[i];
        unsigned char a = (unsigned char)(r * 11 + i);
        unsigned char b = (unsigned char)(r * 13 + i);
        if (g_map[p * PGSZ] != a || g_map[p * PGSZ + PGSZ - 1] != b) {
            fprintf(stderr, "round %d page %zu scattered bad %02x/%02x want %02x/%02x\\n",
                    r, p, g_map[p * PGSZ], g_map[p * PGSZ + PGSZ - 1], a, b);
            bad++;
        }
    }
    if (g_map[100 * PGSZ + PGSZ - 1] != 0xAB || g_map[101 * PGSZ] != 0xCD) {
        fprintf(stderr, "round %d cross-page bad\\n", r);
        bad++;
    }
    for (size_t p = 2000; p < 2256; p++) {
        if (g_map[p * PGSZ] != (unsigned char)(0x40 + r) ||
            g_map[p * PGSZ + PGSZ - 1] != (unsigned char)(0x40 + r)) {
            fprintf(stderr, "round %d bulk page %zu bad\\n", r, p);
            bad++;
            break;
        }
    }
    if (memcmp(g_map + 500 * PGSZ, "KRNL", 4) != 0) {
        fprintf(stderr, "round %d pipe-read bad\\n", r);
        bad++;
    }
    for (size_t p = 600; p < 604; p++) {
        if (g_map[p * PGSZ] != (unsigned char)(0xC0 + p - 600)) {
            fprintf(stderr, "round %d madvise page %zu bad\\n", r, p);
            bad++;
        }
    }
    if (g_map[3000 * PGSZ] != (unsigned char)(3000 & 0xff) ||
        g_map[3999 * PGSZ + 123] != (unsigned char)(3999 & 0xff)) {
        fprintf(stderr, "round %d untouched map corrupted\\n", r);
        bad++;
    }
    if (g_heap[0] != (unsigned char)(0x80 + r) ||
        g_heap[100 * PGSZ + 7] != (unsigned char)(0x90 + r) ||
        g_heap[HEAP_PAGES * PGSZ - 1] != (unsigned char)(0xA0 + r)) {
        fprintf(stderr, "round %d heap bad\\n", r);
        bad++;
    }
    if (!g_new) {
        fprintf(stderr, "round %d new mmap missing\\n", r);
        bad++;
    } else {
        if (g_new[0] != (unsigned char)(0xD1 + r) ||
            g_new[7 * PGSZ + 3] != (unsigned char)(0xD2 + r) ||
            g_new[NEW_PAGES * PGSZ - 1] != (unsigned char)(0xD3 + r)) {
            fprintf(stderr, "round %d new mmap contents bad\\n", r);
            bad++;
        }
        if (munmap((void *) g_new, NEW_PAGES * PGSZ) != 0) {
            fprintf(stderr, "round %d munmap new failed\\n", r);
            bad++;
        }
        g_new = NULL;
    }
    return bad;
}

int main(void)
{
    g_map = mmap(NULL, NPAGES * PGSZ, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_map == MAP_FAILED) { perror("mmap"); return 1; }
    g_heap = mmap(NULL, HEAP_PAGES * PGSZ, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_heap == MAP_FAILED) { perror("heap mmap"); return 2; }
    for (size_t p = 0; p < NPAGES; p++) {
        g_map[p * PGSZ] = (unsigned char)(p & 0xff);
        g_map[p * PGSZ + 123] = (unsigned char)(p & 0xff);
        g_map[p * PGSZ + PGSZ - 1] = (unsigned char)(p & 0xff);
    }
    memset(g_heap, 0, HEAP_PAGES * PGSZ);

    for (g_round = 0; g_round < ROUNDS; g_round++) {
        pid_t p = vfork();
        if (p < 0) { perror("vfork"); return 3; }
        if (p == 0)
            child_body();
        int st = 0;
        if (waitpid(p, &st, 0) != p || !WIFEXITED(st)) {
            fprintf(stderr, "round %d wait bad status=%x\\n", g_round, st);
            return 4;
        }
        if (WEXITSTATUS(st) != 0) {
            fprintf(stderr, "round %d child exit=%d\\n", g_round, WEXITSTATUS(st));
            return 5;
        }
        if (verify(g_round + 1) != 0)
            return 6;
    }
    printf("vfork-sync-stress ok rounds=%d pages=%lu heap_pages=%lu new_pages=%lu\\n",
           ROUNDS, (unsigned long) NPAGES, (unsigned long) HEAP_PAGES,
           (unsigned long) NEW_PAGES);
    return 0;
}
