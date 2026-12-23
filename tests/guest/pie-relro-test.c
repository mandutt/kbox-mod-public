/* SPDX-License-Identifier: MIT */
/* Audit that kbox's injected interpreter keeps PT_GNU_RELRO in static PIE
 * phdrs.  Native musl static PIE does not mprotect a partial final RELRO page
 * (no mprotect calls at startup), so this test records the runtime write
 * check result instead of requiring enforcement. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <sys/wait.h>
#include <unistd.h>

struct phdr {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
};

int main(void)
{
    unsigned long ph = getauxval(AT_PHDR);
    unsigned long phent = getauxval(AT_PHENT);
    unsigned long phnum = getauxval(AT_PHNUM);
    unsigned long page = ph & ~0xFFFUL;
    unsigned long ehdr = 0;
    int has_interp = 0, has_relro = 0;
    unsigned long relro = 0, relro_len = 0;

    for (unsigned long a = page; a < ph; a++) {
        const unsigned char *q = (const unsigned char *) a;
        if (q[0] == 0x7f && q[1] == 'E' && q[2] == 'L' && q[3] == 'F') {
            ehdr = a;
            break;
        }
    }
    if (!ehdr || phent < sizeof(struct phdr)) {
        printf("pie_relro_audit FAIL no-ehdr\n");
        return 2;
    }
    unsigned long e_phoff = *(const unsigned long *) (ehdr + 32);
    uint16_t e_type = *(const uint16_t *) (ehdr + 16);
    if (ehdr + e_phoff != ph) {
        printf("pie_relro_audit FAIL phdr-mismatch\n");
        return 2;
    }
    unsigned long bias = (e_type == 3) ? ehdr : 0;
    const struct phdr *p = (const struct phdr *) ph;
    for (unsigned long i = 0; i < phnum; i++) {
        if (p[i].type == 3)
            has_interp = 1;
        if (p[i].type == 0x6474e552U) {
            has_relro = 1;
            relro = bias + p[i].vaddr;
            relro_len = p[i].memsz;
        }
    }
    if (!has_relro || !relro_len) {
        printf("pie_relro_audit FAIL relro-missing interp=%d\n", has_interp);
        return 3;
    }

    int enforced = 0;
    int sig = 0;
    pid_t c = fork();
    if (c < 0) {
        printf("pie_relro_audit FAIL fork\n");
        return 4;
    }
    if (c == 0) {
        volatile unsigned char *q = (volatile unsigned char *) relro;
        *q = (unsigned char) (*q ^ 0);
        _exit(0);
    }
    int st = 0;
    pid_t w = waitpid(c, &st, 0);
    if (w == c && WIFSIGNALED(st)) {
        enforced = (WTERMSIG(st) == SIGSEGV);
        sig = WTERMSIG(st);
    }
    printf("pie_relro_audit PASS interp=%d relro=1 enforced=%d sig=%d\n",
           has_interp, enforced, sig);
    return 0;
}
