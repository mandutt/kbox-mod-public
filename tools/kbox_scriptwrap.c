/* SPDX-License-Identifier: MIT */
/* Freestanding guest script wrapper (no libc): resolves a #! chain and execve()s
 * the final interpreter with the original guest script paths preserved.
 * kbox injects this ELF in place of the script; argv remains [script, args...]. */
#include <stdint.h>

static inline long sys_openat(long dirfd, const char *path, long flags)
{
    long r;
    register long r10 __asm__("r10") = 0;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(257L), "D"(dirfd), "S"(path), "d"(flags), "r"(r10)
                     : "rcx", "r11", "memory");
    return r;
}
static inline long sys_read(long fd, void *buf, long len)
{
    long r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(0L), "D"(fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return r;
}
static inline long sys_close(long fd)
{
    long r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(3L), "D"(fd)
                     : "rcx", "r11", "memory");
    return r;
}
static inline long sys_write(long fd, const void *buf, long len)
{
    long r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(1L), "D"(fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return r;
}
static inline long sys_execve(const char *path, char **argv, char **envp)
{
    long r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(59L), "D"(path), "S"(argv), "d"(envp)
                     : "rcx", "r11", "memory");
    return r;
}
static void sys_exit(int code)
{
    register long r10 __asm__("r10") = 0;
    register long r8 __asm__("r8") = 0;
    __asm__ volatile("syscall"
                     :
                     : "a"(231L), "D"((long) code), "S"(0L), "d"(0L), "r"(r10),
                       "r"(r8)
                     : "rcx", "r11", "memory");
    for (;;) {
    }
}

static char ibuf[5][256];
static char obuf[5][256];
static char line[512];
static char *argv0[512];
static char *argv1[512];

int main(int argc, char **argv, char **envp)
{
    char **cur = argv;
    char **nexts[2] = {argv0, argv1};
    int which = 0;
    if (argc < 1 || !argv || !argv[0])
        sys_exit(127);
    for (int depth = 0;; depth++) {
        const char *p = cur[0];
        long fd = sys_openat(-100, p, 0);
        if (fd < 0)
            break;
        long n = sys_read(fd, line, sizeof(line) - 1);
        sys_close(fd);
        if (n < 3 || line[0] != '#' || line[1] != '!') {
            sys_execve(p, cur, envp);
            sys_exit(127);
        }
        line[n] = 0;
        if (depth >= 4) {
            static const char m[] = "kbox-scriptwrap: ELOOP\n";
            sys_write(2, m, sizeof(m) - 1);
            sys_exit(40);
        }
        int i = 2;
        while (i < n && (line[i] == ' ' || line[i] == '\t'))
            i++;
        int s = i;
        while (i < n && line[i] != ' ' && line[i] != '\t' &&
               line[i] != '\n' && line[i] != '\r')
            i++;
        int ilen = i - s;
        if (ilen <= 0 || ilen >= (int) sizeof(ibuf[0]))
            sys_exit(8);
        for (int k = 0; k < ilen; k++)
            ibuf[depth][k] = line[s + k];
        ibuf[depth][ilen] = 0;
        while (i < n && (line[i] == ' ' || line[i] == '\t'))
            i++;
        int astart = i;
        while (i < n && line[i] != '\n' && line[i] != '\r')
            i++;
        int ae = i;
        while (ae > astart &&
               (line[ae - 1] == ' ' || line[ae - 1] == '\t'))
            ae--;
        int alen = ae - astart;
        int has_arg = alen > 0;
        if (has_arg) {
            if (alen >= (int) sizeof(obuf[0]))
                sys_exit(7);
            for (int k = 0; k < alen; k++)
                obuf[depth][k] = line[astart + k];
            obuf[depth][alen] = 0;
        }
        int curc = 0;
        while (cur[curc])
            curc++;
        if (curc + 3 >= 512)
            sys_exit(7);
        char **na = nexts[which];
        which ^= 1;
        int k = 0;
        na[k++] = ibuf[depth];
        if (has_arg)
            na[k++] = obuf[depth];
        for (int j = 0; j < curc; j++)
            na[k++] = cur[j];
        na[k] = 0;
        cur = na;
    }
    sys_execve(cur[0], cur, envp);
    sys_exit(127);
}

__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start,@function\n"
    "_start:\n"
    "mov (%rsp), %rdi\n"
    "lea 8(%rsp), %rsi\n"
    "lea 16(%rsp,%rdi,8), %rdx\n"
    "andq $-16, %rsp\n"
    "call main\n"
    "mov %eax, %edi\n"
    "mov $231, %eax\n"
    "syscall\n"
    ".size _start, .-_start\n");
