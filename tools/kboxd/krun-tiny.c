/* SPDX-License-Identifier: MIT */
/* krun-tiny: freestanding raw-syscall single-shot krun client.
 *
 * The normal kboxctl is a static musl binary; under proot every libc startup
 * syscall is intercepted.  This tiny client implements only the krun fast
 * path (exec --inherit-env [--stdin] -- argv...) with direct syscalls and
 * falls back to krun.sh for options, TTY stdin, or an unavailable daemon.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>

#define SYS_read 0
#define SYS_write 1
#define SYS_close 3
#define SYS_ioctl 16
#define SYS_getpid 39
#define SYS_socket 41
#define SYS_connect 42
#define SYS_execve 59
#define SYS_exit_group 231
#define AF_UNIX 1
#define SOCK_STREAM 1
#define TCGETS 0x5401
#define CLI_EXEC 1
#define CLI_STARTED 11
#define CLI_STDOUT 12
#define CLI_STDERR 13
#define CLI_EXIT 14
#define CLI_ERROR 15

#define HOST_DEFAULT "/var/lib/kbox"
#define STDIN_MAX (8u * 1024u * 1024u)
#define REQ_MAX (9u * 1024u * 1024u)
#define RESP_MAX (512u * 1024u)

static unsigned char g_stdin[STDIN_MAX];
static unsigned char g_req[REQ_MAX];
static unsigned char g_resp[RESP_MAX];
static char g_sock_path[512];
static char g_fallback[512];

static inline long sc6(long n, long a1, long a2, long a3, long a4, long a5,
                       long a6)
{
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10),
                       "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline long sc3(long n, long a1, long a2, long a3)
{
    return sc6(n, a1, a2, a3, 0, 0, 0);
}

void *memcpy(void *d, const void *s, size_t n)
{
    unsigned char *dp = d;
    const unsigned char *sp = s;
    while (n--)
        *dp++ = *sp++;
    return d;
}

void *memset(void *d, int c, size_t n)
{
    unsigned char *p = d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

size_t strlen(const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

static size_t cstrlen(const char *s)
{
    return strlen(s);
}

static int has_eq(const char *s)
{
    while (*s) {
        if (*s == '=')
            return 1;
        s++;
    }
    return 0;
}

static void write_all(int fd, const unsigned char *p, size_t n)
{
    while (n) {
        long r = sc3(SYS_write, fd, (long)p, (long)n);
        if (r < 0) {
            if (r == -4) /* EINTR */
                continue;
            return;
        }
        p += r;
        n -= (size_t)r;
    }
}

static int read_full(int fd, unsigned char *p, size_t n)
{
    while (n) {
        long r = sc3(SYS_read, fd, (long)p, (long)n);
        if (r < 0) {
            if (r == -4)
                continue;
            return -1;
        }
        if (r == 0)
            return 1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static void put_err(const char *s)
{
    write_all(2, (const unsigned char *)s, cstrlen(s));
}

static void fatalf(const char *s)
{
    put_err("krun: ");
    put_err(s);
    put_err("\n");
    sc3(SYS_exit_group, 127, 0, 0);
    for (;;) {}
}

static const char *env_get(char **envp, const char *key)
{
    size_t klen = cstrlen(key);
    for (char **e = envp; e && *e; e++) {
        const char *s = *e;
        size_t i = 0;
        while (i < klen && s[i] && s[i] == key[i])
            i++;
        if (i == klen && s[i] == '=')
            return s + klen + 1;
    }
    return 0;
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static size_t put_str(size_t off, const char *s)
{
    size_t n = s ? cstrlen(s) : 0;
    if (off + 4 + n > REQ_MAX)
        return (size_t)-1;
    put_u32(g_req + off, (uint32_t)n);
    off += 4;
    if (n) {
        memcpy(g_req + off, s, n);
        off += n;
    }
    return off;
}

static void fallback(char **argv, char **envp)
{
    sc3(SYS_execve, (long)g_fallback, (long)argv, (long)envp);
    put_err("krun: fallback exec failed\n");
    sc3(SYS_exit_group, 127, 0, 0);
    for (;;) {}
}

static int make_request(int argc, char **argv, int argi, char **envp,
                        const char *jid,
                        const unsigned char *stdin_data, size_t stdin_len)
{
    size_t off = 5; /* leave 5-byte frame header */

    off = put_str(off, jid);
    off = put_str(off, "/");
    if (off == (size_t)-1)
        return -1;
    put_u32(g_req + off, 0); /* timeout_ms */
    off += 4;
    if (stdin_len) {
        if (stdin_len > 0x7fffffffu)
            return -1;
        put_u32(g_req + off, (uint32_t)stdin_len);
        off += 4;
        if (off + stdin_len > REQ_MAX)
            return -1;
        memcpy(g_req + off, stdin_data, stdin_len);
        off += stdin_len;
    } else {
        put_u32(g_req + off, 0xffffffffu);
        off += 4;
    }
    int cmd_argc = argc - argi;
    put_u32(g_req + off, (uint32_t)cmd_argc);
    off += 4;
    for (int i = argi; i < argc; i++) {
        off = put_str(off, argv[i]);
        if (off == (size_t)-1)
            return -1;
    }
    uint32_t envc = 0;
    for (char **e = envp; e && *e; e++) {
        if (has_eq(*e))
            envc++;
    }
    put_u32(g_req + off, envc);
    off += 4;
    for (char **e = envp; e && *e; e++) {
        const char *s = *e;
        const char *eq = s;
        while (*eq && *eq != '=')
            eq++;
        if (!*eq)
            continue;
        size_t klen = (size_t)(eq - s);
        if (off + 4 + klen > REQ_MAX)
            return -1;
        put_u32(g_req + off, (uint32_t)klen);
        off += 4;
        memcpy(g_req + off, s, klen);
        off += klen;
        off = put_str(off, eq + 1);
        if (off == (size_t)-1)
            return -1;
    }
    /* keep=0, no_started=2 (krun never needs the STARTED frame) */
    if (off + 1 > REQ_MAX)
        return -1;
    g_req[off++] = 2;
    g_req[0] = (unsigned char)((off - 5) >> 24);
    g_req[1] = (unsigned char)((off - 5) >> 16);
    g_req[2] = (unsigned char)((off - 5) >> 8);
    g_req[3] = (unsigned char)(off - 5);
    g_req[4] = CLI_EXEC;
    return (int)off;
}

static long krun_main(int argc, char **argv, char **envp)
{
    const char *host = env_get(envp, "KBOX_KRUN_HOST");
    if (!host || !*host)
        host = HOST_DEFAULT;
    /* build host-relative paths in static buffers */
    {
        size_t hl = cstrlen(host);
        if (hl + 16 >= sizeof(g_sock_path) ||
            hl + 16 >= sizeof(g_fallback))
            fallback(argv, envp);
        memcpy(g_sock_path, host, hl);
        memcpy(g_sock_path + hl, "/kboxd.sock", 12);
        memcpy(g_fallback, host, hl);
        memcpy(g_fallback + hl, "/krun.sh", 9);
    }

    int argi = 1;
    if (argc > 1 && argv[1][0] == '-' && argv[1][1] == '-' &&
        argv[1][2] == 0) {
        argi = 2;
    } else if (argc > 1 && argv[1][0] == '-') {
        fallback(argv, envp);
    }
    if (argi >= argc)
        fallback(argv, envp);

    /* TTY stdin -> shell/one-shot fallback (ioctl TCGETS succeeds on a tty) */
    {
        unsigned char termios[64];
        if (sc3(SYS_ioctl, 0, TCGETS, (long)termios) == 0)
            fallback(argv, envp);
    }

    int fd = (int)sc3(SYS_socket, AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        fallback(argv, envp);
    unsigned char sa[128];
    memset(sa, 0, sizeof(sa));
    *(uint16_t *)sa = AF_UNIX;
    size_t sl = cstrlen(g_sock_path);
    if (sl >= 108) {
        sc3(SYS_close, fd, 0, 0);
        fallback(argv, envp);
    }
    memcpy(sa + 2, g_sock_path, sl + 1);
    if (sc3(SYS_connect, fd, (long)sa, (long)(2 + sl + 1)) < 0) {
        sc3(SYS_close, fd, 0, 0);
        fallback(argv, envp);
    }

    size_t stdin_len = 0;
    for (;;) {
        if (stdin_len >= sizeof(g_stdin)) {
            sc3(SYS_close, fd, 0, 0);
            fatalf("stdin too large");
        }
        long r = sc3(SYS_read, 0, (long)(g_stdin + stdin_len),
                     (long)(sizeof(g_stdin) - stdin_len));
        if (r < 0) {
            if (r == -4)
                continue;
            break;
        }
        if (r == 0)
            break;
        stdin_len += (size_t)r;
    }

    char jid[48];
    int jn = 0;
    unsigned long pidv = (unsigned long)sc3(SYS_getpid, 0, 0, 0);
    char digits[24];
    int dn = 0;
    do {
        digits[dn++] = (char)('0' + (pidv % 10));
        pidv /= 10;
    } while (pidv);
    jid[jn++] = 'j';
    while (dn)
        jid[jn++] = digits[--dn];
    jid[jn++] = 'k';
    jid[jn] = 0;
    int req_len = make_request(argc, argv, argi, envp, jid, g_stdin, stdin_len);
    if (req_len < 0) {
        sc3(SYS_close, fd, 0, 0);
        fatalf("request too large");
    }
    write_all(fd, g_req, (size_t)req_len);

    int exit_code = 1;
    for (;;) {
        unsigned char hdr[5];
        int rr = read_full(fd, hdr, 5);
        if (rr != 0) {
            put_err("krun: daemon closed connection\n");
            break;
        }
        uint32_t plen = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                        ((uint32_t)hdr[2] << 8) | hdr[3];
        if (plen > RESP_MAX - 1) {
            put_err("krun: response too large\n");
            break;
        }
        if (read_full(fd, g_resp, plen) != 0) {
            put_err("krun: short response\n");
            break;
        }
        g_resp[plen] = 0;
        int type = hdr[4];
        size_t off = 0;
        if (plen < 4)
            continue;
        uint32_t idlen = ((uint32_t)g_resp[0] << 24) |
                         ((uint32_t)g_resp[1] << 16) |
                         ((uint32_t)g_resp[2] << 8) | g_resp[3];
        off = 4 + idlen;
        if (off > plen)
            continue;
        if (type == CLI_STDOUT || type == CLI_STDERR) {
            if (plen > off)
                write_all(type == CLI_STDOUT ? 1 : 2, g_resp + off, plen - off);
        } else if (type == CLI_EXIT) {
            uint32_t code = 0, sig = 0;
            if (off + 4 <= plen) {
                code = ((uint32_t)g_resp[off] << 24) |
                       ((uint32_t)g_resp[off + 1] << 16) |
                       ((uint32_t)g_resp[off + 2] << 8) | g_resp[off + 3];
                off += 4;
            }
            if (off + 4 <= plen) {
                sig = ((uint32_t)g_resp[off] << 24) |
                      ((uint32_t)g_resp[off + 1] << 16) |
                      ((uint32_t)g_resp[off + 2] << 8) | g_resp[off + 3];
                off += 4;
            }
            unsigned char flags = off < plen ? g_resp[off] : 0;
            if (flags & 1)
                exit_code = 124;
            else if (code != 0xffffffffu)
                exit_code = (int)code;
            else if (sig)
                exit_code = 128 + (int)sig;
            else
                exit_code = 1;
            break;
        } else if (type == CLI_ERROR) {
            if (off + 4 <= plen) {
                uint32_t ml = ((uint32_t)g_resp[off] << 24) |
                              ((uint32_t)g_resp[off + 1] << 16) |
                              ((uint32_t)g_resp[off + 2] << 8) |
                              g_resp[off + 3];
                off += 4;
                if (off + ml <= plen) {
                    put_err("krun: ");
                    write_all(2, g_resp + off, ml);
                    put_err("\n");
                }
            }
            exit_code = 1;
            break;
        }
    }
    sc3(SYS_close, fd, 0, 0);
    return exit_code;
}

__attribute__((used, noreturn)) void start_c(unsigned long *sp)
{
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    long rc = krun_main(argc, argv, envp);
    sc3(SYS_exit_group, rc, 0, 0);
    for (;;) {}
}

__attribute__((naked, noreturn)) void _start(void)
{
    __asm__ volatile("xor %rbp, %rbp\n\t"
                     "mov %rsp, %rdi\n\t"
                     "and $-16, %rsp\n\t"
                     "call start_c\n\t");
}
