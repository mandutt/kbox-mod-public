/* SPDX-License-Identifier: MIT */
/* kboxctl — fast static client for kboxd */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define DEFAULT_SOCK "/var/lib/kbox/kboxd.sock"
#define MAX_FRAME (16u * 1024u * 1024u)

#define CLI_EXEC 1
#define CLI_CANCEL 2
#define CLI_PING 3
#define CLI_STATUS 4
#define CLI_STOP 5
#define CLI_BATCH 6
#define CLI_STARTED 11
#define CLI_STDOUT 12
#define CLI_STDERR 13
#define CLI_EXIT 14
#define CLI_ERROR 15
#define CLI_PONG 16
#define CLI_STATUS_RESP 17
#define CLI_STOPPING 18
#define CLI_CANCELLED 19
#define CLI_BATCH_DONE 22


typedef struct {
    char *p;
    size_t len, cap;
} buf_t;

static void bput(buf_t *b, const void *data, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->len + n + 1) nc *= 2;
        char *np = realloc(b->p, nc);
        if (!np) { perror("realloc"); exit(1); }
        b->p = np; b->cap = nc;
    }
    memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = 0;
}
static int write_all(int fd, const void *data, size_t n) {
    const char *p = data;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        if (w == 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}
static int g_preconnected_fd = -1;

static int connect_sock(const char *path) {
    if (g_preconnected_fd >= 0) {
        int pfd = g_preconnected_fd;
        g_preconnected_fd = -1;
        return pfd;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) { fprintf(stderr, "socket path too long\n"); close(fd); return -1; }
    strcpy(sa.sun_path, path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("connect"); close(fd); return -1;
    }
    return fd;
}

static int read_full(int fd, void *buf, size_t n);
static void put_str(buf_t *b, const char *s);
static int bin_get_str(const unsigned char *p, size_t len, size_t *off, char **out);

static int send_bin_empty(int fd, int type) {
    unsigned char hdr[5] = {0, 0, 0, 0, (unsigned char)type};
    return write_all(fd, hdr, 5);
}
static int send_bin_frame(int fd, int type, const unsigned char *payload, size_t len) {
    unsigned char *b = malloc(5 + len);
    if (!b) return -1;
    b[0] = (unsigned char)(len >> 24);
    b[1] = (unsigned char)(len >> 16);
    b[2] = (unsigned char)(len >> 8);
    b[3] = (unsigned char)len;
    b[4] = (unsigned char)type;
    if (len) memcpy(b + 5, payload, len);
    int rc = write_all(fd, b, 5 + len);
    free(b);
    return rc;
}
static int bin_get_u32(const unsigned char *p, size_t len, size_t *off, uint32_t *v) {
    if (*off + 4 > len) return -1;
    *v = ((uint32_t)p[*off] << 24) | ((uint32_t)p[*off+1] << 16) |
         ((uint32_t)p[*off+2] << 8) | (uint32_t)p[*off+3];
    *off += 4;
    return 0;
}
static int read_bin_frame(int fd, int *type, unsigned char **payload, uint32_t *plen) {
    unsigned char hdr[5];
    if (read_full(fd, hdr, 5) != 0) return -1;
    uint32_t n = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                 ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (n > MAX_FRAME) return -1;
    unsigned char *p = malloc((size_t)n + 1);
    if (!p) return -1;
    if (read_full(fd, p, n) != 0) { free(p); return -1; }
    p[n] = 0;
    *type = hdr[4];
    *payload = p;
    *plen = n;
    return 0;
}
static void print_bin_error(int type, const unsigned char *p, size_t len) {
    size_t off = 0;
    char *id = NULL, *msg = NULL;
    if (type == CLI_ERROR && bin_get_str(p, len, &off, &id) == 0 &&
        bin_get_str(p, len, &off, &msg) == 0) {
        fprintf(stderr, "kboxctl: %s\n", msg);
        free(msg);
    } else {
        fprintf(stderr, "kboxctl: remote error\n");
    }
    free(id);
}
static int simple_bin_op(const char *cmd, const char *sock) {
    int type = CLI_STATUS;
    if (strcmp(cmd, "ping") == 0) type = CLI_PING;
    else if (strcmp(cmd, "status") == 0) type = CLI_STATUS;
    else if (strcmp(cmd, "stop") == 0) type = CLI_STOP;
    int fd = connect_sock(sock);
    if (fd < 0) return 1;
    int rc = 1;
    if (send_bin_empty(fd, type) < 0) { close(fd); return 1; }
    int rtype = 0; unsigned char *p = NULL; uint32_t plen = 0;
    if (read_bin_frame(fd, &rtype, &p, &plen) != 0) { close(fd); return 1; }
    size_t off = 0;
    if (rtype == CLI_PONG && type == CLI_PING) {
        uint32_t pid = 0; unsigned char ready = 0; char *kernel = NULL;
        if (bin_get_u32(p, plen, &off, &pid) == 0 && off < plen) {
            ready = p[off++];
            bin_get_str(p, plen, &off, &kernel);
            printf("{\"t\":\"pong\",\"daemon_pid\":%u,\"ready\":%s,\"kernel\":\"%s\"}\n",
                   pid, ready ? "true" : "false", kernel ? kernel : "unknown");
            rc = 0;
        }
        free(kernel);
    } else if (rtype == CLI_STATUS_RESP && type == CLI_STATUS) {
        uint32_t dpid = 0, kpid = 0, apid = 0, jobs = 0, up = 0;
        unsigned char ready = 0; char *kernel = NULL;
        if (bin_get_u32(p, plen, &off, &dpid) == 0 &&
            bin_get_u32(p, plen, &off, &kpid) == 0 &&
            bin_get_u32(p, plen, &off, &apid) == 0 && off < plen) {
            ready = p[off++];
            if (bin_get_u32(p, plen, &off, &jobs) == 0 &&
                bin_get_u32(p, plen, &off, &up) == 0 &&
                bin_get_str(p, plen, &off, &kernel) == 0) {
                uint32_t krest = 0, hbage = 0;
                int has_metrics = (bin_get_u32(p, plen, &off, &krest) == 0 &&
                                   bin_get_u32(p, plen, &off, &hbage) == 0);
                printf("{\"t\":\"status\",\"ok\":true,\"daemon_pid\":%u,\"kbox_pid\":%u,"
                       "\"agent_pid\":%u,\"kernel\":\"%s\",\"ready\":%s,\"jobs\":%u,"
                       "\"uptime_s\":%u",
                       dpid, kpid, apid, kernel ? kernel : "unknown",
                       ready ? "true" : "false", jobs, up);
                if (has_metrics)
                    printf(",\"kbox_restarts\":%u,\"heartbeat_age_ms\":%u", krest, hbage);
                printf("}\n");
                rc = 0;
            }
        }
        free(kernel);
    } else if (rtype == CLI_STOPPING && type == CLI_STOP) {
        uint32_t dpid = 0;
        if (bin_get_u32(p, plen, &off, &dpid) == 0) {
            printf("{\"t\":\"stopping\",\"daemon_pid\":%u}\n", dpid);
            rc = 0;
        }
    } else {
        print_bin_error(rtype, p, plen);
    }
    free(p);
    close(fd);
    return rc;
}

static void put_u32be(buf_t *b, uint32_t v) {
    unsigned char x[4] = {(unsigned char)(v >> 24), (unsigned char)(v >> 16),
                          (unsigned char)(v >> 8), (unsigned char)v};
    bput(b, x, 4);
}
static void put_str(buf_t *b, const char *s) {
    size_t n = s ? strlen(s) : 0;
    put_u32be(b, (uint32_t)n);
    if (n) bput(b, s, n);
}
static int read_full(int fd, void *buf, size_t n) {
    unsigned char *p = buf;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) return 1;
        p += r; n -= (size_t)r;
    }
    return 0;
}
static int send_bin_exec(int fd, char **cmd_argv, int cmd_argc,
                         const char *cwd, char **envs, int nenv,
                         double timeout_s, int keep,
                         const unsigned char *stdin_data, size_t stdin_len,
                         int has_stdin) {
    buf_t p = {0};
    char jid[96];
    struct timespec jts;
    clock_gettime(CLOCK_MONOTONIC, &jts);
    snprintf(jid, sizeof(jid), "j%d-%llu", (int)getpid(),
             (unsigned long long)jts.tv_sec * 1000ull +
                 (unsigned long long)jts.tv_nsec / 1000000ull);
    put_str(&p, jid);
    put_str(&p, cwd);
    put_u32be(&p, timeout_s > 0 ? (uint32_t)(timeout_s * 1000.0 + 0.5) : 0);
    if (has_stdin) {
        put_u32be(&p, (uint32_t)stdin_len);
        if (stdin_len) bput(&p, stdin_data, stdin_len);
    } else {
        put_u32be(&p, 0xffffffffu);
    }
    put_u32be(&p, (uint32_t)cmd_argc);
    for (int k = 0; k < cmd_argc; k++) put_str(&p, cmd_argv[k]);
    put_u32be(&p, (uint32_t)nenv);
    for (int k = 0; k < nenv; k++) {
        char *eq = strchr(envs[k], '=');
        if (!eq) { free(p.p); return -1; }
        *eq = 0;
        put_str(&p, envs[k]);
        put_str(&p, eq + 1);
        *eq = '=';
    }
    unsigned char flags = keep ? 1 : 0;
    bput(&p, &flags, 1);
    int rc = send_bin_frame(fd, CLI_EXEC, (const unsigned char *)p.p, p.len);
    free(p.p);
    return rc;
}
static int send_bin_batch(int fd, char **starts[], int *lens, int ncmds,
                          const char *cwd, char **envs, int nenv,
                          double timeout_s) {
    buf_t p = {0};
    put_str(&p, "");
    put_str(&p, cwd);
    put_u32be(&p, timeout_s > 0 ? (uint32_t)(timeout_s * 1000.0 + 0.5) : 0);
    put_u32be(&p, (uint32_t)nenv);
    for (int k = 0; k < nenv; k++) {
        char *eq = strchr(envs[k], '=');
        if (!eq) { free(p.p); return -1; }
        *eq = 0;
        put_str(&p, envs[k]);
        put_str(&p, eq + 1);
        *eq = '=';
    }
    put_u32be(&p, (uint32_t)ncmds);
    for (int c = 0; c < ncmds; c++) {
        put_u32be(&p, (uint32_t)lens[c]);
        for (int a = 0; a < lens[c]; a++) put_str(&p, starts[c][a]);
    }
    int rc = send_bin_frame(fd, CLI_BATCH, (const unsigned char *)p.p, p.len);
    free(p.p);
    return rc;
}

static int run_bin_batch_response(int fd) {
    for (;;) {
        unsigned char hdr[5];
        if (read_full(fd, hdr, 5) != 0) {
            fprintf(stderr, "kboxctl: daemon closed connection\n");
            return 1;
        }
        uint32_t plen = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                        ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
        if (plen > MAX_FRAME) return 1;
        unsigned char *payload = malloc(plen + 1);
        if (!payload) return 1;
        if (read_full(fd, payload, plen) != 0) { free(payload); return 1; }
        int type = hdr[4];
        size_t off = 0;
        char *id = NULL;
        if (type == CLI_STDOUT || type == CLI_STDERR) {
            if (bin_get_str(payload, plen, &off, &id) == 0) {
                if (plen > off) write_all(type == CLI_STDOUT ? 1 : 2, payload + off, plen - off);
                free(id);
            }
        } else if (type == CLI_ERROR) {
            if (bin_get_str(payload, plen, &off, &id) == 0) {
                char *msg = NULL;
                if (bin_get_str(payload, plen, &off, &msg) == 0) {
                    fprintf(stderr, "kboxctl: %s\n", msg);
                    free(msg);
                } else fprintf(stderr, "kboxctl: remote error\n");
                free(id);
            }
            free(payload);
            return 1;
        } else if (type == CLI_BATCH_DONE) {
            uint32_t code = 1;
            unsigned char flags = 0;
            if (bin_get_str(payload, plen, &off, &id) == 0) {
                if (off + 4 <= plen) {
                    code = ((uint32_t)payload[off] << 24) | ((uint32_t)payload[off+1] << 16) |
                           ((uint32_t)payload[off+2] << 8) | payload[off+3];
                    off += 4;
                }
                if (off < plen) flags = payload[off];
                free(id);
            }
            free(payload);
            if (flags & 1) return 124;
            if (code == 0xffffffffu) return 1;
            return (int)code;
        }
        free(payload);
    }
}

static int bin_get_str(const unsigned char *p, size_t len, size_t *off, char **out) {
    if (*off + 4 > len) return -1;
    uint32_t n = ((uint32_t)p[*off] << 24) | ((uint32_t)p[*off+1] << 16) |
                 ((uint32_t)p[*off+2] << 8) | (uint32_t)p[*off+3];
    *off += 4;
    if (*off + n > len) return -1;
    char *s = malloc((size_t)n + 1);
    if (!s) return -1;
    memcpy(s, p + *off, n);
    s[n] = 0;
    *off += n;
    *out = s;
    return 0;
}
static int run_bin_exec_response(int fd, int print_id) {
    int exit_code = 1, done = 0;
    while (!done) {
        unsigned char hdr[5];
        int rr = read_full(fd, hdr, 5);
        if (rr != 0) {
            fprintf(stderr, "kboxctl: daemon closed connection\n");
            return 1;
        }
        uint32_t plen = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                        ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
        if (plen > MAX_FRAME) return 1;
        unsigned char *payload = malloc(plen + 1);
        if (!payload) return 1;
        rr = read_full(fd, payload, plen);
        if (rr != 0) { free(payload); return 1; }
        int type = hdr[4];
        size_t off = 0;
        char *id = NULL;
        if (type == CLI_STARTED) {
            if (bin_get_str(payload, plen, &off, &id) == 0) {
                if (print_id && id && *id) fprintf(stderr, "job_id=%s\n", id);
                free(id);
            }
        } else if (type == CLI_STDOUT || type == CLI_STDERR) {
            if (bin_get_str(payload, plen, &off, &id) == 0) {
                if (plen > off) write_all(type == CLI_STDOUT ? 1 : 2, payload + off, plen - off);
                free(id);
            }
        } else if (type == CLI_EXIT) {
            if (bin_get_str(payload, plen, &off, &id) == 0) {
                uint32_t code = 0, sig = 0;
                if (off + 4 <= plen) {
                    code = ((uint32_t)payload[off] << 24) | ((uint32_t)payload[off+1] << 16) |
                           ((uint32_t)payload[off+2] << 8) | payload[off+3];
                    off += 4;
                }
                if (off + 4 <= plen) {
                    sig = ((uint32_t)payload[off] << 24) | ((uint32_t)payload[off+1] << 16) |
                          ((uint32_t)payload[off+2] << 8) | payload[off+3];
                    off += 4;
                }
                unsigned char flags = off < plen ? payload[off] : 0;
                if (flags & 1) exit_code = 124;
                else if (code != 0xffffffffu) exit_code = (int)code;
                else if (sig) exit_code = 128 + (int)sig;
                else exit_code = 1;
                free(id);
                done = 1;
            }
        } else if (type == CLI_ERROR) {
            if (bin_get_str(payload, plen, &off, &id) == 0) {
                char *msg = NULL;
                if (bin_get_str(payload, plen, &off, &msg) == 0) {
                    fprintf(stderr, "kboxctl: %s\n", msg);
                    free(msg);
                } else fprintf(stderr, "kboxctl: remote error\n");
                free(id);
            }
            exit_code = 1;
            done = 1;
        }
        free(payload);
    }
    return exit_code;
}

static int kbox_socket_connect(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) { close(fd); return -1; }
    strcpy(sa.sun_path, path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* When invoked as "krun" (same static binary/symlink), act as the single-shot
 * daemon fast launcher: rewrite argv to kboxctl's own "exec" mode in-process
 * instead of exec'ing kboxctl a second time; fall back to krun.sh when the
 * daemon socket is not ready or kbox options/TTY stdin are present. */
static int krun_rewrite_args(int *argc_io, char ***argv_io) {
    int argc = *argc_io;
    char **argv = *argv_io;
    const char *host = getenv("KBOX_KRUN_HOST");
    if (!host || !*host) host = "/var/lib/kbox";
    char sock[512], fallback[512];
    snprintf(sock, sizeof(sock), "%s/kboxd.sock", host);
    snprintf(fallback, sizeof(fallback), "%s/krun.sh", host);

    int argi = 1, fast = 1;
    if (argc > 1) {
        if (strcmp(argv[1], "--") == 0) {
            argi = 2;
            if (argi >= argc) fast = 0;
        } else if (argv[1][0] == '-') {
            fast = 0;
        }
    } else {
        fast = 0;
    }
    if (fast && !isatty(STDIN_FILENO)) {
        int pre = kbox_socket_connect(sock);
        if (pre >= 0) {
            int n = argc - argi;
            char **na = calloc((size_t)n + 9, sizeof(char *));
            if (na) {
                int j = 0;
                na[j++] = argv[0];
                na[j++] = "--socket";
                na[j++] = sock;
                na[j++] = "exec";
                na[j++] = "--inherit-env";
                na[j++] = "--stdin";
                na[j++] = "--";
                for (int i = argi; i < argc; i++) na[j++] = argv[i];
                na[j] = NULL;
                g_preconnected_fd = pre;
                *argc_io = j;
                *argv_io = na;
                return 1;
            }
            close(pre);
        }
    }
    char **fa = calloc((size_t)argc + 2, sizeof(char *));
    if (fa) {
        fa[0] = fallback;
        for (int i = 1; i < argc; i++) fa[i] = argv[i];
        fa[argc] = NULL;
        execv(fallback, fa);
        free(fa);
    }
    fprintf(stderr, "krun: exec fallback %s: %s\n", fallback, strerror(errno));
    return -1;
}

extern char **environ;

int main(int argc, char **argv) {
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    if (strcmp(base, "krun") == 0) {
        if (krun_rewrite_args(&argc, &argv) < 0) return 127;
    }
    const char *sock = getenv("KBOX_D_SOCK");
    if (!sock || !*sock) sock = DEFAULT_SOCK;
    int i = 1;
    if (i < argc && strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
        sock = argv[i+1]; i += 2;
    }
    if (i >= argc) {
        fprintf(stderr, "usage: kboxctl [--socket PATH] exec [--print-id] [--inherit-env] [opts] -- argv... | batch [opts] -- argv... -- argv... | status | ping | stop | cancel ID\n");
        return 2;
    }
    const char *cmd = argv[i++];
    if (strcmp(cmd, "status") == 0 || strcmp(cmd, "ping") == 0 || strcmp(cmd, "stop") == 0) {
        if (i < argc && strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock = argv[i+1]; i += 2;
        }
        return simple_bin_op(cmd, sock);
    }
    if (strcmp(cmd, "cancel") == 0) {
        if (i >= argc) { fprintf(stderr, "cancel needs id\n"); return 2; }
        int fd = connect_sock(sock);
        if (fd < 0) return 1;
        buf_t p = {0};
        put_str(&p, argv[i]);
        int rc = 1;
        if (send_bin_frame(fd, CLI_CANCEL, (const unsigned char *)p.p, p.len) == 0) {
            int rtype = 0; unsigned char *rp = NULL; uint32_t plen = 0;
            if (read_bin_frame(fd, &rtype, &rp, &plen) == 0) {
                if (rtype == CLI_CANCELLED) {
                    size_t off = 0; char *id = NULL;
                    if (bin_get_str(rp, plen, &off, &id) == 0) {
                        printf("{\"t\":\"cancelled\",\"id\":\"%s\"}\n", id);
                        free(id);
                    }
                    rc = 0;
                } else {
                    print_bin_error(rtype, rp, plen);
                }
                free(rp);
            }
        }
        free(p.p);
        close(fd);
        return rc;
    }
    if (strcmp(cmd, "exec") == 0) {
        const char *cwd = "/";
        double timeout_s = 0;
        int use_stdin = 0, print_id = 0, inherit_env = 0;
        char *envs[128]; int nenv = 0;
        while (i < argc) {
            if (strcmp(argv[i], "--") == 0) { i++; break; }
            if (strcmp(argv[i], "-C") == 0 || strcmp(argv[i], "--cwd") == 0) {
                if (i + 1 >= argc) { fprintf(stderr, "cwd needs arg\n"); return 2; }
                cwd = argv[i+1]; i += 2;
            } else if (strcmp(argv[i], "-e") == 0 || strcmp(argv[i], "--env") == 0) {
                if (i + 1 >= argc || nenv >= 127) { fprintf(stderr, "env needs arg\n"); return 2; }
                envs[nenv++] = argv[i+1]; i += 2;
            } else if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--timeout") == 0) {
                if (i + 1 >= argc) { fprintf(stderr, "timeout needs arg\n"); return 2; }
                timeout_s = atof(argv[i+1]); i += 2;
            } else if (strcmp(argv[i], "--stdin") == 0) {
                use_stdin = 1; i++;
            } else if (strcmp(argv[i], "--print-id") == 0) {
                print_id = 1; i++;
            } else if (strcmp(argv[i], "--inherit-env") == 0) {
                inherit_env = 1; i++;
            } else if (argv[i][0] == '-' && argv[i][1]) {
                fprintf(stderr, "unknown exec option: %s\n", argv[i]);
                return 2;
            } else break;
        }
        int cmd_argc = argc - i;
        char **cmd_argv = argv + i;
        if (cmd_argc <= 0) { fprintf(stderr, "exec needs command\n"); return 2; }

        buf_t in = {0};
        if (use_stdin) {
            char tmp[65536];
            ssize_t r;
            while ((r = read(0, tmp, sizeof(tmp))) > 0) bput(&in, tmp, (size_t)r);
            /* An empty non-TTY stdin is indistinguishable from /dev/null for
             * the child; avoid an unnecessary guest stdin pipe per krun job. */
            if (in.len == 0) use_stdin = 0;
        }
        char *all_envs[512]; int nall = 0;
        if (inherit_env) {
            for (char **ep = environ; ep && *ep && nall < 384; ep++)
                all_envs[nall++] = *ep;
        }
        for (int k = 0; k < nenv && nall < 511; k++)
            all_envs[nall++] = envs[k];
        int fd = connect_sock(sock);
        if (fd < 0) { free(in.p); return 1; }
        if (send_bin_exec(fd, cmd_argv, cmd_argc, cwd, all_envs, nall, timeout_s, 0,
                          (const unsigned char *)in.p, in.len, use_stdin) < 0) {
            free(in.p); close(fd); return 1;
        }
        free(in.p);
        int rc = run_bin_exec_response(fd, print_id);
        close(fd);
        return rc;
    }
    if (strcmp(cmd, "batch") == 0) {
        const char *cwd = "/";
        double timeout_s = 0;
        char *envs[128]; int nenv = 0;
        while (i < argc && strcmp(argv[i], "--") != 0) {
            if (strcmp(argv[i], "-C") == 0 || strcmp(argv[i], "--cwd") == 0) {
                if (i + 1 >= argc) { fprintf(stderr, "cwd needs arg\n"); return 2; }
                cwd = argv[i+1]; i += 2;
            } else if (strcmp(argv[i], "-e") == 0 || strcmp(argv[i], "--env") == 0) {
                if (i + 1 >= argc || nenv >= 127) { fprintf(stderr, "env needs arg\n"); return 2; }
                envs[nenv++] = argv[i+1]; i += 2;
            } else if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--timeout") == 0) {
                if (i + 1 >= argc) { fprintf(stderr, "timeout needs arg\n"); return 2; }
                timeout_s = atof(argv[i+1]); i += 2;
            } else {
                fprintf(stderr, "unknown batch option: %s\n", argv[i]);
                return 2;
            }
        }
        if (i >= argc || strcmp(argv[i], "--") != 0) {
            fprintf(stderr, "batch needs: -- cmd -- cmd ...\n");
            return 2;
        }
        i++;
        char **starts[64]; int lens[64]; int ncmds = 0;
        while (i < argc) {
            int start = i;
            while (i < argc && strcmp(argv[i], "--") != 0) i++;
            if (i == start) { fprintf(stderr, "batch: empty command\n"); return 2; }
            if (ncmds >= 64) { fprintf(stderr, "batch: too many commands\n"); return 2; }
            starts[ncmds] = argv + start;
            lens[ncmds] = i - start;
            ncmds++;
            if (i < argc) i++;
        }
        if (ncmds == 0) { fprintf(stderr, "batch needs at least one command\n"); return 2; }
        int fd = connect_sock(sock);
        if (fd < 0) return 1;
        if (send_bin_batch(fd, starts, lens, ncmds, cwd, envs, nenv, timeout_s) < 0) {
            close(fd);
            return 2;
        }
        int rc = run_bin_batch_response(fd);
        close(fd);
        return rc;
    }
    fprintf(stderr, "unknown command: %s\n", cmd);
    return 2;
}
