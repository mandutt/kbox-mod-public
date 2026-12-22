/* SPDX-License-Identifier: MIT */
/*
 * kboxd — resident host daemon for one persistent kbox guest (C implementation).
 *
 * Responsibilities:
 *  - start untraced-exec kbox once, keep LKL/agent alive
 *  - binary Unix-socket protocol for kboxctl (all operations binary)
 *  - binary agent protocol to guest /usr/libexec/kbox-agent
 *  - subreaper + PDEATHSIG cleanup, heartbeat, restart with backoff
 *  - startup orphan sweep once; watchdog compatible (clean exit 0 on stop)
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* client <-> daemon binary message types */
enum {
    CLI_EXEC = 1,
    CLI_CANCEL = 2,
    CLI_PING = 3,
    CLI_STATUS = 4,
    CLI_STOP = 5,
    CLI_BATCH = 6,
    CLI_STARTED = 11,
    CLI_STDOUT = 12,
    CLI_STDERR = 13,
    CLI_EXIT = 14,
    CLI_ERROR = 15,
    CLI_PONG = 16,
    CLI_STATUS_RESP = 17,
    CLI_STOPPING = 18,
    CLI_CANCELLED = 19,
    CLI_BATCH_DONE = 22,
};

/* daemon <-> guest agent binary message types */
enum {
    AG_EXEC = 1,
    AG_CANCEL = 2,
    AG_PING = 3,
    AG_SHUTDOWN = 4,
    AG_READY = 10,
    AG_STARTED = 11,
    AG_STDOUT = 12,
    AG_STDERR = 13,
    AG_EXIT = 14,
    AG_ERROR = 15,
    AG_PONG = 16,
    AG_BATCH = 20,
    AG_BATCH_DONE = 21,
};

#define MAX_FRAME (64u * 1024u * 1024u)
#define CLIENT_MAX_FRAME (16u * 1024u * 1024u)
#define MAX_CLIENTS 64
#define MAX_JOBS 128

typedef struct {
    unsigned char *p;
    size_t len, cap;
} buf_t;

enum kboxd_client_state {
    KBOX_CLIENT_FREE = 0,
    KBOX_CLIENT_ACCEPTED,
    KBOX_CLIENT_READING,
    KBOX_CLIENT_OUTPUT,
    KBOX_CLIENT_CLOSING,
};

typedef struct {
    int fd;
    unsigned char *in;
    size_t inlen, incap;
    unsigned char *out;
    size_t outlen, outoff, outcap;
    enum kboxd_client_state state;
} client_t;

enum kboxd_job_state {
    KBOX_JOB_FREE = 0,
    KBOX_JOB_ACTIVE,
    KBOX_JOB_START_SUPPRESSED,
    KBOX_JOB_RUNNING,
};

typedef struct {
    char id[128];
    int client;
    enum kboxd_job_state state;
} job_t;

enum kboxd_heartbeat_state {
    KBOX_HB_UNKNOWN = 0,
    KBOX_HB_STOPPED,
    KBOX_HB_HEALTHY,
    KBOX_HB_PING_SENT,
    KBOX_HB_TIMED_OUT,
};

enum kboxd_proc_state {
    KBOX_PROC_STOPPED = 0,
    KBOX_PROC_STARTING,
    KBOX_PROC_READY,
    KBOX_PROC_RESTARTING,
};

static enum kboxd_proc_state g_proc_state = KBOX_PROC_STOPPED;
static enum kboxd_heartbeat_state g_heartbeat_state = KBOX_HB_UNKNOWN;

static inline void kboxd_proc_transition(enum kboxd_proc_state next) {
    g_proc_state = next;
}

static inline int client_active(const client_t *c) {
    return c && c->state != KBOX_CLIENT_FREE &&
           c->state != KBOX_CLIENT_CLOSING;
}

static client_t g_clients[MAX_CLIENTS];
static job_t g_jobs[MAX_JOBS];
static int g_stop = 0;

static char g_base[512] = "/var/lib/kbox";
static char g_root[512] = "/var/lib/kbox/root";
static char g_sock[600] = "/var/lib/kbox/kboxd.sock";
static char g_lock[700] = "/var/lib/kbox/kboxd.sock.lock";
static char g_kbox_bin[700];
static char g_image[700];
static char g_untraced[700];
static char g_sweep[700];
static char g_agent_cmd[700];
static char g_log_dir[600];
static int g_no_untraced = 0;
static uint64_t g_hb_interval_ms = 5000;
static uint64_t g_hb_timeout_ms = 15000;
static uint64_t g_start_ms = 0;
static uint64_t g_last_pong = 0, g_last_ping = 0;

static int g_listen_fd = -1;
static int g_lock_fd = -1;
static pid_t g_kbox_pid = -1;
static int g_kbox_in = -1, g_kbox_out = -1;
static unsigned char *g_agent_in = NULL;
static size_t g_agent_inlen = 0, g_agent_incap = 0;
static inline int kboxd_kbox_ready(void) {
    return g_proc_state == KBOX_PROC_READY;
}
static char g_kernel[128] = "unknown";
static uint32_t g_agent_pid = 0;
static unsigned int g_next_id = 1;
static uint32_t g_kbox_restarts = 0;
static uint64_t g_last_kbox_restart_ms = 0;

static void logmsg(const char *fmt, ...) {
    va_list ap;
    char ts[64];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
    fprintf(stderr, "[kboxd %s] ", ts);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int write_all(int fd, const void *data, size_t n) {
    const unsigned char *p = data;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

/* ---------- buffers ---------- */
static void bput(buf_t *b, const void *data, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 256;
        while (nc < b->len + n + 1) nc *= 2;
        unsigned char *np = realloc(b->p, nc);
        if (!np) _exit(1);
        b->p = np;
        b->cap = nc;
    }
    if (n) memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = 0;
}

static void bput_u32(buf_t *b, uint32_t v) {
    unsigned char x[4] = {(unsigned char)(v >> 24), (unsigned char)(v >> 16),
                          (unsigned char)(v >> 8), (unsigned char)v};
    bput(b, x, 4);
}

static void bput_str(buf_t *b, const char *s) {
    size_t n = s ? strlen(s) : 0;
    bput_u32(b, (uint32_t)n);
    if (n) bput(b, s, n);
}

static void free_buf(buf_t *b) {
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
}

typedef struct {
    const unsigned char *p;
    size_t len, off;
} rd_t;

static int rd_u32(rd_t *r, uint32_t *v) {
    if (r->off + 4 > r->len) return -1;
    const unsigned char *x = r->p + r->off;
    *v = ((uint32_t)x[0] << 24) | ((uint32_t)x[1] << 16) |
         ((uint32_t)x[2] << 8) | (uint32_t)x[3];
    r->off += 4;
    return 0;
}

static int rd_str(rd_t *r, char **out) {
    uint32_t n;
    if (rd_u32(r, &n) < 0 || n > r->len - r->off) return -1;
    char *s = malloc((size_t)n + 1);
    if (!s) return -1;
    if (n) memcpy(s, r->p + r->off, n);
    s[n] = 0;
    r->off += n;
    *out = s;
    return 0;
}

/* ---------- client output queue ---------- */
static int client_has_out(client_t *c) {
    return client_active(c) && c->outoff < c->outlen;
}

static void client_queue_frame(client_t *c, int type, const unsigned char *payload, size_t len) {
    if (!client_active(c)) return;
    size_t need = 5 + len;
    if (c->outlen + need > c->outcap) {
        /* compact consumed prefix first */
        if (c->outoff > 0) {
            memmove(c->out, c->out + c->outoff, c->outlen - c->outoff);
            c->outlen -= c->outoff;
            c->outoff = 0;
        }
        if (c->outlen + need > c->outcap) {
            size_t nc = c->outcap ? c->outcap * 2 : 4096;
            while (nc < c->outlen + need) nc *= 2;
            unsigned char *no = realloc(c->out, nc);
            if (!no) return;
            c->out = no;
            c->outcap = nc;
        }
    }
    unsigned char hdr[5] = {(unsigned char)(len >> 24), (unsigned char)(len >> 16),
                            (unsigned char)(len >> 8), (unsigned char)len, (unsigned char)type};
    memcpy(c->out + c->outlen, hdr, 5);
    c->outlen += 5;
    if (len) memcpy(c->out + c->outlen, payload, len);
    c->outlen += len;
    c->state = KBOX_CLIENT_OUTPUT;
}

static void client_flush(client_t *c) {
    while (client_active(c) && c->outoff < c->outlen) {
        ssize_t n = send(c->fd, c->out + c->outoff, c->outlen - c->outoff, MSG_NOSIGNAL);
        if (n > 0) {
            c->outoff += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return;
        /* connection broken */
        c->state = KBOX_CLIENT_CLOSING;
        return;
    }
    if (c->outoff >= c->outlen) {
        c->outoff = 0;
        c->outlen = 0;
        if (c->state == KBOX_CLIENT_OUTPUT)
            c->state = KBOX_CLIENT_ACCEPTED;
    }
}

/* ---------- jobs ---------- */
static job_t *find_job(const char *id) {
    for (int i = 0; i < MAX_JOBS; i++)
        if (g_jobs[i].state != KBOX_JOB_FREE && strcmp(g_jobs[i].id, id) == 0)
            return &g_jobs[i];
    return NULL;
}

static job_t *add_job(const char *id, int client_idx) {
    if (!id || strlen(id) >= sizeof(g_jobs[0].id))
        return NULL;
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g_jobs[i].state == KBOX_JOB_FREE) {
            memset(&g_jobs[i], 0, sizeof(g_jobs[i]));
            g_jobs[i].state = KBOX_JOB_ACTIVE;
            snprintf(g_jobs[i].id, sizeof(g_jobs[i].id), "%s", id);
            g_jobs[i].client = client_idx;
            return &g_jobs[i];
        }
    }
    return NULL;
}

static void remove_job(job_t *job) {
    if (!job)
        return;
    job->state = KBOX_JOB_FREE;
    memset(job, 0, sizeof(*job));
}

static void close_client(int idx) {
    client_t *c = &g_clients[idx];
    if (!client_active(c) && c->fd < 0) return;
    c->state = KBOX_CLIENT_CLOSING;
    /* cancel jobs owned by this client */
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g_jobs[i].state != KBOX_JOB_FREE && g_jobs[i].client == idx) {
            buf_t p = {0};
            bput_str(&p, g_jobs[i].id);
            if (g_kbox_in >= 0) {
                unsigned char hdr[5] = {0, 0, 0, (unsigned char)p.len, AG_CANCEL};
                hdr[0] = (unsigned char)(p.len >> 24);
                hdr[1] = (unsigned char)(p.len >> 16);
                hdr[2] = (unsigned char)(p.len >> 8);
                write_all(g_kbox_in, hdr, 5);
                write_all(g_kbox_in, p.p, p.len);
            }
            free_buf(&p);
            remove_job(&g_jobs[i]);
        }
    }
    if (c->fd >= 0) close(c->fd);
    free(c->in);
    free(c->out);
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

static void fail_all_clients(const char *err) {
    for (int ci = 0; ci < MAX_CLIENTS; ci++) {
        client_t *c = &g_clients[ci];
        if (!client_active(c)) continue;
        for (int ji = 0; ji < MAX_JOBS; ji++) {
            if (g_jobs[ji].state != KBOX_JOB_FREE && g_jobs[ji].client == ci) {
                char payload[512];
                buf_t b = {0};
                bput_str(&b, g_jobs[ji].id);
                bput_str(&b, err);
                client_queue_frame(c, CLI_ERROR, b.p, b.len);
                free_buf(&b);
                (void)payload;
                remove_job(&g_jobs[ji]);
            }
        }
        client_flush(c);
        close_client(ci);
    }
}

/* ---------- agent protocol ---------- */
static int send_agent_frame(int type, const unsigned char *payload, size_t len) {
    if (g_kbox_in < 0) return -1;
    unsigned char hdr[5] = {(unsigned char)(len >> 24), (unsigned char)(len >> 16),
                            (unsigned char)(len >> 8), (unsigned char)len, (unsigned char)type};
    /* One write instead of header+payload split: avoids waking the guest
     * agent after a partial frame and halves pipe syscalls per request. */
    unsigned char *b = malloc(5 + len);
    if (!b) return -1;
    memcpy(b, hdr, 5);
    if (len) memcpy(b + 5, payload, len);
    int rc = write_all(g_kbox_in, b, 5 + len);
    free(b);
    return rc;
}

static int send_agent_exec(const char *id, int argc, char **argv, const char *cwd,
                           uint32_t timeout_ms, const unsigned char *stdin_data,
                           size_t stdin_len, int has_stdin,
                           int nenv, char **keys, char **vals) {
    buf_t p = {0};
    bput_str(&p, id);
    bput_str(&p, cwd);
    bput_u32(&p, timeout_ms);
    if (has_stdin) {
        bput_u32(&p, (uint32_t)stdin_len);
        if (stdin_len) bput(&p, stdin_data, stdin_len);
    } else bput_u32(&p, 0xffffffffu);
    bput_u32(&p, (uint32_t)argc);
    for (int i = 0; i < argc; i++) bput_str(&p, argv[i]);
    bput_u32(&p, (uint32_t)nenv);
    for (int i = 0; i < nenv; i++) {
        bput_str(&p, keys[i]);
        bput_str(&p, vals[i]);
    }
    int rc = send_agent_frame(AG_EXEC, p.p, p.len);
    free_buf(&p);
    return rc;
}

static void send_agent_cancel(const char *id) {
    buf_t p = {0};
    bput_str(&p, id);
    send_agent_frame(AG_CANCEL, p.p, p.len);
    free_buf(&p);
}

static void send_agent_ping(const char *id) {
    buf_t p = {0};
    bput_str(&p, id);
    send_agent_frame(AG_PING, p.p, p.len);
    free_buf(&p);
}

static void send_agent_shutdown(void) {
    send_agent_frame(AG_SHUTDOWN, NULL, 0);
}

/* ---------- process helpers ---------- */
static void reap_children(void) {
    for (;;) {
        int st = 0;
        pid_t p = waitpid(-1, &st, WNOHANG);
        if (p <= 0) {
            if (p < 0 && errno == EINTR) continue;
            break;
        }
        if (p == g_kbox_pid) {
            g_kbox_pid = -1;
        }
    }
}

static void kill_children(void) {
    char path[96];
    pid_t me = getpid();
    snprintf(path, sizeof(path), "/proc/%d/task/%d/children", (int)me, (int)me);
    for (int round = 0; round < 3; round++) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        char buf[4096];
        if (fd < 0) break;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) break;
        buf[n] = 0;
        int any = 0;
        char *save = NULL, *tok = strtok_r(buf, " \n", &save);
        while (tok) {
            int pid = atoi(tok);
            if (pid > 1 && pid != getpid()) {
                kill(pid, SIGKILL);
                any = 1;
            }
            tok = strtok_r(NULL, " \n", &save);
        }
        if (!any) break;
        usleep(50000);
        reap_children();
    }
    reap_children();
}

static void set_env_bias(void) {
    setenv("KBOX_EXEC_MAIN_LOAD_BIAS", "0x620000000000", 1);
    setenv("KBOX_EXEC_INTERP_LOAD_BIAS", "0x630000000000", 1);
    setenv("KBOX_EXEC_REEXEC_STACK_TOP", "0x6E0000010000", 1);
}

static void run_sweep_once(void) {
    if (g_no_untraced || !g_sweep[0] || access(g_sweep, X_OK) != 0) return;
    pid_t p = fork();
    if (p == 0) {
        set_env_bias();
        int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) { dup2(dn, 0); close(dn); }
        dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        char *argv[] = {g_untraced, "/bin/sh", g_sweep, NULL};
        execv(g_untraced, argv);
        _exit(127);
    }
    if (p > 0) {
        for (int i = 0; i < 100; i++) {
            int st = 0;
            pid_t r = waitpid(p, &st, WNOHANG);
            if (r == p) return;
            usleep(50000);
        }
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
}

/* ---------- kbox lifecycle ---------- */
static int start_kbox(void) {
    int in_p[2], out_p[2];
    if (pipe(in_p) < 0 || pipe(out_p) < 0) return -1;
    char logpath[700];
    if (g_log_dir[0]) {
        snprintf(logpath, sizeof(logpath), "%s/kboxd-kbox.log", g_log_dir);
    } else snprintf(logpath, sizeof(logpath), "/tmp/kboxd-kbox.log");
    int logfd = open(logpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
        if (getppid() != parent) _exit(1);
        dup2(in_p[0], 0);
        dup2(out_p[1], 1);
        if (logfd >= 0) dup2(logfd, 2);
        for (int fd = 3; fd < 1024; fd++) close(fd);
        set_env_bias();
        /* agent command is injected as a single configured path */
        if (g_no_untraced) {
            char *argv[8];
            int n = 0;
            argv[n++] = g_kbox_bin;
            argv[n++] = "--net";
            argv[n++] = "-S";
            argv[n++] = g_image;
            argv[n++] = "--";
            argv[n++] = g_agent_cmd;
            argv[n] = NULL;
            execv(g_kbox_bin, argv);
        } else {
            char *argv[9];
            int n = 0;
            argv[n++] = g_untraced;
            argv[n++] = g_kbox_bin;
            argv[n++] = "--net";
            argv[n++] = "-S";
            argv[n++] = g_image;
            argv[n++] = "--";
            argv[n++] = g_agent_cmd;
            argv[n] = NULL;
            execv(g_untraced, argv);
        }
        _exit(127);
    }
    close(in_p[0]);
    close(out_p[1]);
    if (logfd >= 0) close(logfd);
    g_kbox_pid = pid;
    g_kbox_in = in_p[1];
    g_kbox_out = out_p[0];
    fcntl(g_kbox_out, F_SETFL, fcntl(g_kbox_out, F_GETFL) | O_NONBLOCK);
    kboxd_proc_transition(KBOX_PROC_STARTING);
    g_agent_inlen = 0;
    g_agent_pid = 0;
    snprintf(g_kernel, sizeof(g_kernel), "unknown");
    /* wait for READY */
    uint64_t deadline = now_ms() + 30000;
    while (!kboxd_kbox_ready() && now_ms() < deadline) {
        int st = 0;
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) { g_kbox_pid = -1; break; }
        struct pollfd pfd = {g_kbox_out, POLLIN, 0};
        int pr = poll(&pfd, 1, 100);
        if (pr > 0) {
            unsigned char tmp[65536];
            ssize_t n;
            while ((n = read(g_kbox_out, tmp, sizeof(tmp))) > 0) {
                if (g_agent_inlen + (size_t)n > g_agent_incap) {
                    size_t nc = g_agent_incap ? g_agent_incap * 2 : 65536;
                    while (nc < g_agent_inlen + (size_t)n) nc *= 2;
                    unsigned char *nb = realloc(g_agent_in, nc);
                    if (!nb) break;
                    g_agent_in = nb;
                    g_agent_incap = nc;
                }
                memcpy(g_agent_in + g_agent_inlen, tmp, (size_t)n);
                g_agent_inlen += (size_t)n;
            }
            /* parse only READY while starting */
            while (g_agent_inlen >= 5) {
                uint32_t plen = ((uint32_t)g_agent_in[0] << 24) |
                                ((uint32_t)g_agent_in[1] << 16) |
                                ((uint32_t)g_agent_in[2] << 8) | g_agent_in[3];
                int type = g_agent_in[4];
                if (plen > MAX_FRAME) { g_kbox_pid = -1; break; }
                if (g_agent_inlen < 5 + (size_t)plen) break;
                if (type == AG_READY) {
                    rd_t r = {g_agent_in + 5, plen, 0};
                    char *uname = NULL;
                    uint32_t apid = 0;
                    if (rd_str(&r, &uname) == 0) {
                        snprintf(g_kernel, sizeof(g_kernel), "%s", uname);
                        free(uname);
                    }
                    if (r.off + 4 <= plen) {
                        uint32_t v = ((uint32_t)r.p[r.off] << 24) |
                                     ((uint32_t)r.p[r.off+1] << 16) |
                                     ((uint32_t)r.p[r.off+2] << 8) | r.p[r.off+3];
                        apid = v;
                    }
                    g_agent_pid = apid;
                    kboxd_proc_transition(KBOX_PROC_READY);
                }
                memmove(g_agent_in, g_agent_in + 5 + plen, g_agent_inlen - 5 - plen);
                g_agent_inlen -= 5 + (size_t)plen;
            }
            if (kboxd_kbox_ready()) break;
        }
    }
    if (!kboxd_kbox_ready()) {
        logmsg("kbox agent did not become ready");
        kill(pid, SIGTERM);
        for (int i = 0; i < 50; i++) {
            if (waitpid(pid, NULL, WNOHANG) == pid) { g_kbox_pid = -1; break; }
            usleep(100000);
        }
        if (g_kbox_pid == pid) { kill(pid, SIGKILL); waitpid(pid, NULL, 0); g_kbox_pid = -1; }
        if (g_kbox_in >= 0) { close(g_kbox_in); g_kbox_in = -1; }
        if (g_kbox_out >= 0) { close(g_kbox_out); g_kbox_out = -1; }
        kboxd_proc_transition(KBOX_PROC_STOPPED);
        return -1;
    }
    g_last_pong = now_ms();
    g_last_ping = 0;
    g_heartbeat_state = KBOX_HB_HEALTHY;
    logmsg("kbox ready pid=%d agent_pid=%u proto=binary", (int)pid, g_agent_pid);
    return 0;
}

static void terminate_kbox(void) {
    int kbox_in = g_kbox_in, kbox_out = g_kbox_out;
    g_kbox_in = g_kbox_out = -1;
    if (g_kbox_pid > 0) {
        pid_t pid = g_kbox_pid;
        kill(pid, SIGTERM);
        int done = 0;
        for (int i = 0; i < 20; i++) {
            if (waitpid(pid, NULL, WNOHANG) == pid) { done = 1; break; }
            usleep(100000);
        }
        if (!done) {
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
        }
        g_kbox_pid = -1;
    }
    if (kbox_in >= 0) close(kbox_in);
    if (kbox_out >= 0) close(kbox_out);
    kill_children();
    g_heartbeat_state = KBOX_HB_STOPPED;
    kboxd_proc_transition(KBOX_PROC_STOPPED);
}

static void restart_kbox(const char *reason) {
    logmsg("%s; cleaning up and restarting", reason);
    g_kbox_restarts++;
    g_last_kbox_restart_ms = now_ms();
    fail_all_clients(reason);
    terminate_kbox();
    if (g_stop) return;
    kboxd_proc_transition(KBOX_PROC_RESTARTING);
    uint64_t backoff = 500;
    while (!g_stop) {
        usleep((useconds_t)(backoff * 1000));
        if (start_kbox() == 0) return;
        backoff = backoff * 2 < 5000 ? backoff * 2 : 5000;
        logmsg("kbox restart failed; retrying in %llums", (unsigned long long)backoff);
    }
}

/* ---------- client requests ---------- */
static void handle_client_frame(int ci, int type, const unsigned char *payload, size_t plen) {
    client_t *c = &g_clients[ci];
    if (type == CLI_PING) {
        buf_t p = {0};
        bput_u32(&p, (uint32_t)getpid());
        unsigned char rdy = kboxd_kbox_ready() ? 1 : 0;
        bput(&p, &rdy, 1);
        bput_str(&p, g_kernel);
        client_queue_frame(c, CLI_PONG, p.p, p.len);
        free_buf(&p);
        return;
    }
    if (type == CLI_STATUS) {
        buf_t p = {0};
        bput_u32(&p, (uint32_t)getpid());
        bput_u32(&p, (uint32_t)(g_kbox_pid > 0 ? g_kbox_pid : 0));
        bput_u32(&p, g_agent_pid);
        unsigned char rdy = kboxd_kbox_ready() ? 1 : 0;
        bput(&p, &rdy, 1);
        uint32_t jobs = 0;
        for (int i = 0; i < MAX_JOBS; i++)
        if (g_jobs[i].state != KBOX_JOB_FREE) jobs++;
        bput_u32(&p, jobs);
        uint32_t uptime = (uint32_t)((now_ms() - g_start_ms) / 1000u);
        bput_u32(&p, uptime);
        bput_str(&p, g_kernel);
        bput_u32(&p, g_kbox_restarts);
        uint32_t hb_age = (uint32_t)((now_ms() - g_last_pong) & 0xffffffffu);
        bput_u32(&p, hb_age);
        client_queue_frame(c, CLI_STATUS_RESP, p.p, p.len);
        free_buf(&p);
        return;
    }
    if (type == CLI_STOP) {
        buf_t p = {0};
        bput_u32(&p, (uint32_t)getpid());
        client_queue_frame(c, CLI_STOPPING, p.p, p.len);
        free_buf(&p);
        g_stop = 1;
        return;
    }
    if (type == CLI_CANCEL) {
        rd_t r = {payload, plen, 0};
        char *id = NULL;
        if (rd_str(&r, &id) == 0) {
            send_agent_cancel(id);
            buf_t p = {0};
            bput_str(&p, id);
            client_queue_frame(c, CLI_CANCELLED, p.p, p.len);
            free_buf(&p);
            free(id);
        }
        return;
    }
    if (type == CLI_BATCH) {
        rd_t r = {payload, plen, 0};
        char *bid = NULL, *cwd = NULL;
        uint32_t timeout = 0, envc = 0, count = 0;
        if (rd_str(&r, &bid) < 0) goto berr;
        size_t rest_off = r.off;
        if (rd_str(&r, &cwd) < 0) goto berr;
        if (rd_u32(&r, &timeout) < 0) goto berr;
        if (rd_u32(&r, &envc) < 0 || envc > 2048) goto berr;
        for (uint32_t i = 0; i < envc; i++) {
            char *k = NULL, *v = NULL;
            if (rd_str(&r, &k) < 0) goto berr;
            free(k);
            if (rd_str(&r, &v) < 0) goto berr;
            free(v);
        }
        if (rd_u32(&r, &count) < 0 || count == 0 || count > 64) goto berr;
        for (uint32_t i = 0; i < count; i++) {
            uint32_t argc = 0;
            if (rd_u32(&r, &argc) < 0 || argc == 0 || argc > 4096) goto berr;
            for (uint32_t a = 0; a < argc; a++) {
                char *a0 = NULL;
                if (rd_str(&r, &a0) < 0) goto berr;
                free(a0);
            }
        }
        {
            char gen[64];
            if (!bid[0]) snprintf(gen, sizeof(gen), "b%u", g_next_id++);
            const char *jid = bid[0] ? bid : gen;
            if (strlen(jid) >= sizeof(g_jobs[0].id)) {
                buf_t e = {0};
                bput_str(&e, jid); bput_str(&e, "job id too long");
                client_queue_frame(c, CLI_ERROR, e.p, e.len);
                free_buf(&e);
                goto bdone;
            }
            if (find_job(jid)) {
                buf_t e = {0};
                bput_str(&e, jid); bput_str(&e, "duplicate batch id");
                client_queue_frame(c, CLI_ERROR, e.p, e.len);
                free_buf(&e);
                goto bdone;
            }
            if (!add_job(jid, ci)) {
                buf_t e = {0};
                bput_str(&e, jid); bput_str(&e, "too many jobs");
                client_queue_frame(c, CLI_ERROR, e.p, e.len);
                free_buf(&e);
                goto bdone;
            }
            int ok = 1;
            int id_too_long = 0;
            for (uint32_t i = 0; i < count; i++) {
                char sid[160];
                int slen = snprintf(sid, sizeof(sid), "%s:%u", jid, i);
                if (slen < 0 || (size_t)slen >= sizeof(g_jobs[0].id)) {
                    ok = 0;
                    id_too_long = 1;
                    break;
                }
                if (!add_job(sid, ci)) { ok = 0; break; }
            }
            if (!ok) {
                for (uint32_t i = 0; i < count; i++) {
                    char sid[160];
                    snprintf(sid, sizeof(sid), "%s:%u", jid, i);
                    job_t *j = find_job(sid);
                    if (j) remove_job(j);
                }
                job_t *pj = find_job(jid);
                if (pj) remove_job(pj);
                buf_t e = {0};
                bput_str(&e, jid);
                bput_str(&e, id_too_long ? "job id too long" : "too many jobs");
                client_queue_frame(c, CLI_ERROR, e.p, e.len);
                free_buf(&e);
                goto bdone;
            }
            buf_t out = {0};
            bput_str(&out, jid);
            if (r.len > rest_off) bput(&out, payload + rest_off, r.len - rest_off);
            send_agent_frame(AG_BATCH, out.p, out.len);
            free_buf(&out);
        }
        goto bdone;
berr:
        {
            buf_t e = {0};
            bput_str(&e, bid ? bid : ""); bput_str(&e, "bad batch request");
            client_queue_frame(c, CLI_ERROR, e.p, e.len);
            free_buf(&e);
        }
bdone:
        free(bid); free(cwd);
        return;
    }
    if (type != CLI_EXEC) return;
    rd_t r = {payload, plen, 0};
    char *id = NULL, *cwd = NULL;
    uint32_t timeout = 0, stdin_len = 0, argc = 0, envc = 0;
    unsigned char *stdin_data = NULL;
    char **argv = NULL, **keys = NULL, **vals = NULL;
    int has_stdin = 0;
    if (rd_str(&r, &id) < 0) goto err;
    if (id[0] && strlen(id) >= sizeof(g_jobs[0].id)) {
        buf_t e = {0};
        bput_str(&e, id); bput_str(&e, "job id too long");
        client_queue_frame(c, CLI_ERROR, e.p, e.len);
        free_buf(&e);
        goto done;
    }
    if (rd_str(&r, &cwd) < 0) goto err;
    if (rd_u32(&r, &timeout) < 0) goto err;
    if (rd_u32(&r, &stdin_len) < 0) goto err;
    if (stdin_len != 0xffffffffu) {
        has_stdin = 1;
        if (stdin_len > r.len - r.off) goto err;
        stdin_data = malloc((size_t)stdin_len + 1);
        if (!stdin_data) goto err;
        memcpy(stdin_data, r.p + r.off, stdin_len);
        stdin_data[stdin_len] = 0;
        r.off += stdin_len;
    }
    if (rd_u32(&r, &argc) < 0 || argc == 0 || argc > 4096) goto err;
    argv = calloc((size_t)argc + 1, sizeof(char *));
    if (!argv) goto err;
    for (uint32_t i = 0; i < argc; i++) if (rd_str(&r, &argv[i]) < 0) goto err;
    if (rd_u32(&r, &envc) < 0 || envc > 2048) goto err;
    keys = calloc((size_t)envc + 1, sizeof(char *));
    vals = calloc((size_t)envc + 1, sizeof(char *));
    if (!keys || !vals) goto err;
    for (uint32_t i = 0; i < envc; i++) {
        if (rd_str(&r, &keys[i]) < 0 || rd_str(&r, &vals[i]) < 0) goto err;
    }
    unsigned char cflags = 0;
    if (r.off < plen) cflags = payload[r.off++];
    char gen[64];
    if (!id[0]) snprintf(gen, sizeof(gen), "j%u", g_next_id++);
    const char *jid = id[0] ? id : gen;
    if (find_job(jid)) {
        buf_t e = {0};
        bput_str(&e, jid); bput_str(&e, "duplicate job id");
        client_queue_frame(c, CLI_ERROR, e.p, e.len);
        free_buf(&e);
        goto done;
    }
    if (!add_job(jid, ci)) {
        buf_t e = {0};
        bput_str(&e, jid); bput_str(&e, "too many jobs");
        client_queue_frame(c, CLI_ERROR, e.p, e.len);
        free_buf(&e);
        goto done;
    }
    if (cflags & 2) {
        job_t *nj = find_job(jid);
        if (nj)
            nj->state = KBOX_JOB_START_SUPPRESSED;
    }
    int sent;
    if (id[0]) {
        /* Client selected the job id, so the validated request payload already
         * has the exact AG_EXEC wire shape.  Forward it without rebuilding the
         * argv/env encoding. */
        sent = send_agent_frame(AG_EXEC, payload, plen);
    } else {
        sent = send_agent_exec(jid, (int)argc, argv, cwd, timeout, stdin_data,
                               (size_t)stdin_len, has_stdin, (int)envc, keys, vals);
    }
    if (sent < 0) {
        job_t *nj = find_job(jid);
        if (nj) remove_job(nj);
        buf_t e = {0};
        bput_str(&e, jid); bput_str(&e, "agent write failed");
        client_queue_frame(c, CLI_ERROR, e.p, e.len);
        free_buf(&e);
    }
    goto done;
err:
    {
        buf_t e = {0};
        bput_str(&e, id ? id : ""); bput_str(&e, "bad exec request");
        client_queue_frame(c, CLI_ERROR, e.p, e.len);
        free_buf(&e);
    }
done:
    if (argv) { for (uint32_t i = 0; i < argc; i++) free(argv[i]); free(argv); }
    if (keys) { for (uint32_t i = 0; i < envc; i++) free(keys[i]); free(keys); }
    if (vals) { for (uint32_t i = 0; i < envc; i++) free(vals[i]); free(vals); }
    free(stdin_data); free(id); free(cwd);
}

/* ---------- agent frames in main loop ---------- */
static void route_agent_frame(int type, const unsigned char *payload, size_t plen) {
    if (type == AG_BATCH_DONE) {
        rd_t r = {payload, plen, 0};
        char *id = NULL;
        if (rd_str(&r, &id) == 0) {
            job_t *job = find_job(id);
            if (job) {
                client_t *c = &g_clients[job->client];
                if (client_active(c)) client_queue_frame(c, CLI_BATCH_DONE, payload, plen);
                remove_job(job);
            }
            free(id);
        }
        return;
    }
    if (type == AG_PONG) {
        rd_t r = {payload, plen, 0};
        char *id = NULL;
        if (rd_str(&r, &id) == 0) {
            if (strcmp(id, "__heartbeat__") == 0) {
        g_last_pong = now_ms();
        g_heartbeat_state = KBOX_HB_HEALTHY;
    }
            free(id);
        }
        return;
    }
    if (type == AG_EXIT || type == AG_ERROR || type == AG_STARTED ||
        type == AG_STDOUT || type == AG_STDERR) {
        rd_t r = {payload, plen, 0};
        char *id = NULL;
        if (rd_str(&r, &id) < 0) return;
        job_t *job = find_job(id);
        if (job) {
            int suppress_started =
                (type == AG_STARTED && job->state == KBOX_JOB_START_SUPPRESSED);
            if (type == AG_STARTED)
                job->state = KBOX_JOB_RUNNING;
            if (!suppress_started) {
                client_t *c = &g_clients[job->client];
                if (client_active(c)) client_queue_frame(c, type, payload, plen);
            }
            if (type == AG_EXIT || type == AG_ERROR) remove_job(job);
        }
        free(id);
    }
}

static void handle_agent_read(void) {
    unsigned char tmp[65536];
    for (;;) {
        ssize_t n = read(g_kbox_out, tmp, sizeof(tmp));
        if (n > 0) {
            if (g_agent_inlen + (size_t)n > g_agent_incap) {
                size_t nc = g_agent_incap ? g_agent_incap * 2 : 65536;
                while (nc < g_agent_inlen + (size_t)n) nc *= 2;
                unsigned char *nb = realloc(g_agent_in, nc);
                if (!nb) return;
                g_agent_in = nb;
                g_agent_incap = nc;
            }
            memcpy(g_agent_in + g_agent_inlen, tmp, (size_t)n);
            g_agent_inlen += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n < 0 && errno == EINTR) continue;
        restart_kbox("kbox exited");
        return;
    }
    while (g_agent_inlen >= 5) {
        uint32_t plen = ((uint32_t)g_agent_in[0] << 24) |
                        ((uint32_t)g_agent_in[1] << 16) |
                        ((uint32_t)g_agent_in[2] << 8) | g_agent_in[3];
        int type = g_agent_in[4];
        if (plen > MAX_FRAME) { restart_kbox("bad agent frame"); return; }
        if (g_agent_inlen < 5 + (size_t)plen) break;
        route_agent_frame(type, g_agent_in + 5, plen);
        memmove(g_agent_in, g_agent_in + 5 + plen, g_agent_inlen - 5 - plen);
        g_agent_inlen -= 5 + (size_t)plen;
    }
}

/* ---------- client socket ---------- */
static void handle_client_read(int ci);

static void accept_clients(void) {
    for (;;) {
        int fd = accept(g_listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        int slot = -1;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (g_clients[i].state == KBOX_CLIENT_FREE) { slot = i; break; }
        }
        if (slot < 0) { close(fd); continue; }
        memset(&g_clients[slot], 0, sizeof(g_clients[slot]));
        g_clients[slot].fd = fd;
        g_clients[slot].state = KBOX_CLIENT_ACCEPTED;
        /* The request is often already queued in the socket buffer.  Read it
         * now instead of waiting for the next poll() iteration. */
        handle_client_read(slot);
    }
}

static void handle_client_read(int ci) {
    client_t *c = &g_clients[ci];
    if (c->state == KBOX_CLIENT_ACCEPTED)
        c->state = KBOX_CLIENT_READING;
    for (;;) {
        unsigned char tmp[65536];
        ssize_t n = recv(c->fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            if (c->inlen + (size_t)n > c->incap) {
                size_t nc = c->incap ? c->incap * 2 : 4096;
                while (nc < c->inlen + (size_t)n) nc *= 2;
                unsigned char *nb = realloc(c->in, nc);
                if (!nb) { close_client(ci); return; }
                c->in = nb;
                c->incap = nc;
            }
            memcpy(c->in + c->inlen, tmp, (size_t)n);
            c->inlen += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n < 0 && errno == EINTR) continue;
        close_client(ci);
        return;
    }
    while (client_active(c) && c->inlen >= 5) {
        uint32_t plen = ((uint32_t)c->in[0] << 24) |
                        ((uint32_t)c->in[1] << 16) |
                        ((uint32_t)c->in[2] << 8) | c->in[3];
        int type = c->in[4];
        if (plen > CLIENT_MAX_FRAME) { close_client(ci); return; }
        if (c->inlen < 5 + (size_t)plen) break;
        unsigned char *payload = malloc(plen + 1);
        if (!payload) { close_client(ci); return; }
        memcpy(payload, c->in + 5, plen);
        memmove(c->in, c->in + 5 + plen, c->inlen - 5 - plen);
        c->inlen -= 5 + (size_t)plen;
        handle_client_frame(ci, type, payload, plen);
        free(payload);
    }
}

/* ---------- setup ---------- */
static void init_config(void) {
    const char *e;
    if ((e = getenv("KBOX_D_BASE"))) snprintf(g_base, sizeof(g_base), "%s", e);
    if ((e = getenv("KBOX_D_ROOT"))) snprintf(g_root, sizeof(g_root), "%s", e);
    snprintf(g_kbox_bin, sizeof(g_kbox_bin), "%s/kbox", g_root);
    snprintf(g_image, sizeof(g_image), "%s/alpine.ext4", g_root);
    snprintf(g_untraced, sizeof(g_untraced), "%s/untraced-exec", g_base);
    snprintf(g_sweep, sizeof(g_sweep), "%s/orphan-sweep.sh", g_root);
    snprintf(g_agent_cmd, sizeof(g_agent_cmd), "/usr/libexec/kbox-agent");
    snprintf(g_sock, sizeof(g_sock), "%s/kboxd.sock", g_base);
    snprintf(g_lock, sizeof(g_lock), "%s/kboxd.sock.lock", g_base);
    snprintf(g_log_dir, sizeof(g_log_dir), "%s/logs", g_base);
    if ((e = getenv("KBOX_D_KBOX_BIN"))) snprintf(g_kbox_bin, sizeof(g_kbox_bin), "%s", e);
    if ((e = getenv("KBOX_D_IMAGE"))) snprintf(g_image, sizeof(g_image), "%s", e);
    if ((e = getenv("KBOX_D_UNTRACED"))) snprintf(g_untraced, sizeof(g_untraced), "%s", e);
    if ((e = getenv("KBOX_D_SWEEP"))) snprintf(g_sweep, sizeof(g_sweep), "%s", e);
    if ((e = getenv("KBOX_D_AGENT_CMD"))) snprintf(g_agent_cmd, sizeof(g_agent_cmd), "%s", e);
    if ((e = getenv("KBOX_D_SOCK"))) snprintf(g_sock, sizeof(g_sock), "%s", e);
    if ((e = getenv("KBOX_D_LOCK"))) snprintf(g_lock, sizeof(g_lock), "%s", e);
    else snprintf(g_lock, sizeof(g_lock), "%s.lock", g_sock);
    if ((e = getenv("KBOX_D_LOGDIR"))) snprintf(g_log_dir, sizeof(g_log_dir), "%s", e);
    if ((e = getenv("KBOX_D_NO_UNTRACED"))) g_no_untraced = atoi(e) != 0;
    if ((e = getenv("KBOX_D_HEARTBEAT_INTERVAL"))) g_hb_interval_ms = (uint64_t)(atof(e) * 1000.0);
    if ((e = getenv("KBOX_D_HEARTBEAT_TIMEOUT"))) g_hb_timeout_ms = (uint64_t)(atof(e) * 1000.0);
}

static int acquire_lock(void) {
    mkdir(g_base, 0755);
    g_lock_fd = open(g_lock, O_RDWR | O_CREAT, 0600);
    if (g_lock_fd < 0) return -1;
    if (flock(g_lock_fd, LOCK_EX | LOCK_NB) < 0) {
        logmsg("already running (lock held): %s", g_lock);
        return -1;
    }
    if (ftruncate(g_lock_fd, 0) != 0) { /* best effort */ }
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%d", (int)getpid());
    if (n > 0) write_all(g_lock_fd, buf, (size_t)n);
    return 0;
}

static int open_listener(void) {
    mkdir(g_base, 0755);
    unlink(g_sock);
    g_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_listen_fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(g_sock) >= sizeof(sa.sun_path)) {
        close(g_listen_fd);
        g_listen_fd = -1;
        return -1;
    }
    strcpy(sa.sun_path, g_sock);
    if (bind(g_listen_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(g_listen_fd);
        g_listen_fd = -1;
        return -1;
    }
    chmod(g_sock, 0600);
    if (listen(g_listen_fd, 64) < 0) {
        close(g_listen_fd);
        g_listen_fd = -1;
        return -1;
    }
    fcntl(g_listen_fd, F_SETFL, fcntl(g_listen_fd, F_GETFL) | O_NONBLOCK);
    return 0;
}

static void shutdown_daemon(void) {
    if (kboxd_kbox_ready()) send_agent_shutdown();
    fail_all_clients("daemon stopping");
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (client_active(&g_clients[i])) client_flush(&g_clients[i]);
    }
    for (int i = 0; i < MAX_CLIENTS; i++) close_client(i);
    terminate_kbox();
    if (g_listen_fd >= 0) { close(g_listen_fd); g_listen_fd = -1; }
    unlink(g_sock);
    free(g_agent_in);
    g_agent_in = NULL;
}

int main(void) {
    for (int i = 0; i < MAX_CLIENTS; i++) g_clients[i].fd = -1;
    init_config();
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    if (acquire_lock() < 0) return 1;
    prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    run_sweep_once();
    g_start_ms = now_ms();
    if (start_kbox() < 0) return 1;
    if (open_listener() < 0) {
        logmsg("cannot bind %s", g_sock);
        terminate_kbox();
        return 1;
    }
    while (!g_stop) {
        struct pollfd pfds[1 + MAX_CLIENTS + 2];
        int kinds[1 + MAX_CLIENTS + 2];
        int idxs[1 + MAX_CLIENTS + 2];
        nfds_t nf = 0;
        pfds[nf].fd = g_listen_fd; pfds[nf].events = POLLIN; pfds[nf].revents = 0;
        kinds[nf] = 0; idxs[nf] = -1; nf++;
        if (g_kbox_out >= 0) {
            pfds[nf].fd = g_kbox_out; pfds[nf].events = POLLIN; pfds[nf].revents = 0;
            kinds[nf] = 1; idxs[nf] = -1; nf++;
        }
        for (int i = 0; i < MAX_CLIENTS; i++) {
            client_t *c = &g_clients[i];
            if (!client_active(c)) continue;
            short ev = POLLIN;
            if (client_has_out(c)) ev |= POLLOUT;
            pfds[nf].fd = c->fd; pfds[nf].events = ev; pfds[nf].revents = 0;
            kinds[nf] = 2; idxs[nf] = i; nf++;
        }
        int pr = poll(pfds, nf, 50);
        if (pr < 0 && errno != EINTR) break;
        if (pr > 0) {
            for (nfds_t k = 0; k < nf; k++) {
                if (!pfds[k].revents) continue;
                if (kinds[k] == 0) {
                    accept_clients();
                } else if (kinds[k] == 1) {
                    handle_agent_read();
                    if (g_stop) break;
                } else if (kinds[k] == 2) {
                    int ci = idxs[k];
                    client_t *c = &g_clients[ci];
                    if (!client_active(c)) continue;
                    if (pfds[k].revents & (POLLIN | POLLHUP | POLLERR))
                        handle_client_read(ci);
                    if (client_active(&g_clients[ci]) && client_has_out(&g_clients[ci]))
                        client_flush(&g_clients[ci]);
                }
            }
        }
        if (g_stop) break;
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (client_active(&g_clients[i]) && client_has_out(&g_clients[i]))
                client_flush(&g_clients[i]);
        if (g_kbox_pid > 0) {
            int st = 0;
            pid_t r = waitpid(g_kbox_pid, &st, WNOHANG);
            if (r == g_kbox_pid) {
                g_kbox_pid = -1;
                restart_kbox("kbox exited");
                continue;
            }
        }
        if (kboxd_kbox_ready() && g_kbox_pid > 0) {
            uint64_t now = now_ms();
            if (g_hb_interval_ms > 0 && now - g_last_ping >= g_hb_interval_ms) {
                g_heartbeat_state = KBOX_HB_PING_SENT;
                send_agent_ping("__heartbeat__");
                g_last_ping = now;
            }
            if (g_hb_timeout_ms > 0 && now - g_last_pong > g_hb_timeout_ms) {
                g_heartbeat_state = KBOX_HB_TIMED_OUT;
                restart_kbox("agent heartbeat timeout");
                continue;
            }
        }
    }
    shutdown_daemon();
    return 0;
}
