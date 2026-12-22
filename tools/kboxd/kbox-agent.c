/* SPDX-License-Identifier: MIT */
/*
 * kbox-agent — guest PID 1 resident command runner (static musl).
 *
 * Binary protocol on stdin/stdout:
 *   [u32 big-endian payload_len][u8 type][payload bytes]
 *
 * Requests (host -> agent):
 *   EXEC(id, cwd, timeout_ms, stdin_len_or_NONE, stdin, argc, argv..., envc,
 *        key,value...)
 *   CANCEL(id), PING(id), SHUTDOWN()
 * Responses (agent -> host):
 *   READY(uname, pid), STARTED(id,pid), STDOUT(id,data), STDERR(id,data),
 *   EXIT(id, code, signal, flags), ERROR(id,msg), PONG(id,pid)
 *
 * Uses fork()+execve() directly; subreaper + KBOX_AGENT_JOB marker for cleanup
 * (killpg is not translatable for vpids in kbox).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
    MSG_EXEC = 1,
    MSG_CANCEL = 2,
    MSG_PING = 3,
    MSG_SHUTDOWN = 4,
    MSG_READY = 10,
    MSG_STARTED = 11,
    MSG_STDOUT = 12,
    MSG_STDERR = 13,
    MSG_EXIT = 14,
    MSG_ERROR = 15,
    MSG_PONG = 16,
    MSG_BATCH = 20,
    MSG_BATCH_DONE = 21,
};

#define MAX_FRAME (64u * 1024u * 1024u)
#define PROTO_IN_FD 20000
#define PROTO_OUT_FD 20001
#define SIGCHLD_IN_FD 20002
#define SIGCHLD_OUT_FD 20003
#define MAX_JOBS 128
#define STDIN_NONE 0xffffffffu
#define JOB_MARKER "KBOX_AGENT_JOB"
#define CHUNK 65536

typedef struct {
    unsigned char *p;
    size_t len, cap;
} buf_t;

static int g_stop = 0;
static int g_proto_in = 0;
static int g_proto_out = 1;
static int g_devnull_fd = -1;
static volatile sig_atomic_t g_sigchld_fd = -1;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

/* Wake the main poll() immediately when a job child exits.  Without this,
 * silent jobs (/bin/true, sleep N) are only noticed at the 20ms poll timeout,
 * which adds ~0-20ms to every kboxctl exec round trip. */
static void on_sigchld(int sig) {
    (void)sig;
    int saved = errno;
    if (g_sigchld_fd >= 0) {
        char c = 'x';
        ssize_t r = write((int)g_sigchld_fd, &c, 1);
        (void)r;
    }
    errno = saved;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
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
    if (n > MAX_FRAME) n = MAX_FRAME;
    bput_u32(b, (uint32_t)n);
    if (n) bput(b, s, n);
}

static void send_frame(int type, const unsigned char *payload, size_t len) {
    unsigned char hdr[5];
    hdr[0] = (unsigned char)(len >> 24);
    hdr[1] = (unsigned char)(len >> 16);
    hdr[2] = (unsigned char)(len >> 8);
    hdr[3] = (unsigned char)len;
    hdr[4] = (unsigned char)type;
    if (len <= 256) {
        unsigned char tmp[5 + 256];
        memcpy(tmp, hdr, 5);
        if (len) memcpy(tmp + 5, payload, len);
        write_all(g_proto_out, tmp, 5 + len);
        return;
    }
    write_all(g_proto_out, hdr, 5);
    if (len) write_all(g_proto_out, payload, len);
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

static int rd_str_alloc(rd_t *r, char **out) {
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

static int rd_bytes_alloc(rd_t *r, uint32_t n, unsigned char **out) {
    if (n > r->len - r->off) return -1;
    unsigned char *p = malloc((size_t)n + 1);
    if (!p) return -1;
    if (n) memcpy(p, r->p + r->off, n);
    p[n] = 0;
    r->off += n;
    *out = p;
    return 0;
}


static void send_error(const char *id, const char *msg) {
    buf_t b = {0};
    bput_str(&b, id ? id : "");
    bput_str(&b, msg ? msg : "error");
    send_frame(MSG_ERROR, b.p, b.len);
    free_buf(&b);
}

/* ---------- jobs ---------- */
enum kbox_agent_job_state {
    KBOX_AGENT_JOB_FREE = 0,
    KBOX_AGENT_JOB_PREPARING,
    KBOX_AGENT_JOB_RUNNING,
    KBOX_AGENT_JOB_TERMINATING,
    KBOX_AGENT_JOB_KILLING,
    KBOX_AGENT_JOB_REAPED,
    KBOX_AGENT_JOB_DRAINING,
    KBOX_AGENT_JOB_FINISHED,
};

enum kbox_agent_batch_state {
    KBOX_AGENT_BATCH_FREE = 0,
    KBOX_AGENT_BATCH_ACTIVE,
    KBOX_AGENT_BATCH_ADVANCING,
    KBOX_AGENT_BATCH_DONE,
};

enum kbox_agent_eof_flags {
    KBOX_AGENT_EOF_OUT = 1,
    KBOX_AGENT_EOF_ERR = 2,
    KBOX_AGENT_EOF_BOTH = 3,
};

typedef struct {
    char *id;
    pid_t pid;
    int status;
    int stdin_fd;
    unsigned char *stdin_data;
    size_t stdin_len, stdin_off;
    int out_fd, err_fd;
    enum kbox_agent_eof_flags eof_mask;
    int deadline_set;
    uint64_t deadline_ms;
    uint64_t kill_ms;
    int timed_out;
    int cancelled;
    int post_kill;
    int exit_seen;
    uint64_t exit_seen_ms;
    int batch_slot;
    enum kbox_agent_job_state state;
} job_t;

static inline void agent_job_transition(job_t *job,
                                        enum kbox_agent_job_state next)
{
    if (job)
        job->state = next;
}

static inline int agent_job_reaped(const job_t *job)
{
    return job && (job->state == KBOX_AGENT_JOB_REAPED ||
                   job->state == KBOX_AGENT_JOB_DRAINING ||
                   job->state == KBOX_AGENT_JOB_FINISHED);
}

#define MAX_BATCHES 16
#define MAX_BATCH_CMDS 64
typedef struct {
    char *id;
    int count;
    int next;
    buf_t payloads[MAX_BATCH_CMDS];
    char *ids[MAX_BATCH_CMDS];
    enum kbox_agent_batch_state state;
} batch_t;
static batch_t g_batches[MAX_BATCHES];
static void batch_advance(int slot, int code, unsigned char flags);

static job_t g_jobs[MAX_JOBS];

static job_t *find_job_id(const char *id) {
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g_jobs[i].state != KBOX_AGENT_JOB_FREE &&
            strcmp(g_jobs[i].id, id) == 0)
            return &g_jobs[i];
    }
    return NULL;
}

static job_t *find_job_pid(pid_t pid) {
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g_jobs[i].state != KBOX_AGENT_JOB_FREE && g_jobs[i].pid == pid)
            return &g_jobs[i];
    }
    return NULL;
}

static job_t *alloc_job(void) {
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g_jobs[i].state == KBOX_AGENT_JOB_FREE) {
            memset(&g_jobs[i], 0, sizeof(g_jobs[i]));
            g_jobs[i].stdin_fd = -1;
            g_jobs[i].out_fd = -1;
            g_jobs[i].err_fd = -1;
            g_jobs[i].batch_slot = -1;
            g_jobs[i].state = KBOX_AGENT_JOB_PREPARING;
            return &g_jobs[i];
        }
    }
    return NULL;
}

static void close_fd(int *fd) {
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static char *read_file_alloc(const char *path, size_t *out_len, size_t max_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    size_t cap = 1024, len = 0;
    char *buf = malloc(cap + 1);
    if (!buf) { close(fd); return NULL; }
    while (len < max_len) {
        if (len == cap) {
            cap *= 2;
            if (cap > max_len) cap = max_len;
            char *nb = realloc(buf, cap + 1);
            if (!nb) { free(buf); close(fd); return NULL; }
            buf = nb;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = 0;
    if (out_len) *out_len = len;
    return buf;
}

typedef struct {
    pid_t pid, ppid;
    int match;
} proc_ent_t;

static int read_ppid(pid_t pid, pid_t *ppid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    size_t len = 0;
    char *s = read_file_alloc(path, &len, 8192);
    if (!s) return -1;
    char *rp = strrchr(s, ')');
    if (!rp) { free(s); return -1; }
    char state;
    int pp = 0;
    if (sscanf(rp + 2, "%c %d", &state, &pp) != 2) {
        free(s);
        return -1;
    }
    free(s);
    *ppid = (pid_t)pp;
    return 0;
}

static int marker_matches(pid_t pid, const char *jid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
    size_t len = 0;
    char *s = read_file_alloc(path, &len, 262144);
    if (!s) return 0;
    char want[512];
    snprintf(want, sizeof(want), "%s=%s", JOB_MARKER, jid);
    size_t wlen = strlen(want);
    int match = 0;
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && s[i] != 0) i++;
        if (i - start == wlen && memcmp(s + start, want, wlen) == 0) {
            match = 1;
            break;
        }
        i++;
    }
    free(s);
    return match;
}

/* Collect pids belonging to a job (marker + descendants). Caller frees. */
static size_t collect_job_pids(job_t *job, pid_t **out) {
    proc_ent_t *ents = NULL;
    size_t n = 0, cap = 0;
    DIR *d = opendir("/proc");
    if (!d) { *out = NULL; return 0; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!de->d_name[0] || strspn(de->d_name, "0123456789") != strlen(de->d_name))
            continue;
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid <= 1) continue;
        pid_t ppid;
        if (read_ppid(pid, &ppid) < 0) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 64;
            proc_ent_t *ne = realloc(ents, cap * sizeof(*ents));
            if (!ne) break;
            ents = ne;
        }
        ents[n].pid = pid;
        ents[n].ppid = ppid;
        ents[n].match = marker_matches(pid, job->id);
        n++;
    }
    closedir(d);
    pid_t *pids = malloc((n + 2) * sizeof(pid_t));
    size_t np = 0;
    if (!pids) { free(ents); *out = NULL; return 0; }
    if (!agent_job_reaped(job) && job->pid > 1) pids[np++] = job->pid;
    for (size_t i = 0; i < n; i++) {
        if (ents[i].match) {
            int dup = 0;
            for (size_t k = 0; k < np; k++) if (pids[k] == ents[i].pid) dup = 1;
            if (!dup) pids[np++] = ents[i].pid;
        }
    }
    int changed = 1;
    while (changed) {
        changed = 0;
        for (size_t i = 0; i < n; i++) {
            int parent_in = 0;
            for (size_t k = 0; k < np; k++) if (pids[k] == ents[i].ppid) parent_in = 1;
            if (!parent_in) continue;
            int dup = 0;
            for (size_t k = 0; k < np; k++) if (pids[k] == ents[i].pid) dup = 1;
            if (!dup) {
                if (np < n + 2) pids[np++] = ents[i].pid;
                changed = 1;
            }
        }
    }
    free(ents);
    pid_t self = getpid();
    size_t w = 0;
    for (size_t i = 0; i < np; i++) {
        if (pids[i] > 1 && pids[i] != self) pids[w++] = pids[i];
    }
    *out = pids;
    return w;
}

static void signal_job(job_t *job, int sig) {
    pid_t *pids = NULL;
    size_t n = collect_job_pids(job, &pids);
    for (size_t i = 0; i < n; i++) kill(pids[i], sig);
    free(pids);
}

static void begin_kill(job_t *job, int timed_out, int cancelled) {
    if (timed_out) job->timed_out = 1;
    if (cancelled) job->cancelled = 1;
    if (job->state < KBOX_AGENT_JOB_TERMINATING) {
        agent_job_transition(job, KBOX_AGENT_JOB_TERMINATING);
        signal_job(job, SIGTERM);
        job->kill_ms = now_ms() + 500;
    }
}

static void finish_job(job_t *job) {
    int code = -1, sig = 0;
    agent_job_transition(job, KBOX_AGENT_JOB_FINISHED);
    if (WIFEXITED(job->status)) code = WEXITSTATUS(job->status);
    else if (WIFSIGNALED(job->status)) sig = WTERMSIG(job->status);
    buf_t b = {0};
    bput_str(&b, job->id);
    bput_u32(&b, (uint32_t)(int32_t)code);
    bput_u32(&b, (uint32_t)sig);
    unsigned char flags = (unsigned char)((job->timed_out ? 1 : 0) |
                                          (job->cancelled ? 2 : 0));
    bput(&b, &flags, 1);
    send_frame(MSG_EXIT, b.p, b.len);
    free_buf(&b);
    int batch_slot = job->batch_slot;
    close_fd(&job->out_fd);
    close_fd(&job->err_fd);
    close_fd(&job->stdin_fd);
    free(job->stdin_data);
    free(job->id);
    memset(job, 0, sizeof(*job));
    job->stdin_fd = job->out_fd = job->err_fd = -1;
    job->batch_slot = -1;
    if (batch_slot >= 0)
        batch_advance(batch_slot, code, flags);
}

static void reap_all(void) {
    for (;;) {
        int st = 0;
        pid_t p = waitpid(-1, &st, WNOHANG);
        if (p <= 0) {
            if (p < 0 && errno == EINTR) continue;
            break;
        }
        job_t *job = find_job_pid(p);
        if (job) {
            job->status = st;
            agent_job_transition(job, KBOX_AGENT_JOB_REAPED);
        }
    }
}

static void check_jobs(void) {
    uint64_t now = now_ms();
    for (int i = 0; i < MAX_JOBS; i++) {
        job_t *job = &g_jobs[i];
        if (job->state == KBOX_AGENT_JOB_FREE) continue;
        if (job->deadline_set && job->state < KBOX_AGENT_JOB_TERMINATING &&
            now >= job->deadline_ms)
            begin_kill(job, 1, 0);
        if (job->state == KBOX_AGENT_JOB_TERMINATING && now >= job->kill_ms) {
            agent_job_transition(job, KBOX_AGENT_JOB_KILLING);
            signal_job(job, SIGKILL);
        }
        if (agent_job_reaped(job)) {
            if (!job->exit_seen) {
                job->exit_seen = 1;
                job->exit_seen_ms = now;
                close_fd(&job->stdin_fd);
            }
            if (job->eof_mask == KBOX_AGENT_EOF_BOTH) {
                finish_job(job);
                continue;
            }
            agent_job_transition(job, KBOX_AGENT_JOB_DRAINING);
            if (!job->post_kill && now >= job->exit_seen_ms + 50) {
                job->post_kill = 1;
                signal_job(job, SIGKILL);
            }
        }
    }
}

/* ---------- environment / spawn ---------- */
static char *env_value(char **envp, const char *key) {
    size_t klen = strlen(key);
    for (size_t i = 0; envp[i]; i++) {
        if (strncmp(envp[i], key, klen) == 0 && envp[i][klen] == '=') {
            return envp[i] + klen + 1;
        }
    }
    return NULL;
}

static char *resolve_prog(char **envp, const char *prog) {
    if (strchr(prog, '/')) return strdup(prog);
    const char *path = env_value(envp, "PATH");
    if (!path || !*path) path = "/usr/bin:/bin";
    char *copy = strdup(path);
    if (!copy) return strdup(prog);
    char *save = NULL;
    char *tok = strtok_r(copy, ":", &save);
    while (tok) {
        char cand[1024];
        snprintf(cand, sizeof(cand), "%s/%s", tok[0] ? tok : ".", prog);
        if (access(cand, X_OK) == 0) {
            free(copy);
            return strdup(cand);
        }
        tok = strtok_r(NULL, ":", &save);
    }
    free(copy);
    return strdup(prog);
}

static char **build_env(char *const *base_env, char **kv, size_t nkv, const char *jid) {
    size_t base_n = 0;
    while (base_env && base_env[base_n]) base_n++;
    char **out = calloc(base_n + nkv + 3, sizeof(char *));
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < base_n; i++) {
        const char *e = base_env[i];
        const char *eq = strchr(e, '=');
        size_t klen = eq ? (size_t)(eq - e) : strlen(e);
        int overridden = 0;
        if (klen == strlen(JOB_MARKER) && strncmp(e, JOB_MARKER, klen) == 0)
            overridden = 1;
        for (size_t k = 0; k < nkv && !overridden; k++) {
            const char *keq = strchr(kv[k], '=');
            size_t kk = keq ? (size_t)(keq - kv[k]) : strlen(kv[k]);
            if (kk == klen && strncmp(kv[k], e, klen) == 0) overridden = 1;
        }
        if (!overridden) out[o++] = strdup(e);
    }
    for (size_t k = 0; k < nkv; k++) out[o++] = strdup(kv[k]);
    char mark[512];
    snprintf(mark, sizeof(mark), "%s=%s", JOB_MARKER, jid);
    out[o++] = strdup(mark);
    out[o] = NULL;
    return out;
}

static void free_env(char **envp) {
    if (!envp) return;
    for (size_t i = 0; envp[i]; i++) free(envp[i]);
    free(envp);
}

/* Create a close-on-exec pipe in one syscall.  The previous pipe()+fcntl()
 * pair cost two extra guest syscalls per pipe on every job. */
static int pipe_cloexec(int p[2]) {
    return pipe2(p, O_CLOEXEC);
}

static void handle_exec(rd_t *r) {
    char *id = NULL, *cwd = NULL;
    uint32_t timeout_ms = 0, stdin_len = 0, argc = 0, envc = 0;
    unsigned char *stdin_data = NULL;
    char **argv = NULL, **kv = NULL;
    char **envp = NULL;
    char *prog = NULL;
    job_t *job = NULL;
    int has_stdin = 0;

    if (rd_str_alloc(r, &id) < 0) goto bad;
    if (rd_str_alloc(r, &cwd) < 0) goto bad;
    if (rd_u32(r, &timeout_ms) < 0) goto bad;
    if (rd_u32(r, &stdin_len) < 0) goto bad;
    if (stdin_len != STDIN_NONE) {
        has_stdin = 1;
        if (rd_bytes_alloc(r, stdin_len, &stdin_data) < 0) goto bad;
    }
    if (rd_u32(r, &argc) < 0 || argc == 0 || argc > 4096) goto bad;
    argv = calloc((size_t)argc + 1, sizeof(char *));
    if (!argv) goto bad;
    for (uint32_t i = 0; i < argc; i++) {
        if (rd_str_alloc(r, &argv[i]) < 0) goto bad;
    }
    if (rd_u32(r, &envc) < 0 || envc > 2048) goto bad;
    kv = calloc((size_t)envc + 1, sizeof(char *));
    if (!kv) goto bad;
    for (uint32_t i = 0; i < envc; i++) {
        char *k = NULL, *v = NULL;
        if (rd_str_alloc(r, &k) < 0) goto bad;
        if (rd_str_alloc(r, &v) < 0) { free(k); goto bad; }
        size_t kl = strlen(k), vl = strlen(v);
        kv[i] = malloc(kl + vl + 2);
        if (!kv[i]) { free(k); free(v); goto bad; }
        memcpy(kv[i], k, kl);
        kv[i][kl] = '=';
        memcpy(kv[i] + kl + 1, v, vl + 1);
        free(k); free(v);
    }
    if (find_job_id(id)) {
        send_error(id, "duplicate job id");
        goto done;
    }
    job = alloc_job();
    if (!job) {
        send_error(id, "too many jobs");
        goto done;
    }
    job->id = strdup(id);
    if (!job->id) {
        send_error(id, "out of memory");
        agent_job_transition(job, KBOX_AGENT_JOB_FREE);
        goto done;
    }
    envp = build_env(environ, kv, envc, id);
    if (!envp) {
        send_error(id, "out of memory");
        free(job->id); job->id = NULL;
        agent_job_transition(job, KBOX_AGENT_JOB_FREE);
        goto done;
    }
    prog = resolve_prog(envp, argv[0]);
    job->stdin_fd = job->out_fd = job->err_fd = -1;

    int in_r[2] = {-1, -1}, out_p[2] = {-1, -1}, err_p[2] = {-1, -1};
    if (has_stdin && pipe_cloexec(in_r) < 0) { send_error(id, "pipe"); goto abort_job; }
    if (pipe_cloexec(out_p) < 0) { send_error(id, "pipe"); goto abort_job; }
    if (pipe_cloexec(err_p) < 0) { send_error(id, "pipe"); goto abort_job; }

    pid_t pid = fork();
    if (pid < 0) {
        send_error(id, "fork");
        goto abort_job;
    }
    if (pid == 0) {
        /* child */
        if (has_stdin) dup2(in_r[0], 0);
        else if (g_devnull_fd >= 0) dup2(g_devnull_fd, 0);
        else {
            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) {
                dup2(dn, 0);
                if (dn > 2) close(dn);
            }
        }
        dup2(out_p[1], 1);
        dup2(err_p[1], 2);
        /* All agent-owned descriptors (protocol/flags, self-pipe, other jobs'
         * pipes, stdio) are FD_CLOEXEC; dup2 cleared it for 0/1/2.  No
         * 1000-iteration close loop is needed. */
        if (chdir(cwd) != 0) {
            dprintf(2, "kbox-agent: chdir %s: %s\n", cwd, strerror(errno));
            _exit(127);
        }
        execve(prog, argv, envp);
        dprintf(2, "kbox-agent: execve %s: %s\n", prog, strerror(errno));
        _exit(127);
    }
    /* parent */
    /* Tell the client the job started before doing pipe cleanup/bookkeeping:
     * the STARTED frame then travels to kboxd/kboxctl concurrently with the
     * remaining agent-side setup.  The job is already in the agent table and
     * pid is known; SIGCHLD cannot be processed until this function returns. */
    {
        buf_t sb = {0};
        bput_str(&sb, id);
        bput_u32(&sb, (uint32_t)pid);
        send_frame(MSG_STARTED, sb.p, sb.len);
        free_buf(&sb);
    }
    if (has_stdin) close(in_r[0]);
    close(out_p[1]);
    close(err_p[1]);
    job->pid = pid;
    agent_job_transition(job, KBOX_AGENT_JOB_RUNNING);
    job->out_fd = out_p[0];
    job->err_fd = err_p[0];
    /* read_job_pipe() is only called after poll() reports POLLIN/HUP on these
     * read ends, so a nonblocking fcntl is unnecessary (and cost four guest
     * fcntl syscalls per job). */
    if (timeout_ms > 0) {
        job->deadline_set = 1;
        job->deadline_ms = now_ms() + timeout_ms;
    }
    if (has_stdin) {
        job->stdin_data = stdin_data;
        stdin_data = NULL;
        job->stdin_len = stdin_len;
        job->stdin_off = 0;
        if (stdin_len == 0) {
            close(in_r[1]);
        } else {
            job->stdin_fd = in_r[1];
            fcntl(job->stdin_fd, F_SETFL, fcntl(job->stdin_fd, F_GETFL) | O_NONBLOCK);
        }
    }
    goto done;

abort_job:
    if (in_r[0] >= 0) close(in_r[0]);
    if (in_r[1] >= 0) close(in_r[1]);
    if (out_p[0] >= 0) close(out_p[0]);
    if (out_p[1] >= 0) close(out_p[1]);
    if (err_p[0] >= 0) close(err_p[0]);
    if (err_p[1] >= 0) close(err_p[1]);
    agent_job_transition(job, KBOX_AGENT_JOB_FREE);
    free(job->id);
    job->id = NULL;

bad:
done:
    if (argv) {
        for (uint32_t i = 0; i < argc; i++) free(argv[i]);
        free(argv);
    }
    if (kv) {
        for (uint32_t i = 0; i < envc; i++) free(kv[i]);
        free(kv);
    }
    free_env(envp);
    free(prog);
    free(stdin_data);
    free(id);
    free(cwd);
}

static void free_batch(int slot) {
    batch_t *b = &g_batches[slot];
    for (int i = 0; i < b->count && i < MAX_BATCH_CMDS; i++) {
        free_buf(&b->payloads[i]);
        free(b->ids[i]);
    }
    free(b->id);
    memset(b, 0, sizeof(*b));
    b->state = KBOX_AGENT_BATCH_FREE;
}

static void send_batch_done(int slot, int code, unsigned char flags) {
    batch_t *b = &g_batches[slot];
    buf_t f = {0};
    bput_str(&f, b->id ? b->id : "");
    bput_u32(&f, (uint32_t)(int32_t)code);
    bput(&f, &flags, 1);
    send_frame(MSG_BATCH_DONE, f.p, f.len);
    free_buf(&f);
}

static void batch_advance(int slot, int code, unsigned char flags) {
    if (slot < 0 || slot >= MAX_BATCHES ||
        g_batches[slot].state == KBOX_AGENT_BATCH_FREE)
        return;
    batch_t *b = &g_batches[slot];
    b->state = KBOX_AGENT_BATCH_ADVANCING;
    if (code != 0 || flags != 0) {
        send_batch_done(slot, code, flags);
        b->state = KBOX_AGENT_BATCH_DONE;
        free_batch(slot);
        return;
    }
    b->next++;
    if (b->next >= b->count) {
        send_batch_done(slot, 0, 0);
        b->state = KBOX_AGENT_BATCH_DONE;
        free_batch(slot);
        return;
    }
    const char *id = b->ids[b->next];
    rd_t er = {b->payloads[b->next].p, b->payloads[b->next].len, 0};
    handle_exec(&er);
    job_t *job = find_job_id(id);
    if (job) {
        job->batch_slot = slot;
        b->state = KBOX_AGENT_BATCH_ACTIVE;
    } else {
        send_batch_done(slot, 1, 0);
        b->state = KBOX_AGENT_BATCH_DONE;
        free_batch(slot);
    }
}

static void handle_batch(rd_t *r) {
    char *batch_id = NULL, *cwd = NULL;
    uint32_t timeout_ms = 0, envc = 0, count = 0;
    char **keys = NULL, **vals = NULL;
    int slot = -1;
    char idbuf[256];

    if (rd_str_alloc(r, &batch_id) < 0) goto bad;
    if (rd_str_alloc(r, &cwd) < 0) goto bad;
    if (rd_u32(r, &timeout_ms) < 0) goto bad;
    if (rd_u32(r, &envc) < 0 || envc > 2048) goto bad;
    keys = calloc((size_t)envc + 1, sizeof(char *));
    vals = calloc((size_t)envc + 1, sizeof(char *));
    if (!keys || !vals) goto bad;
    for (uint32_t i = 0; i < envc; i++) {
        if (rd_str_alloc(r, &keys[i]) < 0 || rd_str_alloc(r, &vals[i]) < 0) goto bad;
    }
    if (rd_u32(r, &count) < 0 || count == 0 || count > MAX_BATCH_CMDS) goto bad;
    if (strlen(batch_id) + 4 > sizeof(idbuf)) {
        send_error(batch_id, "batch id too long");
        goto done;
    }
    for (int i = 0; i < MAX_BATCHES; i++) {
        if (g_batches[i].state == KBOX_AGENT_BATCH_FREE) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        send_error(batch_id, "too many batches");
        goto done;
    }
    batch_t *b = &g_batches[slot];
    memset(b, 0, sizeof(*b));
    b->id = strdup(batch_id);
    b->count = (int)count;
    if (!b->id) goto bad;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t argc = 0;
        if (rd_u32(r, &argc) < 0 || argc == 0 || argc > 4096) {
            free_batch(slot);
            goto bad;
        }
        char **argv = calloc((size_t)argc + 1, sizeof(char *));
        if (!argv) { free_batch(slot); goto bad; }
        int ok = 1;
        for (uint32_t a = 0; a < argc; a++) {
            if (rd_str_alloc(r, &argv[a]) < 0) { ok = 0; break; }
        }
        if (!ok) {
            for (uint32_t a = 0; a < argc; a++) free(argv[a]);
            free(argv);
            free_batch(slot);
            goto bad;
        }
        snprintf(idbuf, sizeof(idbuf), "%s:%u", batch_id, i);
        buf_t p = {0};
        bput_str(&p, idbuf);
        bput_str(&p, cwd);
        bput_u32(&p, timeout_ms);
        bput_u32(&p, 0xffffffffu);
        bput_u32(&p, argc);
        for (uint32_t a = 0; a < argc; a++) bput_str(&p, argv[a]);
        bput_u32(&p, envc);
        for (uint32_t e = 0; e < envc; e++) {
            bput_str(&p, keys[e]);
            bput_str(&p, vals[e]);
        }
        for (uint32_t a = 0; a < argc; a++) free(argv[a]);
        free(argv);
        b->payloads[i] = p;
        b->ids[i] = strdup(idbuf);
        if (!b->ids[i]) { free_batch(slot); goto bad; }
    }
    b->state = KBOX_AGENT_BATCH_ACTIVE;
    b->next = 0;
    /* start first command */
    {
        rd_t er = {b->payloads[0].p, b->payloads[0].len, 0};
        handle_exec(&er);
        job_t *job = find_job_id(b->ids[0]);
        if (job) {
            job->batch_slot = slot;
        } else {
            send_batch_done(slot, 1, 0);
            b->state = KBOX_AGENT_BATCH_DONE;
            free_batch(slot);
        }
    }
    goto done;
bad:
    if (slot >= 0 && slot < MAX_BATCHES &&
        g_batches[slot].state != KBOX_AGENT_BATCH_FREE)
        free_batch(slot);
    send_error(batch_id ? batch_id : "", "bad batch");
done:
    if (keys) { for (uint32_t i = 0; i < envc; i++) free(keys[i]); free(keys); }
    if (vals) { for (uint32_t i = 0; i < envc; i++) free(vals[i]); free(vals); }
    free(batch_id);
    free(cwd);
}

static void handle_cancel(rd_t *r) {
    char *id = NULL;
    if (rd_str_alloc(r, &id) < 0) return;
    job_t *job = find_job_id(id);
    if (job) begin_kill(job, 0, 1);
    free(id);
}

static void handle_ping(rd_t *r) {
    char *id = NULL;
    if (rd_str_alloc(r, &id) < 0) return;
    buf_t b = {0};
    bput_str(&b, id ? id : "");
    bput_u32(&b, (uint32_t)getpid());
    send_frame(MSG_PONG, b.p, b.len);
    free_buf(&b);
    free(id);
}

static void dispatch_frame(int type, const unsigned char *payload, size_t len) {
    rd_t r = {payload, len, 0};
    switch (type) {
    case MSG_EXEC:
        handle_exec(&r);
        break;
    case MSG_CANCEL:
        handle_cancel(&r);
        break;
    case MSG_PING:
        handle_ping(&r);
        break;
    case MSG_BATCH:
        handle_batch(&r);
        break;
    case MSG_SHUTDOWN:
        g_stop = 1;
        break;
    default:
        break;
    }
}

static int read_job_pipe(job_t *job, int which) {
    int *fdp = (which == 1) ? &job->out_fd : &job->err_fd;
    enum kbox_agent_eof_flags eof_bit =
        (which == 1) ? KBOX_AGENT_EOF_OUT : KBOX_AGENT_EOF_ERR;
    if (*fdp < 0) return 0;
    unsigned char buf[CHUNK];
    ssize_t n = read(*fdp, buf, sizeof(buf));
    if (n > 0) {
        buf_t b = {0};
        bput_str(&b, job->id);
        bput(&b, buf, (size_t)n);
        send_frame(which == 1 ? MSG_STDOUT : MSG_STDERR, b.p, b.len);
        free_buf(&b);
        return 0;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return 0;
    job->eof_mask |= eof_bit;
    close(*fdp);
    *fdp = -1;
    return 0;
}

static void write_job_stdin(job_t *job) {
    if (job->stdin_fd < 0) return;
    if (job->stdin_off >= job->stdin_len) {
        close_fd(&job->stdin_fd);
        return;
    }
    ssize_t n = write(job->stdin_fd, job->stdin_data + job->stdin_off,
                      job->stdin_len - job->stdin_off);
    if (n > 0) {
        job->stdin_off += (size_t)n;
        if (job->stdin_off >= job->stdin_len) close_fd(&job->stdin_fd);
        return;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return;
    close_fd(&job->stdin_fd);
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    /* Job children may dup2(file, 0/1) and kbox's low-FD table is global;
     * move the protocol channel to mid-range high FDs so jobs cannot
     * overwrite the agent's stdin/stdout mapping. */
    if (dup2(0, PROTO_IN_FD) >= 0 && dup2(1, PROTO_OUT_FD) >= 0) {
        g_proto_in = PROTO_IN_FD;
        g_proto_out = PROTO_OUT_FD;
        fcntl(PROTO_IN_FD, F_SETFD, FD_CLOEXEC);
        fcntl(PROTO_OUT_FD, F_SETFD, FD_CLOEXEC);
    }
    fcntl(g_proto_in, F_SETFL, fcntl(g_proto_in, F_GETFL) | O_NONBLOCK);
    g_devnull_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

    /* Self-pipe for SIGCHLD: job exit must interrupt poll() immediately. */
    {
        int sp[2];
        if (pipe(sp) == 0) {
            int rfd = sp[0], wfd = sp[1];
            if (rfd != SIGCHLD_IN_FD) {
                if (dup2(rfd, SIGCHLD_IN_FD) >= 0) close(rfd);
                rfd = SIGCHLD_IN_FD;
            }
            if (wfd != SIGCHLD_OUT_FD) {
                if (dup2(wfd, SIGCHLD_OUT_FD) >= 0) close(wfd);
                wfd = SIGCHLD_OUT_FD;
            }
            if (rfd == SIGCHLD_IN_FD && wfd == SIGCHLD_OUT_FD) {
                fcntl(SIGCHLD_IN_FD, F_SETFD, FD_CLOEXEC);
                fcntl(SIGCHLD_OUT_FD, F_SETFD, FD_CLOEXEC);
                fcntl(SIGCHLD_IN_FD, F_SETFL,
                      fcntl(SIGCHLD_IN_FD, F_GETFL) | O_NONBLOCK);
                fcntl(SIGCHLD_OUT_FD, F_SETFL,
                      fcntl(SIGCHLD_OUT_FD, F_GETFL) | O_NONBLOCK);
                g_sigchld_fd = SIGCHLD_OUT_FD;
            }
        }
        struct sigaction csa;
        memset(&csa, 0, sizeof(csa));
        csa.sa_handler = on_sigchld;
        sigemptyset(&csa.sa_mask);
        csa.sa_flags = SA_NOCLDSTOP | SA_RESTART;
        sigaction(SIGCHLD, &csa, NULL);
    }

    struct utsname un;
    const char *rel = "unknown";
    if (uname(&un) == 0) rel = un.release;
    {
        buf_t b = {0};
        bput_str(&b, rel);
        bput_u32(&b, (uint32_t)getpid());
        send_frame(MSG_READY, b.p, b.len);
        free_buf(&b);
    }

    unsigned char *inbuf = NULL;
    size_t inlen = 0, incap = 0;
    while (!g_stop) {
        struct pollfd pfds[2 + MAX_JOBS * 3];
        int map_job[2 + MAX_JOBS * 3];
        int map_kind[2 + MAX_JOBS * 3];
        nfds_t nf = 0;
        pfds[nf].fd = g_proto_in;
        pfds[nf].events = POLLIN;
        pfds[nf].revents = 0;
        map_job[nf] = -1;
        map_kind[nf] = 0;
        nf++;
        int any_job = 0;
        for (int i = 0; i < MAX_JOBS; i++) {
            job_t *job = &g_jobs[i];
            if (job->state == KBOX_AGENT_JOB_FREE) continue;
            any_job = 1;
            if (job->out_fd >= 0) {
                pfds[nf].fd = job->out_fd; pfds[nf].events = POLLIN; pfds[nf].revents = 0;
                map_job[nf] = i; map_kind[nf] = 1; nf++;
            }
            if (job->err_fd >= 0) {
                pfds[nf].fd = job->err_fd; pfds[nf].events = POLLIN; pfds[nf].revents = 0;
                map_job[nf] = i; map_kind[nf] = 2; nf++;
            }
            if (job->stdin_fd >= 0) {
                pfds[nf].fd = job->stdin_fd; pfds[nf].events = POLLOUT; pfds[nf].revents = 0;
                map_job[nf] = i; map_kind[nf] = 3; nf++;
            }
        }
        if (g_sigchld_fd >= 0 && any_job) {
            pfds[nf].fd = SIGCHLD_IN_FD; pfds[nf].events = POLLIN; pfds[nf].revents = 0;
            map_job[nf] = -1; map_kind[nf] = 4; nf++;
        }
        int pr = poll(pfds, nf, 20);
        if (pr < 0 && errno != EINTR) break;
        if (pr > 0) {
            if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                for (;;) {
                    if (inlen + 65536 > incap) {
                        size_t nc = incap ? incap * 2 : 65536;
                        while (nc < inlen + 65536) nc *= 2;
                        unsigned char *nb = realloc(inbuf, nc);
                        if (!nb) { g_stop = 1; break; }
                        inbuf = nb;
                        incap = nc;
                    }
                    ssize_t n = read(g_proto_in, inbuf + inlen, incap - inlen);
                    if (n > 0) {
                        inlen += (size_t)n;
                        continue;
                    }
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    if (n < 0 && errno == EINTR) continue;
                    g_stop = 1;
                    break;
                }
            }
            for (nfds_t k = 1; k < nf; k++) {
                if (map_kind[k] == 4) {
                    char drain[64];
                    while (read(SIGCHLD_IN_FD, drain, sizeof(drain)) > 0) {}
                    continue;
                }
                if (!(pfds[k].revents & (POLLIN | POLLHUP | POLLERR | POLLOUT)))
                    continue;
                int ji = map_job[k];
                job_t *job = &g_jobs[ji];
                if (job->state == KBOX_AGENT_JOB_FREE) continue;
                if (map_kind[k] == 1) read_job_pipe(job, 1);
                else if (map_kind[k] == 2) read_job_pipe(job, 2);
                else if (map_kind[k] == 3) write_job_stdin(job);
            }
            /* parse all complete request frames */
            while (inlen >= 5) {
                uint32_t plen = ((uint32_t)inbuf[0] << 24) |
                                ((uint32_t)inbuf[1] << 16) |
                                ((uint32_t)inbuf[2] << 8) | inbuf[3];
                int type = inbuf[4];
                if (plen > MAX_FRAME) { g_stop = 1; break; }
                if (inlen < 5 + (size_t)plen) break;
                dispatch_frame(type, inbuf + 5, plen);
                memmove(inbuf, inbuf + 5 + plen, inlen - 5 - plen);
                inlen -= 5 + (size_t)plen;
            }
        }
        reap_all();
        check_jobs();
    }
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g_jobs[i].state != KBOX_AGENT_JOB_FREE) {
            signal_job(&g_jobs[i], SIGKILL);
        }
    }
    for (int i = 0; i < MAX_JOBS; i++) {
        if (g_jobs[i].state != KBOX_AGENT_JOB_FREE) {
            int st;
            waitpid(g_jobs[i].pid, &st, 0);
            free(g_jobs[i].id);
            free(g_jobs[i].stdin_data);
        }
    }
    free(inbuf);
    return 0;
}
