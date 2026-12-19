/* SPDX-License-Identifier: MIT */
/*
 * kboxd-watch — C supervisor for the C kboxd daemon (glibc dynamic on proot sandbox).
 * - flock single instance
 * - clean daemon exit 0 propagates (stop); abnormal exit/signal -> backoff
 * - health via binary PING on the Unix socket; N failures -> forced restart
 * - startup grace; log rotation for watchdog and daemon logs
 */
#define _GNU_SOURCE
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { CLI_PING = 3, CLI_PONG = 16 };
#define MAX_LOG_BYTES (5u * 1024u * 1024u)
#define LOG_KEEP 3

static char g_base[512] = "/var/lib/kbox";
static char g_daemon[700] = "/var/lib/kbox/kboxd/kboxd";
static char g_sock[700] = "/var/lib/kbox/kboxd.sock";
static char g_lock[700] = "/var/lib/kbox/kboxd-watch.lock";
static char g_logdir[600] = "/var/lib/kbox/logs";
static char g_sweep[700] = "/var/lib/kbox/orphan-sweep.sh";
static uint64_t g_sweep_interval_ms = 30000;
static uint64_t g_interval_ms = 5000;
static uint64_t g_ping_timeout_ms = 3000;
static uint64_t g_start_grace_ms = 30000;
static uint64_t g_backoff_max_ms = 30000;
static int g_failures = 3;
static int g_log_fd = -1;
static volatile int g_stop = 0;
static pid_t g_child = -1;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void logmsg(const char *fmt, ...) {
    char buf[2048];
    struct tm tm;
    time_t t = time(NULL);
    localtime_r(&t, &tm);
    int off = strftime(buf, sizeof(buf), "[kboxd-watch %Y-%m-%dT%H:%M:%S] ", &tm);
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + off, sizeof(buf) - (size_t)off, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    size_t len = (size_t)off + (size_t)n;
    if (len > sizeof(buf) - 2) len = sizeof(buf) - 2;
    buf[len++] = '\n';
    if (g_log_fd >= 0) {
        ssize_t w = write(g_log_fd, buf, len);
        (void)w;
    } else {
        ssize_t w = write(2, buf, len);
        (void)w;
    }
}

static void rotate_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < (off_t)MAX_LOG_BYTES) return;
    char oldp[1024], newp[1024];
    for (int i = LOG_KEEP - 1; i >= 1; i--) {
        snprintf(oldp, sizeof(oldp), "%s.%d", path, i);
        snprintf(newp, sizeof(newp), "%s.%d", path, i + 1);
        rename(oldp, newp);
    }
    snprintf(newp, sizeof(newp), "%s.1", path);
    rename(path, newp);
}

static int open_append_log(const char *path, int rotate) {
    if (rotate) rotate_file(path);
    return open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
}

static void init_config(void) {
    const char *e;
    if ((e = getenv("KBOX_D_BASE"))) snprintf(g_base, sizeof(g_base), "%s", e);
    if ((e = getenv("KBOX_WATCH_DAEMON"))) snprintf(g_daemon, sizeof(g_daemon), "%s", e);
    else snprintf(g_daemon, sizeof(g_daemon), "%s/kboxd/kboxd", g_base);
    if ((e = getenv("KBOX_D_SOCK"))) snprintf(g_sock, sizeof(g_sock), "%s", e);
    else snprintf(g_sock, sizeof(g_sock), "%s/kboxd.sock", g_base);
    if ((e = getenv("KBOX_WATCH_LOCK"))) snprintf(g_lock, sizeof(g_lock), "%s", e);
    else snprintf(g_lock, sizeof(g_lock), "%s/kboxd-watch.lock", g_base);
    if ((e = getenv("KBOX_D_LOGDIR"))) snprintf(g_logdir, sizeof(g_logdir), "%s", e);
    else snprintf(g_logdir, sizeof(g_logdir), "%s/logs", g_base);
    if ((e = getenv("KBOX_WATCH_SWEEP"))) snprintf(g_sweep, sizeof(g_sweep), "%s", e);
    else snprintf(g_sweep, sizeof(g_sweep), "%s/orphan-sweep.sh", g_base);
    if ((e = getenv("KBOX_WATCH_SWEEP_INTERVAL"))) g_sweep_interval_ms = (uint64_t)(atof(e) * 1000.0);
    if ((e = getenv("KBOX_WATCH_INTERVAL"))) g_interval_ms = (uint64_t)(atof(e) * 1000.0);
    if ((e = getenv("KBOX_WATCH_PING_TIMEOUT"))) g_ping_timeout_ms = (uint64_t)(atof(e) * 1000.0);
    if ((e = getenv("KBOX_WATCH_START_GRACE"))) g_start_grace_ms = (uint64_t)(atof(e) * 1000.0);
    if ((e = getenv("KBOX_WATCH_BACKOFF_MAX"))) g_backoff_max_ms = (uint64_t)(atof(e) * 1000.0);
    if ((e = getenv("KBOX_WATCH_FAILURES"))) g_failures = atoi(e);
    if (g_interval_ms <= 0) g_interval_ms = 5000;
    if (g_ping_timeout_ms <= 0) g_ping_timeout_ms = 3000;
    if (g_failures <= 0) g_failures = 3;
    if (g_backoff_max_ms <= 0) g_backoff_max_ms = 30000;
    if (g_sweep_interval_ms == 0) g_sweep_interval_ms = 30000;
    if (g_sweep_interval_ms > 3600000) g_sweep_interval_ms = 3600000;
}

static void run_sweep(void) {
    if (!g_sweep[0] || access(g_sweep, X_OK) != 0) return;
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void) dup2(dn, STDIN_FILENO);
            (void) dup2(dn, STDOUT_FILENO);
            (void) dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        execl("/bin/sh", "sh", g_sweep, (char *)NULL);
        _exit(127);
    }
    if (p > 0) {
        int st;
        while (waitpid(p, &st, 0) < 0 && errno == EINTR) {
        }
    }
}

static int acquire_lock(void) {
    mkdir(g_base, 0755);
    int fd = open(g_lock, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        close(fd);
        return -1;
    }
    if (ftruncate(fd, 0) != 0) { /* best effort */ }
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%d", (int)getpid());
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    return fd;
}

static int read_full_timeout(int fd, void *buf, size_t n) {
    unsigned char *p = buf;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int ping_ready(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    struct timeval tv;
    tv.tv_sec = (time_t)(g_ping_timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((g_ping_timeout_ms % 1000) * 1000);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(g_sock) >= sizeof(sa.sun_path)) { close(fd); return 0; }
    strcpy(sa.sun_path, g_sock);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return 0; }
    unsigned char req[5] = {0, 0, 0, 0, CLI_PING};
    if (write(fd, req, 5) != 5) { close(fd); return 0; }
    unsigned char hdr[5];
    if (read_full_timeout(fd, hdr, 5) != 0) { close(fd); return 0; }
    uint32_t plen = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                    ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (hdr[4] != CLI_PONG || plen < 5 || plen > 65536) { close(fd); return 0; }
    unsigned char *p = malloc(plen);
    if (!p) { close(fd); return 0; }
    int ok = 0;
    if (read_full_timeout(fd, p, plen) == 0) {
        /* PONG: daemon_pid u32, ready u8, kernel str */
        ok = (plen >= 5 && p[4] != 0);
    }
    free(p);
    close(fd);
    return ok;
}

static void stop_child_graceful(void) {
    if (g_child <= 0) return;
    if (waitpid(g_child, NULL, WNOHANG) == g_child) { g_child = -1; return; }
    kill(g_child, SIGTERM);
    for (int i = 0; i < 50; i++) {
        if (waitpid(g_child, NULL, WNOHANG) == g_child) { g_child = -1; return; }
        usleep(100000);
    }
    kill(g_child, SIGKILL);
    waitpid(g_child, NULL, 0);
    g_child = -1;
}

static int spawn_daemon(void) {
    char logpath[900];
    snprintf(logpath, sizeof(logpath), "%s/kboxd.log", g_logdir);
    rotate_file(logpath);
    int logfd = open(logpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) { dup2(dn, 0); close(dn); }
        if (logfd >= 0) { dup2(logfd, 1); dup2(logfd, 2); }
        for (int fd = 3; fd < 1024; fd++) close(fd);
        char *argv[] = {g_daemon, NULL};
        execv(g_daemon, argv);
        _exit(127);
    }
    if (logfd >= 0) close(logfd);
    g_child = pid;
    logmsg("started kboxd pid=%d", (int)pid);
    return 0;
}

int main(void) {
    init_config();
    mkdir(g_logdir, 0755);
    char wlog[900];
    snprintf(wlog, sizeof(wlog), "%s/kboxd-watch.log", g_logdir);
    rotate_file(wlog);
    g_log_fd = open_append_log(wlog, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    int lockfd = acquire_lock();
    if (lockfd < 0) {
        logmsg("already running (lock held): %s", g_lock);
        return 0;
    }
    logmsg("watchdog starting");
    uint64_t backoff = 1000;
    uint64_t next_sweep = 0;
    while (!g_stop) {
        if (spawn_daemon() < 0) {
            logmsg("spawn failed: %s", strerror(errno));
            usleep(1000000);
            continue;
        }
        uint64_t started = now_ms();
        uint64_t next_health = started + g_start_grace_ms;
        int failures = 0, forced = 0;
        int rc = -1;
        while (!g_stop) {
            int st = 0;
            pid_t r = waitpid(g_child, &st, WNOHANG);
            if (r == g_child) {
                g_child = -1;
                if (WIFEXITED(st)) rc = WEXITSTATUS(st);
                else if (WIFSIGNALED(st)) rc = -WTERMSIG(st);
                break;
            }
            uint64_t now = now_ms();
            if (next_sweep == 0) next_sweep = now + g_sweep_interval_ms;
            if (now >= next_sweep) {
                run_sweep();
                next_sweep = now_ms() + g_sweep_interval_ms;
            }
            if (now >= next_health) {
                if (now - started < g_start_grace_ms) {
                    next_health = started + g_start_grace_ms;
                } else {
                    if (ping_ready()) {
                        failures = 0;
                    } else {
                        failures++;
                        logmsg("health check failed (%d/%d)", failures, g_failures);
                        if (failures >= g_failures) {
                            forced = 1;
                            logmsg("kboxd unhealthy; terminating pid=%d", (int)g_child);
                            if (g_child > 0) {
                                kill(g_child, SIGTERM);
                                int done = 0;
                                for (int i = 0; i < 30; i++) {
                                    if (waitpid(g_child, &st, WNOHANG) == g_child) {
                                        g_child = -1;
                                        done = 1;
                                        if (WIFEXITED(st)) rc = WEXITSTATUS(st);
                                        else if (WIFSIGNALED(st)) rc = -WTERMSIG(st);
                                        break;
                                    }
                                    usleep(100000);
                                }
                                if (!done) {
                                    kill(g_child, SIGKILL);
                                    waitpid(g_child, &st, 0);
                                    g_child = -1;
                                    if (WIFSIGNALED(st)) rc = -WTERMSIG(st);
                                    else if (WIFEXITED(st)) rc = WEXITSTATUS(st);
                                }
                            }
                            break;
                        }
                    }
                    next_health = now + g_interval_ms;
                }
            }
            usleep(50000);
        }
        if (g_stop) {
            stop_child_graceful();
            break;
        }
        uint64_t lived = now_ms() - started;
        if (rc == 0 && !forced) {
            logmsg("kboxd exited cleanly (stop); watchdog exiting");
            break;
        }
        if (lived > 60000) backoff = 1000;
        logmsg("kboxd exited rc=%d after %.1fs (forced=%s); restarting in %.1fs",
               rc, (double)lived / 1000.0, forced ? "True" : "False",
               (double)backoff / 1000.0);
        uint64_t end = now_ms() + backoff;
        while (!g_stop && now_ms() < end) usleep(50000);
        backoff = backoff * 2 > g_backoff_max_ms ? g_backoff_max_ms : backoff * 2;
    }
    stop_child_graceful();
    logmsg("watchdog exiting");
    if (g_log_fd >= 0) close(g_log_fd);
    close(lockfd);
    return 0;
}
