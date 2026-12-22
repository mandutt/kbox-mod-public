/* SPDX-License-Identifier: MIT */

/* User-mode networking via minislirp.
 *
 * Bridges LKL's virtio-net device with a SLIRP instance to provide outbound
 * TCP/UDP networking without privileges.
 *
 * Threading model:
 *   - LKL's virtio-net poll callback is called from an LKL kernel thread and
 *     must block until data is available.
 *   - SLIRP's callback-based poll cycle runs on the event loop thread.
 *   - Bridge via pipe: SLIRP output -> write length-prefixed frame to pipe ->
 *     LKL poll callback unblocks -> RX delivery.
 *   - LKL TX callback -> slirp_input() can be called directly (same address
 *     space, LKL is single-threaded for I/O).
 *   - Shadow sockets: dispatch thread registers socketpair+LKL FD via command
 *     pipe; event loop pumps data between them.
 *
 * Compiled only when KBOX_HAS_SLIRP is defined.
 */

#ifdef KBOX_HAS_SLIRP

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <net/route.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

/* minislirp headers */
/* cppcheck-suppress missingInclude */
#include "libslirp.h"
#include "kbox/lkl-netns-ioctl.h"
#include "lkl-wrap.h"
#include "net.h"

/* Guest network configuration */
#define GUEST_IP_STR "10.0.2.15"
#define GUEST_MASK 24
#define STR(x) #x
#define XSTR(x) STR(x)
#define GATEWAY_IP_STR "10.0.2.2"
#define DNS_IP_STR "10.0.2.3"

/* Maximum Ethernet frame size.  Must fit in uint16_t length header. */
#define MAX_PKT_SIZE 65535

/* Maximum number of shadow sockets tracked by the event loop */
#define MAX_SHADOW_SOCKETS 64

/* Maximum pollfd entries: SLIRP FDs + shadow sockets + wakeup pipe */
#define MAX_POLLFDS 256
#define RX_QUEUE_SIZE 128
#define RX_QUEUE_MASK (RX_QUEUE_SIZE - 1)

enum kbox_net_runtime_state {
    KBOX_NET_UNINITIALIZED = 0,
    KBOX_NET_DEVICE_STARTING,
    KBOX_NET_DEVICE_REGISTERED,
    KBOX_NET_CONFIGURING,
    KBOX_NET_RUNNING,
    KBOX_NET_CONFIG_FAILED,
    KBOX_NET_STOPPING,
    KBOX_NET_STOPPED,
};
enum kbox_net_gate_state {
    KBOX_NET_GATE_CLOSED = 0,
    KBOX_NET_GATE_OPEN = 1,
};
struct rx_packet {
    uint16_t len;
    uint8_t data[MAX_PKT_SIZE];
};
enum kbox_rx_queue_state {
    KBOX_RX_QUEUE_EMPTY = 0,
    KBOX_RX_QUEUE_PARTIAL,
    KBOX_RX_QUEUE_FULL,
};
/* Per-SLIRP-instance state. slirp_netdev MUST stay first: LKL callbacks
 * receive struct lkl_netdev * and recover the instance by casting. */
struct kbox_net_instance {
    struct lkl_netdev slirp_netdev_v;
    struct lkl_dev_net_ops slirp_netdev_ops_v;
    int lkl_netdev_id_v;
    Slirp *slirp_instance_v;
    int rx_pipe_v[2];
    int tx_pipe_v[2];
    int wakeup_pipe_v[2];
    pthread_t slirp_thread_v;
    pthread_t rx_reader_thread_v;
    struct rx_packet rx_queue_v[RX_QUEUE_SIZE];
    volatile unsigned rx_head_v;
    volatile unsigned rx_tail_v;
    int rx_eventfd_v;
    int net_runtime_state_v;
    const struct kbox_sysnrs *net_sysnrs_v;
    int net_gate_state_v;
    struct slirp_timer *timer_head_v;
    int slot;
};
#define KBOX_NET_MAX_INSTANCES 16
static struct kbox_net_instance *g_net_instances;
static __thread struct kbox_net_instance *g_cur_net;
static int kbox_net_instances_init(void)
{
    if (g_net_instances) return 0;
    void *p = mmap(NULL, sizeof(struct kbox_net_instance) * KBOX_NET_MAX_INSTANCES,
                   PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return -1;
    memset(p, 0, sizeof(struct kbox_net_instance) * KBOX_NET_MAX_INSTANCES);
    g_net_instances = (struct kbox_net_instance *) p;
    return 0;
}

#define rx_pipe (g_cur_net->rx_pipe_v)
#define tx_pipe (g_cur_net->tx_pipe_v)
#define wakeup_pipe (g_cur_net->wakeup_pipe_v)
#define slirp_instance (g_cur_net->slirp_instance_v)
#define slirp_netdev (g_cur_net->slirp_netdev_v)
#define slirp_netdev_ops (g_cur_net->slirp_netdev_ops_v)
#define lkl_netdev_id (g_cur_net->lkl_netdev_id_v)
#define slirp_thread (g_cur_net->slirp_thread_v)
#define rx_reader_thread (g_cur_net->rx_reader_thread_v)
#define rx_queue (g_cur_net->rx_queue_v)
#define rx_head (g_cur_net->rx_head_v)
#define rx_tail (g_cur_net->rx_tail_v)
#define rx_eventfd (g_cur_net->rx_eventfd_v)
#define net_runtime_state (g_cur_net->net_runtime_state_v)
#define net_sysnrs (g_cur_net->net_sysnrs_v)
#define net_gate_state (g_cur_net->net_gate_state_v)
#define timer_head (g_cur_net->timer_head_v)

/* RX pipe: length-prefixed framing. */

/* SLIRP -> LKL packet delivery uses a pipe with 2-byte length headers. Without
 * framing, consecutive writes can coalesce and corrupt packets.
 *
 *   [ uint16_t len ][ payload bytes ... ]
 */
/* TX pipe: LKL net_tx callback -> event loop -> slirp_input.
 * libslirp is NOT thread-safe, so slirp_input must only be called from event
 * loop thread. Same length-prefixed framing as RX.
 */

/* Gate: blocks the LKL poll thread during boot and interface config.
 *
 * lkl_netdev_add creates a poll thread that immediately calls ops->poll. If the
 * poll thread runs during boot or configuration, it competes for the LKL CPU
 * (BKL) and causes deadlocks in lkl_if_up / SIOCSIFADDR.
 *
 * Solution: ops->poll blocks on this flag until configuration is done. The main
 * thread configures the interface uncontested, then opens the gate only after
 * every interface/route step succeeds.  On failure the gate stays CLOSED;
 * cleanup transitions the runtime to STOPPING so the poll thread observes
 * !kbox_net_threads_running() and exits via LKL_DEV_NET_POLL_HUP.
 */

static inline int kbox_net_threads_running(void)
{
    int st = __atomic_load_n(&net_runtime_state, __ATOMIC_ACQUIRE);
    return st == KBOX_NET_DEVICE_STARTING || st == KBOX_NET_DEVICE_REGISTERED ||
           st == KBOX_NET_CONFIGURING || st == KBOX_NET_RUNNING ||
           st == KBOX_NET_CONFIG_FAILED;
}

static inline void kbox_net_transition(enum kbox_net_runtime_state next)
{
    __atomic_store_n(&net_runtime_state, next, __ATOMIC_RELEASE);
}

static inline int kbox_net_gate_open(void)
{
    return __atomic_load_n(&net_gate_state, __ATOMIC_ACQUIRE) == KBOX_NET_GATE_OPEN;
}

static inline void kbox_net_gate_transition(enum kbox_net_gate_state next)
{
    __atomic_store_n(&net_gate_state, next, __ATOMIC_RELEASE);
}

/* RX packet queue (lock-free SPSC ring buffer). */

/* LKL's virtio-net driver holds the Big Kernel Lock (BKL) during the
 * ops->poll/ops->rx callback cycle. If ops->rx blocks (e.g., waiting on the
 * rx_pipe), ALL other lkl_syscall() calls deadlock; including lkl_if_up,
 * kbox_lkl_socket, kbox_lkl_connect, etc.
 *
 * Solution: a dedicated reader thread consumes rx_pipe into this queue.
 * ops->poll checks if the queue is non-empty (instant, no blocking).
 * ops->rx pops one packet from the queue (instant, no blocking).
 * The BKL is held for microseconds, not milliseconds.
 */

static inline enum kbox_rx_queue_state rx_queue_state(unsigned head,
                                                      unsigned tail)
{
    unsigned used = (head - tail) & RX_QUEUE_MASK;
    if (used == 0)
        return KBOX_RX_QUEUE_EMPTY;
    if (used == RX_QUEUE_MASK)
        return KBOX_RX_QUEUE_FULL;
    return KBOX_RX_QUEUE_PARTIAL;
}


static void *rx_reader_loop(void *arg)
{
    struct kbox_net_instance *self = (struct kbox_net_instance *) arg;
    if (self) g_cur_net = self;

    while (kbox_net_threads_running()) {
        /* Read length-prefixed frame from rx_pipe. */
        uint16_t pkt_len;
        ssize_t n;
        do {
            n = read(rx_pipe[0], &pkt_len, sizeof(pkt_len));
        } while (n < 0 && errno == EINTR);
        if (n != (ssize_t) sizeof(pkt_len))
            break;

        if (pkt_len == 0)
            continue; /* wakeup signal, not a real packet */

        /* Read payload. */
        uint8_t buf[MAX_PKT_SIZE];
        size_t remaining = pkt_len;
        size_t offset = 0;
        while (remaining > 0) {
            n = read(rx_pipe[0], buf + offset, remaining);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                goto out;
            offset += (size_t) n;
            remaining -= (size_t) n;
        }

        if (kbox_net_debug_enabled())
            fprintf(stderr, "NETDBG slirp_rx len=%u\n", (unsigned) pkt_len);

        /* Enqueue into ring buffer. */
        unsigned head = __atomic_load_n(&rx_head, __ATOMIC_RELAXED);
        unsigned tail = __atomic_load_n(&rx_tail, __ATOMIC_RELAXED);
        unsigned next = (head + 1) & RX_QUEUE_MASK;
        if (rx_queue_state(head, tail) == KBOX_RX_QUEUE_FULL) {
            /* Queue full: drop packet. */
            if (kbox_net_debug_enabled())
                fprintf(stderr, "NETDBG slirp_rx DROP len=%u\n", (unsigned) pkt_len);
            continue;
        }
        rx_queue[head].len = pkt_len;
        memcpy(rx_queue[head].data, buf, pkt_len);
        __atomic_store_n(&rx_head, next, __ATOMIC_RELEASE);

        /* Signal the eventfd to wake net_poll. */
        uint64_t val = 1;
        n = write(rx_eventfd, &val, sizeof(val));
        (void) n;
    }

out:
    return NULL;
}


/* Shadow socket table. */

struct shadow_socket {
    int lkl_fd;        /* LKL-side socket FD */
    int supervisor_fd; /* supervisor end of the socketpair */
    int sock_type;     /* SOCK_STREAM or SOCK_DGRAM */
    size_t to_lkl_off;
    size_t to_lkl_len;
    uint8_t to_lkl_buf[65536];
    size_t to_supervisor_off;
    size_t to_supervisor_len;
    uint8_t to_supervisor_buf[65536];
    /* Source address of the last datagram read from LKL.  The guest sees a
     * socketpair, so recvmsg() can only report an AF_UNIX peer; musl's
     * resolver validates the answer's source and would drop it. */
    uint8_t peer_addr[128];
    socklen_t peer_len;
    enum shadow_socket_state {
        KBOX_SHADOW_SOCK_FREE = 0,
        KBOX_SHADOW_SOCK_OPEN,
        KBOX_SHADOW_SOCK_EOF_DRAINING,
        KBOX_SHADOW_SOCK_CLOSED,
    } state;
    uint64_t last_io_ms; /* last successful read/write */
};

static inline int shadow_socket_is_open(const struct shadow_socket *sock)
{
    return sock && (sock->state == KBOX_SHADOW_SOCK_OPEN ||
                    sock->state == KBOX_SHADOW_SOCK_EOF_DRAINING);
}

static inline int shadow_socket_slot_free(const struct shadow_socket *sock)
{
    return sock && (sock->state == KBOX_SHADOW_SOCK_FREE ||
                    sock->state == KBOX_SHADOW_SOCK_CLOSED);
}

static inline void shadow_socket_transition(struct shadow_socket *sock,
                                            enum shadow_socket_state next)
{
    if (sock)
        sock->state = next;
}

static void shadow_socket_close_slot(struct shadow_socket *sock)
{
    if (!sock)
        return;
    if (sock->supervisor_fd >= 0) {
        close(sock->supervisor_fd);
        sock->supervisor_fd = -1;
    }
    sock->to_lkl_off = 0;
    sock->to_lkl_len = 0;
    sock->to_supervisor_off = 0;
    sock->to_supervisor_len = 0;
    sock->state = KBOX_SHADOW_SOCK_CLOSED;
}

static struct shadow_socket shadow_sockets[MAX_SHADOW_SOCKETS];
static pthread_mutex_t shadow_lock = PTHREAD_MUTEX_INITIALIZER;

/* SLIRP timers (sorted linked list). */

enum kbox_slirp_timer_state {
    KBOX_SLIRP_TIMER_FREE = 0,
    KBOX_SLIRP_TIMER_ALLOCATED,
    KBOX_SLIRP_TIMER_LINKED,
    KBOX_SLIRP_TIMER_FIRED,
    KBOX_SLIRP_TIMER_UNLINKED,
};
struct slirp_timer {
    int64_t expire_ms;
    SlirpTimerCb cb;
    void *cb_opaque;
    struct slirp_timer *next;
    enum kbox_slirp_timer_state state;
};

static inline void slirp_timer_transition(struct slirp_timer *t,
                                          enum kbox_slirp_timer_state next)
{
    if (t)
        t->state = next;
}


static void timer_unlink(struct slirp_timer *t)
{
    if (t->state != KBOX_SLIRP_TIMER_LINKED)
        return;
    struct slirp_timer **pp = &timer_head;
    while (*pp) {
        if (*pp == t) {
            *pp = t->next;
            t->next = NULL;
            slirp_timer_transition(t, KBOX_SLIRP_TIMER_UNLINKED);
            return;
        }
        pp = &(*pp)->next;
    }
    slirp_timer_transition(t, KBOX_SLIRP_TIMER_UNLINKED);
}

static void timer_insert_sorted(struct slirp_timer *t)
{
    timer_unlink(t);
    struct slirp_timer **pp = &timer_head;
    while (*pp && (*pp)->expire_ms <= t->expire_ms)
        pp = &(*pp)->next;
    t->next = *pp;
    *pp = t;
    slirp_timer_transition(t, KBOX_SLIRP_TIMER_LINKED);
}

static void *cb_timer_new(SlirpTimerCb cb, void *cb_opaque, void *opaque)
{
    (void) opaque;
    struct slirp_timer *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;
    t->cb = cb;
    t->cb_opaque = cb_opaque;
    t->expire_ms = INT64_MAX;
    slirp_timer_transition(t, KBOX_SLIRP_TIMER_ALLOCATED);
    return t;
}

static void cb_timer_free(void *timer, void *opaque)
{
    (void) opaque;
    struct slirp_timer *t = timer;
    if (!t)
        return;
    timer_unlink(t);
    slirp_timer_transition(t, KBOX_SLIRP_TIMER_FREE);
    free(t);
}

static void cb_timer_mod(void *timer, int64_t expire_time, void *opaque)
{
    (void) opaque;
    struct slirp_timer *t = timer;
    if (!t)
        return;
    t->expire_ms = expire_time;
    timer_insert_sorted(t);
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void fire_expired_timers(void)
{
    int64_t current = now_ms();
    while (timer_head && timer_head->expire_ms <= current) {
        struct slirp_timer *t = timer_head;
        timer_head = t->next;
        t->next = NULL;
        slirp_timer_transition(t, KBOX_SLIRP_TIMER_FIRED);
        t->expire_ms = INT64_MAX;
        t->cb(t->cb_opaque);
    }
}

static int next_timer_timeout_ms(void)
{
    if (!timer_head || timer_head->expire_ms == INT64_MAX)
        return -1;
    int64_t delta = timer_head->expire_ms - now_ms();
    if (delta < 0)
        return 0;
    if (delta > INT_MAX)
        return INT_MAX;
    return (int) delta;
}

/* SLIRP callbacks. */

/* Write a complete buffer to a file descriptor, retrying on short writes. */
static ssize_t write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t n = write(fd, p, remaining);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += n;
        remaining -= (size_t) n;
    }
    return (ssize_t) len;
}

/* slirp_send_packet is only called from the SLIRP event loop thread (single
 * writer), but we use write_all to handle short writes on large packets that
 * exceed PIPE_BUF. The RX pipe reader (net_rx) runs on a single LKL thread, so
 * framing integrity is maintained as long as there is exactly one writer.
 */
static ssize_t slirp_send_packet(const void *buf, size_t len, void *opaque)
{
    (void) opaque;
    if (len > MAX_PKT_SIZE)
        return -1;

    /* Write length header, then payload. */
    uint16_t hdr = (uint16_t) len;
    if (write_all(rx_pipe[1], &hdr, sizeof(hdr)) < 0)
        return -1;
    if (len > 0 && write_all(rx_pipe[1], buf, len) < 0)
        return -1;
    return (ssize_t) len;
}

static void slirp_guest_error(const char *msg, void *opaque)
{
    (void) opaque;
    fprintf(stderr, "kbox: slirp error: %s\n", msg);
}

static int64_t slirp_clock_get_ns(void *opaque)
{
    (void) opaque;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void slirp_register_poll_fd(int fd, void *opaque)
{
    (void) fd;
    (void) opaque;
}

static void slirp_unregister_poll_fd(int fd, void *opaque)
{
    (void) fd;
    (void) opaque;
}

static void slirp_register_poll_socket(slirp_os_socket fd, void *opaque)
{
    (void) fd;
    (void) opaque;
}

static void slirp_unregister_poll_socket(slirp_os_socket fd, void *opaque)
{
    (void) fd;
    (void) opaque;
}

static void slirp_notify(void *opaque)
{
    (void) opaque;
    /* Wake the event loop so it picks up new SLIRP state. */
    char c = 'W';
    ssize_t n = write(wakeup_pipe[1], &c, 1);
    (void) n;
}

static const SlirpCb slirp_callbacks = {
    .send_packet = slirp_send_packet,
    .guest_error = slirp_guest_error,
    .clock_get_ns = slirp_clock_get_ns,
    .timer_new = cb_timer_new,
    .timer_free = cb_timer_free,
    .timer_mod = cb_timer_mod,
    .register_poll_fd = slirp_register_poll_fd,
    .unregister_poll_fd = slirp_unregister_poll_fd,
    .notify = slirp_notify,
    .register_poll_socket = slirp_register_poll_socket,
    .unregister_poll_socket = slirp_unregister_poll_socket,
};

/* Callback-based SLIRP poll integration. */

struct poll_ctx {
    struct pollfd pfds[MAX_POLLFDS];
    int count;
    int slirp_base; /* index where SLIRP entries start */
};

static int add_poll_cb(slirp_os_socket fd, int events, void *opaque)
{
    struct poll_ctx *ctx = opaque;
    if (ctx->count >= MAX_POLLFDS)
        return -1;
    int idx = ctx->count++;

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG add_poll fd=%d events=0x%x idx=%d\n",
                (int) fd, events, idx);
    ctx->pfds[idx].fd = fd;
    ctx->pfds[idx].events = 0;
    ctx->pfds[idx].revents = 0;
    if (events & SLIRP_POLL_IN)
        ctx->pfds[idx].events |= POLLIN;
    if (events & SLIRP_POLL_OUT)
        ctx->pfds[idx].events |= POLLOUT;
    if (events & SLIRP_POLL_PRI)
        ctx->pfds[idx].events |= POLLPRI;
    return idx;
}

static int get_revents_cb(int idx, void *opaque)
{
    struct poll_ctx *ctx = opaque;
    if (idx < 0 || idx >= ctx->count)
        return 0;
    int revents = 0;
    short r = ctx->pfds[idx].revents;
    if (r & POLLIN)
        revents |= SLIRP_POLL_IN;
    if (r & POLLOUT)
        revents |= SLIRP_POLL_OUT;
    if (r & POLLPRI)
        revents |= SLIRP_POLL_PRI;
    if (r & POLLERR)
        revents |= SLIRP_POLL_ERR;
    if (r & POLLHUP)
        revents |= SLIRP_POLL_HUP;
    return revents;
}

/* Shadow socket I/O pump. */

/* For each registered shadow socket, the event loop:
 *   1. Adds supervisor_fd to the pollfd array (POLLIN)
 *   2. After poll, reads data from supervisor_fd and writes to LKL socket
 *   3. Reads from LKL socket (non-blocking) and writes to supervisor_fd
 *
 * This bridges the tracee's real socketpair with the LKL network stack.
 */

/* MSG_DONTWAIT flag (same across all Linux ABIs). */
#define LKL_MSG_DONTWAIT 0x40

/* ioctl constants (architecture-independent SIOC* values). */
#define LKL_SIOCSIFFLAGS 0x8914
#define LKL_SIOCSIFADDR 0x8916
#define LKL_SIOCSIFNETMASK 0x891C
#define LKL_IFF_UP 0x1
#define LKL_IFF_RUNNING 0x40
#define LKL_SIOCADDRT 0x890B

static int shadow_flush_to_lkl(struct shadow_socket *sock)
{
    while (sock->to_lkl_len > 0) {
        long r = kbox_lkl_sendto(
            net_sysnrs, sock->lkl_fd, sock->to_lkl_buf + sock->to_lkl_off,
            (long) sock->to_lkl_len, LKL_MSG_DONTWAIT, NULL, 0);
        if (r > 0) {
            sock->to_lkl_off += (size_t) r;
            sock->to_lkl_len -= (size_t) r;
            if (sock->to_lkl_len == 0)
                sock->to_lkl_off = 0;
            continue;
        }
        if (r == -EAGAIN || r == -EWOULDBLOCK)
            return 0;

        /* A stream socket can accept guest bytes before its TCP handshake has
         * finished, and LKL then answers ENOTCONN/EINVAL.  Tearing the bridge
         * down here (as before) made every TLS write die and apk retried the
         * connection in a loop; keep the data buffered and try again next
         * iteration instead. */
        if (sock->sock_type == SOCK_STREAM && (r == -ENOTCONN || r == -EINVAL))
            return 0;

        return -1;
    }
    return 0;
}

static int shadow_flush_to_supervisor(struct shadow_socket *sock)
{
    while (sock->to_supervisor_len > 0) {
        ssize_t n = write(sock->supervisor_fd,
                          sock->to_supervisor_buf + sock->to_supervisor_off,
                          sock->to_supervisor_len);
        if (kbox_net_debug_enabled())
            fprintf(stderr, "NETDBG flush_write sup=%d n=%zd errno=%d\n",
                    sock->supervisor_fd, n, n < 0 ? errno : 0);
        if (n > 0) {
            sock->to_supervisor_off += (size_t) n;
            sock->to_supervisor_len -= (size_t) n;
            if (sock->to_supervisor_len == 0)
                sock->to_supervisor_off = 0;
            continue;
        }
        if (n < 0 &&
            (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return 0;
        return -1;
    }
    return 0;
}

static int shadow_nonfatal_recv_error(const struct shadow_socket *sock, long r)
{
    if (r == -EAGAIN || r == -EWOULDBLOCK)
        return 1;

    /* Stream sockets can report "not connected" or "invalid" while the
     * guest-visible socketpair is already live and the TCP state machine is
     * still settling.  The event loop probes with recvfrom(MSG_DONTWAIT) on
     * every iteration, so treating these as fatal tears down the bridge before
     * the first guest write().
     */
    if (sock->sock_type == SOCK_STREAM && (r == -ENOTCONN || r == -EINVAL))
        return 1;

    return 0;
}


/* Report the source address of the last datagram a bridged socket received.
 * forward_recvmsg() needs it because the guest's FD is a socketpair whose own
 * peer address is AF_UNIX.
 */
int kbox_net_peer_addrof(int lkl_fd, void *addr, unsigned int *len)
{
    int found = -1;

    pthread_mutex_lock(&shadow_lock);
    for (int i = 0; i < MAX_SHADOW_SOCKETS; i++) {
        if (!shadow_socket_is_open(&shadow_sockets[i]) || shadow_sockets[i].lkl_fd != lkl_fd)
            continue;
        if (shadow_sockets[i].peer_len == 0)
            break;
        if (len && *len < (unsigned int) shadow_sockets[i].peer_len)
            *len = shadow_sockets[i].peer_len;
        memcpy(addr, shadow_sockets[i].peer_addr, shadow_sockets[i].peer_len);
        if (len)
            *len = shadow_sockets[i].peer_len;
        found = 0;
        break;
    }
    pthread_mutex_unlock(&shadow_lock);
    return found;
}


/* Monotonic milliseconds for shadow-socket activity tracking. */
static uint64_t net_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000u + (uint64_t) (ts.tv_nsec / 1000000);
}

static void pump_shadow_sockets(struct poll_ctx *ctx, int shadow_base)
{
    int si = 0;

    pthread_mutex_lock(&shadow_lock);
    for (int i = 0; i < MAX_SHADOW_SOCKETS && si < ctx->count - shadow_base;
         i++) {
        if (!shadow_socket_is_open(&shadow_sockets[i]))
            continue;

        struct shadow_socket *sock = &shadow_sockets[i];
        int pidx = shadow_base + si;
        si++;

        if (kbox_net_debug_enabled())
            fprintf(stderr,
                    "NETDBG pidx=%d pollfd=%d sup=%d revents=0x%x "
                    "lkl=%d to_lkl=%zu to_sup=%zu\n",
                    pidx, ctx->pfds[pidx].fd, sock->supervisor_fd,
                    (unsigned) ctx->pfds[pidx].revents, (int) sock->lkl_fd,
                    sock->to_lkl_len, sock->to_supervisor_len);

        /* Retry any buffered stream data before reading more. */
        if (shadow_flush_to_lkl(sock) < 0 ||
            shadow_flush_to_supervisor(sock) < 0) {
            shadow_socket_close_slot(sock);
            continue;
        }

        /* supervisor_fd -> LKL socket (non-blocking via sendto) */
        if ((ctx->pfds[pidx].revents & POLLIN) && sock->to_lkl_len == 0) {
            ssize_t n = read(sock->supervisor_fd, sock->to_lkl_buf,
                             sizeof(sock->to_lkl_buf));
            if (n > 0) {
                sock->last_io_ms = net_now_ms();
                sock->to_lkl_off = 0;
                sock->to_lkl_len = (size_t) n;
                int flip_rc = shadow_flush_to_lkl(sock);

                if (kbox_net_debug_enabled())
                    fprintf(stderr,
                            "NETDBG pump to_lkl n=%zd rc=%d left=%zu\n",
                            n, flip_rc, sock->to_lkl_len);
                if (flip_rc < 0) {
                    shadow_socket_close_slot(sock);
            continue;
                }
            } else if (n == 0) {
                shadow_socket_close_slot(sock);
            continue;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK &&
                       errno != EINTR) {
                shadow_socket_close_slot(sock);
            continue;
            }
        }

        if (!shadow_socket_is_open(sock))
            continue; /* already closed by EOF above */

        if (ctx->pfds[pidx].revents & (POLLHUP | POLLERR)) {
            shadow_socket_close_slot(sock);
            continue;
        }

        /* LKL socket -> supervisor_fd.
         * Probe every loop iteration so TCP/UDP responses are drained even when
         * the host socketpair itself had no readable event this cycle.
         *
         * Flush pending IRQs first: lkl_cpu_get+put triggers IRQ processing in
         * lkl_cpu_put, which runs softirqs that deliver packets from virtio-net
         * driver to the socket layer. Without this, recvfrom may return EAGAIN
         * even though net_rx already delivered a packet to the kernel.
         */
        if (sock->to_supervisor_len == 0) {
            /* Flush pending LKL IRQs so socket data is available. */
            kbox_lkl_getuid(net_sysnrs);

            socklen_t srclen = sizeof(sock->peer_addr);
            long r = kbox_lkl_recvfrom(net_sysnrs, sock->lkl_fd,
                                       sock->to_supervisor_buf,
                                       (long) sizeof(sock->to_supervisor_buf),
                                       LKL_MSG_DONTWAIT, sock->peer_addr,
                                       &srclen);
            if (r > 0)
                sock->peer_len = srclen;
            if (kbox_net_debug_enabled() && r != -11)
                fprintf(stderr, "NETDBG pump recv lkl=%d r=%ld\n",
                        (int) sock->lkl_fd, r);

            if (r > 0) {
                sock->last_io_ms = net_now_ms();
                sock->to_supervisor_off = 0;
                sock->to_supervisor_len = (size_t) r;
            } else if (r == 0) {
                /* saw EOF from LKL: the peer closed.  Flush the tail, then close
                 * the supervisor end so the guest sees EOF too -- without this a
                 * completed download waits forever (measured with a 1 MB body). */
                shadow_socket_transition(sock, KBOX_SHADOW_SOCK_EOF_DRAINING);
            } else if (r < 0 && !shadow_nonfatal_recv_error(sock, r)) {
                shadow_socket_close_slot(sock);
            continue;
            }
        }

        if (kbox_net_debug_enabled() && sock->to_supervisor_len > 0)
            fprintf(stderr, "NETDBG pump flush sup=%d len=%zu\n",
                    sock->supervisor_fd, sock->to_supervisor_len);

        if (sock->state == KBOX_SHADOW_SOCK_EOF_DRAINING &&
            sock->to_supervisor_len == 0) {
            shadow_socket_close_slot(sock);
            continue;
        }

        if (sock->to_supervisor_len > 0 &&
            shadow_flush_to_supervisor(sock) < 0) {
            shadow_socket_close_slot(sock);
            continue;
        }
    }
    pthread_mutex_unlock(&shadow_lock);
}

/* LKL virtio-net callbacks (iovec-based). */

/* TX: LKL sends a packet.  Gather iovecs and write a length-prefixed frame to
 * the TX pipe. The event loop thread reads it and calls slirp_input (libslirp
 * is NOT thread-safe, all access must be serialized on the event loop thread).
 *
 * Called from LKL kernel context (single TX thread).
 */
static int net_tx(struct lkl_netdev *nd, struct iovec *iov, int cnt)
{
    g_cur_net = (struct kbox_net_instance *) nd;
    (void) nd;

    /* Gather iovecs into a contiguous buffer. */
    static uint8_t tx_buf[MAX_PKT_SIZE];
    size_t total = 0;
    for (int i = 0; i < cnt; i++) {
        if (total + iov[i].iov_len > MAX_PKT_SIZE)
            return -1;
        memcpy(tx_buf + total, iov[i].iov_base, iov[i].iov_len);
        total += iov[i].iov_len;
    }

    /* Write length-prefixed frame to TX pipe. */
    uint16_t hdr = (uint16_t) total;
    if (write_all(tx_pipe[1], &hdr, sizeof(hdr)) < 0)
        return -1;
    if (total > 0 && write_all(tx_pipe[1], tx_buf, total) < 0)
        return -1;

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG net_tx len=%zu\n", total);

    /* Wake the event loop to process the TX packet. */
    char c = 'T';
    ssize_t n = write(wakeup_pipe[1], &c, 1);
    (void) n;
    return 0;
}

/* RX: LKL polls for incoming packets.
 * Read a length-prefixed frame from the RX pipe, scatter into iovecs. This
 * blocks until a frame is available (LKL calls this from its internal thread
 * when it needs a packet).
 */

/* RX: pop one packet from the queue, scatter into iovecs.
 *
 * Called with LKL's BKL held.  Returns instantly because the rx_reader_thread
 * already buffered the packet in the ring.
 */
static int net_rx(struct lkl_netdev *nd, struct iovec *iov, int cnt)
{
    g_cur_net = (struct kbox_net_instance *) nd;
    (void) nd;

    unsigned head = __atomic_load_n(&rx_head, __ATOMIC_ACQUIRE);
    unsigned tail = __atomic_load_n(&rx_tail, __ATOMIC_RELAXED);
    /* no data: must return -1, not 0 (0-byte completion triggers infinite
     * kworker refill loop in LKL)
     */
    if (rx_queue_state(head, tail) == KBOX_RX_QUEUE_EMPTY)
        return -1;

    struct rx_packet *pkt = &rx_queue[tail];
    uint16_t pkt_len = pkt->len;

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG net_rx len=%u\n",
                (unsigned) pkt_len);

    size_t copied = 0;
    for (int i = 0; i < cnt && copied < pkt_len; i++) {
        size_t chunk = pkt_len - copied;
        if (chunk > iov[i].iov_len)
            chunk = iov[i].iov_len;
        memcpy(iov[i].iov_base, pkt->data + copied, chunk);
        copied += chunk;
    }

    __atomic_store_n(&rx_tail, (tail + 1) & RX_QUEUE_MASK, __ATOMIC_RELEASE);
    return (int) copied;
}

/* Poll: check if RX data is available in the queue.
 *
 * Called with LKL's BKL held. If the queue is empty, sleep briefly on eventfd
 * (50ms) so the thread doesn't busy-spin. The short timeout ensures the BKL is
 * released periodically so other LKL threads (lkl_if_up, socket operations) can
 * make progress.
 */
static int net_poll(struct lkl_netdev *nd)
{
    g_cur_net = (struct kbox_net_instance *) nd;
    (void) nd;

    /* Gate: sleep until post-boot configuration completes.
     * The poll thread is started by lkl_netdev_add (pre-boot). If it runs
     * virtio_process_queue before lkl_if_up finishes, the kworker refill path
     * can starve lkl_cpu_get callers.
     */
    if (!kbox_net_gate_open()) {
        usleep(50000);
        if (!kbox_net_threads_running())
            return LKL_DEV_NET_POLL_HUP;
        return 0; /* no RX, no TX while gated */
    }

    int flags = LKL_DEV_NET_POLL_TX;
    unsigned head = __atomic_load_n(&rx_head, __ATOMIC_ACQUIRE);
    unsigned tail = __atomic_load_n(&rx_tail, __ATOMIC_RELAXED);
    if (rx_queue_state(head, tail) != KBOX_RX_QUEUE_EMPTY) {
        uint64_t val;
        ssize_t n = read(rx_eventfd, &val, sizeof(val));
        (void) n;
        flags |= LKL_DEV_NET_POLL_RX;
    } else {
        struct pollfd pfd = {.fd = rx_eventfd, .events = POLLIN};
        if (poll(&pfd, 1, 100) > 0) {
            uint64_t val;
            ssize_t n = read(rx_eventfd, &val, sizeof(val));
            (void) n;
            flags |= LKL_DEV_NET_POLL_RX;
        }
    }
    return flags;
}

/* Poll HUP: wake the poll callback by writing to the RX pipe.
 * LKL calls this to interrupt a blocking poll.
 */
static void net_poll_hup(struct lkl_netdev *nd)
{
    g_cur_net = (struct kbox_net_instance *) nd;
    (void) nd;
    /* Write a zero-length frame to unblock the RX read. */
    uint16_t zero = 0;
    ssize_t n = write(rx_pipe[1], &zero, sizeof(zero));
    (void) n;
}

static void net_free(struct lkl_netdev *nd)
{
    g_cur_net = (struct kbox_net_instance *) nd;
    (void) nd;
}

/* Drain the TX pipe: read length-prefixed frames and feed them to SLIRP.
 * Must be called from the event loop thread (libslirp is not thread-safe).
 */
static void drain_tx_pipe(void)
{
    static uint8_t tx_drain_buf[MAX_PKT_SIZE];

    for (;;) {
        /* Check if a frame header is available before blocking read. */
        struct pollfd pfd = {.fd = tx_pipe[0], .events = POLLIN};
        if (poll(&pfd, 1, 0) <= 0)
            break;

        uint16_t pkt_len;
        ssize_t n = read(tx_pipe[0], &pkt_len, sizeof(pkt_len));
        if (n != sizeof(pkt_len))
            break;
        if (pkt_len == 0)
            break;

        size_t remaining = pkt_len;
        size_t offset = 0;
        while (remaining > 0) {
            n = read(tx_pipe[0], tx_drain_buf + offset, remaining);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                return;
            offset += (size_t) n;
            remaining -= (size_t) n;
        }

        if (kbox_net_debug_enabled())
            fprintf(stderr, "NETDBG slirp_input len=%d\n",
                    (int) pkt_len);
        slirp_input(slirp_instance, tx_drain_buf, (int) pkt_len);
    }
}

/* SLIRP event loop thread. */

static void *slirp_event_loop(void *arg)
{
    struct kbox_net_instance *self = (struct kbox_net_instance *) arg;
    if (self) g_cur_net = self;
    struct poll_ctx ctx;

    while (kbox_net_threads_running()) {
        ctx.count = 0;

        /* Slot 0: wakeup pipe */
        ctx.pfds[ctx.count].fd = wakeup_pipe[0];
        ctx.pfds[ctx.count].events = POLLIN;
        ctx.pfds[ctx.count].revents = 0;
        ctx.count++;


        /* Let SLIRP add its FDs via callback. */
        uint32_t slirp_timeout = UINT32_MAX;
        ctx.slirp_base = ctx.count;
        slirp_pollfds_fill_socket(slirp_instance, &slirp_timeout, add_poll_cb,
                                  &ctx);

        /* Add shadow socket supervisor FDs. */
        int shadow_base = ctx.count;
        pthread_mutex_lock(&shadow_lock);
        for (int i = 0; i < MAX_SHADOW_SOCKETS; i++) {
            if (!shadow_socket_is_open(&shadow_sockets[i]))
                continue;
            if (ctx.count >= MAX_POLLFDS)
                break;
            ctx.pfds[ctx.count].fd = shadow_sockets[i].supervisor_fd;
            ctx.pfds[ctx.count].events = POLLIN;
            ctx.pfds[ctx.count].revents = 0;
            ctx.count++;
        }
        pthread_mutex_unlock(&shadow_lock);

        /* Compute timeout: min of SLIRP timeout, timer timeout, 100ms cap. */
        int timeout_ms = 100;

        /* With data still buffered towards either side, sleeping in poll()
         * throttles the transfer to one 100 ms tick per chunk: a TLS download
         * crawls.  Drain instead of sleeping. */
        pthread_mutex_lock(&shadow_lock);
        {
            uint64_t now = net_now_ms();

            for (int i = 0; i < MAX_SHADOW_SOCKETS; i++) {
                if (!shadow_socket_is_open(&shadow_sockets[i]))
                    continue;
                /* Buffered data, or a transfer that just moved bytes: the data
                 * waiting in LKL is invisible to poll(), so sleeping here would
                 * cap the transfer at one chunk per tick (~15 KB/s measured). */
                if (shadow_sockets[i].to_lkl_len ||
                    shadow_sockets[i].to_supervisor_len ||
                    (shadow_sockets[i].last_io_ms != 0 &&
                     now - shadow_sockets[i].last_io_ms < 250)) {
                    timeout_ms = 0;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&shadow_lock);

        if (slirp_timeout != UINT32_MAX && (int) slirp_timeout < timeout_ms)
            timeout_ms = (int) slirp_timeout;
        int timer_ms = next_timer_timeout_ms();
        if (timer_ms >= 0 && timer_ms < timeout_ms)
            timeout_ms = timer_ms;

        if (getenv("KBOX_NET_DEBUG_TICK"))
            fprintf(stderr, "NETDBG tick count=%d timeout=%d\n",
                    ctx.count, timeout_ms);

        int ret = poll(ctx.pfds, (nfds_t) ctx.count, timeout_ms);

        if (getenv("KBOX_NET_DEBUG_SLIRP") && ret > 0) {
            for (int i = 0; i < ctx.count; i++) {
                if (ctx.pfds[i].revents)
                    fprintf(stderr,
                            "NETDBG revents i=%d fd=%d r=0x%x\n", i,
                            ctx.pfds[i].fd, (unsigned) ctx.pfds[i].revents);
            }
        }
        if (ret < 0 && errno != EINTR)
            break;

        /* Drain wakeup pipe. */
        if (ctx.pfds[0].revents & POLLIN) {
            char drain[64];
            while (read(wakeup_pipe[0], drain, sizeof(drain)) > 0)
                ;
        }

        /* Drain TX pipe: forward LKL-originated packets to SLIRP. This is the
         * only place slirp_input is called, ensuring all libslirp access is
         * serialized on this thread.
         */
        drain_tx_pipe();

        /* Let SLIRP process its events (select_error only on actual error). */
        slirp_pollfds_poll(slirp_instance, ret < 0, get_revents_cb, &ctx);

        /* Fire expired timers. */
        fire_expired_timers();

        /* Pump shadow socket data. */
        if (shadow_base < ctx.count)
            pump_shadow_sockets(&ctx, shadow_base);
    }
    return NULL;
}

/* Public API. */

/* Pre-boot device registration.
 *
 * LKL requires netdev to be registered BEFORE lkl_start_kernel. The kernel
 * probes the device during boot; registering after boot causes deadlocks
 * because the async probe thread holds the kernel lock while the caller tries
 * to do ioctl-based configuration.
 */
static int kbox_net_add_device_at(int slot)
{
    SlirpConfig cfg;
    if (slot < 0 || slot >= KBOX_NET_MAX_INSTANCES) return -1;
    if (kbox_net_instances_init() < 0) return -1;
    g_cur_net = &g_net_instances[slot];
    g_cur_net->slot = slot;
    g_cur_net->rx_pipe_v[0] = g_cur_net->rx_pipe_v[1] = -1;
    g_cur_net->tx_pipe_v[0] = g_cur_net->tx_pipe_v[1] = -1;
    g_cur_net->wakeup_pipe_v[0] = g_cur_net->wakeup_pipe_v[1] = -1;
    g_cur_net->rx_eventfd_v = -1;
    g_cur_net->lkl_netdev_id_v = -1;

    kbox_net_transition(KBOX_NET_DEVICE_STARTING);
    kbox_net_gate_transition(KBOX_NET_GATE_CLOSED);

    /* Create pipes. */
    if (pipe(rx_pipe) < 0) {
        fprintf(stderr, "kbox: net: pipe failed: %s\n", strerror(errno));
        goto err_rx_pipe;
    }
    if (pipe(wakeup_pipe) < 0) {
        fprintf(stderr, "kbox: net: wakeup pipe failed: %s\n", strerror(errno));
        goto err_rx_pipe;
    }
    if (pipe(tx_pipe) < 0) {
        fprintf(stderr, "kbox: net: tx pipe failed: %s\n", strerror(errno));
        goto err_wakeup_pipe;
    }
    fcntl(wakeup_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(wakeup_pipe[1], F_SETFL, O_NONBLOCK);
    /* tx_pipe[0] stays blocking: drain_tx_pipe must read complete
     * length-prefixed frames atomically.
     */

    memset(shadow_sockets, 0, sizeof(shadow_sockets));
    for (int si = 0; si < MAX_SHADOW_SOCKETS; si++) {
        shadow_sockets[si].supervisor_fd = -1;
        shadow_sockets[si].lkl_fd = -1;
        shadow_sockets[si].state = KBOX_SHADOW_SOCK_FREE;
    }

    /* Create eventfd for RX queue signaling. */
    rx_eventfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (rx_eventfd < 0) {
        fprintf(stderr, "kbox: net: eventfd failed: %s\n", strerror(errno));
        goto err_tx_pipe;
    }
    rx_head = rx_tail = 0;

    /* Initialize SLIRP with explicit network configuration. */
    memset(&cfg, 0, sizeof(cfg));
    cfg.version = 4;
    cfg.restricted = 0;
    cfg.in_enabled = 1;
    inet_pton(AF_INET, "10.0.2.0", &cfg.vnetwork);
    inet_pton(AF_INET, "255.255.255.0", &cfg.vnetmask);
    inet_pton(AF_INET, GATEWAY_IP_STR, &cfg.vhost);
    inet_pton(AF_INET, DNS_IP_STR, &cfg.vnameserver);
    inet_pton(AF_INET, GUEST_IP_STR, &cfg.vdhcp_start);

    slirp_instance = slirp_new(&cfg, &slirp_callbacks, NULL);
    if (!slirp_instance) {
        fprintf(stderr, "kbox: net: slirp_new failed\n");
        goto err_eventfd;
    }

    /* Start the SLIRP event loop and RX reader threads. */
    kbox_net_transition(KBOX_NET_DEVICE_STARTING);
    if (pthread_create(&slirp_thread, NULL, slirp_event_loop, g_cur_net) != 0) {
        fprintf(stderr, "kbox: net: event loop thread failed: %s\n",
                strerror(errno));
        goto err_eventfd;
    }
    if (pthread_create(&rx_reader_thread, NULL, rx_reader_loop, g_cur_net) != 0) {
        fprintf(stderr, "kbox: net: rx reader thread failed: %s\n",
                strerror(errno));
        goto err_event_thread;
    }

    /* Register the LKL virtio-net device (probed during boot). */
    slirp_netdev_ops.tx = net_tx;
    slirp_netdev_ops.rx = net_rx;
    slirp_netdev_ops.poll = net_poll;
    slirp_netdev_ops.poll_hup = net_poll_hup;
    slirp_netdev_ops.free = net_free;
    slirp_netdev.ops = &slirp_netdev_ops;
    slirp_netdev.has_vnet_hdr = 0;

    struct lkl_netdev_args nargs;
    memset(&nargs, 0, sizeof(nargs));

    lkl_netdev_id = lkl_netdev_add(&slirp_netdev, &nargs);
    if (lkl_netdev_id < 0) {
        fprintf(stderr, "kbox: net: lkl_netdev_add failed: %d\n",
                lkl_netdev_id);
        goto err_thread;
    }

    kbox_net_transition(KBOX_NET_DEVICE_REGISTERED);
    fprintf(stderr, "kbox: net: device registered (id=%d)\n", lkl_netdev_id);
    return 0;

err_thread:
    kbox_net_transition(KBOX_NET_STOPPING);
    net_poll_hup(&slirp_netdev); /* wake rx_reader_thread */
    pthread_join(rx_reader_thread, NULL);
err_event_thread:
    kbox_net_transition(KBOX_NET_STOPPING);
    {
        char c = 'Q';
        ssize_t n = write(wakeup_pipe[1], &c, 1);
        (void) n;
    }
    pthread_join(slirp_thread, NULL);
    kbox_net_transition(KBOX_NET_STOPPED);
err_eventfd:
    if (rx_eventfd >= 0) {
        close(rx_eventfd);
        rx_eventfd = -1;
    }
    if (slirp_instance) {
        slirp_cleanup(slirp_instance);
        slirp_instance = NULL;
    }
err_tx_pipe:
    close(tx_pipe[0]);
    close(tx_pipe[1]);
    tx_pipe[0] = tx_pipe[1] = -1;
err_wakeup_pipe:
    close(wakeup_pipe[0]);
    close(wakeup_pipe[1]);
    wakeup_pipe[0] = wakeup_pipe[1] = -1;
err_rx_pipe:
    close(rx_pipe[0]);
    close(rx_pipe[1]);
    rx_pipe[0] = rx_pipe[1] = -1;
    kbox_net_transition(KBOX_NET_STOPPED);
    return -1;
}

static int g_net_pool_count;
int kbox_net_pool_count(void) { return g_net_pool_count; }
int kbox_net_add_device(void)
{
    static int pool_created;
    if (pool_created) return 0;
    pool_created = 1;
    if (kbox_net_instances_init() < 0) return -1;
    int pool = 1;
    const char *pv = getenv("KBOX_NET_POOL");
    if (pv && *pv) { pool = atoi(pv); if (pool < 1) pool = 1; if (pool > KBOX_NET_MAX_INSTANCES) pool = KBOX_NET_MAX_INSTANCES; }
    for (int i = 0; i < pool; i++) {
        if (kbox_net_add_device_at(i) < 0) return -1;
        g_net_pool_count = i + 1;
    }
    g_cur_net = &g_net_instances[0];
    return 0;
}

static int kbox_net_configure_failed(void)
{
    kbox_net_transition(KBOX_NET_CONFIG_FAILED);
    kbox_net_gate_transition(KBOX_NET_GATE_CLOSED);
    return -1;
}

/* Post-boot interface configuration.
 *
 * The poll thread is gated (blocked in ops->poll) so LKL CPU is uncontested.
 * Configure the interface synchronously, then open the gate to let the poll
 * thread start normal operation.  Any failure leaves the gate CLOSED.
 */
static int kbox_net_configure_at(int slot, const struct kbox_sysnrs *sysnrs)
{
    if (slot < 0 || slot >= KBOX_NET_MAX_INSTANCES) return -1;
    g_cur_net = &g_net_instances[slot];
    net_sysnrs = sysnrs;
    kbox_net_transition(KBOX_NET_CONFIGURING);

    /* Write /etc/resolv.conf only if its content differs.  Isolated
     * requests call configure_at per request; rewriting the same file every
     * time dirties ext4/jbd2 pages whose page cache grows (~12 KB/request in
     * LKL) because the shared keeper rarely hits memory pressure. */
    {
        static const char resolv[] = "nameserver " DNS_IP_STR "\n";
        char cur[64];
        int need_write = 1;
        long rfd = kbox_lkl_openat(sysnrs, AT_FDCWD_LINUX, "/etc/resolv.conf",
                                   O_RDONLY, 0);
        if (rfd >= 0) {
            long rn = kbox_lkl_read(sysnrs, rfd, cur, (long) sizeof(cur));
            kbox_lkl_close(sysnrs, rfd);
            if (rn == (long) (sizeof(resolv) - 1) &&
                memcmp(cur, resolv, (size_t) rn) == 0)
                need_write = 0;
        }
        if (need_write) {
            long fd = kbox_lkl_openat(sysnrs, AT_FDCWD_LINUX,
                                      "/etc/resolv.conf",
                                      0x241 /* O_WRONLY|O_CREAT|O_TRUNC */,
                                      0644);
            if (fd >= 0) {
                kbox_lkl_write(sysnrs, fd, resolv,
                               (long) (sizeof(resolv) - 1));
                kbox_lkl_close(sysnrs, fd);
            }
        }
    }

    /* Configure the interface using ioctl-based API via raw lkl_syscall. The
     * ioctl path (SIOCSIFADDR) creates connected routes synchronously via
     * fib_add_ifaddr, unlike the netlink RTM_NEWADDR path which may defer route
     * creation in LKL.
     *
     * Sequence: UP -> SIOCSIFADDR -> SIOCSIFNETMASK -> SIOCADDRT (gateway)
     * All done with the poll thread gated to avoid BKL contention.
     *
     * NR 29 is __lkl__NR_ioctl from asm-generic/unistd.h. LKL always uses the
     * asm-generic ABI regardless of host architecture (x86_64 host ioctl is NR
     * 16, but lkl_syscall uses the LKL-internal table).
     */
#define LKL_NR_IOCTL 29
    long sock = kbox_lkl_socket(sysnrs, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (sock < 0) {
        fprintf(stderr, "kbox: net: helper socket failed: %ld\n", sock);
        return kbox_net_configure_failed();
    }

    _Static_assert(sizeof(struct ifreq) == 40,
                   "struct ifreq must be 40 bytes (64-bit Linux ABI)");
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "eth%d", lkl_netdev_id);

    /* 1. Bring interface UP. */
    ifr.ifr_flags = LKL_IFF_UP | LKL_IFF_RUNNING;
    long ret = lkl_syscall6(LKL_NR_IOCTL, sock, LKL_SIOCSIFFLAGS, (long) &ifr,
                            0, 0, 0);
    if (ret < 0) {
        fprintf(stderr, "kbox: net: SIOCSIFFLAGS: %ld\n", ret);
        kbox_lkl_close(sysnrs, sock);
        return kbox_net_configure_failed();
    }

    /* 2. Set IP address via SIOCSIFADDR. */
    memset(&ifr.ifr_addr, 0, sizeof(ifr.ifr_addr));
    struct sockaddr_in *addr = (struct sockaddr_in *) &ifr.ifr_addr;
    addr->sin_family = AF_INET;
    inet_pton(AF_INET, GUEST_IP_STR, &addr->sin_addr);
    ret =
        lkl_syscall6(LKL_NR_IOCTL, sock, LKL_SIOCSIFADDR, (long) &ifr, 0, 0, 0);
    if (ret < 0) {
        fprintf(stderr, "kbox: net: SIOCSIFADDR: %ld\n", ret);
        kbox_lkl_close(sysnrs, sock);
        return kbox_net_configure_failed();
    }

    /* 3. Set netmask via SIOCSIFNETMASK. */
    memset(&ifr.ifr_addr, 0, sizeof(ifr.ifr_addr));
    addr->sin_family = AF_INET;
    inet_pton(AF_INET, "255.255.255.0", &addr->sin_addr);
    ret = lkl_syscall6(LKL_NR_IOCTL, sock, LKL_SIOCSIFNETMASK, (long) &ifr, 0,
                       0, 0);
    if (ret < 0) {
        fprintf(stderr, "kbox: net: SIOCSIFNETMASK: %ld\n", ret);
        kbox_lkl_close(sysnrs, sock);
        return kbox_net_configure_failed();
    }

    fprintf(stderr, "kbox: net: interface up (%s/%d)\n", GUEST_IP_STR,
            GUEST_MASK);

    /* Bring up loopback (127.0.0.1/8) so local clients/servers can bind. */
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
    ifr.ifr_flags = LKL_IFF_UP | LKL_IFF_RUNNING;
    ret = lkl_syscall6(LKL_NR_IOCTL, sock, LKL_SIOCSIFFLAGS, (long) &ifr, 0, 0,
                       0);
    if (ret < 0) {
        fprintf(stderr, "kbox: net: lo SIOCSIFFLAGS: %ld\n", ret);
    } else {
        struct sockaddr_in *laddr = (struct sockaddr_in *) &ifr.ifr_addr;
        memset(&ifr.ifr_addr, 0, sizeof(ifr.ifr_addr));
        laddr->sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &laddr->sin_addr);
        ret = lkl_syscall6(LKL_NR_IOCTL, sock, LKL_SIOCSIFADDR, (long) &ifr, 0,
                           0, 0);
        if (ret < 0)
            fprintf(stderr, "kbox: net: lo SIOCSIFADDR: %ld\n", ret);
        memset(&ifr.ifr_addr, 0, sizeof(ifr.ifr_addr));
        laddr->sin_family = AF_INET;
        inet_pton(AF_INET, "255.0.0.0", &laddr->sin_addr);
        ret = lkl_syscall6(LKL_NR_IOCTL, sock, LKL_SIOCSIFNETMASK, (long) &ifr,
                           0, 0, 0);
        if (ret < 0)
            fprintf(stderr, "kbox: net: lo SIOCSIFNETMASK: %ld\n", ret);
    }

    /* 4. Set default gateway via SIOCADDRT. Keep the poll thread gated until
     * the route is installed so a failed configure never runs the datapath
     * with a partial interface.
     */
    _Static_assert(sizeof(struct rtentry) == 120,
                   "struct rtentry must be 40 bytes (kernel ABI)");
    struct rtentry rt;
    memset(&rt, 0, sizeof(rt));
    rt.rt_dst.sa_family = AF_INET;
    rt.rt_genmask.sa_family = AF_INET;
    rt.rt_gateway.sa_family = AF_INET;

    /* Gateway address at offset 2 in sockaddr_in (after sa_family). */
    inet_pton(AF_INET, GATEWAY_IP_STR, &rt.rt_gateway.sa_data[2]);
    rt.rt_flags = 0x0003; /* RTF_UP | RTF_GATEWAY */

    ret = lkl_syscall6(LKL_NR_IOCTL, sock, LKL_SIOCADDRT, (long) &rt, 0, 0, 0);
    if (ret < 0) {
        fprintf(stderr, "kbox: net: SIOCADDRT: %ld\n", ret);
        kbox_lkl_close(sysnrs, sock);
        return kbox_net_configure_failed();
    }

    /* Close the helper socket after all rtnl-taking ioctls completed. Leaving it
     * open keeps its netns alive after a SIGKILLed client. */
    kbox_lkl_close(sysnrs, sock);

    kbox_net_transition(KBOX_NET_RUNNING);
    kbox_net_gate_transition(KBOX_NET_GATE_OPEN);
    fprintf(stderr, "kbox: net: initialized (%s/%d gw %s dns %s)\n",
            GUEST_IP_STR, GUEST_MASK, GATEWAY_IP_STR, DNS_IP_STR);
    return 0;
}

int kbox_net_configure(const struct kbox_sysnrs *sysnrs)
{
    return kbox_net_configure_at(0, sysnrs);
}

int kbox_net_configure_slot(int slot, const struct kbox_sysnrs *sysnrs)
{
    fprintf(stderr, "kbox: attach[%d]: configure start\n", slot); fflush(stderr);
    int rc = kbox_net_configure_at(slot, sysnrs);
    fprintf(stderr, "kbox: attach[%d]: configure ret=%d\n", slot, rc); fflush(stderr);
    return rc;
}

static int g_net_attached_slot = -1;

void kbox_net_isolated_child_reset(void)
{
    g_net_attached_slot = -1;
}

int kbox_net_recover_slot(int slot, const struct kbox_sysnrs *sysnrs)
{
    long sock, ret;
    struct ifreq ifr;
    if (slot <= 0 || slot >= KBOX_NET_MAX_INSTANCES || !g_net_instances || !sysnrs)
        return 0;
    g_cur_net = &g_net_instances[slot];
    sock = kbox_lkl_socket(sysnrs, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (sock < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "eth%d", lkl_netdev_id);
    ret = kbox_lkl_ioctl(sysnrs, sock, KBOX_LKL_IOCTL_NETNS_RECLAIM,
                         (long) &ifr);
    fprintf(stderr, "kbox: recover[%d]: move %s to init_net ret=%ld\n", slot,
            ifr.ifr_name, ret);
    kbox_lkl_close(sysnrs, sock);
    return ret < 0 ? -1 : 0;
}

int kbox_net_leave_isolated_slot(void)
{
    int slot = g_net_attached_slot;
    long sock;
    long ret;
    struct ifreq ifr;

    if (slot < 0 || slot >= KBOX_NET_MAX_INSTANCES || !g_net_instances)
        return 0;
    g_cur_net = &g_net_instances[slot];
    if (!net_sysnrs)
        return -1;
    g_net_attached_slot = -1;
    sock = kbox_lkl_socket(net_sysnrs, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (sock < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "eth%d", lkl_netdev_id);
    ret = kbox_lkl_ioctl(net_sysnrs, sock, KBOX_LKL_IOCTL_NETNS_RELEASE,
                         (long) &ifr);
    fprintf(stderr, "kbox: leave[%d]: move %s to init_net ret=%ld\n", slot,
            ifr.ifr_name, ret);
    kbox_lkl_close(net_sysnrs, sock);
    return ret < 0 ? -1 : 0;
}

int kbox_net_attach_slot_current_ns(int slot, const struct kbox_sysnrs *sysnrs)
{
    if (slot < 0 || slot >= KBOX_NET_MAX_INSTANCES) return -1;
    if (!g_net_instances) return -1;
    g_cur_net = &g_net_instances[slot];
    fprintf(stderr, "kbox: attach[%d]: unshare start\n", slot); fflush(stderr);
    long ur = kbox_lkl_unshare(sysnrs, 0x40000000L /* CLONE_NEWNET */);
    fprintf(stderr, "kbox: attach[%d]: unshare ret=%ld\n", slot, ur); fflush(stderr);
    if (ur < 0) {
        fprintf(stderr, "kbox: net: unshare(CLONE_NEWNET) failed: %ld\n", ur);
        return -1;
    }
    long sock = kbox_lkl_socket(sysnrs, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (sock < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "eth%d", lkl_netdev_id);
    long hret = kbox_lkl_ioctl(sysnrs, sock, KBOX_LKL_IOCTL_NETNS_RECLAIM,
                               (long) &ifr);
    fprintf(stderr, "kbox: attach[%d]: recover %s ret=%ld\n", slot, ifr.ifr_name, hret); fflush(stderr);
    if (hret < 0) { kbox_lkl_close(sysnrs, sock); return -1; }
    fprintf(stderr, "kbox: attach[%d]: move ioctl %s start\n", slot, ifr.ifr_name); fflush(stderr);
    long ret = kbox_lkl_ioctl(sysnrs, sock, KBOX_LKL_IOCTL_NETNS_ATTACH,
                              (long) &ifr);
    fprintf(stderr, "kbox: attach[%d]: move ret=%ld\n", slot, ret); fflush(stderr);
    if (ret < 0) {
        fprintf(stderr, "kbox: net: move %s to netns failed: %ld\n", ifr.ifr_name, ret);
        kbox_lkl_close(sysnrs, sock);
        return -1;
    }
    if (kbox_net_configure_at(slot, sysnrs) < 0) {
        kbox_lkl_close(sysnrs, sock);
        return -1;
    }
    kbox_lkl_close(sysnrs, sock);
    g_net_attached_slot = slot;
    return 0;
}

static void kbox_net_cleanup_at(int slot)
{
    if (slot < 0 || slot >= KBOX_NET_MAX_INSTANCES) return;
    g_cur_net = &g_net_instances[slot];
    if (!kbox_net_threads_running())
        return;

    kbox_net_transition(KBOX_NET_STOPPING);
    kbox_net_gate_transition(KBOX_NET_GATE_CLOSED);

    /* Wake the event loop and RX reader so they exit. */
    char c = 'Q';
    ssize_t n = write(wakeup_pipe[1], &c, 1);
    (void) n;
    net_poll_hup(&slirp_netdev); /* wake rx_reader_thread via rx_pipe */

    pthread_join(slirp_thread, NULL);
    pthread_join(rx_reader_thread, NULL);

    /* Close all shadow sockets. */
    for (int i = 0; i < MAX_SHADOW_SOCKETS; i++) {
        shadow_socket_close_slot(&shadow_sockets[i]);
        shadow_socket_transition(&shadow_sockets[i], KBOX_SHADOW_SOCK_FREE);
    }

    if (slirp_instance) {
        slirp_cleanup(slirp_instance);
        slirp_instance = NULL;
    }

    /* Free timers. */
    while (timer_head) {
        struct slirp_timer *t = timer_head;
        timer_head = t->next;
        slirp_timer_transition(t, KBOX_SLIRP_TIMER_FREE);
        free(t);
    }

    if (rx_eventfd >= 0) {
        close(rx_eventfd);
        rx_eventfd = -1;
    }

    int *pipes[] = {rx_pipe, tx_pipe, wakeup_pipe};
    for (size_t i = 0; i < sizeof(pipes) / sizeof(pipes[0]); i++) {
        if (pipes[i][0] >= 0) {
            close(pipes[i][0]);
            close(pipes[i][1]);
            pipes[i][0] = pipes[i][1] = -1;
        }
    }

    kbox_net_transition(KBOX_NET_STOPPED);
    fprintf(stderr, "kbox: net: cleaned up\n");
}

void kbox_net_cleanup(void)
{
    if (!g_net_instances) return;
    int n = g_net_pool_count > 0 ? g_net_pool_count : 1;
    for (int i = 0; i < n; i++)
        kbox_net_cleanup_at(i);
    g_net_pool_count = 0;
}

void kbox_net_cleanup_slot(int slot)
{
    if (!g_net_instances) return;
    kbox_net_cleanup_at(slot);
}

int kbox_net_is_active(void)
{
    if (!g_cur_net) return 0;
    return kbox_net_threads_running() != 0;
}

int kbox_net_register_socket(int lkl_fd, int supervisor_fd, int sock_type)
{
    if (!g_cur_net)
        return -1;

    /* Reserve a slot synchronously under the lock. This prevents the race where
     * multiple callers see the same free slot before the event loop drains the
     * command pipe.
     */
    int reserved = 0;
    pthread_mutex_lock(&shadow_lock);
    for (int i = 0; i < MAX_SHADOW_SOCKETS; i++) {
        if (shadow_socket_slot_free(&shadow_sockets[i])) {
            shadow_sockets[i].lkl_fd = lkl_fd;
            shadow_sockets[i].supervisor_fd = supervisor_fd;
            shadow_sockets[i].sock_type = sock_type;
            shadow_sockets[i].to_lkl_off = 0;
            shadow_sockets[i].to_lkl_len = 0;
            shadow_sockets[i].to_supervisor_off = 0;
            shadow_sockets[i].to_supervisor_len = 0;
            shadow_sockets[i].last_io_ms = 0;
            shadow_sockets[i].peer_len = 0;
            shadow_socket_transition(&shadow_sockets[i], KBOX_SHADOW_SOCK_OPEN);
            reserved = 1;
            break;
        }
    }
    pthread_mutex_unlock(&shadow_lock);
    if (!reserved)
        return -1;

    /* Wake the event loop to include the new socket in its poll set. */

    /* Wake the event loop. */
    char c = 'R';
    ssize_t n = write(wakeup_pipe[1], &c, 1);
    (void) n;
    return 0;
}

void kbox_net_deregister_socket(int lkl_fd)
{
    /* fd-table teardown calls this for any live LKL fd, including runs
     * without --net where g_cur_net is NULL; there is no shadow socket or
     * wakeup pipe to update in that case. */
    if (!g_cur_net)
        return;

    /* Close supervisor_fd and mark inactive under the lock.
     * If the event loop has this FD in its current pollfd[] snapshot, poll()
     * sees POLLNVAL which is handled like POLLHUP (benign). This is safer than
     * deferring the close, which lets register_socket reuse the slot before the
     * FD is closed, permanently leaking the old descriptor.
     */
    pthread_mutex_lock(&shadow_lock);
    for (int i = 0; i < MAX_SHADOW_SOCKETS; i++) {
        if (shadow_socket_is_open(&shadow_sockets[i]) &&
            shadow_sockets[i].lkl_fd == lkl_fd) {
            shadow_socket_close_slot(&shadow_sockets[i]);
            break;
        }
    }
    pthread_mutex_unlock(&shadow_lock);

    /* Wake the event loop so it closes the supervisor_fd promptly. */
    char c = 'D';
    ssize_t n = write(wakeup_pipe[1], &c, 1);
    (void) n;
}

#else /* !KBOX_HAS_SLIRP */

#include <stdio.h>
#include "net.h"

int kbox_net_add_device(void)
{
    fprintf(stderr, "kbox: net: not compiled with SLIRP support\n");
    return -1;
}

int kbox_net_configure(const struct kbox_sysnrs *sysnrs)
{
    (void) sysnrs;
    return -1;
}

void kbox_net_cleanup(void) {}

int kbox_net_pool_count(void) { return 0; }
int kbox_net_is_active(void)
{
    return 0;
}

int kbox_net_register_socket(int lkl_fd, int supervisor_fd, int sock_type)
{
    (void) lkl_fd;
    (void) supervisor_fd;
    (void) sock_type;
    return -1;
}

void kbox_net_deregister_socket(int lkl_fd)
{
    (void) lkl_fd;
}

#endif /* KBOX_HAS_SLIRP */
