/* SPDX-License-Identifier: MIT */

/* Network syscall handlers for the seccomp dispatch engine. */

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dispatch-internal.h"
#include "net.h"

#define SOCKET_CONTINUE_IF_UNTRACKED(fd_, lkl_fd_)                       \
    do {                                                                 \
        if ((lkl_fd_) == KBOX_LKL_FD_SHADOW_ONLY ||                      \
            ((lkl_fd_) < 0 && !fd_should_deny_io((fd_), (lkl_fd_))))     \
            return kbox_dispatch_continue();                             \
        if ((lkl_fd_) < 0)                                               \
            return kbox_dispatch_errno(EBADF);                           \
    } while (0)

/* Per-supervisor AF_UNIX peer-vpid table.  LKL's SO_PEERCRED reports the
 * guest credentials/uid correctly after CONFIG_UNIX, but its pid is the
 * creating LKL task's pid, not the supervisor's vpid of the connecting peer.
 * Track bind/connect/accept in the single-threaded supervisor and override
 * the ucred pid with the guest vpid of the actual peer. */
#define KBOX_UNIX_SLOT_MAX 128
#define KBOX_UNIX_PENDING_MAX 16
#define KBOX_UNIX_PATH_MAX 108

struct kbox_unix_slot {
    int used;
    long lkl_fd;
    pid_t owner_vpid;
    pid_t peer_vpid;
    pid_t peer_real; /* connect-time real pid when vpid was not assigned yet */
    unsigned char path[KBOX_UNIX_PATH_MAX];
    unsigned int pathlen;
    pid_t pending[KBOX_UNIX_PENDING_MAX];
    unsigned int pending_n;
    uint64_t sock_dev;
    uint64_t sock_ino;
    int has_inode;
};

/* Host socket inode -> peer vpid cache.  SCM_RIGHTS passes an accepted
 * shadow socket FD to another process through the host kernel; the receiver
 * has no kbox FD-table entry for the new FD, so SO_PEERCRED must recover the
 * original peer from the socket inode before falling back to the caller. */
#define KBOX_INODE_PEERS_MAX 256

struct kbox_inode_peer {
    int used;
    dev_t dev;
    ino_t ino;
    pid_t peer_vpid;
    unsigned long seq;
};

struct kbox_net_shared_meta {
    struct kbox_unix_slot unix_slots[KBOX_UNIX_SLOT_MAX];
    struct kbox_inode_peer inode_peers[KBOX_INODE_PEERS_MAX];
    struct kbox_scm_vfd_entry scm_vfds[KBOX_SCM_VFD_MAX];
    unsigned long inode_peer_seq;
    pthread_mutex_t lock;
};

static struct kbox_net_shared_meta g_net_shared_local;
static struct kbox_net_shared_meta *g_net_shared;

void kbox_net_shared_init(void)
{
    void *p;

    if (g_net_shared)
        return;
    p = mmap(NULL, sizeof(*g_net_shared), PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return;
    memset(p, 0, sizeof(*g_net_shared));
    g_net_shared = p;
    {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&g_net_shared->lock, &attr);
        pthread_mutexattr_destroy(&attr);
    }
}

static void net_shared_unlock_guard(void *unused)
{
    (void) unused;
    if (g_net_shared)
        pthread_mutex_unlock(&g_net_shared->lock);
}

#define NET_SHARED_LOCK()                                                   \
    if (g_net_shared)                                                       \
        pthread_mutex_lock(&g_net_shared->lock);                            \
    __attribute__((cleanup(net_shared_unlock_guard))) int                  \
        _net_shared_guard = 0

#define g_unix_slots \
    (g_net_shared ? g_net_shared->unix_slots : g_net_shared_local.unix_slots)
#define g_inode_peers \
    (g_net_shared ? g_net_shared->inode_peers : g_net_shared_local.inode_peers)
#define g_inode_peer_seq \
    (*(g_net_shared ? &g_net_shared->inode_peer_seq : &g_net_shared_local.inode_peer_seq))
#define KBOX_CTX_SCM_VFDS(c) \
    (g_net_shared ? g_net_shared->scm_vfds : (c)->scm_vfds)

static void unix_inode_peer_record(int host_fd, pid_t peer_vpid)
{
    NET_SHARED_LOCK();
    struct stat st;
    struct kbox_inode_peer *slot = NULL;
    struct kbox_inode_peer *oldest = NULL;

    if (host_fd < 0 || peer_vpid <= 0)
        return;
    if (fstat(host_fd, &st) != 0 || !S_ISSOCK(st.st_mode))
        return;
    for (int i = 0; i < KBOX_INODE_PEERS_MAX; i++) {
        struct kbox_inode_peer *p = &g_inode_peers[i];
        if (p->used && p->dev == st.st_dev && p->ino == st.st_ino) {
            slot = p;
            break;
        }
        if (!p->used && !slot)
            slot = p;
        if (p->used && (!oldest || p->seq < oldest->seq))
            oldest = p;
    }
    if (!slot)
        slot = oldest;
    if (!slot)
        return;
    slot->used = 1;
    slot->dev = st.st_dev;
    slot->ino = st.st_ino;
    slot->peer_vpid = peer_vpid;
    slot->seq = ++g_inode_peer_seq;
}

static pid_t unix_inode_peer_lookup(dev_t dev, ino_t ino)
{
    NET_SHARED_LOCK();
    for (int i = 0; i < KBOX_INODE_PEERS_MAX; i++) {
        struct kbox_inode_peer *p = &g_inode_peers[i];
        if (p->used && p->dev == dev && p->ino == ino) {
            p->seq = ++g_inode_peer_seq;
            return p->peer_vpid;
        }
    }
    return 0;
}

static void unix_slot_clear(struct kbox_unix_slot *s)
{
    memset(s, 0, sizeof(*s));
    s->lkl_fd = -1;
}

static struct kbox_unix_slot *unix_slot_for_fd(long lkl_fd, int create)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *free_slot = NULL;

    for (int i = 0; i < KBOX_UNIX_SLOT_MAX; i++) {
        if (g_unix_slots[i].used && g_unix_slots[i].lkl_fd == lkl_fd)
            return &g_unix_slots[i];
        if (!g_unix_slots[i].used && !free_slot)
            free_slot = &g_unix_slots[i];
    }
    if (!create || !free_slot)
        return NULL;
    unix_slot_clear(free_slot);
    free_slot->used = 1;
    free_slot->lkl_fd = lkl_fd;
    return free_slot;
}

static void unix_slot_reset_fd(long lkl_fd)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *s = unix_slot_for_fd(lkl_fd, 0);
    if (s)
        unix_slot_clear(s);
}

static int unix_addr_path(const uint8_t *buf,
                          size_t len,
                          unsigned char *path,
                          unsigned int *pathlen)
{
    uint16_t fam;
    size_t max;

    if (!buf || len < 2 || !path || !pathlen)
        return 0;
    memcpy(&fam, buf, sizeof(fam));
    if (fam != 1 /* AF_UNIX */)
        return 0;
    max = len - 2;
    if (max > KBOX_UNIX_PATH_MAX)
        max = KBOX_UNIX_PATH_MAX;
    if (max == 0) {
        *pathlen = 0;
        return 1;
    }
    if (buf[2] == 0) {
        memcpy(path, buf + 2, max);
        *pathlen = (unsigned int) max;
        return 1;
    }
    max = strnlen((const char *) buf + 2, max);
    memcpy(path, buf + 2, max);
    *pathlen = (unsigned int) max;
    return 1;
}

static void unix_slot_bind(long lkl_fd,
                           const unsigned char *path,
                           unsigned int pathlen,
                           pid_t owner_vpid)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *s = NULL;

    if (pathlen == 0)
        return;
    for (int i = 0; i < KBOX_UNIX_SLOT_MAX; i++) {
        if (g_unix_slots[i].used &&
            g_unix_slots[i].pathlen == pathlen &&
            memcmp(g_unix_slots[i].path, path, pathlen) == 0) {
            s = &g_unix_slots[i];
            break;
        }
    }
    if (!s)
        s = unix_slot_for_fd(lkl_fd, 1);
    if (!s)
        return;
    unix_slot_clear(s);
    s->used = 1;
    s->lkl_fd = lkl_fd;
    s->owner_vpid = owner_vpid;
    memcpy(s->path, path, pathlen);
    s->pathlen = pathlen;
}

static void unix_slot_connect(long client_lkl,
                              const unsigned char *path,
                              unsigned int pathlen,
                              pid_t client_vpid,
                              pid_t client_real)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *listener = NULL;
    struct kbox_unix_slot *client;

    if (pathlen == 0)
        return;
    for (int i = 0; i < KBOX_UNIX_SLOT_MAX; i++) {
        if (g_unix_slots[i].used &&
            g_unix_slots[i].pathlen == pathlen &&
            memcmp(g_unix_slots[i].path, path, pathlen) == 0) {
            listener = &g_unix_slots[i];
            break;
        }
    }
    client = unix_slot_for_fd(client_lkl, 1);
    if (!client)
        return;
    unix_slot_clear(client);
    client->used = 1;
    client->lkl_fd = client_lkl;
    client->owner_vpid = client_vpid;
    if (!listener || listener == client) {
        if (listener == client)
            listener = NULL;
    }
    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG unix_connect lkl=%ld vpid=%d real=%d path=%.*s listener=%d pending_before=%u\n",
                client_lkl, (int) client_vpid, (int) client_real,
                (int) pathlen, (const char *) path,
                listener != NULL, listener ? listener->pending_n : 0);
    if (listener) {
        pid_t token = client_vpid > 0
                          ? client_vpid
                          : (client_real > 0 ? -client_real : 0);
        client->peer_vpid = listener->owner_vpid;
        if (token > 0 || token < 0) {
            if (listener->pending_n < KBOX_UNIX_PENDING_MAX) {
                listener->pending[listener->pending_n++] = token;
            } else {
                for (unsigned int i = 1; i < listener->pending_n; i++)
                    listener->pending[i - 1] = listener->pending[i];
                listener->pending[listener->pending_n - 1] = token;
            }
        }
    }
}

static void unix_slot_connect_abort(long client_lkl,
                                    const unsigned char *path,
                                    unsigned int pathlen,
                                    pid_t client_vpid,
                                    pid_t client_real)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *s = unix_slot_for_fd(client_lkl, 0);
    pid_t token = client_vpid > 0
                      ? client_vpid
                      : (client_real > 0 ? -client_real : 0);

    if (s)
        unix_slot_clear(s);
    if (pathlen == 0 || token == 0)
        return;
    for (int i = 0; i < KBOX_UNIX_SLOT_MAX; i++) {
        struct kbox_unix_slot *listener = &g_unix_slots[i];
        if (!listener->used || listener->pathlen != pathlen ||
            memcmp(listener->path, path, pathlen) != 0)
            continue;
        for (unsigned int j = listener->pending_n; j > 0; j--) {
            if (listener->pending[j - 1] == token) {
                for (unsigned int k = j; k < listener->pending_n; k++)
                    listener->pending[k - 1] = listener->pending[k];
                listener->pending_n--;
                return;
            }
        }
    }
}

static void unix_slot_accept(long listener_lkl,
                             long new_lkl,
                             pid_t server_vpid)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *listener = unix_slot_for_fd(listener_lkl, 0);
    struct kbox_unix_slot *accepted;
    pid_t peer = 0;
    pid_t peer_real = 0;

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG unix_accept listener=%ld new=%ld slot=%d pending=%u server=%d\n",
                listener_lkl, new_lkl, listener != NULL,
                listener ? listener->pending_n : 0, (int) server_vpid);
    if (listener && listener->pending_n > 0) {
        peer = listener->pending[0];
        for (unsigned int i = 1; i < listener->pending_n; i++)
            listener->pending[i - 1] = listener->pending[i];
        listener->pending_n--;
        if (peer < 0) {
            peer_real = -peer;
            peer = 0;
        }
    }
    accepted = unix_slot_for_fd(new_lkl, 1);
    if (!accepted)
        return;
    unix_slot_clear(accepted);
    accepted->used = 1;
    accepted->lkl_fd = new_lkl;
    accepted->owner_vpid = server_vpid;
    accepted->peer_vpid = peer;
    accepted->peer_real = peer_real;
}

static pid_t unix_slot_peer(long lkl_fd)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *s = unix_slot_for_fd(lkl_fd, 0);
    return s ? s->peer_vpid : 0;
}

static pid_t unix_slot_peer_real(long lkl_fd)
{
    NET_SHARED_LOCK();
    struct kbox_unix_slot *s = unix_slot_for_fd(lkl_fd, 0);
    return s ? s->peer_real : 0;
}

/* SCM_RIGHTS duplicates an LKL socket into a new LKL fd.  The new fd has no
 * slot of its own, so recover the accepted socket's peer by socket inode
 * identity (dup'ed file descriptions share the sockfs inode). */
static void unix_slot_record_inode(struct kbox_supervisor_ctx *ctx, long lkl_fd)
{
    NET_SHARED_LOCK();
    struct kbox_lkl_stat st;
    struct kbox_unix_slot *s;

    if (!ctx || !ctx->sysnrs || lkl_fd < 0)
        return;
    if (kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &st) != 0)
        return;
    if ((st.st_mode & 0170000) != 0140000)
        return;
    s = unix_slot_for_fd(lkl_fd, 0);
    if (!s)
        return;
    s->sock_dev = st.st_dev;
    s->sock_ino = st.st_ino;
    s->has_inode = 1;
}

static pid_t unix_slot_peer_inode(struct kbox_supervisor_ctx *ctx, long lkl_fd)
{
    NET_SHARED_LOCK();
    struct kbox_lkl_stat st;
    uint64_t dev, ino;

    if (!ctx || !ctx->sysnrs || lkl_fd < 0)
        return 0;
    if (kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &st) != 0)
        return 0;
    if ((st.st_mode & 0170000) != 0140000)
        return 0;
    dev = st.st_dev;
    ino = st.st_ino;
    for (int i = 0; i < KBOX_UNIX_SLOT_MAX; i++) {
        struct kbox_unix_slot *s = &g_unix_slots[i];
        if (s->used && s->has_inode && s->sock_dev == dev &&
            s->sock_ino == ino && s->peer_vpid > 0)
            return s->peer_vpid;
    }
    return 0;
}

static pid_t unix_slot_peer_real_inode(struct kbox_supervisor_ctx *ctx,
                                       long lkl_fd)
{
    NET_SHARED_LOCK();
    struct kbox_lkl_stat st;
    uint64_t dev, ino;

    if (!ctx || !ctx->sysnrs || lkl_fd < 0)
        return 0;
    if (kbox_lkl_fstat(ctx->sysnrs, lkl_fd, &st) != 0)
        return 0;
    if ((st.st_mode & 0170000) != 0140000)
        return 0;
    dev = st.st_dev;
    ino = st.st_ino;
    for (int i = 0; i < KBOX_UNIX_SLOT_MAX; i++) {
        struct kbox_unix_slot *s = &g_unix_slots[i];
        if (s->used && s->has_inode && s->sock_dev == dev &&
            s->sock_ino == ino && s->peer_real > 0)
            return s->peer_real;
    }
    return 0;
}

static pid_t unix_req_vpid(const struct kbox_supervisor_ctx *ctx,
                           const struct kbox_syscall_request *req)
{
    pid_t real = kbox_syscall_request_pid(req);
    pid_t vpid;

    if (!ctx || real <= 0)
        return 0;
    if (real == ctx->child_pid)
        return 1;
    vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), real);
    return vpid > 0 ? vpid : 0;
}

/* Resolve a recorded real peer pid against the current vpid table. */
static pid_t unix_real_to_vpid(const struct kbox_supervisor_ctx *ctx,
                               pid_t real)
{
    pid_t vpid;

    if (!ctx || real <= 0)
        return 0;
    if (real == ctx->child_pid)
        return 1;
    vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), real);
    if (vpid > 0)
        return vpid;
    if (KBOX_CTX_VPID(ctx)->root_real <= 0)
        return real;
    return 0;
}

/* Shadow socket design:
 *   1. Create an LKL network socket inside LKL's network stack
 *   2. Create a host socketpair (sp[0]=supervisor, sp[1]=tracee)
 *   3. Inject sp[1] into the tracee via ADDFD
 *   4. Register sp[0]+lkl_fd with the SLIRP event loop
 *   5. The event loop pumps data between sp[0] and the LKL socket
 *
 * The tracee sees a real host FD, so poll/epoll/read/write all work natively
 * via the host kernel. Only control-plane ops (connect, getsockopt, etc.) need
 * explicit forwarding.
 *
 * INET sockets with SLIRP active get a shadow socket bridge so data flows
 * through the host kernel socketpair (bypassing BKL contention in blocking LKL
 * recv/send calls). Non-INET sockets and INET sockets without SLIRP use the
 * standard virtual FD path.
 *
 * Limitation: listen/accept on shadow sockets fail because AF_UNIX socketpair
 * doesn't support inbound connections. Server sockets must be used without
 * --net or via a future deferred-bridge approach.
 */
struct kbox_dispatch forward_socket(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    kbox_dispatch_expire_dead_owners(ctx);
    long domain = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long type_raw = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long protocol = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    int base_type = (int) type_raw & 0xFF;

    if (!ctx->net_allowed && (domain == 2 /* AF_INET */ || domain == 10 /* AF_INET6 */))
        return kbox_dispatch_errno(EAFNOSUPPORT);

    long ret = kbox_lkl_socket(ctx->sysnrs, domain, type_raw, protocol);
    if (ret < 0)
        return kbox_dispatch_errno((int) (-ret));

    long lkl_fd = ret;
    unix_slot_reset_fd(lkl_fd);

    /* Virtual FD path when shadow bridge is not applicable:
     * - SLIRP not active (no --net)
     * - Non-INET domain (AF_UNIX, AF_NETLINK, etc.)
     * - Non-stream/datagram type (SOCK_RAW, etc.): socketpair(AF_UNIX) only
     *   supports SOCK_STREAM and SOCK_DGRAM
     */
    /* Datagrams (UDP/DNS) take the plain LKL virtual-FD path so recvfrom()
     * keeps the real peer address.  The socketpair bridge has no datagram
     * peer metadata; musl's resolver validates the reply source and discards
     * answers that appear to come from an AF_UNIX peer.  Only streams use the
     * bridge (which gives poll() a host FD via the supervisor pump). */
    if (!kbox_net_is_active() || getenv("KBOX_NET_ISOLATED") ||
        (domain != 2 /* AF_INET */ && domain != 10 /* AF_INET6 */) ||
        base_type != SOCK_STREAM) {
        long vfd = kbox_fd_table_insert(ctx->fd_table, lkl_fd, 0);
        if (vfd < 0) {
            lkl_close_and_invalidate(ctx, lkl_fd);
            return kbox_dispatch_errno(EMFILE);
        }
        return kbox_dispatch_value((int64_t) vfd);
    }

    /* Shadow socket bridge for INET with SLIRP. */
    int sp[2];
    if (socketpair(AF_UNIX, base_type | SOCK_CLOEXEC, 0, sp) < 0) {
        lkl_close_and_invalidate(ctx, lkl_fd);
        return kbox_dispatch_errno(errno);
    }
    fcntl(sp[0], F_SETFL, O_NONBLOCK);
    if (type_raw & SOCK_NONBLOCK)
        fcntl(sp[1], F_SETFL, O_NONBLOCK);

    long vfd = kbox_fd_table_insert(ctx->fd_table, lkl_fd, 0);
    if (vfd < 0) {
        close(sp[0]);
        close(sp[1]);
        lkl_close_and_invalidate(ctx, lkl_fd);
        return kbox_dispatch_errno(EMFILE);
    }

    if (kbox_net_register_socket((int) lkl_fd, sp[0], base_type) < 0) {
        close(sp[0]);
        close(sp[1]);
        /* Fall back to virtual FD. */
        if (kbox_net_debug_enabled())
            fprintf(stderr, "NETDBG socket: register_socket FAILED -> virtual vfd=%ld lkl=%ld\n",
                    vfd, lkl_fd);
        return kbox_dispatch_value((int64_t) vfd);
    }

    uint32_t addfd_flags = 0;
    if (type_raw & SOCK_CLOEXEC)
        addfd_flags = O_CLOEXEC;
    /* Bridged INET stream sockets cannot carry SCM_RIGHTS (AF_INET SCM is
     * unsupported by the kernel); keep them on an ordinary low FD so the BPF
     * sendmsg fast-allow applies to ordinary network sendmsg(). */
    int host_fd = request_addfd(ctx, req, sp[1], addfd_flags);
    if (host_fd < 0) {
        /* Deregister closes sp[0] and marks inactive. */
        kbox_net_deregister_socket((int) lkl_fd);
        close(sp[1]);
        kbox_fd_table_remove(ctx->fd_table, vfd);
        lkl_close_and_invalidate(ctx, lkl_fd);
        return kbox_dispatch_errno(-host_fd);
    }
    kbox_fd_table_set_host_fd(ctx->fd_table, vfd, host_fd);

    /* The ADDFD-injected host_fd may land on a low FD number that already
     * has a SHADOW_ONLY entry (from pipe tracking or inherited FD scan).
     * Overwrite it so resolve_lkl_socket finds the LKL socket via the
     * direct lookup path instead of returning the stale SHADOW_ONLY.
     */
    if (host_fd != vfd) {
        struct kbox_fd_entry *low = fd_table_entry(ctx->fd_table, host_fd);
        if (low && low->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
            kbox_fd_table_remove(ctx->fd_table, host_fd);
    }

    {
        struct kbox_fd_entry *e = fd_table_entry(ctx->fd_table, vfd);
        if (e) {
            e->shadow_sp = sp[1];
            kbox_fd_entry_sync_lifecycle(e);
            if (type_raw & SOCK_CLOEXEC)
                e->cloexec = 1;
        }
        kbox_fd_table_set_sup_fd(ctx->fd_table, vfd, sp[1]);
    }

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG socket: bridge host_fd=%d vfd=%ld lkl=%ld\n",
                host_fd, vfd, lkl_fd);
    return kbox_dispatch_value((int64_t) host_fd);
}

static long resolve_lkl_socket(struct kbox_supervisor_ctx *ctx, long fd);

struct kbox_dispatch forward_bind(const struct kbox_syscall_request *req,
                                  struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG connect fd=%ld lkl=%ld\n", fd, lkl_fd);

    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t addr_ptr = kbox_syscall_request_arg(req, 1);
    int64_t len_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (len_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t len = (size_t) len_raw;

    if (addr_ptr == 0)
        return kbox_dispatch_errno(EFAULT);

    if (len > 4096)
        return kbox_dispatch_errno(EINVAL);

    uint8_t buf[4096];
    int rrc = guest_mem_read(ctx, pid, addr_ptr, buf, len);
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    long ret = kbox_lkl_bind(ctx->sysnrs, lkl_fd, buf, (long) len);
    if (ret == 0) {
        unsigned char upath[KBOX_UNIX_PATH_MAX];
        unsigned int uplen = 0;
        if (unix_addr_path(buf, len, upath, &uplen))
            unix_slot_bind(lkl_fd, upath, uplen, unix_req_vpid(ctx, req));
    }
    return kbox_dispatch_from_lkl(ret);
}

/* Resolve LKL FD from a tracee FD.  The tracee may hold either a virtual FD
 * (>= KBOX_FD_BASE) or a host FD from a shadow-socket bridge via ADDFD.
 * Try both paths.
 */
static long resolve_lkl_socket(struct kbox_supervisor_ctx *ctx, long fd)
{
    long lkl_fd = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (lkl_fd >= 0 || lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
        return lkl_fd;

    /* Shadow socket: tracee uses the host_fd directly. */
    long vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
    if (vfd >= 0)
        return kbox_fd_table_get_lkl(ctx->fd_table, vfd);

    return -1;
}

struct kbox_dispatch forward_listen(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long backlog = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long lkl_fd = resolve_lkl_socket(ctx, fd);

    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    long ret = kbox_lkl_listen(ctx->sysnrs, lkl_fd, backlog);
    if (ret == 0) {
        long vfd = -1;
        if (kbox_fd_table_get_lkl(ctx->fd_table, fd) == lkl_fd)
            vfd = fd;
        else
            vfd = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);
        if (vfd >= 0) {
            struct kbox_fd_entry *e = fd_table_entry(ctx->fd_table, vfd);
            if (e)
                e->listening = 1;
        }
    }
    return kbox_dispatch_from_lkl(ret);
}

static long lkl_accept_pending(struct kbox_supervisor_ctx *ctx, long lkl_fd)
{
    struct {
        int fd;
        short events;
        short revents;
    } pfd;
    struct timespec ts = {0, 0};

    pfd.fd = (int) lkl_fd;
    pfd.events = 0x001; /* POLLIN */
    pfd.revents = 0;
    long r = lkl_syscall6(ctx->sysnrs->ppoll, (long) (uintptr_t) &pfd, 1,
                          (long) (uintptr_t) &ts, 0, 0, 0);
    if (r < 0)
        return r;
    return (pfd.revents & 0x001) ? 1 : 0;
}

static struct kbox_dispatch forward_accept_common(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int is_accept4,
    int allow_defer)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);

    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    long ready = lkl_accept_pending(ctx, lkl_fd);
    if (ready < 0)
        return kbox_dispatch_from_lkl(ready);
    if (!ready) {
        long fl = kbox_lkl_fcntl(ctx->sysnrs, lkl_fd, 3 /* F_GETFL */, 0);
        int nonblock = (fl >= 0 && ((unsigned long) fl & 04000 /* O_NONBLOCK */));
        if (!nonblock && req->source != KBOX_SYSCALL_SOURCE_SECCOMP &&
            kbox_lkl_shared_active()) {
            /* Shared-LKL rewrite/trap: poll for a queued peer instead of
             * returning EAGAIN before an in-process sibling connects. */
            for (int i = 0; i < 5000 && !ready; i++) {
                usleep(1000);
                ready = lkl_accept_pending(ctx, lkl_fd);
                if (ready < 0)
                    return kbox_dispatch_from_lkl(ready);
            }
        }
        if (ready < 0)
            return kbox_dispatch_from_lkl(ready);
        if (!ready) {
            if (allow_defer && !nonblock &&
                req->source == KBOX_SYSCALL_SOURCE_SECCOMP) {
                for (int pi = 0; pi < KBOX_PENDING_MAX; pi++) {
                    struct kbox_pending_request *pe = &ctx->pending_accepts[pi];
                    if (kbox_pending_begin(pe, req, 0, 0) == 0) {
                        ctx->pending_accepts_active++;
                        struct kbox_dispatch def = {
                            .kind = KBOX_DISPATCH_DEFER,
                            .val = 0,
                            .error = 0,
                        };
                        return def;
                    }
                }
            }
            if (nonblock)
                return kbox_dispatch_errno(EAGAIN);
            /* rewrite/trap dispatch inline and cannot complete a deferred accept;
             * do not return 0 (which would look like fd 0) for a pending socket. */
            return kbox_dispatch_errno(EAGAIN);
        }
    }

    long flags = is_accept4 ? to_c_long_arg(kbox_syscall_request_arg(req, 3))
                            : 0;
    if (flags & ~((long) (SOCK_CLOEXEC | SOCK_NONBLOCK)))
        return kbox_dispatch_errno(EINVAL);

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t addr_ptr = kbox_syscall_request_arg(req, 1);
    uint64_t addrlen_ptr = kbox_syscall_request_arg(req, 2);
    uint32_t guest_len = 0;

    if (addrlen_ptr) {
        int r = guest_mem_read(ctx, pid, addrlen_ptr, &guest_len, 4);
        if (r < 0)
            return kbox_dispatch_errno(-r);
    }

    uint8_t ss[128];
    socklen_t slen = sizeof(ss);
    long ret = kbox_lkl_accept4(ctx->sysnrs, lkl_fd, ss, &slen, 0);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    long new_lkl = ret;
    unix_slot_accept(lkl_fd, new_lkl, unix_req_vpid(ctx, req));
    unix_slot_record_inode(ctx, new_lkl);

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) < 0) {
        lkl_close_and_invalidate(ctx, new_lkl);
        return kbox_dispatch_errno(errno);
    }
    unix_inode_peer_record(sp[1], unix_slot_peer(new_lkl));
    if (unix_slot_peer(new_lkl) <= 0) {
        pid_t pr = unix_slot_peer_real(new_lkl);
        pid_t pv = unix_real_to_vpid(ctx, pr);
        if (pv <= 0 && req->source != KBOX_SYSCALL_SOURCE_SECCOMP)
            pv = pr;
        if (pv > 0)
            unix_inode_peer_record(sp[1], pv);
    }
    fcntl(sp[0], F_SETFL, O_NONBLOCK);
    if (flags & SOCK_NONBLOCK)
        fcntl(sp[1], F_SETFL, O_NONBLOCK);

    long vfd = kbox_fd_table_insert(ctx->fd_table, new_lkl, 0);
    if (vfd < 0) {
        close(sp[0]);
        close(sp[1]);
        lkl_close_and_invalidate(ctx, new_lkl);
        return kbox_dispatch_errno(EMFILE);
    }

    if (kbox_net_register_socket((int) new_lkl, sp[0], SOCK_STREAM) < 0) {
        close(sp[0]);
        close(sp[1]);
        if (kbox_net_debug_enabled())
            fprintf(stderr, "NETDBG accept: register_socket FAILED vfd=%ld lkl=%ld\n",
                    vfd, new_lkl);
        return kbox_dispatch_value((int64_t) vfd);
    }

    uint32_t addfd_flags = (flags & SOCK_CLOEXEC) ? O_CLOEXEC : 0;
    int bridged_listener =
        kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0;
    int host_fd = bridged_listener
                      ? request_addfd(ctx, req, sp[1], addfd_flags)
                      : kbox_inject_shadow_socket_fd(ctx, req, sp[1],
                                                     addfd_flags);
    if (host_fd < 0) {
        kbox_net_deregister_socket((int) new_lkl);
        close(sp[1]);
        kbox_fd_table_remove(ctx->fd_table, vfd);
        lkl_close_and_invalidate(ctx, new_lkl);
        return kbox_dispatch_errno(-host_fd);
    }
    kbox_fd_table_set_host_fd(ctx->fd_table, vfd, host_fd);
    if (host_fd != vfd) {
        struct kbox_fd_entry *low = fd_table_entry(ctx->fd_table, host_fd);
        if (low && low->lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
            kbox_fd_table_remove(ctx->fd_table, host_fd);
    }
    {
        struct kbox_fd_entry *e = fd_table_entry(ctx->fd_table, vfd);
        if (e) {
            e->shadow_sp = sp[1];
            kbox_fd_entry_sync_lifecycle(e);
            if (flags & SOCK_CLOEXEC)
                e->cloexec = 1;
        }
        kbox_fd_table_set_sup_fd(ctx->fd_table, vfd, sp[1]);
    }

    if (addr_ptr && addrlen_ptr && guest_len > 0) {
        socklen_t cp = slen < guest_len ? slen : guest_len;
        (void) guest_mem_write(ctx, pid, addr_ptr, ss, cp);
        uint32_t out_len = cp;
        (void) guest_mem_write(ctx, pid, addrlen_ptr, &out_len, 4);
    }

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG accept: new_lkl=%ld host_fd=%d vfd=%ld\n",
                new_lkl, host_fd, vfd);
    return kbox_dispatch_value((int64_t) host_fd);
}

struct kbox_dispatch forward_accept(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    return forward_accept_common(req, ctx, 0, 1);
}

struct kbox_dispatch forward_accept4(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx)
{
    return forward_accept_common(req, ctx, 1, 1);
}

struct kbox_dispatch kbox_dispatch_complete_pending_accept(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting)
{
    *still_waiting = 0;
    if (!kbox_pending_is_active(pe))
        return kbox_dispatch_errno(EINVAL);

    struct kbox_syscall_request r = pe->req;
    struct kbox_guest_mem_ctx_snapshot saved;
    if (kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx))) {
        struct kbox_fd_table *pt =
            kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), r.pid, ctx->sysnrs);
        if (!pt)
            return kbox_dispatch_errno(ENOMEM);
        ctx->fd_table = pt;
    }
    kbox_dispatch_save_guest_mem_ctx(ctx, &saved);
    kbox_dispatch_bind_guest_mem(ctx, &r.guest_mem, r.pid);
    int is4 = (ctx->host_nrs && r.nr == ctx->host_nrs->accept4);
    struct kbox_dispatch d = forward_accept_common(&r, ctx, is4, 0);
    kbox_dispatch_restore_guest_mem_ctx(ctx, &saved);
    if (d.kind == KBOX_DISPATCH_RETURN && d.error == EAGAIN)
        *still_waiting = 1;
    return d;
}

struct kbox_dispatch forward_connect(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);

    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t addr_ptr = kbox_syscall_request_arg(req, 1);
    int64_t len_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    if (len_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t len = (size_t) len_raw;

    if (addr_ptr == 0)
        return kbox_dispatch_errno(EFAULT);

    if (len > 4096)
        return kbox_dispatch_errno(EINVAL);

    uint8_t buf[4096];
    int rrc = guest_mem_read(ctx, pid, addr_ptr, buf, len);
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    unsigned char upath[KBOX_UNIX_PATH_MAX];
    unsigned int uplen = 0;
    int is_unix = unix_addr_path(buf, len, upath, &uplen);
    pid_t client_vpid = unix_req_vpid(ctx, req);
    pid_t client_real = kbox_syscall_request_pid(req);

    /* Record the pending AF_UNIX peer BEFORE entering LKL connect: a
     * deferred accept completion can observe the queued connection while
     * lkl_connect() is still returning and would otherwise pop no pending
     * peer (SO_PEERCRED then falls back to the server's own vpid).  A fresh
     * child may not have a vpid yet; record its real pid as a negative token
     * and resolve it lazily when SO_PEERCRED is queried. */
    if (is_unix)
        unix_slot_connect(lkl_fd, upath, uplen, client_vpid, client_real);

    long ret = kbox_lkl_connect(ctx->sysnrs, lkl_fd, buf, (long) len);
    if (ret != 0 && ret != -EINPROGRESS && is_unix)
        unix_slot_connect_abort(lkl_fd, upath, uplen, client_vpid,
                                client_real);

    if (kbox_net_debug_enabled())
        fprintf(stderr, "NETDBG connect lkl=%ld ret=%ld\n", lkl_fd,
                ret);

    /* Propagate -EINPROGRESS directly for nonblocking sockets. The tracee's
     * poll(POLLOUT) on the AF_UNIX socketpair returns immediately (spurious
     * wakeup), but getsockopt(SO_ERROR) is forwarded to the LKL socket and
     * returns the real handshake status. The tracee retries poll+getsockopt
     * until SO_ERROR clears; standard nonblocking connect flow.
     */
    return kbox_dispatch_from_lkl(ret);
}

struct kbox_peercred {
    pid_t pid;
    uid_t uid;
    gid_t gid;
};

static int kbox_peercred_disabled(void)
{
    const char *v = getenv("KBOX_VPID");
    return v && strcmp(v, "0") == 0;
}

static void kbox_peercred_virtual_ids(const struct kbox_supervisor_ctx *ctx,
                                      uid_t *uid,
                                      gid_t *gid)
{
    if (!ctx || ctx->root_identity) {
        *uid = 0;
        *gid = 0;
        return;
    }
    if (ctx->override_uid != (uid_t) -1)
        *uid = ctx->override_uid;
    else
        *uid = getuid();
    if (ctx->override_gid != (gid_t) -1)
        *gid = ctx->override_gid;
    else
        *gid = getgid();
}

static pid_t kbox_peercred_vpid_for_real(const struct kbox_supervisor_ctx *ctx,
                                         pid_t real)
{
    pid_t vpid;

    if (!ctx || real <= 0)
        return 0;
    if (real == ctx->child_pid)
        return 1;
    vpid = kbox_vpid_vpid_for_real(KBOX_CTX_VPID(ctx), real);
    return vpid > 0 ? vpid : 0;
}

static void kbox_peercred_virtualize(const struct kbox_supervisor_ctx *ctx,
                                     const struct kbox_syscall_request *req,
                                     struct kbox_peercred *cr,
                                     pid_t known_peer_vpid)
{
    pid_t caller_vpid = kbox_peercred_vpid_for_real(
        ctx, kbox_syscall_request_pid(req));
    pid_t peer_vpid = known_peer_vpid;

    if (peer_vpid <= 0 && cr->pid > 0)
        peer_vpid = kbox_peercred_vpid_for_real(ctx, cr->pid);
    if (peer_vpid <= 0)
        peer_vpid = caller_vpid > 0 ? caller_vpid : 0;
    cr->pid = peer_vpid;
    kbox_peercred_virtual_ids(ctx, &cr->uid, &cr->gid);
}

static struct kbox_dispatch kbox_forward_host_peercred(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    long fd)
{
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t optval_ptr = kbox_syscall_request_arg(req, 3);
    uint64_t optlen_ptr = kbox_syscall_request_arg(req, 4);
    unsigned int optlen;
    int sup;
    uint8_t buf[4096];
    socklen_t hlen;
    struct kbox_peercred *cr;
    int rrc, wrc;

    if (optval_ptr == 0 || optlen_ptr == 0)
        return kbox_dispatch_errno(EFAULT);
    rrc = guest_mem_read(ctx, pid, optlen_ptr, &optlen, sizeof(optlen));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    if (optlen > sizeof(buf))
        return kbox_dispatch_errno(EINVAL);
    {
        char procpath[64];
        struct stat st;
        pid_t known_peer = 0;
        int is_sock = 0;

        snprintf(procpath, sizeof(procpath), "/proc/%d/fd/%ld", (int) pid, fd);
        if (stat(procpath, &st) == 0 && S_ISSOCK(st.st_mode)) {
            is_sock = 1;
            known_peer = unix_inode_peer_lookup(st.st_dev, st.st_ino);
        }
        if (is_sock && known_peer > 0) {
            if (optlen < sizeof(struct kbox_peercred))
                return kbox_dispatch_errno(EINVAL);
            memset(buf, 0, sizeof(buf));
            cr = (struct kbox_peercred *) buf;
            kbox_peercred_virtualize(ctx, req, cr, known_peer);
            wrc = guest_mem_write(ctx, pid, optval_ptr, cr, sizeof(*cr));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            {
                unsigned int out_len = sizeof(*cr);
                wrc = guest_mem_write(ctx, pid, optlen_ptr, &out_len,
                                      sizeof(out_len));
                if (wrc < 0)
                    return kbox_dispatch_errno(-wrc);
            }
            return kbox_dispatch_value(0);
        }
        sup = kbox_fd_table_get_sup_fd(ctx->fd_table, fd);
        if (sup < 0) {
            if (!is_sock)
                return kbox_dispatch_continue();
            if (optlen < sizeof(struct kbox_peercred))
                return kbox_dispatch_errno(EINVAL);
            memset(buf, 0, sizeof(buf));
            cr = (struct kbox_peercred *) buf;
            kbox_peercred_virtualize(ctx, req, cr, 0);
            wrc = guest_mem_write(ctx, pid, optval_ptr, cr, sizeof(*cr));
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            {
                unsigned int out_len = sizeof(*cr);
                wrc = guest_mem_write(ctx, pid, optlen_ptr, &out_len,
                                      sizeof(out_len));
                if (wrc < 0)
                    return kbox_dispatch_errno(-wrc);
            }
            return kbox_dispatch_value(0);
        }
    }
    memset(buf, 0, sizeof(buf));
    hlen = (socklen_t) optlen;
    if (getsockopt(sup, SOL_SOCKET, SO_PEERCRED, buf, &hlen) < 0)
        return kbox_dispatch_errno(errno);
    if (optlen < sizeof(struct kbox_peercred) ||
        hlen < sizeof(struct kbox_peercred))
        return kbox_dispatch_errno(EINVAL);
    cr = (struct kbox_peercred *) buf;
    kbox_peercred_virtualize(ctx, req, cr, 0);
    wrc = guest_mem_write(ctx, pid, optval_ptr, cr,
                          sizeof(struct kbox_peercred));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    {
        unsigned int out_len = sizeof(struct kbox_peercred);
        wrc = guest_mem_write(ctx, pid, optlen_ptr, &out_len,
                              sizeof(out_len));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }
    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_getsockopt(const struct kbox_syscall_request *req,
                                        struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    pid_t pid = kbox_syscall_request_pid(req);
    long level = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long optname = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    uint64_t optval_ptr = kbox_syscall_request_arg(req, 3);
    uint64_t optlen_ptr = kbox_syscall_request_arg(req, 4);
    int is_peercred = (level == SOL_SOCKET && optname == SO_PEERCRED &&
                       !kbox_peercred_disabled());

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd))) {
        if (is_peercred)
            return kbox_forward_host_peercred(req, ctx, fd);
        return kbox_dispatch_continue();
    }
    if (lkl_fd < 0 && is_peercred)
        return kbox_forward_host_peercred(req, ctx, fd);
    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);

    if (optval_ptr == 0 || optlen_ptr == 0)
        return kbox_dispatch_errno(EFAULT);

    /* Read the optlen from tracee. */
    unsigned int optlen;
    int rrc = guest_mem_read(ctx, pid, optlen_ptr, &optlen, sizeof(optlen));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    if (optlen > 4096)
        return kbox_dispatch_errno(EINVAL);

    uint8_t optval[4096];
    unsigned int out_len = optlen;

    long ret = kbox_lkl_getsockopt(ctx->sysnrs, lkl_fd, level, optname, optval,
                                   &out_len);
    if (ret < 0) {
        if (is_peercred && (ret == -ENOTSOCK || ret == -EBADF))
            return kbox_forward_host_peercred(req, ctx, fd);
        return kbox_dispatch_from_lkl(ret);
    }

    if (is_peercred) {
        if (optlen < sizeof(struct kbox_peercred) ||
            out_len < sizeof(struct kbox_peercred))
            return kbox_dispatch_errno(EINVAL);
        pid_t known_peer = unix_slot_peer(lkl_fd);
        if (known_peer <= 0)
            known_peer = unix_slot_peer_inode(ctx, lkl_fd);
        if (known_peer <= 0) {
            pid_t pr = unix_slot_peer_real(lkl_fd);
            if (pr <= 0)
                pr = unix_slot_peer_real_inode(ctx, lkl_fd);
            if (pr > 0) {
                known_peer = unix_real_to_vpid(ctx, pr);
                if (known_peer <= 0 &&
                    req->source != KBOX_SYSCALL_SOURCE_SECCOMP)
                    known_peer = pr;
            }
        }
        if (kbox_net_debug_enabled())
            fprintf(stderr, "NETDBG peercred lkl=%ld known=%d raw=", lkl_fd,
                    (int) known_peer);
        if (kbox_net_debug_enabled())
            fprintf(stderr, "pid=%d reqpid=%d\n",
                    (int) ((struct kbox_peercred *) optval)->pid, (int) pid);
        kbox_peercred_virtualize(ctx, req,
                                 (struct kbox_peercred *) optval,
                                 known_peer);
        out_len = sizeof(struct kbox_peercred);
    }

    /* Write min(out_len, optlen) to avoid leaking stack data. */
    unsigned int write_len = out_len < optlen ? out_len : optlen;
    int wrc = guest_mem_write(ctx, pid, optval_ptr, optval, write_len);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    wrc = guest_mem_write(ctx, pid, optlen_ptr, &out_len, sizeof(out_len));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_setsockopt(const struct kbox_syscall_request *req,
                                        struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    pid_t pid = kbox_syscall_request_pid(req);
    long level = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long optname = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    uint64_t optval_ptr = kbox_syscall_request_arg(req, 3);
    long optlen = to_c_long_arg(kbox_syscall_request_arg(req, 4));

    if (optlen < 0 || optlen > 4096)
        return kbox_dispatch_errno(EINVAL);

    uint8_t optval[4096] = {0};
    if (optval_ptr != 0 && optlen > 0) {
        int rrc = guest_mem_read(ctx, pid, optval_ptr, optval, (size_t) optlen);
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
    }

    long ret = kbox_lkl_setsockopt(ctx->sysnrs, lkl_fd, level, optname,
                                   optval_ptr ? optval : NULL, optlen);
    return kbox_dispatch_from_lkl(ret);
}

typedef long (*sockaddr_query_fn)(const struct kbox_sysnrs *s,
                                  long fd,
                                  void *addr,
                                  void *addrlen);

static struct kbox_dispatch forward_sockaddr_query(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    sockaddr_query_fn query)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t addr_ptr = kbox_syscall_request_arg(req, 1);
    uint64_t len_ptr = kbox_syscall_request_arg(req, 2);

    if (addr_ptr == 0 || len_ptr == 0)
        return kbox_dispatch_errno(EFAULT);

    unsigned int addrlen;
    int rrc = guest_mem_read(ctx, pid, len_ptr, &addrlen, sizeof(addrlen));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    if (addrlen > 4096)
        addrlen = 4096;

    uint8_t addr[4096];
    unsigned int out_len = addrlen;

    long ret = query(ctx->sysnrs, lkl_fd, addr, &out_len);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);

    unsigned int write_len = out_len < addrlen ? out_len : addrlen;
    int wrc = guest_mem_write(ctx, pid, addr_ptr, addr, write_len);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    wrc = guest_mem_write(ctx, pid, len_ptr, &out_len, sizeof(out_len));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    return kbox_dispatch_value(0);
}

struct kbox_dispatch forward_getsockname(const struct kbox_syscall_request *req,
                                         struct kbox_supervisor_ctx *ctx)
{
    return forward_sockaddr_query(req, ctx, kbox_lkl_getsockname);
}

struct kbox_dispatch forward_getpeername(const struct kbox_syscall_request *req,
                                         struct kbox_supervisor_ctx *ctx)
{
    return forward_sockaddr_query(req, ctx, kbox_lkl_getpeername);
}

struct kbox_dispatch forward_shutdown(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    long how = to_c_long_arg(kbox_syscall_request_arg(req, 1));
    long ret = kbox_lkl_shutdown(ctx->sysnrs, lkl_fd, how);
    return kbox_dispatch_from_lkl(ret);
}

/* For shadow sockets with a destination address, forward the data + address
 * directly to the LKL socket. This is needed for unconnected UDP (DNS resolver
 * uses sendto with sockaddr_in without prior connect).
 *
 * sendto(fd, buf, len, flags, dest_addr, addrlen)
 *   args[0]=fd, args[1]=buf, args[2]=len, args[3]=flags,
 *   args[4]=dest_addr, args[5]=addrlen
 */
struct kbox_dispatch forward_sendto(const struct kbox_syscall_request *req,
                                    struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY ||
        (lkl_fd < 0 && !fd_should_deny_io(fd, lkl_fd)))
        return kbox_dispatch_continue();
    if (lkl_fd < 0) {
        fprintf(stderr, "kbox: sendto EBADF fd=%ld resolve=%ld\n",
                fd, lkl_fd);
        return kbox_dispatch_errno(EBADF);
    }

    uint64_t dest_ptr = kbox_syscall_request_arg(req, 4);
    /* A socketpair-bridged STREAM socket is a real host FD; send() without a
     * destination must CONTINUE so the host kernel writes the socketpair.
     * Virtual LKL sockets (connected UDP, e.g. c-ares DNS via send()) must be
     * sent through LKL with a NULL address -- CONTINUE would hit EBADF on the
     * virtual FD. */
    if (dest_ptr == 0 &&
        kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0)
        return kbox_dispatch_continue();

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t buf_ptr = kbox_syscall_request_arg(req, 1);
    int64_t len_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    int64_t addrlen_raw = to_c_long_arg(kbox_syscall_request_arg(req, 5));

    if (len_raw < 0 || addrlen_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t len = (size_t) len_raw;
    size_t addrlen = (size_t) addrlen_raw;

    if (len > 65536)
        len = 65536;
    if (addrlen > 128)
        return kbox_dispatch_errno(EINVAL);

    uint8_t buf[65536];
    uint8_t addr[128];
    int have_dest = dest_ptr != 0;

    int rrc = guest_mem_read(ctx, pid, buf_ptr, buf, len);
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    if (have_dest) {
        rrc = guest_mem_read(ctx, pid, dest_ptr, addr, addrlen);
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
    }

    long ret = kbox_lkl_sendto(ctx->sysnrs, lkl_fd, buf, (long) len, flags,
                               have_dest ? addr : NULL,
                               have_dest ? (long) addrlen : 0);
    return kbox_dispatch_from_lkl(ret);
}


/* ---------------------------------------------------------------------------
 * sendmmsg / recvmmsg
 *
 * Neither call is modelled by kbox and LKL has no mmsg support, so musl's
 * resolver (which batches its A and AAAA queries through sendmmsg and reads
 * the answers with recvmmsg) fell back to "bad address".  Both calls are
 * implemented here as a loop over the single-message LKL path, which already
 * knows how to carry the destination address.
 *
 *   mmsghdr: { msghdr msg_hdr; unsigned int msg_len; }   (64 B, x86_64)
 *   msghdr : { void *name; socklen_t namelen; iovec *iov; size_t iovlen;
 *              void *control; size_t controllen; int flags; }
 */

#define KBOX_MMSG_SLOTS 8
#define KBOX_MMSG_IOVS 16
#define KBOX_MMSG_BUF 65536
#define KBOX_MMSG_HDR 64
#define KBOX_MMSG_LEN_OFF 56

struct kbox_mmsghdr_wire {
    uint64_t msg_name;
    uint32_t msg_namelen;
    uint32_t pad0;
    uint64_t msg_iov;
    uint64_t msg_iovlen;
    uint64_t msg_control;
    uint64_t msg_controllen;
    int32_t msg_flags;
    uint32_t pad1;
    uint32_t msg_len;
    uint32_t pad2;
};

struct kbox_iov_wire {
    uint64_t iov_base;
    uint64_t iov_len;
};

struct kbox_dispatch forward_sendmmsg(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t vec_ptr = kbox_syscall_request_arg(req, 1);
    unsigned int vlen = (unsigned int) kbox_syscall_request_arg(req, 2);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    pid_t pid = kbox_syscall_request_pid(req);

    /* Bridged sockets are pumped by the supervisor: read the host FD so the
     * pump's copy is what the guest sees. */
    if (kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0)
        return kbox_dispatch_continue();
    unsigned int done = 0;
    static uint8_t buf[KBOX_MMSG_BUF];

    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (vec_ptr == 0)
        return kbox_dispatch_errno(EFAULT);
    if (vlen > KBOX_MMSG_SLOTS)
        vlen = KBOX_MMSG_SLOTS;

    for (unsigned int m = 0; m < vlen; m++) {
        struct kbox_mmsghdr_wire mh;
        uint64_t hdr_addr = vec_ptr + (uint64_t) m * KBOX_MMSG_HDR;
        int rrc;

        rrc = guest_mem_read(ctx, pid, hdr_addr, &mh, sizeof(mh));
        if (rrc < 0)
            return done ? kbox_dispatch_value((int64_t) done)
                        : kbox_dispatch_errno(-rrc);

        if (mh.msg_iovlen == 0 || mh.msg_iov == 0) {
            long zero = kbox_lkl_sendto(ctx->sysnrs, lkl_fd, buf, 0, flags,
                                        NULL, 0);
            if (zero < 0)
                return done ? kbox_dispatch_value((int64_t) done)
                            : kbox_dispatch_from_lkl(zero);
            mh.msg_len = 0;
            rrc = guest_mem_write(ctx, pid, hdr_addr + KBOX_MMSG_LEN_OFF,
                                  &mh.msg_len, sizeof(mh.msg_len));
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);
            done++;
            continue;
        }

        size_t niov = (size_t) mh.msg_iovlen;
        struct kbox_iov_wire iovs[KBOX_MMSG_IOVS];
        size_t total = 0;

        if (niov > KBOX_MMSG_IOVS)
            niov = KBOX_MMSG_IOVS;
        rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs,
                             niov * sizeof(iovs[0]));
        if (rrc < 0)
            return done ? kbox_dispatch_value((int64_t) done)
                        : kbox_dispatch_errno(-rrc);

        for (size_t v = 0; v < niov; v++) {
            size_t chunk = (size_t) iovs[v].iov_len;

            if (chunk > sizeof(buf) - total)
                chunk = sizeof(buf) - total;
            if (chunk == 0)
                break;
            rrc = guest_mem_read(ctx, pid, iovs[v].iov_base, buf + total,
                                 chunk);
            if (rrc < 0)
                return done ? kbox_dispatch_value((int64_t) done)
                            : kbox_dispatch_errno(-rrc);
            total += chunk;
            if (total >= sizeof(buf))
                break;
        }

        uint8_t addr[128];
        size_t addrlen = 0;
        if (mh.msg_name != 0 && mh.msg_namelen > 0 && mh.msg_namelen <= 128) {
            rrc = guest_mem_read(ctx, pid, mh.msg_name, addr, mh.msg_namelen);
            if (rrc < 0)
                return done ? kbox_dispatch_value((int64_t) done)
                            : kbox_dispatch_errno(-rrc);
            addrlen = mh.msg_namelen;
        }

        long ret = kbox_lkl_sendto(ctx->sysnrs, lkl_fd, buf, (long) total,
                                   flags, addrlen ? addr : NULL,
                                   (long) addrlen);
        if (ret < 0) {
            if (done)
                break;
            return kbox_dispatch_from_lkl(ret);
        }

        mh.msg_len = (uint32_t) ret;
        rrc = guest_mem_write(ctx, pid, hdr_addr + KBOX_MMSG_LEN_OFF,
                              &mh.msg_len, sizeof(mh.msg_len));
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        done++;
    }

    return kbox_dispatch_value((int64_t) done);
}

struct kbox_dispatch forward_recvmmsg(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t vec_ptr = kbox_syscall_request_arg(req, 1);
    unsigned int vlen = (unsigned int) kbox_syscall_request_arg(req, 2);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    pid_t pid = kbox_syscall_request_pid(req);
    unsigned int done = 0;
    static uint8_t buf[KBOX_MMSG_BUF];

    if (lkl_fd < 0)
        return kbox_dispatch_errno(EBADF);
    if (vec_ptr == 0)
        return kbox_dispatch_errno(EFAULT);
    if (vlen > KBOX_MMSG_SLOTS)
        vlen = KBOX_MMSG_SLOTS;

    for (unsigned int m = 0; m < vlen; m++) {
        struct kbox_mmsghdr_wire mh;
        uint64_t hdr_addr = vec_ptr + (uint64_t) m * KBOX_MMSG_HDR;
        uint8_t addr[128];
        long addrlen = sizeof(addr);
        int rrc;

        rrc = guest_mem_read(ctx, pid, hdr_addr, &mh, sizeof(mh));
        if (rrc < 0)
            return done ? kbox_dispatch_value((int64_t) done)
                        : kbox_dispatch_errno(-rrc);

        size_t niov = (size_t) mh.msg_iovlen;
        struct kbox_iov_wire iovs[KBOX_MMSG_IOVS];
        size_t cap = 0;

        if (niov > KBOX_MMSG_IOVS)
            niov = KBOX_MMSG_IOVS;
        if (niov == 0 || mh.msg_iov == 0)
            return done ? kbox_dispatch_value((int64_t) done)
                        : kbox_dispatch_errno(EINVAL);

        rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs,
                             niov * sizeof(iovs[0]));
        if (rrc < 0)
            return done ? kbox_dispatch_value((int64_t) done)
                        : kbox_dispatch_errno(-rrc);

        for (size_t v = 0; v < niov; v++) {
            size_t chunk = (size_t) iovs[v].iov_len;

            if (chunk > sizeof(buf) - cap)
                chunk = sizeof(buf) - cap;
            cap += chunk;
            if (cap >= sizeof(buf))
                break;
        }

        long ret = kbox_lkl_recvfrom(ctx->sysnrs, lkl_fd, buf, (long) cap,
                                     flags, addr, &addrlen);
        if (ret < 0) {
            if (done)
                break;
            return kbox_dispatch_from_lkl(ret);
        }

        /* Scatter into the guest iovecs. */
        size_t left = (size_t) ret;
        size_t off = 0;
        for (size_t v = 0; v < niov && left > 0; v++) {
            size_t chunk = (size_t) iovs[v].iov_len;

            if (chunk > left)
                chunk = left;
            if (chunk == 0)
                continue;
            rrc = guest_mem_write(ctx, pid, iovs[v].iov_base, buf + off, chunk);
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);
            off += chunk;
            left -= chunk;
        }

        mh.msg_len = (uint32_t) ret;
        mh.msg_namelen = (uint32_t) addrlen;
        mh.msg_flags = 0;
        rrc = guest_mem_write(ctx, pid, hdr_addr, &mh, sizeof(mh));
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        if (mh.msg_name != 0 && mh.msg_namelen != 0) {
            size_t copy = mh.msg_namelen > sizeof(addr) ? sizeof(addr)
                                                        : mh.msg_namelen;
            rrc = guest_mem_write(ctx, pid, mh.msg_name, addr, copy);
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);
        }
        done++;
    }

    return kbox_dispatch_value((int64_t) done);
}

/* For shadow sockets, receive data + source address from the LKL socket and
 * write them back to the tracee.
 *
 * recvfrom(fd, buf, len, flags, src_addr, addrlen)
 *   args[0]=fd, args[1]=buf, args[2]=len, args[3]=flags,
 *   args[4]=src_addr, args[5]=addrlen
 */
struct kbox_dispatch forward_recvfrom(const struct kbox_syscall_request *req,
                                      struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);

    /* Same gate as sendto: read from the host FD so the bytes the pump already
     * moved to the supervisor side are visible to the guest. */
    if (kbox_fd_table_find_by_host_fd(ctx->fd_table, fd) >= 0)
        return kbox_dispatch_continue();

    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    uint64_t src_ptr = kbox_syscall_request_arg(req, 4);
    /* No addr buffer: still service virtual (LKL) sockets here -- only a
     * socketpair-bridged host FD is safe to CONTINUE to the host kernel. */

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t buf_ptr = kbox_syscall_request_arg(req, 1);
    int64_t len_raw = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 3));
    uint64_t addrlen_ptr = kbox_syscall_request_arg(req, 5);

    if (len_raw < 0)
        return kbox_dispatch_errno(EINVAL);
    size_t len = (size_t) len_raw;
    if (len > 65536)
        len = 65536;

    unsigned int addrlen = 0;
    if (addrlen_ptr != 0) {
        int rrc =
            guest_mem_read(ctx, pid, addrlen_ptr, &addrlen, sizeof(addrlen));
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
    }
    if (addrlen > 128)
        addrlen = 128;

    uint8_t buf[65536];
    uint8_t addr[128];
    unsigned int out_addrlen = addrlen;

    int want_addr = src_ptr != 0 && addrlen_ptr != 0;
    long ret = want_addr
                   ? kbox_lkl_recvfrom(ctx->sysnrs, lkl_fd, buf, (long) len,
                                       flags, addr, &out_addrlen)
                   : kbox_lkl_recvfrom(ctx->sysnrs, lkl_fd, buf, (long) len,
                                       flags, NULL, NULL);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);

    int wrc = guest_mem_write(ctx, pid, buf_ptr, buf, (size_t) ret);
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);

    if (src_ptr != 0 && out_addrlen > 0) {
        unsigned int write_len = out_addrlen < addrlen ? out_addrlen : addrlen;
        wrc = guest_mem_write(ctx, pid, src_ptr, addr, write_len);
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }
    if (addrlen_ptr != 0) {
        wrc = guest_mem_write(ctx, pid, addrlen_ptr, &out_addrlen,
                              sizeof(out_addrlen));
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }

    return kbox_dispatch_value(ret);
}

/* ---- SCM_RIGHTS LKL virtual FD passing over shadow sockets -------------- */

static int scm_vfd_store(struct kbox_supervisor_ctx *ctx, int holder,
                         long lkl_fd)
{
    struct stat st;
    if (fstat(holder, &st) != 0)
        return -errno;
    int slot = -1;
    for (int i = 0; i < KBOX_SCM_VFD_MAX; i++) {
        if (!KBOX_CTX_SCM_VFDS(ctx)[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        /* Bound stale entries (e.g. undelivered SCM_RIGHTS messages). */
        slot = 0;
        if (KBOX_CTX_SCM_VFDS(ctx)[slot].lkl_fd >= 0)
            (void) kbox_lkl_close(ctx->sysnrs, KBOX_CTX_SCM_VFDS(ctx)[slot].lkl_fd);
    }
    KBOX_CTX_SCM_VFDS(ctx)[slot].dev = (uint64_t) st.st_dev;
    KBOX_CTX_SCM_VFDS(ctx)[slot].ino = (uint64_t) st.st_ino;
    KBOX_CTX_SCM_VFDS(ctx)[slot].lkl_fd = lkl_fd;
    KBOX_CTX_SCM_VFDS(ctx)[slot].used = 1;
    return 0;
}

static long scm_vfd_take(struct kbox_supervisor_ctx *ctx, int fd)
{
    struct stat st;
    if (fstat(fd, &st) != 0)
        return -1;
    for (int i = 0; i < KBOX_SCM_VFD_MAX; i++) {
        if (KBOX_CTX_SCM_VFDS(ctx)[i].used &&
            KBOX_CTX_SCM_VFDS(ctx)[i].dev == (uint64_t) st.st_dev &&
            KBOX_CTX_SCM_VFDS(ctx)[i].ino == (uint64_t) st.st_ino) {
            long lkl = KBOX_CTX_SCM_VFDS(ctx)[i].lkl_fd;
            KBOX_CTX_SCM_VFDS(ctx)[i].used = 0;
            KBOX_CTX_SCM_VFDS(ctx)[i].lkl_fd = -1;
            return lkl;
        }
    }
    return -1;
}

static size_t scm_cmsg_align(size_t n)
{
    return (n + sizeof(long) - 1) & ~(sizeof(long) - 1);
}

/* Translate guest controlling cmsg fds to LKL-internal fd numbers. */
static int lkl_translate_cmsg(struct kbox_supervisor_ctx *ctx,
                              const uint8_t *in_cbuf,
                              size_t in_len,
                              uint8_t *out_cbuf,
                              size_t out_cap,
                              size_t *out_len)
{
    struct msghdr im;
    memset(&im, 0, sizeof(im));
    im.msg_control = (void *) in_cbuf;
    im.msg_controllen = in_len;
    *out_len = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&im); cm;
         cm = CMSG_NXTHDR(&im, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            if (cm->cmsg_len < CMSG_LEN(0))
                return -EINVAL;
            size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            if (nfds == 0 || nfds > 64 ||
                *out_len + CMSG_SPACE(nfds * sizeof(int)) > out_cap)
                return -EINVAL;
            int out_fds[64];
            int *fds = (int *) CMSG_DATA(cm);
            for (size_t i = 0; i < nfds; i++) {
                long lk = kbox_fd_table_get_lkl(ctx->fd_table, fds[i]);
                if (lk < 0)
                    return -EBADF;
                out_fds[i] = (int) lk;
            }
            struct cmsghdr *oc =
                (struct cmsghdr *) (out_cbuf + *out_len);
            size_t oclen = CMSG_SPACE(nfds * sizeof(int));
            memset(oc, 0, oclen);
            oc->cmsg_len = CMSG_LEN(nfds * sizeof(int));
            oc->cmsg_level = SOL_SOCKET;
            oc->cmsg_type = SCM_RIGHTS;
            memcpy(CMSG_DATA(oc), out_fds, nfds * sizeof(int));
            *out_len += oclen;
        } else {
            size_t rawlen =
                ((size_t) cm->cmsg_len + sizeof(long) - 1) &
                ~(sizeof(long) - 1);
            if (*out_len + rawlen > out_cap)
                return -EINVAL;
            memcpy(out_cbuf + *out_len, cm, rawlen);
            *out_len += rawlen;
        }
    }
    return 0;
}

/* LKL virtual-socket sendmsg: cmsg SCM_RIGHTS fds are translated from guest
 * virtual fd numbers to LKL fd numbers so LKL handles the transfer. */
static struct kbox_dispatch forward_sendmsg_lkl(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    long lkl_fd)
{
    struct {
        uint64_t msg_name;
        uint32_t msg_namelen;
        uint32_t pad0;
        uint64_t msg_iov;
        uint64_t msg_iovlen;
        uint64_t msg_control;
        uint64_t msg_controllen;
        int32_t msg_flags;
        uint32_t pad1;
    } mh;
    struct {
        uint64_t iov_base;
        uint64_t iov_len;
    } iovs[64];
    uint8_t dbuf[65536];
    uint8_t in_cbuf[8192];
    uint8_t out_cbuf[8192];
    struct sockaddr_storage sname;
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t msg_ptr = kbox_syscall_request_arg(req, 1);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    int rrc;

    if (msg_ptr == 0)
        return kbox_dispatch_errno(EFAULT);
    rrc = guest_mem_read(ctx, pid, msg_ptr, &mh, sizeof(mh));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    size_t niov = (size_t) mh.msg_iovlen;
    if (niov > 64)
        return kbox_dispatch_errno(EMSGSIZE);
    size_t total = 0;
    if (niov > 0) {
        if (mh.msg_iov == 0)
            return kbox_dispatch_errno(EFAULT);
        rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs,
                             niov * sizeof(iovs[0]));
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        for (size_t i = 0; i < niov; i++) {
            if (iovs[i].iov_len > sizeof(dbuf) - total)
                return kbox_dispatch_errno(EMSGSIZE);
            total += (size_t) iovs[i].iov_len;
        }
        size_t done = 0;
        for (size_t i = 0; i < niov; i++) {
            if (iovs[i].iov_len == 0)
                continue;
            rrc = guest_mem_read(ctx, pid, iovs[i].iov_base, dbuf + done,
                                 (size_t) iovs[i].iov_len);
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);
            done += (size_t) iovs[i].iov_len;
        }
    }

    size_t out_len = 0;
    if (mh.msg_control != 0 && mh.msg_controllen != 0) {
        if (mh.msg_controllen > sizeof(in_cbuf))
            return kbox_dispatch_errno(ENOMEM);
        rrc = guest_mem_read(ctx, pid, mh.msg_control, in_cbuf,
                             (size_t) mh.msg_controllen);
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        int trc = lkl_translate_cmsg(ctx, in_cbuf, (size_t) mh.msg_controllen,
                                     out_cbuf, sizeof(out_cbuf), &out_len);
        if (trc < 0)
            return kbox_dispatch_errno(-trc);
    }

    struct iovec siov = {dbuf, total};
    struct msghdr lm;
    memset(&lm, 0, sizeof(lm));
    lm.msg_iov = &siov;
    lm.msg_iovlen = 1;
    lm.msg_control = out_len ? out_cbuf : NULL;
    lm.msg_controllen = out_len;
    if (mh.msg_name != 0 && mh.msg_namelen > 0) {
        if (mh.msg_namelen > sizeof(sname))
            return kbox_dispatch_errno(EINVAL);
        rrc = guest_mem_read(ctx, pid, mh.msg_name, &sname,
                             (size_t) mh.msg_namelen);
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        lm.msg_name = &sname;
        lm.msg_namelen = (socklen_t) mh.msg_namelen;
    }
    long ret = kbox_lkl_sendmsg(ctx->sysnrs, lkl_fd, &lm, flags);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);
    return kbox_dispatch_value((int64_t) ret);
}

/* LKL virtual-socket recvmsg with ancillary data. */
static struct kbox_dispatch forward_recvmsg_lkl_scm(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    long lkl_fd,
    pid_t pid,
    uint64_t msg_ptr,
    long flags)
{
    struct {
        uint64_t msg_name;
        uint32_t msg_namelen;
        uint32_t pad0;
        uint64_t msg_iov;
        uint64_t msg_iovlen;
        uint64_t msg_control;
        uint64_t msg_controllen;
        int32_t msg_flags;
        uint32_t pad1;
    } mh;
    struct {
        uint64_t iov_base;
        uint64_t iov_len;
    } iovs[64];
    uint8_t buf[65536];
    uint8_t cbuf[8192];
    uint8_t addr[128];
    int rrc;

    rrc = guest_mem_read(ctx, pid, msg_ptr, &mh, sizeof(mh));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    if (mh.msg_control == 0 || mh.msg_controllen == 0)
        return kbox_dispatch_errno(EINVAL);
    size_t niov = (size_t) mh.msg_iovlen;
    if (niov > 64)
        niov = 64;
    if (niov == 0)
        return kbox_dispatch_value(0);
    if (mh.msg_iov == 0)
        return kbox_dispatch_errno(EFAULT);
    rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs, niov * sizeof(iovs[0]));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    size_t total_cap = 0;
    for (size_t v = 0; v < niov; v++)
        total_cap += (size_t) iovs[v].iov_len;
    if (total_cap > sizeof(buf))
        total_cap = sizeof(buf);
    size_t ccap = mh.msg_controllen < sizeof(cbuf)
                      ? (size_t) mh.msg_controllen
                      : sizeof(cbuf);
    memset(cbuf, 0, sizeof(cbuf));
    struct iovec liov = {buf, total_cap};
    struct msghdr lm;
    memset(&lm, 0, sizeof(lm));
    lm.msg_iov = &liov;
    lm.msg_iovlen = 1;
    lm.msg_control = cbuf;
    lm.msg_controllen = ccap;
    int have_name = mh.msg_name != 0 && mh.msg_namelen != 0;
    if (have_name) {
        lm.msg_name = addr;
        lm.msg_namelen = mh.msg_namelen < sizeof(addr)
                             ? mh.msg_namelen
                             : (socklen_t) sizeof(addr);
    }
    long ret = kbox_lkl_recvmsg(ctx->sysnrs, lkl_fd, &lm, flags);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&lm); cm;
         cm = CMSG_NXTHDR(&lm, cm)) {
        if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS)
            continue;
        if (cm->cmsg_len < CMSG_LEN(0))
            continue;
        size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        int *fds = (int *) CMSG_DATA(cm);
        for (size_t fi = 0; fi < nfds; fi++) {
            long vfd = kbox_fd_table_insert(ctx->fd_table, fds[fi], 0);
            if (vfd < 0) {
                (void) kbox_lkl_close(ctx->sysnrs, fds[fi]);
                return kbox_dispatch_errno(EMFILE);
            }
            if (flags & MSG_CMSG_CLOEXEC)
                kbox_fd_table_set_cloexec(ctx->fd_table, vfd, 1);
            fds[fi] = (int) vfd;
        }
    }

    size_t written = 0;
    for (size_t v = 0; v < niov && written < (size_t) ret; v++) {
        size_t chunk = (size_t) ret - written;
        if (chunk > (size_t) iovs[v].iov_len)
            chunk = (size_t) iovs[v].iov_len;
        if (chunk > 0 && iovs[v].iov_base != 0) {
            int wrc = guest_mem_write(ctx, pid, iovs[v].iov_base,
                                      buf + written, chunk);
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            written += chunk;
        }
    }
    if (have_name && lm.msg_namelen > 0) {
        unsigned int wl = lm.msg_namelen < mh.msg_namelen
                              ? lm.msg_namelen
                              : mh.msg_namelen;
        if (guest_mem_write(ctx, pid, mh.msg_name, addr, wl) < 0)
            return kbox_dispatch_errno(EFAULT);
    }
    if (mh.msg_control != 0 && lm.msg_controllen > 0) {
        size_t cwrite = lm.msg_controllen < mh.msg_controllen
                            ? lm.msg_controllen
                            : (size_t) mh.msg_controllen;
        if (guest_mem_write(ctx, pid, mh.msg_control, cbuf, cwrite) < 0)
            return kbox_dispatch_errno(EFAULT);
    }
    uint32_t out_namelen = have_name ? lm.msg_namelen : 0;
    uint64_t out_controllen = lm.msg_controllen;
    int32_t out_flags = lm.msg_flags;
    if (guest_mem_write(ctx, pid, msg_ptr + 8, &out_namelen,
                        sizeof(out_namelen)) < 0 ||
        guest_mem_write(ctx, pid, msg_ptr + 40, &out_controllen,
                        sizeof(out_controllen)) < 0 ||
        guest_mem_write(ctx, pid, msg_ptr + 48, &out_flags,
                        sizeof(out_flags)) < 0)
        return kbox_dispatch_errno(EFAULT);
    return kbox_dispatch_value((int64_t) ret);
}

/* sendmsg(fd, msg, flags) intercepted after the bootstrap handshake.
 * Messages whose SCM_RIGHTS carries an LKL virtual FD are proxied through the
 * supervisor: each virtual FD is dup'ed in LKL, bound to a per-message memfd
 * placeholder, and the placeholder is sent through the host socket so message
 * ordering/ancillary framing stays in the kernel.  Messages without virtual
 * FDs fall through to the host kernel via CONTINUE. */
struct kbox_dispatch forward_sendmsg(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx)
{
    struct {
        uint64_t msg_name;
        uint32_t msg_namelen;
        uint32_t pad0;
        uint64_t msg_iov;
        uint64_t msg_iovlen;
        uint64_t msg_control;
        uint64_t msg_controllen;
        int32_t msg_flags;
        uint32_t pad1;
    } mh;
    struct {
        uint64_t iov_base;
        uint64_t iov_len;
    } iovs[64];
    struct iovec siovs[1];
    uint8_t dbuf[65536];
    uint8_t in_cbuf[8192];
    uint8_t out_cbuf[8192];
    struct sockaddr_storage sname;
    pid_t pid = kbox_syscall_request_pid(req);
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    uint64_t msg_ptr = kbox_syscall_request_arg(req, 1);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    int rrc;
    int holders[64];
    int extra_fds[64];
    size_t nholders = 0;
    size_t nextra = 0;

    if (msg_ptr == 0)
        return kbox_dispatch_errno(EFAULT);
    long fd_lkl = kbox_fd_table_get_lkl(ctx->fd_table, fd);
    if (fd_lkl >= 0)
        return forward_sendmsg_lkl(req, ctx, fd_lkl);
    rrc = guest_mem_read(ctx, pid, msg_ptr, &mh, sizeof(mh));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    if (mh.msg_control == 0 || mh.msg_controllen == 0)
        return kbox_dispatch_continue();
    if (mh.msg_controllen > sizeof(in_cbuf))
        return kbox_dispatch_errno(ENOMEM);
    rrc = guest_mem_read(ctx, pid, mh.msg_control, in_cbuf,
                         (size_t) mh.msg_controllen);
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    struct msghdr im;
    memset(&im, 0, sizeof(im));
    im.msg_control = in_cbuf;
    im.msg_controllen = (size_t) mh.msg_controllen;

    int has_vfd = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&im); cm;
         cm = CMSG_NXTHDR(&im, cm)) {
        if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS)
            continue;
        if (cm->cmsg_len < CMSG_LEN(0))
            continue;
        size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        int *fds = (int *) CMSG_DATA(cm);
        for (size_t i = 0; i < nfds; i++) {
            if (kbox_fd_table_get_lkl(ctx->fd_table, fds[i]) >= 0) {
                has_vfd = 1;
                break;
            }
        }
        if (has_vfd)
            break;
    }
    if (!has_vfd)
        return kbox_dispatch_continue();

    if (kbox_fd_table_get_lkl(ctx->fd_table, fd) !=
            KBOX_LKL_FD_SHADOW_ONLY ||
        kbox_fd_table_get_sup_fd(ctx->fd_table, fd) < 0)
        return kbox_dispatch_errno(EOPNOTSUPP);
    int sup = kbox_fd_table_get_sup_fd(ctx->fd_table, fd);

    size_t niov = (size_t) mh.msg_iovlen;
    if (niov > 64)
        return kbox_dispatch_errno(EMSGSIZE);
    size_t total = 0;
    if (niov > 0) {
        if (mh.msg_iov == 0)
            return kbox_dispatch_errno(EFAULT);
        rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs,
                             niov * sizeof(iovs[0]));
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        for (size_t i = 0; i < niov; i++) {
            if (iovs[i].iov_len > sizeof(dbuf) - total)
                return kbox_dispatch_errno(EMSGSIZE);
            total += (size_t) iovs[i].iov_len;
        }
        size_t done = 0;
        for (size_t i = 0; i < niov; i++) {
            if (iovs[i].iov_len == 0)
                continue;
            rrc = guest_mem_read(ctx, pid, iovs[i].iov_base, dbuf + done,
                                 (size_t) iovs[i].iov_len);
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);
            done += (size_t) iovs[i].iov_len;
        }
    }

    struct msghdr sm;
    memset(&sm, 0, sizeof(sm));
    siovs[0].iov_base = (void *) dbuf;
    siovs[0].iov_len = total;
    sm.msg_iov = siovs;
    sm.msg_iovlen = 1;
    if (mh.msg_name != 0 && mh.msg_namelen > 0) {
        if (mh.msg_namelen > sizeof(sname))
            return kbox_dispatch_errno(EINVAL);
        rrc = guest_mem_read(ctx, pid, mh.msg_name, &sname,
                             (size_t) mh.msg_namelen);
        if (rrc < 0)
            return kbox_dispatch_errno(-rrc);
        sm.msg_name = &sname;
        sm.msg_namelen = (socklen_t) mh.msg_namelen;
    }

    int err = 0;
    size_t out_len = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&im); cm;
         cm = CMSG_NXTHDR(&im, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            if (cm->cmsg_len < CMSG_LEN(0)) {
                err = EINVAL;
                goto fail;
            }
            size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            if (nfds == 0 || nfds > 64 ||
                out_len + CMSG_SPACE(nfds * sizeof(int)) >
                    sizeof(out_cbuf)) {
                err = EINVAL;
                goto fail;
            }
            int out_fds[64];
            int *fds = (int *) CMSG_DATA(cm);
            for (size_t i = 0; i < nfds; i++) {
                long lk = kbox_fd_table_get_lkl(ctx->fd_table, fds[i]);
                if (lk >= 0) {
                    long dup = kbox_lkl_dup(ctx->sysnrs, lk);
                    if (dup < 0) {
                        err = (int) (-dup);
                        goto fail;
                    }
                    int h = memfd_create("kbox-scmvfd", MFD_CLOEXEC);
                    if (h < 0) {
                        err = errno;
                        (void) kbox_lkl_close(ctx->sysnrs, dup);
                        goto fail;
                    }
                    if (scm_vfd_store(ctx, h, dup) < 0) {
                        close(h);
                        (void) kbox_lkl_close(ctx->sysnrs, dup);
                        err = ENOSPC;
                        goto fail;
                    }
                    if (nholders >= 64) {
                        long rl = scm_vfd_take(ctx, h);
                        if (rl >= 0)
                            (void) kbox_lkl_close(ctx->sysnrs, rl);
                        close(h);
                        err = E2BIG;
                        goto fail;
                    }
                    holders[nholders++] = h;
                    out_fds[i] = h;
                } else if (lk == KBOX_LKL_FD_SHADOW_ONLY) {
                    int gsup = kbox_fd_table_get_sup_fd(ctx->fd_table,
                                                        fds[i]);
                    if (gsup < 0) {
                        int copy = kbox_dup_tracee_fd_alt(ctx, pid,
                                                          (int) fds[i]);
                        if (copy < 0) {
                            err = -copy;
                            goto fail;
                        }
                        if (nextra >= 64) {
                            close(copy);
                            err = E2BIG;
                            goto fail;
                        }
                        extra_fds[nextra++] = copy;
                        gsup = copy;
                    }
                    out_fds[i] = gsup;
                } else {
                    err = EBADF;
                    goto fail;
                }
            }
            struct cmsghdr *oc = (struct cmsghdr *) (out_cbuf + out_len);
            size_t oclen = CMSG_SPACE(nfds * sizeof(int));
            memset(oc, 0, oclen);
            oc->cmsg_len = CMSG_LEN(nfds * sizeof(int));
            oc->cmsg_level = SOL_SOCKET;
            oc->cmsg_type = SCM_RIGHTS;
            memcpy(CMSG_DATA(oc), out_fds, nfds * sizeof(int));
            out_len += oclen;
        } else {
            size_t rawlen = scm_cmsg_align((size_t) cm->cmsg_len);
            if (out_len + rawlen > sizeof(out_cbuf)) {
                err = EINVAL;
                goto fail;
            }
            memcpy(out_cbuf + out_len, cm, rawlen);
            out_len += rawlen;
        }
    }
    sm.msg_control = out_len ? out_cbuf : NULL;
    sm.msg_controllen = out_len;

    ssize_t r = sendmsg(sup, &sm, (int) flags);
    if (r < 0) {
        err = errno;
        goto fail;
    }
    for (size_t i = 0; i < nholders; i++)
        close(holders[i]);
    for (size_t i = 0; i < nextra; i++)
        close(extra_fds[i]);
    return kbox_dispatch_value((int64_t) r);

fail:
    for (size_t i = 0; i < nextra; i++)
        close(extra_fds[i]);
    for (size_t i = 0; i < nholders; i++) {
        long rl = scm_vfd_take(ctx, holders[i]);
        if (rl >= 0)
            (void) kbox_lkl_close(ctx->sysnrs, rl);
        close(holders[i]);
    }
    return kbox_dispatch_errno(err ? err : EINVAL);
}

/* Host-passthrough shadow socket recvmsg with SCM_RIGHTS ancillary data.
 * Uses sup_fd with MSG_DONTWAIT; blocking callers defer via pending_recvmsgs
 * so the single supervisor thread never blocks on the receive queue (the
 * sender still needs dispatch to deliver the message). */
static struct kbox_dispatch forward_recvmsg_shadow_host(
    const struct kbox_syscall_request *req,
    struct kbox_supervisor_ctx *ctx,
    int sup_fd,
    int allow_defer)
{
    struct {
        uint64_t msg_name;
        uint32_t msg_namelen;
        uint32_t pad0;
        uint64_t msg_iov;
        uint64_t msg_iovlen;
        uint64_t msg_control;
        uint64_t msg_controllen;
        int32_t msg_flags;
        uint32_t pad1;
    } mh;
    struct {
        uint64_t iov_base;
        uint64_t iov_len;
    } iovs[64];
    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t msg_ptr = kbox_syscall_request_arg(req, 1);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));
    int rrc, wrc;

    if (msg_ptr == 0)
        return kbox_dispatch_errno(EFAULT);
    rrc = guest_mem_read(ctx, pid, msg_ptr, &mh, sizeof(mh));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    if (mh.msg_iovlen == 0 || mh.msg_iov == 0)
        return kbox_dispatch_errno(EINVAL);
    size_t niov = (size_t) mh.msg_iovlen;
    if (niov > 64)
        niov = 64;
    rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs, niov * sizeof(iovs[0]));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    size_t total_cap = 0;
    for (size_t v = 0; v < niov; v++)
        total_cap += (size_t) iovs[v].iov_len;
    if (total_cap > 65536)
        total_cap = 65536;

    uint8_t buf[65536];
    uint8_t cbuf[8192];
    struct iovec iov = { buf, total_cap };
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = mh.msg_controllen < sizeof(cbuf)
                           ? (size_t) mh.msg_controllen
                           : sizeof(cbuf);

    ssize_t r = recvmsg(sup_fd, &m, (int) flags | MSG_DONTWAIT);
    if (r < 0) {
        int e = errno;
        if (e == EAGAIN || e == EWOULDBLOCK) {
            int nonblock = (flags & MSG_DONTWAIT) != 0;
            long fl = fcntl(sup_fd, F_GETFL, 0);
            if (fl >= 0 && (fl & O_NONBLOCK))
                nonblock = 1;
            if (!nonblock && allow_defer) {
                for (int i = 0; i < KBOX_PENDING_MAX; i++) {
                    struct kbox_pending_request *pe =
                        &ctx->pending_recvmsgs[i];
                    if (pe->state != KBOX_PENDING_EMPTY)
                        continue;
                    if (kbox_pending_begin(pe, req, -1, 0) == 0) {
                        pe->wake_fd = sup_fd;
                        ctx->pending_recvmsgs_active++;
                        struct kbox_dispatch def = {
                            .kind = KBOX_DISPATCH_DEFER,
                            .val = 0,
                            .error = 0,
                        };
                        return def;
                    }
                }
            }
        }
        return kbox_dispatch_errno(e);
    }

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&m); cm;
         cm = CMSG_NXTHDR(&m, cm)) {
        if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS)
            continue;
        if (cm->cmsg_len < CMSG_LEN(0))
            continue;
        size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        int *fds = (int *) CMSG_DATA(cm);
        for (size_t fi = 0; fi < nfds; fi++) {
            int add_flags = (flags & MSG_CMSG_CLOEXEC) ? O_CLOEXEC : 0;
            long lkl_new = scm_vfd_take(ctx, fds[fi]);
            if (lkl_new >= 0) {
                long vfd = kbox_fd_table_insert(ctx->fd_table, lkl_new, 0);
                if (vfd < 0) {
                    (void) kbox_lkl_close(ctx->sysnrs, lkl_new);
                    for (size_t fj = fi; fj < nfds; fj++)
                        close(fds[fj]);
                    return kbox_dispatch_errno(EMFILE);
                }
                close(fds[fi]);
                fds[fi] = (int) vfd;
                if (add_flags == O_CLOEXEC)
                    kbox_fd_table_set_cloexec(ctx->fd_table, vfd, 1);
                continue;
            }
            struct stat fst;
            int newfd;
            if (fstat(fds[fi], &fst) == 0 && S_ISSOCK(fst.st_mode))
                newfd = kbox_inject_shadow_socket_fd(ctx, req, fds[fi],
                                                     (uint32_t) add_flags);
            else
                newfd = request_addfd(ctx, req, fds[fi],
                                      (uint32_t) add_flags);
            if (newfd < 0) {
                for (size_t fj = fi; fj < nfds; fj++)
                    close(fds[fj]);
                return kbox_dispatch_errno(-newfd);
            }
            close(fds[fi]);
            fds[fi] = newfd;
            track_host_passthrough_fd(ctx->fd_table, newfd);
            if (add_flags == O_CLOEXEC)
                kbox_fd_table_set_cloexec(ctx->fd_table, newfd, 1);
        }
    }

    size_t written = 0;
    for (size_t v = 0; v < niov && written < (size_t) r; v++) {
        size_t chunk = (size_t) r - written;
        if (chunk > (size_t) iovs[v].iov_len)
            chunk = (size_t) iovs[v].iov_len;
        if (chunk > 0 && iovs[v].iov_base != 0) {
            wrc = guest_mem_write(ctx, pid, iovs[v].iov_base,
                                  buf + written, chunk);
            if (wrc < 0)
                return kbox_dispatch_errno(-wrc);
            written += chunk;
        }
    }
    if (mh.msg_control != 0 && m.msg_controllen > 0) {
        size_t cwrite = m.msg_controllen < mh.msg_controllen
                            ? m.msg_controllen
                            : (size_t) mh.msg_controllen;
        wrc = guest_mem_write(ctx, pid, mh.msg_control, cbuf, cwrite);
        if (wrc < 0)
            return kbox_dispatch_errno(-wrc);
    }
    uint64_t out_controllen = m.msg_controllen;
    int32_t out_flags = m.msg_flags;
    uint32_t out_namelen = 0;
    wrc = guest_mem_write(ctx, pid, msg_ptr + 8, &out_namelen,
                          sizeof(out_namelen));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    wrc = guest_mem_write(ctx, pid, msg_ptr + 40, &out_controllen,
                          sizeof(out_controllen));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    wrc = guest_mem_write(ctx, pid, msg_ptr + 48, &out_flags,
                          sizeof(out_flags));
    if (wrc < 0)
        return kbox_dispatch_errno(-wrc);
    return kbox_dispatch_value((int64_t) r);
}

/* Intercept for shadow sockets so that msg_name (source
 * address) is populated from the LKL socket, not the AF_UNIX socketpair.
 *
 * recvmsg(fd, msg, flags)
 *   args[0]=fd, args[1]=msg_ptr, args[2]=flags
 */
struct kbox_dispatch forward_recvmsg(const struct kbox_syscall_request *req,
                                     struct kbox_supervisor_ctx *ctx)
{
    long fd = to_c_long_arg(kbox_syscall_request_arg(req, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    if (kbox_fd_table_is_opath(ctx->fd_table, fd))
        return kbox_dispatch_errno(EBADF);

    if (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY) {
        int sup = kbox_fd_table_get_sup_fd(ctx->fd_table, fd);
        uint64_t msg_ptr = kbox_syscall_request_arg(req, 1);
        if (sup >= 0 && msg_ptr != 0) {
            struct {
                uint64_t msg_name;
                uint32_t msg_namelen;
                uint32_t pad0;
                uint64_t msg_iov;
                uint64_t msg_iovlen;
                uint64_t msg_control;
                uint64_t msg_controllen;
                int32_t msg_flags;
                uint32_t pad1;
            } mh;
            int rrc = guest_mem_read(ctx, kbox_syscall_request_pid(req),
                                     msg_ptr, &mh, sizeof(mh));
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);
            if (mh.msg_control != 0 && mh.msg_controllen > 0)
                return forward_recvmsg_shadow_host(req, ctx, sup, 1);
        }
    }

    /* A bridged socket's data is owned by the supervisor pump, which is the
     * only reader of the LKL socket.  The datagram itself arrives on the
     * guest's socketpair, but its source address is reported as AF_UNIX, and
     * musl's resolver drops answers whose source does not match the server it
     * queried ("bad address").  So read here and rewrite msg_name from the
     * address the pump recorded. */
    {
        long bridged = kbox_fd_table_find_by_host_fd(ctx->fd_table, fd);

        if (bridged >= 0) {
            struct {
                uint64_t msg_name;
                uint32_t msg_namelen;
                uint32_t pad0;
                uint64_t msg_iov;
                uint64_t msg_iovlen;
                uint64_t msg_control;
                uint64_t msg_controllen;
                int32_t msg_flags;
                uint32_t pad1;
            } mh;
            struct {
                uint64_t iov_base;
                uint64_t iov_len;
            } iovs[16];
            struct iovec local[16];
            struct msghdr m;
            pid_t pid = kbox_syscall_request_pid(req);
            uint64_t msg_ptr = kbox_syscall_request_arg(req, 1);
            long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));
            struct kbox_fd_entry *be = fd_table_entry(ctx->fd_table, bridged);
            int rrc;
            ssize_t r;

            if (!request_uses_trap_signals(req))
                return kbox_dispatch_continue();
            if (msg_ptr == 0)
                return kbox_dispatch_errno(EFAULT);

            rrc = guest_mem_read(ctx, pid, msg_ptr, &mh, sizeof(mh));
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);
            if (mh.msg_iovlen == 0 || mh.msg_iov == 0)
                return kbox_dispatch_errno(EINVAL);
            if (mh.msg_iovlen > 16)
                return kbox_dispatch_errno(EINVAL);

            rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs,
                                 mh.msg_iovlen * sizeof(iovs[0]));
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);

            for (size_t v = 0; v < mh.msg_iovlen; v++) {
                local[v].iov_base = (void *) (uintptr_t) iovs[v].iov_base;
                local[v].iov_len = (size_t) iovs[v].iov_len;
            }

            memset(&m, 0, sizeof(m));
            m.msg_iov = local;
            m.msg_iovlen = mh.msg_iovlen;

            r = recvmsg((int) fd, &m, (int) flags);
            if (r < 0)
                return kbox_dispatch_errno(errno);

            mh.msg_flags = m.msg_flags;
            mh.msg_namelen = 0;
            if (be && mh.msg_name != 0) {
                unsigned int peerlen = 128;
                uint8_t peer[128];

                if (kbox_net_peer_addrof((int) be->lkl_fd, peer, &peerlen) == 0 &&
                    peerlen > 0) {
                    rrc = guest_mem_write(ctx, pid, mh.msg_name, peer, peerlen);
                    if (rrc >= 0)
                        mh.msg_namelen = peerlen;
                }
            }
            rrc = guest_mem_write(ctx, pid, msg_ptr, &mh, sizeof(mh));
            if (rrc < 0)
                return kbox_dispatch_errno(-rrc);

            return kbox_dispatch_value((int64_t) r);
        }
    }

    SOCKET_CONTINUE_IF_UNTRACKED(fd, lkl_fd);

    pid_t pid = kbox_syscall_request_pid(req);
    uint64_t msg_ptr = kbox_syscall_request_arg(req, 1);
    long flags = to_c_long_arg(kbox_syscall_request_arg(req, 2));

    if (msg_ptr == 0)
        return kbox_dispatch_errno(EFAULT);

    struct {
        uint64_t msg_name;
        uint32_t msg_namelen;
        uint32_t __pad0;
        uint64_t msg_iov;
        uint64_t msg_iovlen;
        uint64_t msg_control;
        uint64_t msg_controllen;
        int msg_flags;
    } mh;
    int rrc = guest_mem_read(ctx, pid, msg_ptr, &mh, sizeof(mh));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);
    if (lkl_fd >= 0 && mh.msg_control != 0 && mh.msg_controllen != 0 &&
        !request_uses_trap_signals(req))
        return forward_recvmsg_lkl_scm(req, ctx, lkl_fd, pid, msg_ptr, flags);

    /* Virtual (LKL) sockets must be read here even without a msg_name buffer;
     * only bridged host FDs were handled by the block above. */
    int have_name = mh.msg_name != 0 && mh.msg_namelen != 0;

    /* Read all iovecs to determine total buffer capacity. */
    if (mh.msg_iovlen == 0)
        return kbox_dispatch_value(0);

    size_t niov = (size_t) mh.msg_iovlen;
    if (niov > 64)
        niov = 64;

    struct {
        uint64_t iov_base;
        uint64_t iov_len;
    } iovs[64];
    rrc = guest_mem_read(ctx, pid, mh.msg_iov, iovs, niov * sizeof(iovs[0]));
    if (rrc < 0)
        return kbox_dispatch_errno(-rrc);

    size_t total_cap = 0;
    for (size_t v = 0; v < niov; v++)
        total_cap += (size_t) iovs[v].iov_len;
    if (total_cap > 65536)
        total_cap = 65536;

    uint8_t buf[65536];
    uint8_t addr[128];
    unsigned int addrlen = mh.msg_namelen < sizeof(addr)
                               ? mh.msg_namelen
                               : (unsigned int) sizeof(addr);
    unsigned int out_addrlen = addrlen;

    long ret = have_name
                   ? kbox_lkl_recvfrom(ctx->sysnrs, lkl_fd, buf,
                                       (long) total_cap, flags, addr,
                                       &out_addrlen)
                   : kbox_lkl_recvfrom(ctx->sysnrs, lkl_fd, buf,
                                       (long) total_cap, flags, NULL, NULL);
    if (ret < 0)
        return kbox_dispatch_from_lkl(ret);

    /* Scatter received data across tracee iov buffers. */
    size_t written = 0;
    for (size_t v = 0; v < niov && written < (size_t) ret; v++) {
        size_t chunk = (size_t) ret - written;
        if (chunk > (size_t) iovs[v].iov_len)
            chunk = (size_t) iovs[v].iov_len;
        if (chunk > 0 && iovs[v].iov_base != 0) {
            int wrc2 = guest_mem_write(ctx, pid, iovs[v].iov_base,
                                       buf + written, chunk);
            if (wrc2 < 0)
                return kbox_dispatch_errno(-wrc2);
            written += chunk;
        }
    }

    /* Write source address to tracee msg_name. */
    if (have_name && out_addrlen > 0) {
        unsigned int write_len =
            out_addrlen < mh.msg_namelen ? out_addrlen : mh.msg_namelen;
        int awrc = guest_mem_write(ctx, pid, mh.msg_name, addr, write_len);
        if (awrc < 0)
            return kbox_dispatch_errno(-awrc);
    }

    /* Update msg_namelen in the msghdr. */
    if (have_name) {
        int nwrc =
            guest_mem_write(ctx, pid, msg_ptr + 8 /* offset of msg_namelen */,
                            &out_addrlen, sizeof(out_addrlen));
        if (nwrc < 0)
            return kbox_dispatch_errno(-nwrc);
    }

    /* Zero msg_controllen and msg_flags: the recvfrom path does not
     * produce ancillary data. Without this, CMSG_FIRSTHDR() in the
     * tracee would parse uninitialized memory from the msg_control
     * buffer.
     */
    uint64_t zero8 = 0;
    int zero4 = 0;
    int cwrc;
    /* msg_controllen is at offset 40 (after msg_control at 32). */
    cwrc = guest_mem_write(ctx, pid, msg_ptr + 40, &zero8, sizeof(zero8));
    if (cwrc < 0)
        return kbox_dispatch_errno(-cwrc);
    /* msg_flags is at offset 48. */
    cwrc = guest_mem_write(ctx, pid, msg_ptr + 48, &zero4, sizeof(zero4));
    if (cwrc < 0)
        return kbox_dispatch_errno(-cwrc);

    return kbox_dispatch_value(ret);
}

struct kbox_dispatch kbox_dispatch_complete_pending_recvmsg(
    struct kbox_supervisor_ctx *ctx,
    struct kbox_pending_request *pe,
    int *still_waiting)
{
    *still_waiting = 0;
    if (!kbox_pending_is_active(pe))
        return kbox_dispatch_errno(EINVAL);

    struct kbox_syscall_request r = pe->req;
    struct kbox_guest_mem_ctx_snapshot saved;
    if (kbox_proc_fd_ready(KBOX_CTX_PROC_FD(ctx))) {
        struct kbox_fd_table *pt =
            kbox_proc_fd_for(KBOX_CTX_PROC_FD(ctx), r.pid, ctx->sysnrs);
        if (!pt)
            return kbox_dispatch_errno(EBADF);
        ctx->fd_table = pt;
    }
    kbox_dispatch_save_guest_mem_ctx(ctx, &saved);
    kbox_dispatch_bind_guest_mem(ctx, &r.guest_mem, r.pid);

    long fd = to_c_long_arg(kbox_syscall_request_arg(&r, 0));
    long lkl_fd = resolve_lkl_socket(ctx, fd);
    int sup = (lkl_fd == KBOX_LKL_FD_SHADOW_ONLY)
                  ? kbox_fd_table_get_sup_fd(ctx->fd_table, fd)
                  : -1;
    struct kbox_dispatch d;
    if (sup < 0) {
        d = kbox_dispatch_errno(EBADF);
    } else {
        d = forward_recvmsg_shadow_host(&r, ctx, sup, 0);
        if (d.kind == KBOX_DISPATCH_RETURN && d.error == EAGAIN) {
            *still_waiting = 1;
            d.error = EAGAIN;
        }
    }
    kbox_dispatch_restore_guest_mem_ctx(ctx, &saved);
    return d;
}
