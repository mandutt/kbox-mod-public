/* SPDX-License-Identifier: MIT */

#ifndef KBOX_LKL_WRAP_H
#define KBOX_LKL_WRAP_H

#include <stddef.h>
#include <stdint.h>

#include "kbox/path.h"
#include "syscall-nr.h"

struct lkl_dev_blk_ops;

struct lkl_disk {
    void *dev;
    int fd;
    struct lkl_dev_blk_ops *ops;
};

extern unsigned char lkl_host_ops;
extern struct lkl_dev_blk_ops lkl_dev_blk_ops;

int lkl_init(void *ops);
int lkl_start_kernel(const char *fmt, ...);
long lkl_sys_halt(void);
void lkl_cleanup(void);

const char *lkl_strerror(int err);
long lkl_syscall(long no, const long *params);

int lkl_disk_add(struct lkl_disk *disk);
long lkl_mount_dev(unsigned disk_id,
                   unsigned part,
                   const char *fs_type,
                   int flags,
                   const char *opts,
                   char *mnt_str,
                   unsigned mnt_str_len);

long lkl_syscall6(long nr,
                  long a1,
                  long a2,
                  long a3,
                  long a4,
                  long a5,
                  long a6);
const char *kbox_err_text(long code);
int kbox_lkl_nr_cpus(void);
int kbox_lkl_shared_prepare(void);
int kbox_lkl_shared_active(void);
void kbox_lkl_shared_keeper_mark(void);
int kbox_lkl_shared_keeper_active(void);
void kbox_lkl_shared_child_reset(void);

/* True CLONE_VM child bootstrap: save/restore the parent's shared-LKL
 * per-thread stack binding around a host clone(CLONE_VM|CLONE_VFORK) where
 * the child temporarily shares the host TLS while the parent is suspended. */
struct kbox_lkl_shared_tls_snapshot {
    pid_t pid;
    int slot;
    void *top;
};
void kbox_lkl_shared_tls_save(struct kbox_lkl_shared_tls_snapshot *out);
void kbox_lkl_shared_tls_restore(const struct kbox_lkl_shared_tls_snapshot *in);
void kbox_lkl_shared_clone_vm_child_reset(void);
void kbox_lkl_shared_retire_host_task(void);
void kbox_lkl_retire_current_host_task(void);
void *kbox_lkl_shared_current_host_task(void);
int kbox_lkl_shared_retire_task_ptr(void *task);
void kbox_lkl_shared_release_stack(void);
int kbox_lkl_shared_release_stack_pid(pid_t pid);
int kbox_lkl_shared_map_kernel(void);
#define KBOX_DISPATCH_ALT_STACK_SIZE (2UL * 1024UL * 1024UL)
extern volatile int kbox_dispatch_alt_required;
extern void *kbox_dispatch_alt_stack_top_v;

/* Shared guest-path record pool: replaces the event journal entirely.
 * Every fd path string in shared-LKL mode is a record in a process-shared
 * fixed-size pool; rename/exchange/unlink update matching records in place,
 * so all processes see the new path immediately with no event horizon or
 * overflow.  The mapping is lazy (MAP_NORESERVE); slots are reused on close
 * and bounded by concurrently live open-fd path records. */
#define KBOX_SHARED_PATH_POOL_SLOTS 65536UL
#define KBOX_SHARED_PATH_POOL_HDR_BYTES 64UL
#define KBOX_SHARED_PATH_POOL_SLOT_BYTES (32UL + KBOX_MAX_PATH)
#define KBOX_SHARED_PATH_POOL_BYTES                                        \
    (KBOX_SHARED_PATH_POOL_HDR_BYTES +                                     \
     KBOX_SHARED_PATH_POOL_SLOTS * KBOX_SHARED_PATH_POOL_SLOT_BYTES)
void *kbox_lkl_shared_path_pool(size_t *bytes_out);
enum kbox_shared_path_op {
    KBOX_SHARED_PATH_NONE = 0,
    KBOX_SHARED_PATH_RENAME = 1,
    KBOX_SHARED_PATH_EXCHANGE = 2,
    KBOX_SHARED_PATH_MARK_DELETED = 3,
};
struct kbox_shared_path_event {
    uint64_t seq;
    int32_t origin_pid;
    int32_t op;
    int32_t dest_deleted;
    int32_t pad;
    char path_a[KBOX_MAX_PATH];
    char path_b[KBOX_MAX_PATH];
    char path_c[KBOX_MAX_PATH];
};
uint64_t kbox_lkl_shared_path_journal_record(int op,
                                             const char *path_a,
                                             const char *path_b,
                                             const char *path_c,
                                             int dest_deleted);
int kbox_lkl_shared_path_journal_next(uint64_t *cursor,
                                      struct kbox_shared_path_event *out);
int kbox_boot_kernel(const char *cmdline);
void kbox_halt_kernel(void);

long kbox_lkl_mount(const struct kbox_sysnrs *s,
                    const char *src,
                    const char *target,
                    const char *fstype,
                    long flags,
                    const void *data);
long kbox_lkl_umount2(const struct kbox_sysnrs *s,
                      const char *target,
                      long flags);
long kbox_lkl_openat(const struct kbox_sysnrs *s,
                     long dirfd,
                     const char *path,
                     long flags,
                     long mode);
long kbox_lkl_unshare(const struct kbox_sysnrs *s, long flags);
long kbox_lkl_setns(const struct kbox_sysnrs *s, long fd, long nstype);
long kbox_lkl_close(const struct kbox_sysnrs *s, long fd);

long kbox_lkl_nanosleep(const struct kbox_sysnrs *s, void *req, void *rem);
long kbox_lkl_clock_nanosleep(const struct kbox_sysnrs *s,
                              long clockid,
                              long flags,
                              void *req,
                              void *rem);
long kbox_lkl_read(const struct kbox_sysnrs *s, long fd, void *buf, long len);
long kbox_lkl_write(const struct kbox_sysnrs *s,
                    long fd,
                    const void *buf,
                    long len);
long kbox_lkl_pread64(const struct kbox_sysnrs *s,
                      long fd,
                      void *buf,
                      long len,
                      long offset);
long kbox_lkl_lseek(const struct kbox_sysnrs *s,
                    long fd,
                    long offset,
                    long whence);
long kbox_lkl_fcntl(const struct kbox_sysnrs *s, long fd, long cmd, long arg);
long kbox_lkl_ioctl(const struct kbox_sysnrs *s, long fd, long cmd, long arg);
long kbox_lkl_dup(const struct kbox_sysnrs *s, long fd);
long kbox_lkl_fstat(const struct kbox_sysnrs *s, long fd, void *buf);
long kbox_lkl_statfs(const struct kbox_sysnrs *s, const char *path, void *buf);
long kbox_lkl_fstatfs(const struct kbox_sysnrs *s, long fd, void *buf);
long kbox_lkl_newfstatat(const struct kbox_sysnrs *s,
                         long dirfd,
                         const char *path,
                         void *buf,
                         long flags);
long kbox_lkl_faccessat2(const struct kbox_sysnrs *s,
                         long dirfd,
                         const char *path,
                         long mode,
                         long flags);
long kbox_lkl_statx(const struct kbox_sysnrs *s,
                    long dirfd,
                    const char *path,
                    int flags,
                    unsigned mask,
                    void *buf);
long kbox_lkl_getdents(const struct kbox_sysnrs *s,
                       long fd,
                       void *dirp,
                       long count);
long kbox_lkl_getdents64(const struct kbox_sysnrs *s,
                         long fd,
                         void *dirp,
                         long count);
long kbox_lkl_mkdirat(const struct kbox_sysnrs *s,
                      long dirfd,
                      const char *path,
                      long mode);
long kbox_lkl_mkdir(const struct kbox_sysnrs *s, const char *path, int mode);
long kbox_lkl_unlinkat(const struct kbox_sysnrs *s,
                       long dirfd,
                       const char *path,
                       long flags);
long kbox_lkl_renameat2(const struct kbox_sysnrs *s,
                        long olddirfd,
                        const char *oldpath,
                        long newdirfd,
                        const char *newpath,
                        long flags);
long kbox_lkl_fchmodat(const struct kbox_sysnrs *s,
                       long dirfd,
                       const char *path,
                       long mode,
                       long flags);
long kbox_lkl_fchownat(const struct kbox_sysnrs *s,
                       long dirfd,
                       const char *path,
                       long owner,
                       long group,
                       long flags);
long kbox_lkl_chroot(const struct kbox_sysnrs *s, const char *path);
long kbox_lkl_chdir(const struct kbox_sysnrs *s, const char *path);
long kbox_lkl_fchdir(const struct kbox_sysnrs *s, long fd);
long kbox_lkl_getcwd(const struct kbox_sysnrs *s, char *buf, long size);
long kbox_lkl_socket(const struct kbox_sysnrs *s,
                     long domain,
                     long type,
                     long protocol);
long kbox_lkl_connect(const struct kbox_sysnrs *s,
                      long fd,
                      const void *addr,
                      long addrlen);
long kbox_lkl_getuid(const struct kbox_sysnrs *s);
long kbox_lkl_geteuid(const struct kbox_sysnrs *s);
long kbox_lkl_getgid(const struct kbox_sysnrs *s);
long kbox_lkl_getegid(const struct kbox_sysnrs *s);
long kbox_lkl_setuid(const struct kbox_sysnrs *s, long uid);
long kbox_lkl_setreuid(const struct kbox_sysnrs *s, long ruid, long euid);
long kbox_lkl_setresuid(const struct kbox_sysnrs *s,
                        long ruid,
                        long euid,
                        long suid);
long kbox_lkl_setgid(const struct kbox_sysnrs *s, long gid);
long kbox_lkl_setregid(const struct kbox_sysnrs *s, long rgid, long egid);
long kbox_lkl_setresgid(const struct kbox_sysnrs *s,
                        long rgid,
                        long egid,
                        long sgid);
long kbox_lkl_getgroups(const struct kbox_sysnrs *s, long size, unsigned *list);
long kbox_lkl_setgroups(const struct kbox_sysnrs *s,
                        long size,
                        const unsigned *list);
long kbox_lkl_setfsgid(const struct kbox_sysnrs *s, long gid);

struct kbox_lkl_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t st_size;
    int32_t st_blksize;
    int32_t __pad2;
    int64_t st_blocks;
    int64_t st_atime_sec;
    uint64_t st_atime_nsec;
    int64_t st_mtime_sec;
    uint64_t st_mtime_nsec;
    int64_t st_ctime_sec;
    uint64_t st_ctime_nsec;
    uint32_t __unused4;
    uint32_t __unused5;
};

_Static_assert(sizeof(struct kbox_lkl_stat) == 128,
               "kbox_lkl_stat must be 128 bytes (asm-generic ABI)");
_Static_assert(offsetof(struct kbox_lkl_stat, st_mode) == 16,
               "st_mode must be at offset 16 (asm-generic ABI)");
_Static_assert(offsetof(struct kbox_lkl_stat, st_size) == 48,
               "st_size must be at offset 48 (asm-generic ABI)");

struct kbox_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

_Static_assert(sizeof(struct kbox_open_how) == 24,
               "kbox_open_how must be 24 bytes (openat2 ABI)");

long kbox_lkl_openat2(const struct kbox_sysnrs *s,
                      long dirfd,
                      const char *path,
                      const struct kbox_open_how *how,
                      long size);
long kbox_lkl_pwrite64(const struct kbox_sysnrs *s,
                       long fd,
                       const void *buf,
                       long len,
                       long offset);
long kbox_lkl_readlinkat(const struct kbox_sysnrs *s,
                         long dirfd,
                         const char *path,
                         char *buf,
                         long bufsiz);
long kbox_lkl_umask(const struct kbox_sysnrs *s, long mask);
long kbox_lkl_ftruncate(const struct kbox_sysnrs *s, long fd, long length);
long kbox_lkl_fallocate(const struct kbox_sysnrs *s,
                        long fd,
                        long mode,
                        long offset,
                        long len);
long kbox_lkl_flock(const struct kbox_sysnrs *s, long fd, long operation);
long kbox_lkl_fsync(const struct kbox_sysnrs *s, long fd);
long kbox_lkl_fdatasync(const struct kbox_sysnrs *s, long fd);
long kbox_lkl_sync(const struct kbox_sysnrs *s);
long kbox_lkl_symlinkat(const struct kbox_sysnrs *s,
                        const char *target,
                        long newdirfd,
                        const char *linkpath);
long kbox_lkl_linkat(const struct kbox_sysnrs *s,
                     long olddirfd,
                     const char *oldpath,
                     long newdirfd,
                     const char *newpath,
                     long flags);
long kbox_lkl_utimensat(const struct kbox_sysnrs *s,
                        long dirfd,
                        const char *path,
                        const void *times,
                        long flags);
long kbox_lkl_bind(const struct kbox_sysnrs *s,
                   long fd,
                   const void *addr,
                   long addrlen);
long kbox_lkl_getsockopt(const struct kbox_sysnrs *s,
                         long fd,
                         long level,
                         long optname,
                         void *optval,
                         void *optlen);
long kbox_lkl_setsockopt(const struct kbox_sysnrs *s,
                         long fd,
                         long level,
                         long optname,
                         const void *optval,
                         long optlen);
long kbox_lkl_getsockname(const struct kbox_sysnrs *s,
                          long fd,
                          void *addr,
                          void *addrlen);
long kbox_lkl_getpeername(const struct kbox_sysnrs *s,
                          long fd,
                          void *addr,
                          void *addrlen);
long kbox_lkl_shutdown(const struct kbox_sysnrs *s, long fd, long how);

long kbox_lkl_listen(const struct kbox_sysnrs *s, long fd, long backlog);

long kbox_lkl_accept4(const struct kbox_sysnrs *s,
                      long fd,
                      void *addr,
                      void *addrlen,
                      long flags);
long kbox_lkl_sendto(const struct kbox_sysnrs *s,
                     long fd,
                     const void *buf,
                     long len,
                     long flags,
                     const void *addr,
                     long addrlen);
long kbox_lkl_recvfrom(const struct kbox_sysnrs *s,
                       long fd,
                       void *buf,
                       long len,
                       long flags,
                       void *addr,
                       void *addrlen);
long kbox_lkl_sendmsg(const struct kbox_sysnrs *s,
                      long fd,
                      void *msg,
                      long flags);
long kbox_lkl_recvmsg(const struct kbox_sysnrs *s,
                      long fd,
                      void *msg,
                      long flags);

/* Forward declarations for netdev ops. */
struct iovec;
struct lkl_netdev;

/* LKL network device FFI. */

/* LKL virtio-net device operations. Must match LKL's struct lkl_dev_net_ops in
 * tools/lkl/include/lkl_host.h. We declare a compatible struct rather than
 * pulling in the full LKL headers.
 *
 * iov-based TX/RX: each callback receives a scatter/gather array.
 * @poll:     returns a bitmask of LKL_DEV_NET_POLL_{RX,TX,HUP}.
 * @poll_hup: wakes the poll callback (e.g. write a byte to a wakeup pipe).
 * @free:     cleanup on device removal.
 */
struct lkl_dev_net_ops {
    int (*tx)(struct lkl_netdev *nd, struct iovec *iov, int cnt);
    int (*rx)(struct lkl_netdev *nd, struct iovec *iov, int cnt);
    int (*poll)(struct lkl_netdev *nd);
    void (*poll_hup)(struct lkl_netdev *nd);
    void (*free)(struct lkl_netdev *nd);
};

struct lkl_netdev {
    struct lkl_dev_net_ops *ops;
    int id;
    int has_vnet_hdr;
    unsigned char mac[6];
};

struct lkl_netdev_args {
    unsigned char mac[6];
    unsigned offload;
};

#define LKL_DEV_NET_POLL_RX 1
#define LKL_DEV_NET_POLL_TX 2
#define LKL_DEV_NET_POLL_HUP 4

extern int lkl_netdev_add(struct lkl_netdev *nd, struct lkl_netdev_args *args);

#endif /* KBOX_LKL_WRAP_H */
