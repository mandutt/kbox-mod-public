/* SPDX-License-Identifier: MIT */
/* shadow-fd.c - Create host-visible memfd shadows of LKL files.
 *
 * When the guest opens a regular file O_RDONLY, we create a memfd
 * containing the file's contents and inject it into the tracee.
 * This lets the host kernel handle mmap natively; critical for
 * dynamic linkers that mmap .so files with MAP_PRIVATE.
 */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

#include "lkl-wrap.h"
#include "seccomp.h"
#include "shadow-fd.h"

/* Read chunk size: 128 KB, matches KBOX_IO_CHUNK_LEN. */
#define SHADOW_CHUNK_LEN (128 * 1024)

int kbox_shadow_create(const struct kbox_sysnrs *s, long lkl_fd)
{
    /* Use kbox_lkl_stat (generic-arch layout) instead of struct stat
     * (x86_64 layout).  LKL always fills the buffer in generic-arch
     * format regardless of the host architecture.
     */
    struct kbox_lkl_stat kst;
    long ret;

    memset(&kst, 0, sizeof(kst));
    ret = kbox_lkl_fstat(s, lkl_fd, &kst);
    if (ret < 0)
        return (int) ret;

    if (!S_ISREG(kst.st_mode))
        return -ENODEV;

    if (kst.st_size > KBOX_SHADOW_MAX_SIZE)
        return -EFBIG;

    int memfd = memfd_create("kbox-shadow", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (memfd < 0)
        return -errno;

    if (ftruncate(memfd, (off_t) kst.st_size) < 0) {
        int e = errno;
        close(memfd);
        return -e;
    }

    if (kst.st_size == 0)
        return memfd;

    /* Read from LKL in chunks via pread64 (position-independent)
     * and write to the memfd.
     */
    long off = 0;
    long remaining = (long) kst.st_size;
    /* Per-thread buffer: supervisor worker threads may create shadows
     * concurrently. */
    static __thread char buf[SHADOW_CHUNK_LEN];

    while (remaining > 0) {
        long chunk = remaining;
        if (chunk > SHADOW_CHUNK_LEN)
            chunk = SHADOW_CHUNK_LEN;

        ret = kbox_lkl_pread64(s, lkl_fd, buf, chunk, off);
        if (ret < 0) {
            close(memfd);
            return (int) ret;
        }
        if (ret == 0) {
            close(memfd);
            return -EIO; /* EOF before expected size: truncated file */
        }

        long written = 0;
        while (written < ret) {
            ssize_t w = write(memfd, buf + written, (size_t) (ret - written));
            if (w < 0) {
                int e = errno;
                close(memfd);
                return -e;
            }
            written += w;
        }

        off += ret;
        remaining -= ret;
    }

    if (lseek(memfd, 0, SEEK_SET) < 0) {
        int e = errno;
        close(memfd);
        return -e;
    }

    return memfd;
}


#define KBOX_SHADOW_LOCK_MAX 64
struct kbox_shadow_lock_entry {
    int used;
    int lock_fd;
    char path[160];
};
static struct kbox_shadow_lock_entry g_shadow_locks[KBOX_SHADOW_LOCK_MAX];
static int g_shadow_atexit_registered;

static struct kbox_shadow_lock_entry *shadow_lock_find(const char *path)
{
    for (int i = 0; i < KBOX_SHADOW_LOCK_MAX; i++) {
        if (g_shadow_locks[i].used && strcmp(g_shadow_locks[i].path, path) == 0)
            return &g_shadow_locks[i];
    }
    return NULL;
}

static void shadow_unlink_if_unlocked(const char *path)
{
    int fd = open(path, O_RDWR | O_NOFOLLOW);
    if (fd < 0)
        return;
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        struct stat a, b;
        if (fstat(fd, &a) == 0 && stat(path, &b) == 0 &&
            a.st_dev == b.st_dev && a.st_ino == b.st_ino)
            (void) unlink(path);
    }
    close(fd);
}

static void shadow_cleanup_atexit(void)
{
    for (int i = 0; i < KBOX_SHADOW_LOCK_MAX; i++) {
        if (!g_shadow_locks[i].used)
            continue;
        close(g_shadow_locks[i].lock_fd);
        g_shadow_locks[i].used = 0;
        shadow_unlink_if_unlocked(g_shadow_locks[i].path);
    }
}

void kbox_shadow_cleanup_hostfiles(void)
{
    shadow_cleanup_atexit();
}

static void shadow_cleanup_stale_files(void)
{
    DIR *d = opendir("/tmp");
    if (!d)
        return;
    time_t now = time(NULL);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, ".kbox-mmap-shadow-", 18) != 0)
            continue;
        char path[512];
        snprintf(path, sizeof(path), "/tmp/%s", de->d_name);
        if (shadow_lock_find(path))
            continue;
        struct stat st;
        if (stat(path, &st) < 0)
            continue;
        if (now - st.st_mtime < 2)
            continue; /* allow concurrent creator to take its lock */
        shadow_unlink_if_unlocked(path);
    }
    closedir(d);
}

int kbox_shadow_create_shared(const struct kbox_sysnrs *s, long lkl_fd,
                              uint64_t share_key)
{
    struct kbox_lkl_stat kst;
    long ret;
    memset(&kst, 0, sizeof(kst));
    ret = kbox_lkl_fstat(s, lkl_fd, &kst);
    if (ret < 0)
        return (int) ret;
    if (!S_ISREG(kst.st_mode))
        return -ENODEV;
    if (kst.st_size > KBOX_SHADOW_MAX_SIZE)
        return -EFBIG;
    char path[160];
    snprintf(path, sizeof(path), "/tmp/.kbox-mmap-shadow-%016llx-%llx-%llx",
             (unsigned long long) share_key,
             (unsigned long long) kst.st_dev,
             (unsigned long long) kst.st_ino);
    shadow_cleanup_stale_files();

    struct kbox_shadow_lock_entry *le = shadow_lock_find(path);
    int lock_fd = -1;
    if (!le) {
        lock_fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
        if (lock_fd < 0)
            return -errno;
        int exclusive = 0;
        int locked = 0;
        for (int attempt = 0; attempt < 3 && !locked; attempt++) {
            exclusive = 0;
            if (flock(lock_fd, LOCK_EX | LOCK_NB) == 0) {
                exclusive = 1;
                locked = 1;
            } else if (errno == EWOULDBLOCK) {
                if (flock(lock_fd, LOCK_SH) < 0) {
                    int e = errno;
                    close(lock_fd);
                    return -e;
                }
                locked = 1;
            } else {
                int e = errno;
                close(lock_fd);
                return -e;
            }
            if (locked) {
                struct stat a, b;
                if (fstat(lock_fd, &a) < 0 || stat(path, &b) < 0 ||
                    a.st_dev != b.st_dev || a.st_ino != b.st_ino) {
                    flock(lock_fd, LOCK_UN);
                    locked = 0;
                    close(lock_fd);
                    lock_fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
                    if (lock_fd < 0)
                        return -errno;
                }
            }
        }
        if (!locked) {
            close(lock_fd);
            return -EIO;
        }
        struct stat hst;
        if (fstat(lock_fd, &hst) < 0) {
            int e = errno;
            close(lock_fd);
            return -e;
        }
        if (exclusive || (off_t) hst.st_size != (off_t) kst.st_size) {
            if (ftruncate(lock_fd, (off_t) kst.st_size) < 0) {
                int e = errno;
                close(lock_fd);
                return -e;
            }
            long off = 0, remaining = (long) kst.st_size;
            static char cbuf[SHADOW_CHUNK_LEN];
            while (remaining > 0) {
                long chunk = remaining > SHADOW_CHUNK_LEN ? SHADOW_CHUNK_LEN : remaining;
                ret = kbox_lkl_pread64(s, lkl_fd, cbuf, chunk, off);
                if (ret < 0) {
                    close(lock_fd);
                    return (int) ret;
                }
                if (ret == 0) {
                    close(lock_fd);
                    return -EIO;
                }
                long done = 0;
                while (done < ret) {
                    ssize_t w = pwrite(lock_fd, cbuf + done, (size_t) (ret - done),
                                       (off_t) (off + done));
                    if (w <= 0) {
                        int e = errno ? errno : EIO;
                        close(lock_fd);
                        return -e;
                    }
                    done += (long) w;
                }
                off += ret;
                remaining -= ret;
            }
        }
        if (exclusive && flock(lock_fd, LOCK_SH) < 0) {
            int e = errno;
            close(lock_fd);
            return -e;
        }
        int slot = -1;
        for (int i = 0; i < KBOX_SHADOW_LOCK_MAX; i++) {
            if (!g_shadow_locks[i].used) { slot = i; break; }
        }
        if (slot < 0) {
            close(lock_fd);
            return -EMFILE;
        }
        g_shadow_locks[slot].used = 1;
        g_shadow_locks[slot].lock_fd = lock_fd;
        snprintf(g_shadow_locks[slot].path, sizeof(g_shadow_locks[slot].path), "%s", path);
        if (!g_shadow_atexit_registered) {
            atexit(shadow_cleanup_atexit);
            g_shadow_atexit_registered = 1;
        }
    }

    int fd = open(path, O_RDWR | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    struct stat fa, fb;
    if (fstat(fd, &fa) < 0 || stat(path, &fb) < 0 ||
        fa.st_dev != fb.st_dev || fa.st_ino != fb.st_ino) {
        close(fd);
        return -ESTALE;
    }
    return fd;
}

int kbox_shadow_seal(int memfd)
{
    if (memfd < 0)
        return -1;
    return fcntl(memfd, F_ADD_SEALS,
                 F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL);
}

/* Per-page dirty tracking for writable shadow memfds.
 * Baseline page hashes are captured when the writable shadow is opened;
 * sync pushes pages whose content changed since baseline and refreshes clean
 * pages from the LKL file so changes via other LKL fds become visible. */
#define KBOX_SHADOW_TRACK_MAX 64
#define KBOX_SHADOW_MAX_PAGES (KBOX_SHADOW_MAX_SIZE / 4096)
struct kbox_shadow_track {
    int used;
    uint64_t ino;
    uint64_t size0;
    uint64_t *hash;
};
static struct kbox_shadow_track g_shadow_tracks[KBOX_SHADOW_TRACK_MAX];

static uint64_t shadow_page_hash(const uint8_t *p)
{
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < 4096; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    if (h == 0)
        h = 1;
    return h;
}

static struct kbox_shadow_track *shadow_track_find(int memfd)
{
    struct stat st;
    if (memfd < 0 || fstat(memfd, &st) < 0)
        return NULL;
    for (int i = 0; i < KBOX_SHADOW_TRACK_MAX; i++) {
        if (g_shadow_tracks[i].used &&
            g_shadow_tracks[i].ino == (uint64_t) st.st_ino)
            return &g_shadow_tracks[i];
    }
    return NULL;
}

int kbox_shadow_track_init(int memfd)
{
    struct stat st;
    struct kbox_shadow_track *t = shadow_track_find(memfd);
    if (t)
        return 0;
    if (memfd < 0 || fstat(memfd, &st) < 0)
        return -1;
    int slot = -1;
    for (int i = 0; i < KBOX_SHADOW_TRACK_MAX; i++) {
        if (!g_shadow_tracks[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        return -1;
    t = &g_shadow_tracks[slot];
    uint64_t *hash = mmap(NULL, KBOX_SHADOW_MAX_PAGES * sizeof(uint64_t),
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (hash == MAP_FAILED)
        return -1;
    memset(t, 0, sizeof(*t));
    t->ino = (uint64_t) st.st_ino;
    t->size0 = (uint64_t) st.st_size;
    t->hash = hash;
    uint64_t pages = (t->size0 + 4095) / 4096;
    if (pages > KBOX_SHADOW_MAX_PAGES)
        pages = KBOX_SHADOW_MAX_PAGES;
    uint8_t buf[4096];
    for (uint64_t i = 0; i < pages; i++) {
        memset(buf, 0, sizeof(buf));
        off_t off = (off_t) (i * 4096);
        ssize_t n = pread(memfd, buf, sizeof(buf), off);
        if (n > 0)
            t->hash[i] = shadow_page_hash(buf);
    }
    t->used = 1;
    return 0;
}

int kbox_shadow_sync_dirty(const struct kbox_sysnrs *s, int memfd, long lkl_fd)
{
    struct kbox_shadow_track *t = shadow_track_find(memfd);
    if (!t)
        return 1; /* untracked: caller may use legacy full sync */
    struct stat st;
    if (fstat(memfd, &st) < 0)
        return -errno;
    uint64_t size = (uint64_t) st.st_size;
    if (size != t->size0) {
        long tr = kbox_lkl_ftruncate(s, lkl_fd, (long) size);
        if (tr < 0)
            return (int) tr;
        t->size0 = size;
    }
    uint64_t pages = (size + 4095) / 4096;
    if (pages > KBOX_SHADOW_MAX_PAGES)
        pages = KBOX_SHADOW_MAX_PAGES;
    uint8_t sbuf[4096];
    uint8_t lbuf[4096];
    for (uint64_t i = 0; i < pages; i++) {
        off_t off = (off_t) (i * 4096);
        size_t chunk = (size - (uint64_t) off) > 4096
                           ? 4096
                           : (size_t) (size - (uint64_t) off);
        memset(sbuf, 0, sizeof(sbuf));
        ssize_t n = pread(memfd, sbuf, chunk, off);
        if (n < 0)
            return -errno;
        if (n > 0 && (size_t) n < sizeof(sbuf))
            memset(sbuf + n, 0, sizeof(sbuf) - (size_t) n);
        uint64_t h = shadow_page_hash(sbuf);
        if (t->hash[i] == 0 || t->hash[i] != h) {
            long wr = kbox_lkl_pwrite64(s, lkl_fd, sbuf, (long) chunk,
                                        (long) off);
            if (wr < 0)
                return (int) wr;
            t->hash[i] = h;
        } else {
            memset(lbuf, 0, sizeof(lbuf));
            long r = kbox_lkl_pread64(s, lkl_fd, lbuf, (long) chunk,
                                      (long) off);
            if (r < 0)
                return (int) r;
            if (r > 0 && memcmp(sbuf, lbuf, sizeof(sbuf)) != 0) {
                ssize_t pw = pwrite(memfd, lbuf, (size_t) r, off);
                if (pw < 0)
                    return -errno;
                t->hash[i] = shadow_page_hash(lbuf);
            }
        }
    }
    return 0;
}
