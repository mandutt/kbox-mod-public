#include "vproc.h"

#include <stdio.h>
#include <string.h>

#include "lkl-wrap.h"

enum kbox_vproc_kind kbox_vproc_path_kind(const char *path)
{
    if (!path)
        return KBOX_VPROC_NONE;
    if (strcmp(path, "/proc/version") == 0)
        return KBOX_VPROC_VERSION;
    if (strcmp(path, "/proc/self/status") == 0 ||
        strcmp(path, "/proc/thread-self/status") == 0 ||
        strcmp(path, "/proc/1/status") == 0)
        return KBOX_VPROC_STATUS;
    if (strcmp(path, "/proc/self/comm") == 0 ||
        strcmp(path, "/proc/thread-self/comm") == 0 ||
        strcmp(path, "/proc/1/comm") == 0)
        return KBOX_VPROC_COMM;
    if (strcmp(path, "/proc/self/cmdline") == 0 ||
        strcmp(path, "/proc/thread-self/cmdline") == 0 ||
        strcmp(path, "/proc/1/cmdline") == 0)
        return KBOX_VPROC_CMDLINE;
    if (strcmp(path, "/proc/self/stat") == 0 ||
        strcmp(path, "/proc/thread-self/stat") == 0 ||
        strcmp(path, "/proc/1/stat") == 0)
        return KBOX_VPROC_STAT;
    if (strcmp(path, "/proc/self/statm") == 0 ||
        strcmp(path, "/proc/thread-self/statm") == 0 ||
        strcmp(path, "/proc/1/statm") == 0)
        return KBOX_VPROC_STATM;
    if (strcmp(path, "/proc/self/maps") == 0 ||
        strcmp(path, "/proc/thread-self/maps") == 0 ||
        strcmp(path, "/proc/1/maps") == 0)
        return KBOX_VPROC_MAPS;
    if (strcmp(path, "/proc/cpuinfo") == 0)
        return KBOX_VPROC_CPUINFO;
    if (strcmp(path, "/proc/meminfo") == 0)
        return KBOX_VPROC_MEMINFO;
    if (strcmp(path, "/proc/loadavg") == 0)
        return KBOX_VPROC_LOADAVG;
    if (strcmp(path, "/proc/uptime") == 0)
        return KBOX_VPROC_UPTIME;
    if (strcmp(path, "/proc/mounts") == 0 ||
        strcmp(path, "/proc/self/mounts") == 0)
        return KBOX_VPROC_MOUNTS;
    if (strcmp(path, "/proc/sys/kernel/ostype") == 0)
        return KBOX_VPROC_SYS_OSTYPE;
    if (strcmp(path, "/proc/sys/kernel/osrelease") == 0)
        return KBOX_VPROC_SYS_OSRELEASE;
    if (strcmp(path, "/proc/sys/kernel/hostname") == 0)
        return KBOX_VPROC_SYS_HOSTNAME;
    return KBOX_VPROC_NONE;
}

int kbox_vproc_dir_kind(const char *path)
{
    if (!path)
        return 0;
    if (strcmp(path, "/proc") == 0)
        return 1;
    if (strcmp(path, "/proc/1") == 0 ||
        strcmp(path, "/proc/self") == 0 ||
        strcmp(path, "/proc/thread-self") == 0)
        return 2;
    if (strcmp(path, "/proc/sys") == 0)
        return 3;
    if (strcmp(path, "/proc/sys/kernel") == 0)
        return 4;
    return 0;
}

static const char *basename_ptr(const char *path)
{
    const char *slash;

    if (!path || !*path)
        return "kbox";
    slash = strrchr(path, '/');
    return (slash && slash[1]) ? slash + 1 : path;
}

void kbox_vproc_build_identity(const char *command,
                               const char *const *args,
                               int nargs,
                               char *comm,
                               size_t comm_cap,
                               char *cmdline,
                               size_t cmdline_cap,
                               size_t *cmdline_len)
{
    const char *base;
    size_t clen;
    size_t used = 0;
    int i;

    if (comm && comm_cap > 0) {
        base = basename_ptr(command);
        clen = strlen(base);
        if (clen > 15)
            clen = 15;
        if (clen >= comm_cap)
            clen = comm_cap - 1;
        memcpy(comm, base, clen);
        comm[clen] = '\0';
    }
    if (!cmdline || cmdline_cap == 0) {
        if (cmdline_len)
            *cmdline_len = 0;
        return;
    }
    if (!command || !*command)
        command = "kbox";
    {
        size_t n = strlen(command) + 1;
        if (n > cmdline_cap)
            n = cmdline_cap;
        memcpy(cmdline, command, n);
        used = n;
    }
    for (i = 0; i < nargs && used < cmdline_cap; i++) {
        const char *arg = args ? args[i] : NULL;
        size_t n;
        if (!arg)
            arg = "";
        n = strlen(arg) + 1;
        if (n > cmdline_cap - used) {
            n = cmdline_cap - used;
            cmdline[used + n - 1] = '\0';
            used = cmdline_cap;
            break;
        }
        memcpy(cmdline + used, arg, n);
        used += n;
    }
    if (used == 0) {
        cmdline[0] = '\0';
        used = 1;
    }
    if (cmdline[used - 1] != '\0' && used < cmdline_cap)
        cmdline[used++] = '\0';
    if (cmdline_len)
        *cmdline_len = used;
}

int kbox_vproc_build_content_ex(enum kbox_vproc_kind kind,
                                const char *comm,
                                const char *cmdline,
                                size_t cmdline_len,
                                unsigned uid,
                                unsigned gid,
                                unsigned pid,
                                unsigned ppid,
                                char *buf,
                                size_t cap,
                                size_t *out_len)
{
    int n;

    if (!buf || !out_len || cap == 0)
        return -1;
    if (!comm || !*comm)
        comm = "kbox";
    if (kind == KBOX_VPROC_VERSION) {
#if defined(__aarch64__)
        const char *arch = "aarch64";
#elif defined(__riscv) && (__riscv_xlen == 64)
        const char *arch = "riscv64";
#else
        const char *arch = "x86_64";
#endif
        n = snprintf(buf, cap,
                     "Linux version 6.8.0-kbox #1 SMP %s Linux\n", arch);
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_STATUS) {
        int nrc = kbox_lkl_nr_cpus();
        unsigned long cpu_mask = nrc >= 64 ? ~0UL : ((1UL << nrc) - 1);
        char cpu_list[32];
        if (nrc <= 1)
            snprintf(cpu_list, sizeof(cpu_list), "0");
        else
            snprintf(cpu_list, sizeof(cpu_list), "0-%d", nrc - 1);
        n = snprintf(
            buf, cap,
            "Name:\t%s\n"
            "Umask:\t0022\n"
            "State:\tR (running)\n"
            "Tgid:\t%u\n"
            "Ngid:\t0\n"
            "Pid:\t%u\n"
            "PPid:\t%u\n"
            "TracerPid:\t0\n"
            "Uid:\t%u\t%u\t%u\t%u\n"
            "Gid:\t%u\t%u\t%u\t%u\n"
            "FDSize:\t64\n"
            "Groups:\t%u\n"
            "Threads:\t1\n"
            "VmPeak:\t0 kB\n"
            "VmSize:\t0 kB\n"
            "VmRSS:\t0 kB\n"
            "SigQ:\t0/12345\n"
            "SigPnd:\t0000000000000000\n"
            "ShdPnd:\t0000000000000000\n"
            "SigBlk:\t0000000000000000\n"
            "SigIgn:\t0000000000000000\n"
            "SigCgt:\t0000000000000000\n"
            "CapInh:\t0000000000000000\n"
            "CapPrm:\t0000000000000000\n"
            "CapEff:\t0000000000000000\n"
            "CapBnd:\t0000000000000000\n"
            "CapAmb:\t0000000000000000\n"
            "NoNewPrivs:\t0\n"
            "Seccomp:\t0\n"
            "Cpus_allowed:\t%lx\n"
            "Cpus_allowed_list:\t%s\n"
            "Mems_allowed:\t1\n"
            "Mems_allowed_list:\t0\n"
            "voluntary_ctxt_switches:\t0\n"
            "nonvoluntary_ctxt_switches:\t0\n",
            comm, pid, pid, ppid, uid, uid, uid, uid, gid, gid, gid, gid,
            gid, cpu_mask, cpu_list);
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_COMM) {
        size_t l = strlen(comm);
        if (l + 1 >= cap)
            l = cap - 2;
        memcpy(buf, comm, l);
        buf[l] = '\n';
        *out_len = l + 1;
        return 0;
    }
    if (kind == KBOX_VPROC_CPUINFO) {
        int ncpus = kbox_lkl_nr_cpus();
        size_t off = 0;
        int cpu;

        for (cpu = 0; cpu < ncpus; cpu++) {
            n = snprintf(
                buf + off, cap - off,
                "processor\t: %d\n"
                "vendor_id\t: KboxVirtual\n"
                "cpu family\t: 6\n"
                "model\t\t: 0\n"
                "model name\t: kbox virtual CPU\n"
                "stepping\t: 0\n"
                "cpu MHz\t\t: 2000.000\n"
                "cache size\t: 1024 KB\n"
                "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr "
                "pge mca cmov pat pse36 clflush mmx fxsr sse sse2 syscall nx lm\n\n",
                cpu);
            if (n < 0 || (size_t) n >= cap - off)
                return -1;
            off += (size_t) n;
        }
        *out_len = off;
        return 0;
    }
    if (kind == KBOX_VPROC_MEMINFO) {
        n = snprintf(buf, cap,
                     "MemTotal:        1048576 kB\n"
                     "MemFree:          524288 kB\n"
                     "MemAvailable:     786432 kB\n"
                     "Buffers:               0 kB\n"
                     "Cached:            65536 kB\n"
                     "SwapTotal:             0 kB\n"
                     "SwapFree:              0 kB\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_LOADAVG) {
        n = snprintf(buf, cap, "0.00 0.00 0.00 1/1 1\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_UPTIME) {
        n = snprintf(buf, cap, "0.00 0.00\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_MOUNTS) {
        n = snprintf(buf, cap,
                     "rootfs / rootfs rw 0 0\n"
                     "/dev/root / ext4 rw 0 0\n"
                     "proc /proc proc rw 0 0\n"
                     "sysfs /sys sysfs rw 0 0\n"
                     "devtmpfs /dev devtmpfs rw 0 0\n"
                     "tmpfs /tmp tmpfs rw 0 0\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_SYS_OSTYPE) {
        n = snprintf(buf, cap, "Linux\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_SYS_OSRELEASE) {
        n = snprintf(buf, cap, "6.8.0-kbox\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_SYS_HOSTNAME) {
        n = snprintf(buf, cap, "kbox\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_STAT) {
        n = snprintf(
            buf, cap,
            "%u (%s) R %u 1 1 0 -1 4194304 "
            "0 0 0 0 0 0 0 0 "
            "20 0 1 0 0 0 0 "
            "18446744073709551615 "
            "0 0 0 0 0 0 0 0 0 0 0 0 "
            "17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
            pid, comm, ppid);
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_STATM) {
        n = snprintf(buf, cap, "0 0 0 0 0 0 0\n");
        if (n < 0 || (size_t) n >= cap)
            return -1;
        *out_len = (size_t) n;
        return 0;
    }
    if (kind == KBOX_VPROC_CMDLINE) {
        if (cmdline && cmdline_len > 0) {
            size_t l = cmdline_len > cap ? cap : cmdline_len;
            memcpy(buf, cmdline, l);
            *out_len = l;
            return 0;
        }
        {
            size_t l = strlen(comm);
            if (l + 1 > cap)
                l = cap - 1;
            memcpy(buf, comm, l);
            buf[l] = '\0';
            *out_len = l + 1;
        }
        return 0;
    }
    return -1;
}

int kbox_vproc_build_content(enum kbox_vproc_kind kind,
                             const char *comm,
                             const char *cmdline,
                             size_t cmdline_len,
                             unsigned uid,
                             unsigned gid,
                             char *buf,
                             size_t cap,
                             size_t *out_len)
{
    return kbox_vproc_build_content_ex(kind, comm, cmdline, cmdline_len, uid,
                                       gid, 1, 0, buf, cap, out_len);
}

int kbox_vproc_fill_stat(enum kbox_vproc_kind kind,
                         size_t content_len,
                         unsigned uid,
                         unsigned gid,
                         struct stat *st)
{
    if (!st || kind == KBOX_VPROC_NONE)
        return -1;
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0444;
    st->st_nlink = 1;
    st->st_uid = uid;
    st->st_gid = gid;
    st->st_size = (off_t) content_len;
    st->st_blksize = 4096;
    st->st_blocks = (blkcnt_t) ((content_len + 511) / 512);
    st->st_ino = (ino_t) (0x5650524f430000ULL + (unsigned) kind);
    return 0;
}

#define VPROC_STX_MASK 0x00
#define VPROC_STX_BLKSIZE 0x04
#define VPROC_STX_NLINK 0x10
#define VPROC_STX_UID 0x14
#define VPROC_STX_GID 0x18
#define VPROC_STX_MODE 0x1c
#define VPROC_STX_INO 0x20
#define VPROC_STX_SIZE 0x28
#define VPROC_STX_BLOCKS 0x30
#define VPROC_STX_ATIME 0x40
#define VPROC_STX_CTIME 0x60
#define VPROC_STX_MTIME 0x70
#define VPROC_STX_BUF 0x100

static void stx_put32(uint8_t *b, size_t off, uint32_t v)
{
    memcpy(b + off, &v, sizeof(v));
}

static void stx_put64(uint8_t *b, size_t off, uint64_t v)
{
    memcpy(b + off, &v, sizeof(v));
}

int kbox_vproc_fill_symlink_stat(const char *target,
                                 unsigned uid,
                                 unsigned gid,
                                 struct stat *st)
{
    size_t len;

    if (!st || !target)
        return -1;
    len = strlen(target);
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFLNK | 0777;
    st->st_nlink = 1;
    st->st_uid = uid;
    st->st_gid = gid;
    st->st_size = (off_t) len;
    st->st_blksize = 4096;
    st->st_blocks = 0;
    st->st_ino = (ino_t) (0x5650524f460000ULL + len);
    return 0;
}

int kbox_vproc_fill_symlink_statx(const char *target,
                                  unsigned uid,
                                  unsigned gid,
                                  uint8_t *buf,
                                  size_t buf_len)
{
    uint16_t mode;
    size_t len;
    struct {
        int64_t tv_sec;
        uint32_t tv_nsec;
        int32_t pad;
    } ts = {1, 0, 0};

    if (!buf || buf_len < VPROC_STX_BUF || !target)
        return -1;
    len = strlen(target);
    memset(buf, 0, VPROC_STX_BUF);
    stx_put32(buf, VPROC_STX_MASK, 0x7ffU);
    stx_put32(buf, VPROC_STX_BLKSIZE, 4096U);
    stx_put32(buf, VPROC_STX_NLINK, 1U);
    stx_put32(buf, VPROC_STX_UID, uid);
    stx_put32(buf, VPROC_STX_GID, gid);
    mode = (uint16_t) (S_IFLNK | 0777);
    memcpy(buf + VPROC_STX_MODE, &mode, sizeof(mode));
    stx_put64(buf, VPROC_STX_INO, 0x5650524f460000ULL + (uint64_t) len);
    stx_put64(buf, VPROC_STX_SIZE, (uint64_t) len);
    stx_put64(buf, VPROC_STX_BLOCKS, 0);
    memcpy(buf + VPROC_STX_ATIME, &ts, 16);
    memcpy(buf + VPROC_STX_CTIME, &ts, 16);
    memcpy(buf + VPROC_STX_MTIME, &ts, 16);
    return 0;
}

int kbox_vproc_fill_statx_from_stat(const struct stat *st,
                                    uint8_t *buf,
                                    size_t buf_len)
{
    uint16_t mode;
    struct {
        int64_t tv_sec;
        uint32_t tv_nsec;
        int32_t pad;
    } ats, mts, cts;

    if (!st || !buf || buf_len < VPROC_STX_BUF)
        return -1;
    memset(buf, 0, VPROC_STX_BUF);
    stx_put32(buf, VPROC_STX_MASK, 0x7ffU);
    stx_put32(buf, VPROC_STX_BLKSIZE,
              (uint32_t) (st->st_blksize > 0 ? st->st_blksize : 4096));
    stx_put32(buf, VPROC_STX_NLINK, (uint32_t) st->st_nlink);
    stx_put32(buf, VPROC_STX_UID, (uint32_t) st->st_uid);
    stx_put32(buf, VPROC_STX_GID, (uint32_t) st->st_gid);
    mode = (uint16_t) st->st_mode;
    memcpy(buf + VPROC_STX_MODE, &mode, sizeof(mode));
    stx_put64(buf, VPROC_STX_INO, (uint64_t) st->st_ino);
    stx_put64(buf, VPROC_STX_SIZE, (uint64_t) st->st_size);
    stx_put64(buf, VPROC_STX_BLOCKS, (uint64_t) st->st_blocks);
    ats.tv_sec = (int64_t) st->st_atim.tv_sec;
    ats.tv_nsec = (uint32_t) st->st_atim.tv_nsec;
    ats.pad = 0;
    mts.tv_sec = (int64_t) st->st_mtim.tv_sec;
    mts.tv_nsec = (uint32_t) st->st_mtim.tv_nsec;
    mts.pad = 0;
    cts.tv_sec = (int64_t) st->st_ctim.tv_sec;
    cts.tv_nsec = (uint32_t) st->st_ctim.tv_nsec;
    cts.pad = 0;
    memcpy(buf + VPROC_STX_ATIME, &ats, 16);
    memcpy(buf + VPROC_STX_CTIME, &cts, 16);
    memcpy(buf + VPROC_STX_MTIME, &mts, 16);
    return 0;
}

int kbox_vproc_fill_statx(enum kbox_vproc_kind kind,
                          size_t content_len,
                          unsigned uid,
                          unsigned gid,
                          uint8_t *buf,
                          size_t buf_len)
{
    uint16_t mode;
    struct {
        int64_t tv_sec;
        uint32_t tv_nsec;
        int32_t pad;
    } ts = {1, 0, 0};

    if (!buf || buf_len < VPROC_STX_BUF || kind == KBOX_VPROC_NONE)
        return -1;
    memset(buf, 0, VPROC_STX_BUF);
    stx_put32(buf, VPROC_STX_MASK, 0x7ffU);
    stx_put32(buf, VPROC_STX_BLKSIZE, 4096U);
    stx_put32(buf, VPROC_STX_NLINK, 1U);
    stx_put32(buf, VPROC_STX_UID, uid);
    stx_put32(buf, VPROC_STX_GID, gid);
    mode = (uint16_t) (S_IFREG | 0444);
    memcpy(buf + VPROC_STX_MODE, &mode, sizeof(mode));
    stx_put64(buf, VPROC_STX_INO,
              0x5650524f430000ULL + (unsigned) kind);
    stx_put64(buf, VPROC_STX_SIZE, (uint64_t) content_len);
    stx_put64(buf, VPROC_STX_BLOCKS, (uint64_t) ((content_len + 511) / 512));
    memcpy(buf + VPROC_STX_ATIME, &ts, 16);
    memcpy(buf + VPROC_STX_CTIME, &ts, 16);
    memcpy(buf + VPROC_STX_MTIME, &ts, 16);
    return 0;
}

int kbox_vproc_fill_dir_stat(int dir_kind, struct stat *st)
{
    if (!st || dir_kind < 1 || dir_kind > 6)
        return -1;
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFDIR | 0555;
    st->st_nlink = 2;
    st->st_uid = 0;
    st->st_gid = 0;
    st->st_size = 0;
    st->st_blksize = 4096;
    st->st_blocks = 0;
    st->st_ino = (ino_t) (0x5650524f43440000ULL + (unsigned) dir_kind);
    return 0;
}

int kbox_vproc_fill_dir_statx(int dir_kind, uint8_t *buf, size_t buf_len)
{
    uint16_t mode;

    if (!buf || buf_len < VPROC_STX_BUF || dir_kind < 1 || dir_kind > 6)
        return -1;
    memset(buf, 0, VPROC_STX_BUF);
    stx_put32(buf, VPROC_STX_MASK, 0x7ffU);
    stx_put32(buf, VPROC_STX_BLKSIZE, 4096U);
    stx_put32(buf, VPROC_STX_NLINK, 2U);
    stx_put32(buf, VPROC_STX_UID, 0U);
    stx_put32(buf, VPROC_STX_GID, 0U);
    mode = (uint16_t) (S_IFDIR | 0555);
    memcpy(buf + VPROC_STX_MODE, &mode, sizeof(mode));
    stx_put64(buf, VPROC_STX_INO,
              0x5650524f43440000ULL + (unsigned) dir_kind);
    stx_put64(buf, VPROC_STX_SIZE, 0);
    stx_put64(buf, VPROC_STX_BLOCKS, 0);
    return 0;
}
