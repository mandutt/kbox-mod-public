#ifndef KBOX_VPROC_H
#define KBOX_VPROC_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/stat.h>

enum kbox_vproc_kind {
    KBOX_VPROC_NONE = 0,
    KBOX_VPROC_VERSION = 1,
    KBOX_VPROC_STATUS = 2,
    KBOX_VPROC_COMM = 3,
    KBOX_VPROC_CMDLINE = 4,
    KBOX_VPROC_STAT = 5,
    KBOX_VPROC_STATM = 6,
    KBOX_VPROC_MAPS = 7,
    KBOX_VPROC_CPUINFO = 8,
    KBOX_VPROC_MEMINFO = 9,
    KBOX_VPROC_LOADAVG = 10,
    KBOX_VPROC_UPTIME = 11,
    KBOX_VPROC_MOUNTS = 12,
    KBOX_VPROC_SYS_OSTYPE = 13,
    KBOX_VPROC_SYS_OSRELEASE = 14,
    KBOX_VPROC_SYS_HOSTNAME = 15,
    KBOX_VPROC_FDINFO = 16,
};

enum kbox_vproc_kind kbox_vproc_path_kind(const char *path);

/* 0 = not a virtual directory, 1 = /proc root, 2 = /proc/<guest pid> dir. */
int kbox_vproc_dir_kind(const char *path);

void kbox_vproc_build_identity(const char *command,
                               const char *const *args,
                               int nargs,
                               char *comm,
                               size_t comm_cap,
                               char *cmdline,
                               size_t cmdline_cap,
                               size_t *cmdline_len);

int kbox_vproc_build_content(enum kbox_vproc_kind kind,
                             const char *comm,
                             const char *cmdline,
                             size_t cmdline_len,
                             unsigned uid,
                             unsigned gid,
                             char *buf,
                             size_t cap,
                             size_t *out_len);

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
                                size_t *out_len);

int kbox_vproc_fill_symlink_stat(const char *target,
                                 unsigned uid,
                                 unsigned gid,
                                 struct stat *st);
int kbox_vproc_fill_symlink_statx(const char *target,
                                  unsigned uid,
                                  unsigned gid,
                                  uint8_t *buf,
                                  size_t buf_len);
int kbox_vproc_fill_statx_from_stat(const struct stat *st,
                                    uint8_t *buf,
                                    size_t buf_len);
int kbox_vproc_fill_stat(enum kbox_vproc_kind kind,
                         size_t content_len,
                         unsigned uid,
                         unsigned gid,
                         struct stat *st);

int kbox_vproc_fill_statx(enum kbox_vproc_kind kind,
                          size_t content_len,
                          unsigned uid,
                          unsigned gid,
                          uint8_t *buf,
                          size_t buf_len);

int kbox_vproc_fill_dir_stat(int dir_kind, struct stat *st);

int kbox_vproc_fill_dir_statx(int dir_kind,
                              uint8_t *buf,
                              size_t buf_len);

#endif
