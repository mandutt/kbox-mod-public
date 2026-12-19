/* SPDX-License-Identifier: MIT */
#ifndef KBOX_SYSCALL_NR_H
#define KBOX_SYSCALL_NR_H

#include <stdbool.h>

#define KBOX_HOST_NR_FIELDS(X) \
    X(openat)                  \
    X(openat2)                 \
    X(open)                    \
    X(stat)                    \
    X(lstat)                   \
    X(access)                  \
    X(rename)                  \
    X(mkdir)                   \
    X(rmdir)                   \
    X(unlink)                  \
    X(chmod)                   \
    X(chown)                   \
    X(fstat)                   \
    X(newfstatat)              \
    X(statx)                   \
    X(faccessat)               \
    X(faccessat2)              \
    X(getdents64)              \
    X(getdents)                \
    X(mkdirat)                 \
    X(unlinkat)                \
    X(renameat)                \
    X(renameat2)               \
    X(fchmodat)                \
    X(fchownat)                \
    X(unshare)                 \
    X(setns)                   \
    X(close)                   \
    X(sendmsg)                 \
    X(socket)                  \
    X(connect)                 \
    X(bind)                    \
    X(listen)                  \
    X(accept)                  \
    X(accept4)                 \
    X(sendto)                  \
    X(recvfrom)                \
    X(recvmsg)                 \
    X(getsockopt)              \
    X(setsockopt)              \
    X(getsockname)             \
    X(getpeername)             \
    X(shutdown)                \
    X(exit)                    \
    X(exit_group)              \
    X(fcntl)                   \
    X(dup)                     \
    X(dup2)                    \
    X(dup3)                    \
    X(read)                    \
    X(write)                   \
    X(pread64)                 \
    X(lseek)                   \
    X(chdir)                   \
    X(fchdir)                  \
    X(getcwd)                  \
    X(getuid)                  \
    X(geteuid)                 \
    X(getresuid)               \
    X(getgid)                  \
    X(getegid)                 \
    X(getresgid)               \
    X(setuid)                  \
    X(setreuid)                \
    X(setresuid)               \
    X(setgid)                  \
    X(setregid)                \
    X(setresgid)               \
    X(getgroups)               \
    X(setgroups)               \
    X(setfsgid)                \
    X(mount)                   \
    X(umount2)                 \
    X(execve)                  \
    X(execveat)                \
    X(getpid)                  \
    X(getppid)                 \
    X(gettid)                  \
    X(setpgid)                 \
    X(getpgid)                 \
    X(getsid)                  \
    X(setsid)                  \
    X(clock_gettime)           \
    X(clock_getres)            \
    X(gettimeofday)            \
    X(readlinkat)              \
    X(pipe2)                   \
    X(pipe)                    \
    X(sendfile)                \
    X(copy_file_range)         \
    X(pwrite64)                \
    X(writev)                  \
    X(readv)                   \
    X(preadv)                  \
    X(pwritev)                 \
    X(preadv2)                 \
    X(pwritev2)                \
    X(vmsplice)                \
    X(ftruncate)               \
    X(fallocate)               \
    X(flock)                   \
    X(fsync)                   \
    X(fdatasync)               \
    X(sync)                    \
    X(symlinkat)               \
    X(symlink)               \
    X(link)                       \
    X(lchown)                     \
    X(mknod)                      \
    X(mknodat)                   \
    X(utimes)                     \
    X(futimesat)                  \
    X(fchmod)                     \
    X(fchown)                     \
    X(truncate)                   \
    X(setrlimit)                  \
    X(getpriority)                \
    X(setpriority)                \
    X(times)                      \
    X(readahead)                  \
    X(sync_file_range)            \
    X(fadvise64)                  \
    X(syncfs)                     \
    X(sched_rr_get_interval)      \
    X(memfd_create)               \
    X(mincore)                    \
    X(msync)                      \
    X(mlock)                      \
    X(munlock)                    \
    X(mlockall)                   \
    X(munlockall)                 \
    X(getcpu)                     \
    X(inotify_init1)              \
    X(inotify_add_watch)          \
    X(inotify_rm_watch)           \
    X(getxattr)                   \
    X(lgetxattr)                  \
    X(fgetxattr)                  \
    X(setxattr)                   \
    X(lsetxattr)                  \
    X(fsetxattr)                  \
    X(listxattr)                  \
    X(llistxattr)                 \
    X(flistxattr)                 \
    X(removexattr)                \
    X(lremovexattr)               \
    X(fremovexattr)               \
    X(splice)                     \
    X(tee)                        \
    X(rt_sigsuspend)              \
    X(rt_sigtimedwait)            \
    X(signalfd4)                  \
    X(linkat)                  \
    X(utimensat)               \
    X(ioctl)                   \
    X(syslog)                  \
    X(umask)                   \
    X(uname)                   \
    X(brk)                     \
    X(getrandom)               \
    X(prctl)                   \
    X(wait4)                   \
    X(waitid)                  \
    X(rt_sigaction)            \
    X(rt_sigprocmask)          \
    X(rt_sigreturn)            \
    X(rt_sigpending)           \
    X(rt_sigaltstack)          \
    X(kill)                    \
    X(tgkill)                  \
    X(tkill)                   \
    X(pidfd_send_signal)       \
    X(setitimer)               \
    X(getitimer)               \
    X(alarm)                   \
    X(set_tid_address)         \
    X(set_robust_list)         \
    X(futex)                   \
    X(clone3)                  \
    X(arch_prctl)              \
    X(rseq)                    \
    X(clone)                   \
    X(fork)                    \
    X(vfork)                   \
    X(mmap)                    \
    X(munmap)                  \
    X(mprotect)                \
    X(mremap)                  \
    X(membarrier)              \
    X(sched_yield)             \
    X(sched_setparam)          \
    X(sched_getparam)          \
    X(sched_setscheduler)      \
    X(sched_getscheduler)      \
    X(sched_get_priority_max)  \
    X(sched_get_priority_min)  \
    X(sched_setaffinity)       \
    X(sched_getaffinity)       \
    X(prlimit64)               \
    X(madvise)                 \
    X(getrlimit)               \
    X(getrusage)               \
    X(epoll_create1)           \
    X(epoll_ctl)               \
    X(epoll_wait)              \
    X(epoll_pwait)             \
    X(ppoll)                   \
    X(pselect6)                \
    X(poll)                    \
    X(nanosleep)               \
    X(clock_nanosleep)         \
    X(timerfd_create)          \
    X(timerfd_settime)         \
    X(timerfd_gettime)         \
    X(eventfd)                 \
    X(eventfd2)                \
    X(statfs)                  \
    X(fstatfs)                 \
    X(sysinfo)                 \
    X(readlink)

struct kbox_sysnrs {
    long chdir, fchdir, getcwd;
    long execve, exit, wait4;
    long getuid, geteuid, getresuid;
    long getgid, getegid, getresgid;
    long setuid, setreuid, setresuid;
    long setgid, setregid, setresgid;
    long getgroups, setgroups, setfsgid;
    long chroot, mknodat;
    long nanosleep, clock_nanosleep;
    long unshare, setns;
    long mkdir_no;
    bool mkdirat_style;
    long mount, umount2;
    long openat, openat2, fcntl, ioctl, socket, connect;
    long bind, listen, accept4, sendto, recvfrom, sendmsg, recvmsg;
    long getsockopt, setsockopt, getsockname, getpeername, shutdown;
    long dup, dup3, close;
    long read, write, pread64, pwrite64, lseek;
    long readv, writev;
    long readlinkat;
    long fstat, newfstatat, faccessat2, statx;
    long statfs;
    long fstatfs;
    long getdents, getdents64;
    long mkdirat, unlinkat, renameat2;
    long fchmodat, fchownat;
    long fchmod, fchown, truncate;
    long prlimit64;
    long getpriority, setpriority, times;
    long readahead, sync_file_range, fadvise64, syncfs;
    long sched_rr_get_interval, memfd_create;
    long poll;
    long ppoll;
    long inotify_init1, inotify_add_watch, inotify_rm_watch;
    long getxattr, lgetxattr, fgetxattr;
    long setxattr, lsetxattr, fsetxattr;
    long listxattr, llistxattr, flistxattr;
    long removexattr, lremovexattr, fremovexattr;
    long splice, tee;
    long symlinkat, linkat, utimensat;
    long mmap, munmap;
    long ftruncate, fallocate, flock;
    long fsync, fdatasync, sync;
    long pipe2;
    long sendfile, copy_file_range;
    long umask;
    long uname;
    long getrandom;
    long prctl;
    long syslog;
};

extern const struct kbox_sysnrs SYSNRS_X86_64;
extern const struct kbox_sysnrs SYSNRS_GENERIC;

#define AT_FDCWD_LINUX (-100L)

struct kbox_host_nrs {
#define KBOX_DECLARE_HOST_NR_FIELD(name) int name;
    KBOX_HOST_NR_FIELDS(KBOX_DECLARE_HOST_NR_FIELD)
#undef KBOX_DECLARE_HOST_NR_FIELD
};

extern const struct kbox_host_nrs HOST_NRS_X86_64;
extern const struct kbox_host_nrs HOST_NRS_GENERIC;

const struct kbox_sysnrs *detect_sysnrs(void);
const char *syscall_name_from_nr(const struct kbox_host_nrs *h, int nr);

#endif /* KBOX_SYSCALL_NR_H */
