/* SPDX-License-Identifier: MIT */
#ifndef KBOX_VPID_H
#define KBOX_VPID_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Default table capacity; KBOX_VPID_LIMIT can raise it up to HARD_LIMIT. */
#define KBOX_VPID_MAX 4096
#define KBOX_VPID_LIMIT_MAX 65536
#define KBOX_VPID_REAP_CACHE 64

/* Private prctl() command range used by the guest vpid shim.  These values are
 * intentionally in a high, non-Linux range so they cannot collide with a real
 * prctl option.  They are only honored in the seccomp supervisor runtime. */
#define KBOX_PRCTL_VPID_ALLOC 0x4b424401
#define KBOX_PRCTL_VPID_REGISTER 0x4b424402
#define KBOX_PRCTL_VPID_SET_SELF 0x4b424403
#define KBOX_PRCTL_VPID_GET_SELF 0x4b424404
#define KBOX_PRCTL_VPID_GET_PPID 0x4b424405
#define KBOX_PRCTL_VPID_TRANSLATE 0x4b424406
#define KBOX_PRCTL_VPID_REVERSE 0x4b424407
#define KBOX_PRCTL_VPID_UNREGISTER 0x4b424408
#define KBOX_PRCTL_VPID_REAP 0x4b424409
#define KBOX_PRCTL_SCM_SEND 0x4b42440a

/* Supervisor exec handoff token for vfork-shared children: the guest interp
 * receives -(KBOX_EXEC_HANDOFF_BASE + tracee_fd) from an intercepted execve
 * and retries with execveat(tracee_fd, "", argv, envp, AT_EMPTY_PATH). */
#define KBOX_EXEC_HANDOFF_BASE 0x4b484400L

enum kbox_vpid_entry_state {
    KBOX_VPID_ENTRY_FREE = 0,
    KBOX_VPID_ENTRY_ALLOCATED,
};

enum kbox_vpid_reap_state {
    KBOX_VPID_REAP_FREE = 0,
    KBOX_VPID_REAP_CACHED,
};

struct kbox_vpid_entry {
    pid_t real;
    pid_t vpid;
    pid_t ppid_vpid;
    unsigned long long starttime;
    enum kbox_vpid_entry_state state;
};

struct kbox_vpid_reap_entry {
    pid_t real;
    pid_t vpid;
    enum kbox_vpid_reap_state state;
};

struct kbox_vpid_map_slot {
    uint32_t key;       /* 0 empty, 0xffffffff tombstone, else positive PID */
    uint32_t slot_plus1;
};

struct kbox_vpid_table {
    struct kbox_vpid_entry *entries;
    unsigned capacity;
    unsigned limit;
    unsigned used;
    struct kbox_vpid_map_slot *real_map;
    struct kbox_vpid_map_slot *vpid_map;
    unsigned map_cap;
    unsigned real_tombstones;
    unsigned vpid_tombstones;
    unsigned *free_slots;
    unsigned free_top;
    struct kbox_vpid_reap_entry reap_cache[KBOX_VPID_REAP_CACHE];
    unsigned reap_next;
    unsigned next_vpid;
    pid_t root_real;
};

void kbox_vpid_init(struct kbox_vpid_table *table, pid_t root_real);
int kbox_vpid_init_limit(struct kbox_vpid_table *table, pid_t root_real,
                         unsigned limit);
void kbox_vpid_reset(struct kbox_vpid_table *table);
void kbox_vpid_destroy(struct kbox_vpid_table *table);
unsigned kbox_vpid_capacity(const struct kbox_vpid_table *table);
const struct kbox_vpid_entry *kbox_vpid_entry_at(
    const struct kbox_vpid_table *table, unsigned index);
pid_t kbox_vpid_alloc(struct kbox_vpid_table *table);
int kbox_vpid_add(struct kbox_vpid_table *table,
                  pid_t real,
                  pid_t vpid,
                  pid_t ppid_vpid);
int kbox_vpid_set_ppid(struct kbox_vpid_table *table,
                       pid_t vpid,
                       pid_t ppid_vpid);
pid_t kbox_vpid_vpid_for_real(const struct kbox_vpid_table *table, pid_t real);
pid_t kbox_vpid_real_for_vpid(const struct kbox_vpid_table *table, pid_t vpid);
pid_t kbox_vpid_ppid_for_vpid(const struct kbox_vpid_table *table, pid_t vpid);
int kbox_vpid_remove_vpid(struct kbox_vpid_table *table, pid_t vpid);
int kbox_vpid_remove_real(struct kbox_vpid_table *table, pid_t real);
/* Translate a reaped host PID to its guest vPID and remove the mapping in one
 * operation.  Returns the vPID (>0), or 0 when no mapping exists.  The root
 * mapping (vPID 1) is returned without removing it.  Repeating the call for a
 * recently reaped real PID returns the same vPID from a small tombstone ring
 * so an EINTR retry cannot observe ESRCH after the first call removed the
 * mapping. */
pid_t kbox_vpid_reap_real(struct kbox_vpid_table *table, pid_t real);
unsigned kbox_vpid_count(const struct kbox_vpid_table *table);

/* Host /proc helpers (used by the supervisor for liveness and PPID checks). */
int kbox_vpid_host_ppid(pid_t pid, pid_t *ppid_out);
int kbox_vpid_host_tgid(pid_t pid, pid_t *tgid_out);
int kbox_vpid_host_starttime(pid_t pid, unsigned long long *starttime_out);

/* ELF64 helper for static binaries: report/add PT_INTERP in a memfd. */
int kbox_vpid_elf_has_interp(int fd);
int kbox_vpid_elf_add_interp(int fd, const char *path);

#endif
