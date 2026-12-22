/* SPDX-License-Identifier: MIT */
#ifndef KBOX_STATE_SLOT_H
#define KBOX_STATE_SLOT_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * Per-process kbox runtime state slot (P0/P1 of true CLONE_VM).
 *
 * Historically the shared-LKL trap/rewrite guest relied on COW fork copying
 * the whole kbox address space, so mutable process globals happened to be
 * private to each process.  A host clone(CLONE_VM) child shares the mm and
 * needs its own copy of these values.  This module gives that state a named,
 * cloneable home.  P1 uses it from the existing COW fork/vfork path; the
 * current slot pointer is consequently a plain per-process COW global.  P2
 * (host CLONE_VM bootstrap) will bind the slot through host TLS/thread state
 * before replacing this pointer lookup.
 */

#define KBOX_STATE_SLOT_MAX 256
#define KBOX_STATE_SLOT_MAGIC 0x4B53534CU

struct kbox_guest_sigact {
    uint64_t handler;
    uint64_t flags;
    uint64_t restorer;
    uint64_t mask;
};

struct kbox_guest_sigwrap {
    int active;
    struct kbox_guest_sigact guest;
};

struct kbox_syscall_trap_runtime;
struct kbox_rewrite_runtime;

struct kbox_state_slot {
    uint32_t magic;
    uint32_t generation;
    int index;
    int in_use;
    pid_t owner_pid;
    pid_t parent_pid;
    int parent_slot;
    unsigned refcount;

    /* Dispatch gate / runtime binding (per process, currently COW-copied). */
    int trap_stranded_threads;
    int trap_dispatch_gate_owner;
    int trap_dispatch_gate_depth;
    int trap_alt_stack_busy;
    int clone_vm_child;
    struct kbox_syscall_trap_runtime *active_trap_runtime;
    struct kbox_rewrite_runtime *active_rewrite_runtime;

    /* Guest-visible signal virtualization state. */
    struct kbox_guest_sigwrap guest_sigwrap[65];
    stack_t fallback_guest_altstack;
    int fallback_guest_altstack_valid;
    int fallback_guest_altstack_on_stack;

    /* Shared-LKL COW vfork/sync state (kept per process for isolation; the
     * true CLONE_VM path will not need the sync channel, but fallback does). */
    enum kbox_vfork_state {
        KBOX_VFORK_IDLE = 0,
        KBOX_VFORK_ARMED,
        KBOX_VFORK_PARENT_ACTIVE,
        KBOX_VFORK_PARENT_SERVING,
        KBOX_VFORK_CHILD_SYNC,
        KBOX_VFORK_CLOSED,
        KBOX_VFORK_FAILED,
    } vfork_state;
    int vfork_fd_sock_w;
    int vfork_notify_wfd;
    int vfork_parent_mem_fd;
    int vfork_parent_active;
    int vfork_cmd_w;
    int vfork_ack_r;
    int vfork_softdirty;
    unsigned char vfork_stack_saved[4096];
    uint64_t vfork_stack_lo;
    size_t vfork_stack_len;
    unsigned char *rw_vfork_frame_addr;
    unsigned char rw_vfork_frame_saved[2048];
    size_t rw_vfork_frame_len;
    int rw_vfork_need_caller_frame;

    /* Process-local path overlay sequence. */
    unsigned long long opath_hidden_seq;
};

extern struct kbox_state_slot *kbox_state_slots_current;

int kbox_state_slot_init(void);
void kbox_state_slot_reset(void);
struct kbox_state_slot *kbox_state_slot_default(void);
struct kbox_state_slot *kbox_state_slot_current(void);
void kbox_state_slot_set_current(struct kbox_state_slot *slot);
struct kbox_state_slot *kbox_state_slot_alloc(pid_t owner_pid);
struct kbox_state_slot *kbox_state_slot_clone(
    const struct kbox_state_slot *parent, pid_t child_pid);
void kbox_state_slot_release(struct kbox_state_slot *slot);
unsigned kbox_state_slot_live_count(void);

static inline struct kbox_state_slot *kbox_state_slot_get(void)
{
    struct kbox_state_slot *slot = kbox_state_slots_current;

    if (__builtin_expect(slot != NULL, 1))
        return slot;
    return kbox_state_slot_default();
}

#endif /* KBOX_STATE_SLOT_H */
