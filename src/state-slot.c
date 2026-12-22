/* SPDX-License-Identifier: MIT */
#include "state-slot.h"

#include <string.h>

enum kbox_state_slot_registry_state {
    KBOX_STATE_REGISTRY_UNINIT = 0,
    KBOX_STATE_REGISTRY_INIT,
};

static struct kbox_state_slot g_state_slots[KBOX_STATE_SLOT_MAX];
static enum kbox_state_slot_registry_state g_state_slots_state;
static uint32_t g_state_slot_next_generation = 1;

struct kbox_state_slot *kbox_state_slots_current;

static void state_slot_reset_fields(struct kbox_state_slot *slot)
{
    int index = slot->index;

    memset(slot, 0, sizeof(*slot));
    slot->index = index;
    slot->magic = KBOX_STATE_SLOT_MAGIC;
    slot->parent_slot = -1;
    slot->vfork_state = KBOX_VFORK_IDLE;
    slot->vfork_fd_sock_w = -1;
    slot->vfork_notify_wfd = -1;
    slot->vfork_parent_mem_fd = -1;
    slot->vfork_cmd_w = -1;
    slot->vfork_ack_r = -1;
    slot->fallback_guest_altstack.ss_flags = SS_DISABLE;
}

int kbox_state_slot_init(void)
{
    if (g_state_slots_state == KBOX_STATE_REGISTRY_INIT)
        return 0;
    for (int i = 0; i < KBOX_STATE_SLOT_MAX; i++) {
        g_state_slots[i].index = i;
        state_slot_reset_fields(&g_state_slots[i]);
    }
    g_state_slots[0].in_use = 1;
    g_state_slots[0].lifecycle = KBOX_STATE_SLOT_IN_USE;
    g_state_slots[0].refcount = 1;
    g_state_slots[0].owner_pid = 0;
    g_state_slots[0].generation = g_state_slot_next_generation++;
    kbox_state_slots_current = &g_state_slots[0];
    g_state_slots_state = KBOX_STATE_REGISTRY_INIT;
    return 0;
}

void kbox_state_slot_reset(void)
{
    g_state_slots_state = KBOX_STATE_REGISTRY_UNINIT;
    memset(g_state_slots, 0, sizeof(g_state_slots));
    kbox_state_slots_current = NULL;
    g_state_slot_next_generation = 1;
    (void) kbox_state_slot_init();
}

struct kbox_state_slot *kbox_state_slot_default(void)
{
    (void) kbox_state_slot_init();
    return &g_state_slots[0];
}

struct kbox_state_slot *kbox_state_slot_current(void)
{
    if (__builtin_expect(kbox_state_slots_current != NULL, 1))
        return kbox_state_slots_current;
    return kbox_state_slot_default();
}

void kbox_state_slot_set_current(struct kbox_state_slot *slot)
{
    if (!slot)
        slot = kbox_state_slot_default();
    kbox_state_slots_current = slot;
}

struct kbox_state_slot *kbox_state_slot_alloc(pid_t owner_pid)
{
    (void) kbox_state_slot_init();
    for (int i = 1; i < KBOX_STATE_SLOT_MAX; i++) {
        int expected = 0;

        if (!__atomic_compare_exchange_n(&g_state_slots[i].in_use, &expected,
                                         1, 0, __ATOMIC_ACQ_REL,
                                         __ATOMIC_ACQUIRE))
            continue;
        state_slot_reset_fields(&g_state_slots[i]);
        g_state_slots[i].in_use = 1;
        g_state_slots[i].lifecycle = KBOX_STATE_SLOT_IN_USE;
        g_state_slots[i].owner_pid = owner_pid;
        g_state_slots[i].generation = g_state_slot_next_generation++;
        g_state_slots[i].refcount = 1;
        return &g_state_slots[i];
    }
    return NULL;
}

struct kbox_state_slot *kbox_state_slot_clone(
    const struct kbox_state_slot *parent, pid_t child_pid)
{
    struct kbox_state_slot *child;
    struct kbox_state_slot copy;
    pid_t parent_pid;

    if (!parent)
        parent = kbox_state_slot_current();
    if (!parent || !parent->in_use)
        return NULL;
    child = kbox_state_slot_alloc(child_pid);
    if (!child)
        return NULL;
    /* Copy the whole per-process state, preserving the child slot identity
     * set by alloc().  Pointer fields are COW-valid during P1; P2 rebinds
     * runtime/context fields in the host clone bootstrap. */
    copy = *parent;
    parent_pid = parent->owner_pid;
    *child = copy;
    child->magic = KBOX_STATE_SLOT_MAGIC;
    child->index = (int) (child - g_state_slots);
    child->in_use = 1;
    child->lifecycle = KBOX_STATE_SLOT_IN_USE;
    child->owner_pid = child_pid;
    child->parent_pid = parent_pid;
    child->parent_slot = parent->index;
    child->generation = g_state_slot_next_generation++;
    child->refcount = 1;
    return child;
}

void kbox_state_slot_release(struct kbox_state_slot *slot)
{
    if (!slot || slot->index <= 0)
        return;
    if (slot >= &g_state_slots[0] &&
        slot < &g_state_slots[KBOX_STATE_SLOT_MAX]) {
        if (kbox_state_slots_current == slot)
            kbox_state_slot_set_current(&g_state_slots[0]);
        state_slot_reset_fields(slot);
        slot->lifecycle = KBOX_STATE_SLOT_RELEASED;
        __atomic_store_n(&slot->in_use, 0, __ATOMIC_RELEASE);
    }
}

unsigned kbox_state_slot_live_count(void)
{
    unsigned n = 0;

    for (int i = 0; i < KBOX_STATE_SLOT_MAX; i++) {
        if (__atomic_load_n(&g_state_slots[i].in_use, __ATOMIC_ACQUIRE))
            n++;
    }
    return n;
}
