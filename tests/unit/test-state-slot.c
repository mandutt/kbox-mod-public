/* SPDX-License-Identifier: MIT */
#include <string.h>
#include <sys/types.h>

#include "state-slot.h"
#include "test-runner.h"

static void test_state_slot_init_default(void)
{
    kbox_state_slot_reset();
    ASSERT_TRUE(kbox_state_slot_live_count() == 1);
    ASSERT_TRUE(kbox_state_slot_current() == kbox_state_slot_default());
    ASSERT_TRUE(kbox_state_slot_current()->magic == KBOX_STATE_SLOT_MAGIC);
    ASSERT_TRUE(kbox_state_slot_current()->vfork_fd_sock_w == -1);
    ASSERT_TRUE(kbox_state_slot_current()->vfork_parent_mem_fd == -1);
    ASSERT_TRUE(kbox_state_slot_current()->fallback_guest_altstack.ss_flags ==
                SS_DISABLE);
}

static void test_state_slot_alloc_release(void)
{
    struct kbox_state_slot *a;
    struct kbox_state_slot *b;
    uint32_t gen;

    kbox_state_slot_reset();
    a = kbox_state_slot_alloc(1234);
    b = kbox_state_slot_alloc(1234);
    ASSERT_TRUE(a != NULL);
    ASSERT_TRUE(b != NULL);
    ASSERT_TRUE(a != b);
    ASSERT_TRUE(a->index != b->index);
    ASSERT_TRUE(a->index > 0 && b->index > 0);
    ASSERT_TRUE(a->owner_pid == 1234 && b->owner_pid == 1234);
    ASSERT_TRUE(a->vfork_fd_sock_w == -1);
    ASSERT_TRUE(a->in_use == 1);
    gen = a->generation;
    kbox_state_slot_set_current(a);
    ASSERT_TRUE(kbox_state_slot_current() == a);
    kbox_state_slot_release(a);
    ASSERT_TRUE(a->in_use == 0);
    ASSERT_TRUE(kbox_state_slot_current() == kbox_state_slot_default());
    ASSERT_TRUE(kbox_state_slot_live_count() == 2); /* root + b */
    (void) gen;
    kbox_state_slot_release(b);
    ASSERT_TRUE(kbox_state_slot_live_count() == 1);
}

static void test_state_slot_clone_isolation(void)
{
    struct kbox_state_slot *parent;
    struct kbox_state_slot *child;

    kbox_state_slot_reset();
    parent = kbox_state_slot_alloc(111);
    ASSERT_TRUE(parent != NULL);
    parent->trap_stranded_threads = 7;
    parent->trap_dispatch_gate_owner = 111;
    parent->trap_dispatch_gate_depth = 3;
    parent->vfork_parent_active = 1;
    parent->vfork_parent_mem_fd = 42;
    parent->opath_hidden_seq = 9001;
    parent->fallback_guest_altstack.ss_sp = (void *) (uintptr_t) 0x12340000;
    parent->fallback_guest_altstack.ss_size = 65536;
    parent->fallback_guest_altstack.ss_flags = 0;
    parent->fallback_guest_altstack_state = KBOX_TRAP_ALTSTACK_INSTALLED;
    parent->guest_sigwrap[10].active = 1;
    parent->guest_sigwrap[10].guest.handler = 0xabcdef;
    parent->guest_sigwrap[10].guest.flags = 0x40000004;
    parent->vfork_stack_lo = 0x7fff0000;
    parent->vfork_stack_len = 16;
    memset(parent->vfork_stack_saved, 'P', 16);
    child = kbox_state_slot_clone(parent, 222);
    ASSERT_TRUE(child != NULL);
    ASSERT_TRUE(child != parent);
    ASSERT_TRUE(child->index != parent->index);
    ASSERT_TRUE(child->owner_pid == 222);
    ASSERT_TRUE(child->parent_pid == 111);
    ASSERT_TRUE(child->parent_slot == parent->index);
    ASSERT_TRUE(child->trap_stranded_threads == 7);
    ASSERT_TRUE(child->trap_dispatch_gate_owner == 111);
    ASSERT_TRUE(child->trap_dispatch_gate_depth == 3);
    ASSERT_TRUE(child->vfork_parent_active == 1);
    ASSERT_TRUE(child->vfork_parent_mem_fd == 42);
    ASSERT_TRUE(child->opath_hidden_seq == 9001);
    ASSERT_TRUE(child->fallback_guest_altstack_state == KBOX_TRAP_ALTSTACK_INSTALLED);
    ASSERT_TRUE(child->fallback_guest_altstack.ss_size == 65536);
    ASSERT_TRUE(child->guest_sigwrap[10].active == 1);
    ASSERT_TRUE(child->guest_sigwrap[10].guest.handler == 0xabcdef);
    ASSERT_TRUE(child->vfork_stack_len == 16);
    ASSERT_TRUE(memcmp(child->vfork_stack_saved, "PPPPPPPPPPPPPPPP", 16) == 0);

    /* Mutating the child must not change the parent. */
    child->trap_stranded_threads = 0;
    child->vfork_parent_active = 0;
    child->vfork_stack_saved[0] = 'C';
    child->guest_sigwrap[10].guest.handler = 0x1111;
    child->opath_hidden_seq = 5;
    ASSERT_TRUE(parent->trap_stranded_threads == 7);
    ASSERT_TRUE(parent->vfork_parent_active == 1);
    ASSERT_TRUE(parent->vfork_stack_saved[0] == 'P');
    ASSERT_TRUE(parent->guest_sigwrap[10].guest.handler == 0xabcdef);
    ASSERT_TRUE(parent->opath_hidden_seq == 9001);

    kbox_state_slot_release(child);
    kbox_state_slot_release(parent);
    ASSERT_TRUE(kbox_state_slot_live_count() == 1);
}

static void test_state_slot_capacity(void)
{
    struct kbox_state_slot *slots[KBOX_STATE_SLOT_MAX];
    int n = 0;

    kbox_state_slot_reset();
    slots[0] = kbox_state_slot_default();
    while (n + 1 < KBOX_STATE_SLOT_MAX) {
        slots[n + 1] = kbox_state_slot_alloc(1000 + n);
        ASSERT_TRUE(slots[n + 1] != NULL);
        n++;
    }
    ASSERT_TRUE(kbox_state_slot_live_count() == KBOX_STATE_SLOT_MAX);
    ASSERT_TRUE(kbox_state_slot_alloc(9999) == NULL);
    kbox_state_slot_release(slots[7]);
    {
        struct kbox_state_slot *reused = kbox_state_slot_alloc(9999);
        ASSERT_TRUE(reused != NULL);
        ASSERT_TRUE(reused->index == slots[7]->index);
        ASSERT_TRUE(reused->owner_pid == 9999);
    }
    kbox_state_slot_reset();
    ASSERT_TRUE(kbox_state_slot_live_count() == 1);
}

void test_state_slot_init(void)
{
    TEST_REGISTER(test_state_slot_init_default);
    TEST_REGISTER(test_state_slot_alloc_release);
    TEST_REGISTER(test_state_slot_clone_isolation);
    TEST_REGISTER(test_state_slot_capacity);
}
