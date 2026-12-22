/* SPDX-License-Identifier: MIT */
#include "test-runner.h"

#include "../../src/net-slot.h"

#include <pthread.h>

static void test_net_slot_alloc_release(void)
{
    struct kbox_net_slot_state st;
    int s1, s2, s3;

    memset(&st, 0, sizeof(st));
    ASSERT_EQ(kbox_net_slot_pool_alloc(NULL, 4), -1);
    ASSERT_EQ(kbox_net_slot_pool_alloc(&st, 1), -1);
    s1 = kbox_net_slot_pool_alloc(&st, 4);
    s2 = kbox_net_slot_pool_alloc(&st, 4);
    s3 = kbox_net_slot_pool_alloc(&st, 4);
    ASSERT_EQ(s1, 1);
    ASSERT_EQ(s2, 2);
    ASSERT_EQ(s3, 3);
    ASSERT_EQ(kbox_net_slot_pool_alloc(&st, 4), -1);
    ASSERT_EQ(st.state[s1], KBOX_NET_SLOT_RESERVED);
    ASSERT_EQ(st.state[s2], KBOX_NET_SLOT_RESERVED);
    ASSERT_EQ(st.state[s3], KBOX_NET_SLOT_RESERVED);

    kbox_net_slot_pool_release(&st, s2);
    ASSERT_EQ(st.state[s2], KBOX_NET_SLOT_FREE);
    ASSERT_EQ(kbox_net_slot_pool_alloc(&st, 4), s2);
    ASSERT_EQ(st.state[s2], KBOX_NET_SLOT_RESERVED);

    kbox_net_slot_pool_release(&st, 0);
    kbox_net_slot_pool_release(&st, 32);
    kbox_net_slot_pool_release(NULL, 1);
    kbox_net_slot_pool_set_state(NULL, 1, KBOX_NET_SLOT_ATTACHED);
    kbox_net_slot_pool_set_state(&st, 0, KBOX_NET_SLOT_ATTACHED);
    kbox_net_slot_pool_set_state(&st, 32, KBOX_NET_SLOT_ATTACHED);
    ASSERT_EQ(st.state[s1], KBOX_NET_SLOT_RESERVED);
}

static void test_net_slot_pool_bound(void)
{
    struct kbox_net_slot_state st;
    int last = -1;

    memset(&st, 0, sizeof(st));
    for (int i = 0; i < 30; i++) {
        int s = kbox_net_slot_pool_alloc(&st, 100);
        ASSERT_TRUE(s > 0);
        last = s;
    }
    ASSERT_EQ(last, 30);
    ASSERT_EQ(kbox_net_slot_pool_alloc(&st, 100), -1);
    ASSERT_EQ(st.state[30], KBOX_NET_SLOT_RESERVED);
    ASSERT_EQ(st.state[31], KBOX_NET_SLOT_FREE);
}

struct slot_worker_arg {
    struct kbox_net_slot_state *st;
    int slots[8];
    int count;
};

static void *slot_alloc_worker(void *arg)
{
    struct slot_worker_arg *a = arg;
    for (int i = 0; i < 8; i++) {
        a->slots[i] = kbox_net_slot_pool_alloc(a->st, 31);
        if (a->slots[i] > 0)
            a->count++;
    }
    return NULL;
}

static void test_net_slot_concurrent_unique(void)
{
    struct kbox_net_slot_state st;
    struct slot_worker_arg a = {&st, {0}, 0};
    struct slot_worker_arg b = {&st, {0}, 0};
    pthread_t t1, t2;
    unsigned long seen = 0;

    memset(&st, 0, sizeof(st));
    ASSERT_EQ(pthread_create(&t1, NULL, slot_alloc_worker, &a), 0);
    ASSERT_EQ(pthread_create(&t2, NULL, slot_alloc_worker, &b), 0);
    ASSERT_EQ(pthread_join(t1, NULL), 0);
    ASSERT_EQ(pthread_join(t2, NULL), 0);
    ASSERT_EQ(a.count, 8);
    ASSERT_EQ(b.count, 8);
    for (int i = 0; i < 8; i++) {
        seen |= 1ul << a.slots[i];
        seen |= 1ul << b.slots[i];
        kbox_net_slot_pool_release(&st, a.slots[i]);
        kbox_net_slot_pool_release(&st, b.slots[i]);
    }
    ASSERT_EQ(__builtin_popcountl(seen), 16);
    ASSERT_EQ(st.used, 0);
}

void test_net_slot_init(void)
{
    TEST_REGISTER(test_net_slot_alloc_release);
    TEST_REGISTER(test_net_slot_pool_bound);
    TEST_REGISTER(test_net_slot_concurrent_unique);
}
