/* SPDX-License-Identifier: MIT */
#include "test-runner.h"

#include "../../src/shared-journal.h"

struct journal_fake {
    struct kbox_shared_path_event evs[3];
    int count;
    int index;
    int applied;
    int overflow_after;
};

static int fake_next(void *opaque,
                     uint64_t *cursor,
                     struct kbox_shared_path_event *ev)
{
    struct journal_fake *f = opaque;

    if (f->index >= f->count) {
        if (f->overflow_after && f->index == f->overflow_after)
            return -1;
        return 0;
    }
    *ev = f->evs[f->index++];
    *cursor = ev->seq;
    return 1;
}

static void fake_apply(void *opaque, const struct kbox_shared_path_event *ev)
{
    struct journal_fake *f = opaque;
    (void) ev;
    f->applied++;
}

static void test_journal_drain_skips_self(void)
{
    struct journal_fake f;
    static const struct kbox_shared_journal_ops ops = {fake_next, fake_apply};
    uint64_t seq = 0;
    int overflowed = 1;

    memset(&f, 0, sizeof(f));
    f.count = 3;
    f.evs[0].seq = 1;
    f.evs[0].origin_pid = 100;
    f.evs[1].seq = 2;
    f.evs[1].origin_pid = 200;
    f.evs[2].seq = 3;
    f.evs[2].origin_pid = 300;

    ASSERT_EQ(kbox_shared_journal_drain(&seq, 100, &ops, &f, &overflowed), 0);
    ASSERT_EQ(seq, 3);
    ASSERT_EQ(f.applied, 2);
    ASSERT_EQ(overflowed, 0);
}

static void test_journal_drain_overflow_and_empty(void)
{
    struct journal_fake f;
    static const struct kbox_shared_journal_ops ops = {fake_next, fake_apply};
    uint64_t seq = 0;
    int overflowed = 0;

    memset(&f, 0, sizeof(f));
    f.count = 1;
    f.overflow_after = 1;
    f.evs[0].seq = 9;
    f.evs[0].origin_pid = 200;
    ASSERT_EQ(kbox_shared_journal_drain(&seq, 100, &ops, &f, &overflowed), -1);
    ASSERT_EQ(seq, 9);
    ASSERT_EQ(f.applied, 1);
    ASSERT_EQ(overflowed, 1);

    memset(&f, 0, sizeof(f));
    f.count = 0;
    seq = 42;
    overflowed = 1;
    ASSERT_EQ(kbox_shared_journal_drain(&seq, 100, &ops, &f, &overflowed), 0);
    ASSERT_EQ(seq, 42);
    ASSERT_EQ(f.applied, 0);
    ASSERT_EQ(overflowed, 0);
}

static void test_journal_drain_guards(void)
{
    struct journal_fake f;
    static const struct kbox_shared_journal_ops ops = {fake_next, fake_apply};
    uint64_t seq = 7;
    int overflowed = 1;

    memset(&f, 0, sizeof(f));
    ASSERT_EQ(kbox_shared_journal_drain(NULL, 100, &ops, &f, &overflowed), -1);
    overflowed = 1;
    ASSERT_EQ(kbox_shared_journal_drain(&seq, 100, NULL, &f, &overflowed), -1);
    ASSERT_EQ(overflowed, 0);
    ASSERT_EQ(seq, 7);
}

void test_shared_journal_init(void)
{
    TEST_REGISTER(test_journal_drain_skips_self);
    TEST_REGISTER(test_journal_drain_overflow_and_empty);
    TEST_REGISTER(test_journal_drain_guards);
}
