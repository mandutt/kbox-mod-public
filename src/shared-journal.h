/* SPDX-License-Identifier: MIT */
#ifndef KBOX_SHARED_JOURNAL_H
#define KBOX_SHARED_JOURNAL_H

#include "lkl-wrap.h"

struct kbox_shared_journal_ops {
    int (*next)(void *opaque,
                uint64_t *cursor,
                struct kbox_shared_path_event *ev);
    void (*apply)(void *opaque, const struct kbox_shared_path_event *ev);
};

int kbox_shared_journal_drain(uint64_t *seq,
                              int32_t self_pid,
                              const struct kbox_shared_journal_ops *ops,
                              void *opaque,
                              int *overflowed);

#endif /* KBOX_SHARED_JOURNAL_H */
