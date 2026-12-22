/* SPDX-License-Identifier: MIT */
#include "shared-journal.h"

int kbox_shared_journal_drain(uint64_t *seq,
                              int32_t self_pid,
                              const struct kbox_shared_journal_ops *ops,
                              void *opaque,
                              int *overflowed)
{
    struct kbox_shared_path_event ev;
    uint64_t cursor;
    int rc;

    if (overflowed)
        *overflowed = 0;
    if (!seq || !ops || !ops->next || !ops->apply)
        return -1;
    cursor = *seq;
    while ((rc = ops->next(opaque, &cursor, &ev)) > 0) {
        if (ev.origin_pid != self_pid)
            ops->apply(opaque, &ev);
        *seq = cursor;
    }
    if (rc < 0) {
        *seq = cursor;
        if (overflowed)
            *overflowed = 1;
        return -1;
    }
    return 0;
}
