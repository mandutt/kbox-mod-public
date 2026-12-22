/* SPDX-License-Identifier: MIT */
#ifndef KBOX_NET_SLOT_H
#define KBOX_NET_SLOT_H

enum kbox_net_slot_lifecycle {
    KBOX_NET_SLOT_FREE = 0,
    KBOX_NET_SLOT_RESERVED,
    KBOX_NET_SLOT_ATTACHED,
    KBOX_NET_SLOT_RECOVERING,
};

struct kbox_net_slot_state {
    volatile int lock;
    volatile unsigned int used;
    volatile unsigned char state[32];
    void *host_task[32];
};

void kbox_net_slot_pool_set_state(struct kbox_net_slot_state *st,
                                  int slot,
                                  enum kbox_net_slot_lifecycle state);
int kbox_net_slot_pool_alloc(struct kbox_net_slot_state *st, int pool_count);
void kbox_net_slot_pool_release(struct kbox_net_slot_state *st, int slot);

#endif /* KBOX_NET_SLOT_H */
