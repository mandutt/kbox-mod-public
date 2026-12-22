/* SPDX-License-Identifier: MIT */
#include "net-slot.h"

void kbox_net_slot_pool_set_state(struct kbox_net_slot_state *st,
                                  int slot,
                                  enum kbox_net_slot_lifecycle state)
{
    if (st && slot > 0 && slot < 32)
        __atomic_store_n(&st->state[slot], (unsigned char) state,
                         __ATOMIC_RELEASE);
}

int kbox_net_slot_pool_alloc(struct kbox_net_slot_state *st, int pool_count)
{
    int slot = -1;

    if (!st)
        return -1;
    if (pool_count > 31)
        pool_count = 31;
    while (__atomic_exchange_n(&st->lock, 1, __ATOMIC_ACQUIRE))
        ;
    for (int s = 1; s < pool_count; s++) {
        if (!(st->used & (1u << s))) {
            st->used |= (1u << s);
            __atomic_store_n(&st->state[s], KBOX_NET_SLOT_RESERVED,
                             __ATOMIC_RELEASE);
            slot = s;
            break;
        }
    }
    __atomic_store_n(&st->lock, 0, __ATOMIC_RELEASE);
    return slot;
}

void kbox_net_slot_pool_release(struct kbox_net_slot_state *st, int slot)
{
    if (!st || slot < 1 || slot >= 32)
        return;
    while (__atomic_exchange_n(&st->lock, 1, __ATOMIC_ACQUIRE))
        ;
    st->used &= ~(1u << slot);
    __atomic_store_n(&st->state[slot], KBOX_NET_SLOT_FREE, __ATOMIC_RELEASE);
    __atomic_store_n(&st->lock, 0, __ATOMIC_RELEASE);
}
