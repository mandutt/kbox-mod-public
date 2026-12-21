#include <stdlib.h>
/* SPDX-License-Identifier: MIT */

#ifndef KBOX_NET_H
#define KBOX_NET_H

static inline int kbox_net_debug_enabled(void)
{
    static int cached = -1;
    if (cached < 0)
        cached = getenv("KBOX_NET_DEBUG") != NULL;
    return cached;
}

struct kbox_sysnrs;

int kbox_net_add_device(void);
int kbox_net_configure(const struct kbox_sysnrs *sysnrs);
int kbox_net_configure_slot(int slot, const struct kbox_sysnrs *sysnrs);
int kbox_net_attach_slot_current_ns(int slot, const struct kbox_sysnrs *sysnrs);
void kbox_net_cleanup(void);
void kbox_net_cleanup_slot(int slot);
int kbox_net_is_active(void);
int kbox_net_pool_count(void);
int kbox_net_register_socket(int lkl_fd, int supervisor_fd, int sock_type);
void kbox_net_deregister_socket(int lkl_fd);
/* Allocate MAP_SHARED AF_UNIX/peercred metadata before in-process guest fork. */
void kbox_net_shared_init(void);

#endif /* KBOX_NET_H */
