/* SPDX-License-Identifier: MIT */
#ifndef KBOX_LKL_NETNS_IOCTL_H
#define KBOX_LKL_NETNS_IOCTL_H

/* Keeper-private LKL netns control ioctls (SIOCDEVPRIVATE + 13..15).
 * These are an internal keeper ABI for moving SLIRP netdev pool entries
 * between the initial netns and per-client isolated netns.  Guest syscalls
 * must never reach the LKL handlers: forward_ioctl rejects them with EPERM
 * before fd classification, and the LKL handlers require CAP_NET_ADMIN in
 * init_user_ns. */
#define KBOX_LKL_IOCTL_NETNS_RECLAIM 0x89fd /* any-netns -> init_net */
#define KBOX_LKL_IOCTL_NETNS_RELEASE 0x89fe /* current ns -> init_net */
#define KBOX_LKL_IOCTL_NETNS_ATTACH 0x89ff  /* init_net -> current ns */

#endif /* KBOX_LKL_NETNS_IOCTL_H */
