/* SPDX-License-Identifier: MIT */
#ifndef KBOX_SHADOW_FD_H
#define KBOX_SHADOW_FD_H

struct kbox_sysnrs;

#include <stdint.h>
#define KBOX_SHADOW_MAX_SIZE (256L * 1024 * 1024)

int kbox_shadow_create(const struct kbox_sysnrs *s, long lkl_fd);
int kbox_shadow_create_shared(const struct kbox_sysnrs *s, long lkl_fd,
                              uint64_t share_key);
int kbox_shadow_seal(int memfd);
void kbox_shadow_cleanup_hostfiles(void);
int kbox_shadow_track_init(int memfd);
int kbox_shadow_sync_dirty(const struct kbox_sysnrs *s, int memfd, long lkl_fd);

#endif /* KBOX_SHADOW_FD_H */
