/* SPDX-License-Identifier: MIT */
#ifndef KBOX_DISPATCH_CONTEXT_H
#define KBOX_DISPATCH_CONTEXT_H

#include "seccomp.h"

enum kbox_exec_mode
kbox_dispatch_exec_mode_for_source(enum kbox_syscall_source source);
int kbox_dispatch_uses_local_inject(enum kbox_syscall_source source);

#endif /* KBOX_DISPATCH_CONTEXT_H */
