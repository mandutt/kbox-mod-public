/* SPDX-License-Identifier: MIT */
#include "dispatch-context.h"

enum kbox_exec_mode
kbox_dispatch_exec_mode_for_source(enum kbox_syscall_source source)
{
    switch (source) {
    case KBOX_SYSCALL_SOURCE_TRAP:
        return KBOX_EXEC_MODE_TRAP_SERVICE;
    case KBOX_SYSCALL_SOURCE_REWRITE:
        return KBOX_EXEC_MODE_REWRITE;
    default:
        return KBOX_EXEC_MODE_SECCOMP_SUPERVISOR;
    }
}

int kbox_dispatch_uses_local_inject(enum kbox_syscall_source source)
{
    return source == KBOX_SYSCALL_SOURCE_TRAP ||
           source == KBOX_SYSCALL_SOURCE_REWRITE;
}
