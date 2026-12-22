/* SPDX-License-Identifier: MIT */
#ifndef KBOX_EXEC_DEBUG_H
#define KBOX_EXEC_DEBUG_H

#include <stdint.h>
#include <stdio.h>

#include "loader-transfer.h"

static inline void kbox_dump_transfer(const char *tag,
                                      const struct kbox_loader_transfer_state *t)
{
    const unsigned char *code = (const unsigned char *) (uintptr_t) t->pc;
    const unsigned long *words = (const unsigned long *) (uintptr_t) t->sp;
    int i;

    fprintf(stderr, "DUMP %s code:", tag);
    for (i = 0; i < 16; i++)
        fprintf(stderr, " %02x", code[i]);
    fprintf(stderr, "\nDUMP %s stack:", tag);
    for (i = 0; i < 6; i++)
        fprintf(stderr, " %#lx", words[i]);
    fprintf(stderr, "\n");
}

#endif
