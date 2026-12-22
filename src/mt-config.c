/* SPDX-License-Identifier: MIT */
#include "mt-config.h"

#include <stdlib.h>
#include <string.h>

int kbox_mt_workers_from_env(const char *value, int lkl_cpus)
{
    int n;

    if (!value || !*value)
        return 1;
    if (strcmp(value, "auto") == 0) {
        n = lkl_cpus > 0 ? lkl_cpus : 2;
    } else {
        n = atoi(value);
    }
    if (n < 1)
        n = 1;
    if (n > 16)
        n = 16;
    return n;
}
