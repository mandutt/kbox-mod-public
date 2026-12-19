/* SPDX-License-Identifier: MIT */

/* kbox entry point: parse CLI arguments and boot the rootfs image. */

#include "kbox/cli.h"
#include "kbox/image.h"
#include "shadow-fd.h"

int main(int argc, char *argv[])
{
    struct kbox_image_args args;

    if (kbox_parse_args(argc, argv, &args) < 0)
        return 1;

    int rc = kbox_run_image(&args);
    kbox_shadow_cleanup_hostfiles();

    /* Hand the guest's exit status back to the caller; negative values are
     * kbox's own failures. */
    return rc < 0 ? 1 : rc;
}
