/* SPDX-License-Identifier: MIT */
#ifndef KBOX_EXEC_ENV_H
#define KBOX_EXEC_ENV_H

/* Environment handed to the guest: the caller's environ, plus LD_PRELOAD for the
 * exec shim when KBOX_EXEC_SHIM is set.  Never applied to kbox itself.
 */
char **kbox_exec_env(void);
char **kbox_exec_env_with_vpid(int enable_vpid);

#endif /* KBOX_EXEC_ENV_H */
