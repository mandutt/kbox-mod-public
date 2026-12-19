#ifndef KBOX_EXEC_ADDR_H
#define KBOX_EXEC_ADDR_H

#include <stdint.h>

/* Loader/stack addresses for the userspace ELF loader and re-exec path.
 * Defaults are the built-in layout; each may be overridden through the
 * environment (KBOX_EXEC_*_LOAD_BIAS / KBOX_EXEC_*STACK_TOP) for sandboxes
 * such as proot whose own mappings occupy the default ranges.
 */
uintptr_t kbox_exec_main_load_bias(void);
uintptr_t kbox_exec_interp_load_bias(void);
uintptr_t kbox_exec_stack_top(void);
uintptr_t kbox_exec_reexec_stack_top(void);
uintptr_t kbox_exec_launch_main_load_bias(void);

#endif
