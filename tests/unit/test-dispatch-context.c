/* SPDX-License-Identifier: MIT */
#include "test-runner.h"

#include "../../src/dispatch-context.h"

static void test_dispatch_exec_mode_map(void)
{
    ASSERT_EQ(kbox_dispatch_exec_mode_for_source(KBOX_SYSCALL_SOURCE_SECCOMP),
              KBOX_EXEC_MODE_SECCOMP_SUPERVISOR);
    ASSERT_EQ(kbox_dispatch_exec_mode_for_source(KBOX_SYSCALL_SOURCE_TRAP),
              KBOX_EXEC_MODE_TRAP_SERVICE);
    ASSERT_EQ(kbox_dispatch_exec_mode_for_source(KBOX_SYSCALL_SOURCE_REWRITE),
              KBOX_EXEC_MODE_REWRITE);
}

static void test_dispatch_local_inject_map(void)
{
    ASSERT_EQ(kbox_dispatch_uses_local_inject(KBOX_SYSCALL_SOURCE_SECCOMP), 0);
    ASSERT_EQ(kbox_dispatch_uses_local_inject(KBOX_SYSCALL_SOURCE_TRAP), 1);
    ASSERT_EQ(kbox_dispatch_uses_local_inject(KBOX_SYSCALL_SOURCE_REWRITE), 1);
}

void test_dispatch_context_init(void)
{
    TEST_REGISTER(test_dispatch_exec_mode_map);
    TEST_REGISTER(test_dispatch_local_inject_map);
}
