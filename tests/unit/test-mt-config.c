/* SPDX-License-Identifier: MIT */
#include "test-runner.h"

#include "../../src/mt-config.h"

static void test_mt_workers_default_and_auto(void)
{
    ASSERT_EQ(kbox_mt_workers_from_env(NULL, 4), 1);
    ASSERT_EQ(kbox_mt_workers_from_env("", 4), 1);
    ASSERT_EQ(kbox_mt_workers_from_env("auto", 4), 4);
    ASSERT_EQ(kbox_mt_workers_from_env("auto", 0), 2);
    ASSERT_EQ(kbox_mt_workers_from_env("auto", -1), 2);
}

static void test_mt_workers_value_and_clamp(void)
{
    ASSERT_EQ(kbox_mt_workers_from_env("2", 8), 2);
    ASSERT_EQ(kbox_mt_workers_from_env("16", 4), 16);
    ASSERT_EQ(kbox_mt_workers_from_env("17", 4), 16);
    ASSERT_EQ(kbox_mt_workers_from_env("999", 4), 16);
    ASSERT_EQ(kbox_mt_workers_from_env("0", 4), 1);
    ASSERT_EQ(kbox_mt_workers_from_env("-3", 4), 1);
    ASSERT_EQ(kbox_mt_workers_from_env("junk", 4), 1);
}

void test_mt_config_init(void)
{
    TEST_REGISTER(test_mt_workers_default_and_auto);
    TEST_REGISTER(test_mt_workers_value_and_clamp);
}
