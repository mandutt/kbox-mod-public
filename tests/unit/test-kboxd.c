/* SPDX-License-Identifier: MIT */
/* Host-side unit tests for kboxd protocol helpers (included in one TU). */
#define main kboxd_test_main_unused
#include "../../tools/kboxd/kboxd.c"
#undef main

#include "test-runner.h"

static void test_kboxd_long_job_id_rejected(void)
{
    char long_id[200];
    job_t *j;

    memset(long_id, 'j', sizeof(long_id) - 1);
    long_id[sizeof(long_id) - 1] = '\0';
    ASSERT_TRUE(add_job(long_id, 0) == NULL);
    j = add_job("job-ok", 0);
    ASSERT_TRUE(j != NULL);
    ASSERT_STREQ(j->id, "job-ok");
    remove_job(j);
}

static void test_kboxd_send_failure_and_route_pong(void)
{
    int saved_in = g_kbox_in;
    uint64_t saved_pong = g_last_pong;
    buf_t p = {0};

    g_kbox_in = -1;
    ASSERT_EQ(send_agent_frame(AG_EXEC, NULL, 0), -1);
    {
        char *argv[] = {"/bin/true", NULL};
        ASSERT_EQ(send_agent_exec("id", 1, argv, "/", 0, NULL, 0, 0, 0, NULL,
                                  NULL),
                  -1);
    }
    g_kbox_in = saved_in;

    g_last_pong = 0;
    bput_str(&p, "__heartbeat__");
    route_agent_frame(AG_PONG, p.p, p.len);
    ASSERT_TRUE(g_last_pong > 0);
    g_last_pong = saved_pong;
    free_buf(&p);
}

void test_kboxd_init(void)
{
    TEST_REGISTER(test_kboxd_long_job_id_rejected);
    TEST_REGISTER(test_kboxd_send_failure_and_route_pong);
}
