/* SPDX-License-Identifier: MIT */
/* Host-side unit tests for kbox-agent protocol helpers (included in one TU). */
#define main kbox_agent_test_main_unused
#include "../../tools/kboxd/kbox-agent.c"
#undef main

#include "test-runner.h"

static int test_read_frame(int fd, int *type, unsigned char **payload,
                           size_t *plen)
{
    unsigned char hdr[5];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        ssize_t n = read(fd, hdr + got, sizeof(hdr) - got);
        if (n <= 0) return -1;
        got += (size_t) n;
    }
    uint32_t len = ((uint32_t) hdr[0] << 24) | ((uint32_t) hdr[1] << 16) |
                   ((uint32_t) hdr[2] << 8) | hdr[3];
    unsigned char *p = malloc((size_t) len + 1);
    if (!p) return -1;
    got = 0;
    while (got < len) {
        ssize_t n = read(fd, p + got, len - got);
        if (n <= 0) { free(p); return -1; }
        got += (size_t) n;
    }
    p[len] = 0;
    *type = hdr[4];
    *payload = p;
    *plen = len;
    return 0;
}

static void test_agent_long_batch_id_rejected(void)
{
    char long_id[300];
    char *cwd = "/";
    buf_t p = {0};
    int fds[2];
    int saved_out;
    int type = -1;
    unsigned char *payload = NULL;
    size_t plen = 0;

    memset(long_id, 'b', sizeof(long_id) - 1);
    long_id[sizeof(long_id) - 1] = '\0';
    bput_str(&p, long_id);
    bput_str(&p, cwd);
    bput_u32(&p, 0);
    bput_u32(&p, 0);
    bput_u32(&p, 1);
    if (pipe(fds) < 0) return;
    saved_out = g_proto_out;
    g_proto_out = fds[1];
    rd_t r = {p.p, p.len, 0};
    handle_batch(&r);
    g_proto_out = saved_out;
    if (test_read_frame(fds[0], &type, &payload, &plen) == 0) {
        char *id = NULL, *msg = NULL;
        rd_t rr = {payload, plen, 0};
        ASSERT_EQ(type, MSG_ERROR);
        ASSERT_EQ(rd_str_alloc(&rr, &id), 0);
        ASSERT_EQ(rd_str_alloc(&rr, &msg), 0);
        ASSERT_STREQ(msg, "batch id too long");
        free(id);
        free(msg);
        free(payload);
    } else {
        ASSERT_TRUE(0);
    }
    free_buf(&p);
    close(fds[0]);
    close(fds[1]);
}

void test_kbox_agent_init(void)
{
    TEST_REGISTER(test_agent_long_batch_id_rejected);
}
