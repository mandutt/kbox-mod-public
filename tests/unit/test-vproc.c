/* SPDX-License-Identifier: MIT */
#include <string.h>
#include <sys/stat.h>

#include "vproc.h"
#include "test-runner.h"

static void test_vproc_path_kind(void)
{
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/version") == KBOX_VPROC_VERSION);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/self/status") == KBOX_VPROC_STATUS);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/1/status") == KBOX_VPROC_STATUS);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/thread-self/status") ==
                KBOX_VPROC_STATUS);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/self/comm") == KBOX_VPROC_COMM);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/1/comm") == KBOX_VPROC_COMM);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/self/cmdline") ==
                KBOX_VPROC_CMDLINE);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/self/stat") == KBOX_VPROC_STAT);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/1/statm") == KBOX_VPROC_STATM);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/self/maps") == KBOX_VPROC_MAPS);
    ASSERT_TRUE(kbox_vproc_path_kind("/proc/self/fd/0") == KBOX_VPROC_NONE);
}

static void test_vproc_identity(void)
{
    const char *args[] = {"sh", "-c", "true"};
    const char expect[] = "/bin/busybox\0sh\0-c\0true\0";
    char comm[32];
    char cmdline[256];
    size_t len = 0;

    kbox_vproc_build_identity("/bin/busybox", args, 3, comm, sizeof(comm),
                              cmdline, sizeof(cmdline), &len);
    ASSERT_STREQ(comm, "busybox");
    ASSERT_TRUE(len == sizeof(expect) - 1);
    ASSERT_TRUE(memcmp(cmdline, expect, sizeof(expect)) == 0);
}

static void test_vproc_content(void)
{
    char buf[2048];
    size_t len = 0;

    ASSERT_TRUE(kbox_vproc_build_content(KBOX_VPROC_COMM, "busybox", NULL, 0,
                                         0, 0, buf, sizeof(buf), &len) == 0);
    ASSERT_TRUE(len == 8);
    ASSERT_TRUE(memcmp(buf, "busybox\n", 8) == 0);

    ASSERT_TRUE(kbox_vproc_build_content(KBOX_VPROC_STATUS, "busybox", NULL, 0,
                                         0, 0, buf, sizeof(buf), &len) == 0);
    ASSERT_TRUE(strstr(buf, "Name:\tbusybox\n") != NULL);
    ASSERT_TRUE(strstr(buf, "Pid:\t1\n") != NULL);
    ASSERT_TRUE(strstr(buf, "TracerPid:\t0\n") != NULL);

    ASSERT_TRUE(kbox_vproc_build_content(KBOX_VPROC_VERSION, "busybox", NULL, 0,
                                         0, 0, buf, sizeof(buf), &len) == 0);
    ASSERT_TRUE(strstr(buf, "6.8.0-kbox") != NULL);

    ASSERT_TRUE(kbox_vproc_build_content(KBOX_VPROC_STAT, "busybox", NULL, 0,
                                         0, 0, buf, sizeof(buf), &len) == 0);
    ASSERT_TRUE(strncmp(buf, "1 (busybox) R ", 14) == 0);
    {
        int fields = 0;
        for (size_t i = 0; i < len; i++) {
            if (buf[i] == ' ')
                fields++;
        }
        /* A full /proc/pid/stat line has 51 separating spaces (52 fields). */
        ASSERT_TRUE(fields == 51);
    }

    ASSERT_TRUE(kbox_vproc_build_content(KBOX_VPROC_STATM, "busybox", NULL, 0,
                                         0, 0, buf, sizeof(buf), &len) == 0);
    ASSERT_TRUE(len == 14 && memcmp(buf, "0 0 0 0 0 0 0\n", 14) == 0);

    ASSERT_TRUE(kbox_vproc_build_content_ex(KBOX_VPROC_STATUS, "busybox",
                                            NULL, 0, 0, 0, 42, 7, buf,
                                            sizeof(buf), &len) == 0);
    ASSERT_TRUE(strstr(buf, "Pid:\t42\n") != NULL);
    ASSERT_TRUE(strstr(buf, "PPid:\t7\n") != NULL);
    ASSERT_TRUE(kbox_vproc_build_content_ex(KBOX_VPROC_STAT, "busybox", NULL,
                                            0, 0, 0, 42, 7, buf,
                                            sizeof(buf), &len) == 0);
    ASSERT_TRUE(strncmp(buf, "42 (busybox) R 7 ", 17) == 0);
}

static void test_vproc_metadata(void)
{
    struct stat st;
    uint8_t stx[0x100];
    uint16_t mode;
    uint32_t uid, gid;
    uint64_t size;

    ASSERT_TRUE(kbox_vproc_fill_stat(KBOX_VPROC_VERSION, 45, 0, 0, &st) == 0);
    ASSERT_TRUE(S_ISREG(st.st_mode));
    ASSERT_TRUE((st.st_mode & 0777) == 0444);
    ASSERT_TRUE(st.st_size == 45);
    ASSERT_TRUE(st.st_nlink == 1);

    ASSERT_TRUE(kbox_vproc_fill_statx(KBOX_VPROC_STATUS, 605, 0, 0, stx,
                                      sizeof(stx)) == 0);
    memcpy(&mode, stx + 0x1c, sizeof(mode));
    memcpy(&uid, stx + 0x14, sizeof(uid));
    memcpy(&gid, stx + 0x18, sizeof(gid));
    memcpy(&size, stx + 0x28, sizeof(size));
    ASSERT_TRUE((mode & 0170000) == 0100000);
    ASSERT_TRUE((mode & 0777) == 0444);
    ASSERT_TRUE(uid == 0 && gid == 0);
    ASSERT_TRUE(size == 605);
}

void test_vproc_init(void)
{
    TEST_REGISTER(test_vproc_path_kind);
    TEST_REGISTER(test_vproc_identity);
    TEST_REGISTER(test_vproc_content);
    TEST_REGISTER(test_vproc_metadata);
}
