/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "test-runner.h"
#include "vpid.h"

static void test_vpid_table_basic(void)
{
    struct kbox_vpid_table t;

    kbox_vpid_init(&t, 0);
    ASSERT_EQ(kbox_vpid_count(&t), 0);
    ASSERT_EQ(kbox_vpid_alloc(&t), 2);
    ASSERT_EQ(kbox_vpid_add(&t, 1001, 2, 1), 0);
    ASSERT_EQ(kbox_vpid_count(&t), 1);
    ASSERT_EQ(kbox_vpid_vpid_for_real(&t, 1001), 2);
    ASSERT_EQ(kbox_vpid_real_for_vpid(&t, 2), 1001);
    ASSERT_EQ(kbox_vpid_ppid_for_vpid(&t, 2), 1);
    ASSERT_EQ(kbox_vpid_vpid_for_real(&t, 9999), 0);
    ASSERT_EQ(kbox_vpid_real_for_vpid(&t, 99), 0);
    /* Duplicate real with a different vpid is rejected. */
    ASSERT_EQ(kbox_vpid_add(&t, 1001, 3, 1), -EEXIST);
    /* Duplicate vpid is rejected. */
    ASSERT_EQ(kbox_vpid_add(&t, 1002, 2, 1), -EEXIST);
    /* Re-adding the same pair is idempotent and can fill in the ppid. */
    ASSERT_EQ(kbox_vpid_add(&t, 1001, 2, 7), 0);
    ASSERT_EQ(kbox_vpid_ppid_for_vpid(&t, 2), 1);
    ASSERT_EQ(kbox_vpid_alloc(&t), 3);
    ASSERT_EQ(kbox_vpid_add(&t, 1002, 3, 2), 0);
    ASSERT_EQ(kbox_vpid_set_ppid(&t, 2, 0), 0);
    ASSERT_EQ(kbox_vpid_ppid_for_vpid(&t, 2), 0);
    ASSERT_EQ(kbox_vpid_remove_vpid(&t, 2), 0);
    ASSERT_EQ(kbox_vpid_remove_vpid(&t, 2), -ENOENT);
    ASSERT_EQ(kbox_vpid_count(&t), 1);
    ASSERT_EQ(kbox_vpid_remove_real(&t, 1002), 0);
    ASSERT_EQ(kbox_vpid_count(&t), 0);
    kbox_vpid_destroy(&t);
}

static void test_vpid_table_root(void)
{
    struct kbox_vpid_table t;
    pid_t self = getpid();

    kbox_vpid_init(&t, self);
    ASSERT_EQ(kbox_vpid_count(&t), 1);
    ASSERT_EQ(kbox_vpid_vpid_for_real(&t, self), 1);
    ASSERT_EQ(kbox_vpid_real_for_vpid(&t, 1), self);
    ASSERT_EQ(kbox_vpid_ppid_for_vpid(&t, 1), 0);
    ASSERT_EQ(kbox_vpid_alloc(&t), 2);
    ASSERT_EQ(kbox_vpid_add(&t, self + 1, 2, 1), 0);
    ASSERT_EQ(kbox_vpid_vpid_for_real(&t, self + 1), 2);
    ASSERT_EQ(kbox_vpid_real_for_vpid(&t, 2), self + 1);
    kbox_vpid_destroy(&t);
}

struct test_ehdr {
    unsigned char ident[16];
    uint16_t type;
    uint16_t machine;
    uint32_t version;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint32_t flags;
    uint16_t ehsize;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
};

struct test_phdr {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
};

static int write_all(int fd, const void *buf, size_t n)
{
    const unsigned char *p = buf;
    size_t done = 0;
    while (done < n) {
        ssize_t r = write(fd, p + done, n - done);
        if (r <= 0)
            return -1;
        done += (size_t) r;
    }
    return 0;
}

static int make_test_elf(int fd, int props)
{
    struct test_ehdr eh;
    struct test_phdr ph[2];

    memset(&eh, 0, sizeof(eh));
    memcpy(eh.ident, "\177ELF", 4);
    eh.ident[4] = 2; /* ELFCLASS64 */
    eh.ident[5] = 1; /* ELFDATA2LSB */
    eh.type = 2;     /* ET_EXEC */
    eh.machine = 62; /* EM_X86_64 */
    eh.version = 1;
    eh.entry = 0x401000;
    eh.ehsize = sizeof(eh);
    eh.phentsize = sizeof(struct test_phdr);
    eh.phnum = 2;
    eh.phoff = sizeof(eh);
    memset(ph, 0, sizeof(ph));
    ph[0].type = 1; /* PT_LOAD */
    ph[0].flags = 5;
    ph[0].memsz = 0x1000;
    ph[0].filesz = 0x1000;
    ph[1].type = props ? 0x6474e553U /* PT_GNU_PROPERTY */ : 1;
    ph[1].flags = 4;
    if (write_all(fd, &eh, sizeof(eh)) < 0 ||
        write_all(fd, ph, sizeof(ph)) < 0)
        return -1;
    return 0;
}

static int make_test_elf_pie_phdr_reloc(int fd)
{
    struct test_ehdr eh;
    struct test_phdr ph[3];
    unsigned char zeros[0x300];

    memset(&eh, 0, sizeof(eh));
    memcpy(eh.ident, "\177ELF", 4);
    eh.ident[4] = 2;
    eh.ident[5] = 1;
    eh.type = 3; /* ET_DYN / static PIE */
    eh.machine = 62;
    eh.version = 1;
    eh.entry = 0x1000;
    eh.ehsize = sizeof(eh);
    eh.phentsize = sizeof(struct test_phdr);
    eh.phnum = 3;
    eh.phoff = sizeof(eh);
    memset(ph, 0, sizeof(ph));
    ph[0].type = 1; /* PT_LOAD, first R segment with slack */
    ph[0].flags = 4;
    ph[0].filesz = 0x100;
    ph[0].memsz = 0x100;
    ph[1].type = 0x6474e552U; /* PT_GNU_RELRO */
    ph[1].flags = 4;
    ph[2].type = 2; /* PT_DYNAMIC */
    ph[2].flags = 6;
    memset(zeros, 0, sizeof(zeros));
    if (write_all(fd, &eh, sizeof(eh)) < 0 ||
        write_all(fd, ph, sizeof(ph)) < 0 ||
        write_all(fd, zeros, sizeof(zeros)) < 0)
        return -1;
    return 0;
}

static void test_vpid_elf_preserves_relro(void)
{
    int fd = memfd_create("vpid-pie-relro", 0);
    struct test_ehdr eh;
    struct test_phdr ph[4];
    int has_interp = 0, has_relro = 0;

    ASSERT_TRUE(fd >= 0);
    ASSERT_EQ(make_test_elf_pie_phdr_reloc(fd), 0);
    ASSERT_EQ(kbox_vpid_elf_add_interp(fd, "/usr/lib/libkbox_vpid_interp"), 0);
    ASSERT_EQ(pread(fd, &eh, sizeof(eh), 0), (ssize_t) sizeof(eh));
    ASSERT_EQ(eh.type, 3);
    ASSERT_EQ(eh.phnum, 4);
    ASSERT_TRUE(eh.phoff != sizeof(eh)); /* table relocated to slack */
    ASSERT_EQ(pread(fd, ph, sizeof(ph), (off_t) eh.phoff),
              (ssize_t) sizeof(ph));
    for (int i = 0; i < 4; i++) {
        if (ph[i].type == 3)
            has_interp++;
        if (ph[i].type == 0x6474e552U)
            has_relro++;
    }
    ASSERT_EQ(has_interp, 1);
    ASSERT_EQ(has_relro, 1);
    ASSERT_EQ(kbox_vpid_elf_has_interp(fd), 1);
    close(fd);
}

static void test_vpid_elf_interp(void)
{
    int fd = memfd_create("vpid-test-elf", 0);
    char path[64];
    struct test_ehdr eh;
    struct test_phdr ph;

    ASSERT_TRUE(fd >= 0);
    ASSERT_EQ(make_test_elf(fd, 1), 0);
    ASSERT_EQ(kbox_vpid_elf_has_interp(fd), 0);
    ASSERT_EQ(kbox_vpid_elf_add_interp(fd, "/usr/lib/libkbox_vpid_interp"), 0);
    ASSERT_EQ(kbox_vpid_elf_has_interp(fd), 1);
    /* Second call is a no-op once PT_INTERP exists. */
    ASSERT_EQ(kbox_vpid_elf_add_interp(fd, "/other"), 0);
    ASSERT_EQ(pread(fd, &eh, sizeof(eh), 0), (ssize_t) sizeof(eh));
    ASSERT_EQ(pread(fd, &ph, sizeof(ph),
                    (off_t) (eh.phoff + sizeof(ph))), (ssize_t) sizeof(ph));
    ASSERT_EQ(ph.type, 3); /* PT_INTERP */
    ASSERT_EQ(ph.filesz, strlen("/usr/lib/libkbox_vpid_interp") + 1);
    ASSERT_TRUE(pread(fd, path, sizeof(path), (off_t) ph.offset) > 0);
    ASSERT_STREQ(path, "/usr/lib/libkbox_vpid_interp");
    ASSERT_EQ(kbox_vpid_elf_add_interp(fd, ""), -EINVAL);
    close(fd);

    fd = memfd_create("vpid-test-no-phdr", 0);
    ASSERT_TRUE(fd >= 0);
    ASSERT_EQ(make_test_elf(fd, 0), 0);
    ASSERT_EQ(kbox_vpid_elf_add_interp(fd, "/x"), -ENOSPC);
    close(fd);

    ASSERT_EQ(kbox_vpid_elf_has_interp(-1), -EBADF);
    ASSERT_EQ(kbox_vpid_elf_add_interp(-1, "/x"), -EBADF);
}

static void test_vpid_reap(void)
{
    struct kbox_vpid_table t;
    pid_t self = getpid();

    kbox_vpid_init(&t, 0);
    ASSERT_EQ(kbox_vpid_add(&t, 1001, 2, 1), 0);
    ASSERT_EQ(kbox_vpid_count(&t), 1);
    ASSERT_EQ(kbox_vpid_reap_real(&t, 1001), 2);
    ASSERT_EQ(kbox_vpid_count(&t), 0);
    /* A retried/delayed REAP returns the tombstoned vPID. */
    ASSERT_EQ(kbox_vpid_reap_real(&t, 1001), 2);
    ASSERT_EQ(kbox_vpid_count(&t), 0);
    /* Reusing the real PID with a new vPID retires the old tombstone. */
    ASSERT_EQ(kbox_vpid_add(&t, 1001, 3, 1), 0);
    ASSERT_EQ(kbox_vpid_reap_real(&t, 1001), 3);
    ASSERT_EQ(kbox_vpid_reap_real(&t, 1001), 3);
    kbox_vpid_destroy(&t);

    kbox_vpid_init(&t, self);
    ASSERT_EQ(kbox_vpid_count(&t), 1);
    ASSERT_EQ(kbox_vpid_reap_real(&t, self), 1);
    ASSERT_EQ(kbox_vpid_count(&t), 1);
    kbox_vpid_destroy(&t);
}

static void test_vpid_capacity(void)
{
    struct kbox_vpid_table t;

    kbox_vpid_init(&t, 0);
    for (int i = 1; i <= KBOX_VPID_MAX; i++) {
        ASSERT_EQ(kbox_vpid_add(&t, 100000 + i, i, 0), 0);
    }
    ASSERT_EQ(kbox_vpid_count(&t), KBOX_VPID_MAX);
    ASSERT_EQ(kbox_vpid_alloc(&t), 0);
    ASSERT_EQ(kbox_vpid_remove_vpid(&t, 7), 0);
    ASSERT_EQ(kbox_vpid_count(&t), KBOX_VPID_MAX - 1);
    ASSERT_TRUE(kbox_vpid_alloc(&t) > 1);
    kbox_vpid_destroy(&t);
}

static void test_vpid_dynamic_growth(void)
{
    struct kbox_vpid_table t;

    ASSERT_EQ(kbox_vpid_init_limit(&t, 0, 8192), 0);
    ASSERT_TRUE(kbox_vpid_capacity(&t) >= KBOX_VPID_MAX);
    for (int i = 1; i <= 5000; i++)
        ASSERT_EQ(kbox_vpid_add(&t, 200000 + i, i, 0), 0);
    ASSERT_EQ(kbox_vpid_count(&t), 5000);
    ASSERT_EQ(kbox_vpid_vpid_for_real(&t, 200001), 1);
    ASSERT_EQ(kbox_vpid_real_for_vpid(&t, 5000), 205000);
    ASSERT_EQ(kbox_vpid_remove_vpid(&t, 2500), 0);
    ASSERT_EQ(kbox_vpid_vpid_for_real(&t, 202500), 0);
    ASSERT_EQ(kbox_vpid_add(&t, 299999, 6000, 0), 0);
    ASSERT_EQ(kbox_vpid_real_for_vpid(&t, 6000), 299999);
    ASSERT_EQ(kbox_vpid_remove_real(&t, 299999), 0);
    ASSERT_EQ(kbox_vpid_count(&t), 4999);
    kbox_vpid_destroy(&t);
}

static void test_vpid_dynamic_limit(void)
{
    struct kbox_vpid_table t;

    ASSERT_EQ(kbox_vpid_init_limit(&t, 0, 5000), 0);
    for (int i = 1; i <= 5000; i++)
        ASSERT_EQ(kbox_vpid_add(&t, 300000 + i, i, 0), 0);
    ASSERT_EQ(kbox_vpid_count(&t), 5000);
    ASSERT_EQ(kbox_vpid_alloc(&t), 0);
    ASSERT_EQ(kbox_vpid_add(&t, 399999, 7000, 0), -ENOSPC);
    ASSERT_EQ(kbox_vpid_remove_vpid(&t, 10), 0);
    ASSERT_TRUE(kbox_vpid_alloc(&t) > 1);
    ASSERT_EQ(kbox_vpid_add(&t, 399999, 7000, 0), 0);
    ASSERT_EQ(kbox_vpid_count(&t), 5000);
    kbox_vpid_destroy(&t);
}

void test_vpid_init(void)
{
    TEST_REGISTER(test_vpid_table_basic);
    TEST_REGISTER(test_vpid_table_root);
    TEST_REGISTER(test_vpid_reap);
    TEST_REGISTER(test_vpid_elf_interp);
    TEST_REGISTER(test_vpid_elf_preserves_relro);
    TEST_REGISTER(test_vpid_capacity);
    TEST_REGISTER(test_vpid_dynamic_growth);
    TEST_REGISTER(test_vpid_dynamic_limit);
}
