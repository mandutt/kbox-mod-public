/* SPDX-License-Identifier: MIT */
/* ELF64 PT_INTERP injection for static guest binaries.  The injected
 * interpreter installs the vpid SIGSYS handler/filter and then jumps to the
 * original entry point.  The file is a memfd owned by the supervisor, so the
 * interpreter path is appended past EOF and the PT_INTERP program header is
 * carved from a nonessential header (NOTE/PROPERTY/EH_FRAME/RELRO). */

#include "vpid.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ELFCLASS64 2
#define ELFDATA2LSB 1
#define ET_EXEC 2
#define ET_DYN 3
#define PT_LOAD 1
#define PT_INTERP 3
#define PT_NOTE 4
#define PT_GNU_EH_FRAME 0x6474e550U
#define PT_GNU_RELRO 0x6474e552U
#define PT_GNU_PROPERTY 0x6474e553U

struct elf64_ehdr {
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

struct elf64_phdr {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
};

static int read_full_at(int fd, void *buf, size_t n, off_t off)
{
    unsigned char *p = buf;
    size_t done = 0;
    while (done < n) {
        ssize_t r = pread(fd, p + done, n - done, off + (off_t) done);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (r == 0)
            return -EIO;
        done += (size_t) r;
    }
    return 0;
}

static int write_full_at(int fd, const void *buf, size_t n, off_t off)
{
    const unsigned char *p = buf;
    size_t done = 0;
    while (done < n) {
        ssize_t r = pwrite(fd, p + done, n - done, off + (off_t) done);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (r == 0)
            return -EIO;
        done += (size_t) r;
    }
    return 0;
}

static int read_elf_headers(int fd, struct elf64_ehdr *eh,
                            struct elf64_phdr *ph, size_t max_ph)
{
    int rc;

    rc = read_full_at(fd, eh, sizeof(*eh), 0);
    if (rc < 0)
        return rc;
    if (memcmp(eh->ident, "\177ELF", 4) != 0 ||
        eh->ident[4] != ELFCLASS64 || eh->ident[5] != ELFDATA2LSB)
        return -ENOEXEC;
    if (eh->type != ET_EXEC && eh->type != ET_DYN)
        return -ENOEXEC;
    if (eh->phentsize != sizeof(struct elf64_phdr) || eh->phnum == 0 ||
        eh->phnum > max_ph)
        return -ENOEXEC;
    rc = read_full_at(fd, ph, (size_t) eh->phnum * sizeof(*ph),
                      (off_t) eh->phoff);
    return rc;
}

int kbox_vpid_elf_has_interp(int fd)
{
    struct elf64_ehdr eh;
    struct elf64_phdr ph[64];
    int rc = read_elf_headers(fd, &eh, ph, 64);
    if (rc < 0)
        return rc;
    for (unsigned i = 0; i < eh.phnum; i++) {
        if (ph[i].type == PT_INTERP)
            return 1;
    }
    return 0;
}

int kbox_vpid_elf_add_interp(int fd, const char *path)
{
    struct elf64_ehdr eh;
    struct elf64_phdr ph[64];
    struct stat st;
    int rc;
    int chosen = -1;
    const uint32_t preferred[] = {
        PT_NOTE, PT_GNU_PROPERTY, PT_GNU_EH_FRAME, PT_GNU_RELRO,
    };
    size_t plen;
    off_t path_off;

    if (!path || !*path)
        return -EINVAL;
    rc = read_elf_headers(fd, &eh, ph, 64);
    if (rc < 0)
        return rc;
    for (unsigned i = 0; i < eh.phnum; i++) {
        if (ph[i].type == PT_INTERP)
            return 0; /* already dynamically linked */
    }
    if (fstat(fd, &st) != 0)
        return -errno;
    plen = strlen(path) + 1;
    path_off = st.st_size;

    /* Prefer relocating the program header table into slack space inside
     * the first read-only LOAD segment.  This adds PT_INTERP without
     * sacrificing PT_GNU_RELRO (important for static PIE / RELRO). */
    if (eh.phnum < 64 && eh.phentsize == sizeof(struct elf64_phdr)) {
        uint64_t table_bytes =
            ((uint64_t) eh.phnum + 1) * sizeof(struct elf64_phdr);
        int first_load = -1;
        for (unsigned i = 0; i < eh.phnum; i++) {
            if (ph[i].type == PT_LOAD && ph[i].offset == 0 &&
                (ph[i].flags & 4) != 0) {
                first_load = (int) i;
                break;
            }
        }
        if (first_load >= 0) {
            uint64_t old_filesz = ph[first_load].filesz;
            uint64_t new_phoff = (old_filesz + 7) & ~7ULL;
            uint64_t page_end = (old_filesz + 4095) & ~4095ULL;
            if (new_phoff + table_bytes <= page_end) {
                unsigned char gap[4096];
                int zero = 1;
                rc = read_full_at(fd, gap, (size_t) table_bytes,
                                  (off_t) new_phoff);
                if (rc == 0) {
                    for (uint64_t z = 0; z < table_bytes; z++) {
                        if (gap[z] != 0) {
                            zero = 0;
                            break;
                        }
                    }
                } else {
                    zero = 0;
                }
                if (zero) {
                    struct elf64_phdr newph[64];
                    struct elf64_ehdr neh = eh;
                    uint64_t new_end = new_phoff + table_bytes;
                    rc = write_full_at(fd, path, plen, path_off);
                    if (rc < 0)
                        return rc;
                    for (unsigned i = 0; i < eh.phnum; i++)
                        newph[i] = ph[i];
                    memset(&newph[eh.phnum], 0,
                           sizeof(newph[eh.phnum]));
                    newph[eh.phnum].type = PT_INTERP;
                    newph[eh.phnum].flags = 4; /* PF_R */
                    newph[eh.phnum].offset = (uint64_t) path_off;
                    newph[eh.phnum].filesz = plen;
                    newph[eh.phnum].memsz = plen;
                    newph[eh.phnum].align = 1;
                    if (newph[first_load].filesz < new_end)
                        newph[first_load].filesz = new_end;
                    if (newph[first_load].memsz <
                        newph[first_load].filesz)
                        newph[first_load].memsz =
                            newph[first_load].filesz;
                    rc = write_full_at(fd, newph, (size_t) table_bytes,
                                       (off_t) new_phoff);
                    if (rc < 0)
                        return rc;
                    neh.phoff = new_phoff;
                    neh.phnum = (uint16_t) (eh.phnum + 1);
                    return write_full_at(fd, &neh, sizeof(neh), 0);
                }
            }
        }
    }

    /* Fallback for binaries without slack: carve a nonessential phdr. */
    for (size_t p = 0; p < sizeof(preferred) / sizeof(preferred[0]); p++) {
        for (unsigned i = 0; i < eh.phnum; i++) {
            if (ph[i].type == preferred[p]) {
                chosen = (int) i;
                break;
            }
        }
        if (chosen >= 0)
            break;
    }
    if (chosen < 0)
        return -ENOSPC;
    rc = write_full_at(fd, path, plen, path_off);
    if (rc < 0)
        return rc;
    memset(&ph[chosen], 0, sizeof(ph[chosen]));
    ph[chosen].type = PT_INTERP;
    ph[chosen].flags = 4; /* PF_R */
    ph[chosen].offset = (uint64_t) path_off;
    ph[chosen].filesz = plen;
    ph[chosen].memsz = plen;
    ph[chosen].align = 1;
    rc = write_full_at(fd, &ph[chosen], sizeof(ph[chosen]),
                       (off_t) (eh.phoff +
                                (uint64_t) chosen * sizeof(ph[0])));
    return rc;
}
