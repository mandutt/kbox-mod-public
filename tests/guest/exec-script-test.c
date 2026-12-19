/* SPDX-License-Identifier: MIT */
/* Guest test: execve() of a shebang script without forking (scriptwrap). */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    static const char body[] =
        "#!/bin/sh\n"
        "printf 'exec-script ok\\n'\n";
    int fd;
    char *argv[] = {"/tmp/kbox-exec-script.sh", NULL};
    char *envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", NULL};

    unlink("/tmp/kbox-exec-script.sh");
    fd = open("/tmp/kbox-exec-script.sh",
              O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) {
        perror("open script");
        return 1;
    }
    if (write(fd, body, sizeof(body) - 1) != (ssize_t) (sizeof(body) - 1)) {
        perror("write script");
        close(fd);
        return 1;
    }
    close(fd);
    if (chmod("/tmp/kbox-exec-script.sh", 0755) != 0) {
        perror("chmod script");
        return 1;
    }
    execve("/tmp/kbox-exec-script.sh", argv, envp);
    perror("execve script");
    return 127;
}
