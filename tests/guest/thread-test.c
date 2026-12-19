#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int counter;

struct arg {
    int id;
    int fails;
};

static void *worker(void *p)
{
    struct arg *a = p;
    char path[64], buf[128];
    int fd;
    pid_t tid = (pid_t) syscall(SYS_gettid);
    struct stat st;
    char *mem = malloc(256 + a->id * 17);

    if (!mem) { fprintf(stderr, "FAIL id=%d malloc\n", a->id); a->fails++; }
    snprintf(path, sizeof(path), "/tmp/thr-%d-%d", getpid(), a->id);
    fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) {
        fprintf(stderr, "FAIL id=%d open errno=%d\n", a->id, errno); a->fails++;
    } else {
        snprintf(buf, sizeof(buf), "thread-%d-tid-%d", a->id, (int) tid);
        if (write(fd, buf, strlen(buf)) != (ssize_t) strlen(buf)) { fprintf(stderr, "FAIL id=%d write errno=%d\n", a->id, errno); a->fails++; }
        if (lseek(fd, 0, SEEK_SET) != 0) { fprintf(stderr, "FAIL id=%d lseek errno=%d\n", a->id, errno); a->fails++; }
        memset(buf, 0, sizeof(buf));
        if (read(fd, buf, sizeof(buf) - 1) <= 0) { fprintf(stderr, "FAIL id=%d read errno=%d\n", a->id, errno); a->fails++; }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { fprintf(stderr, "FAIL id=%d fstat errno=%d mode=%o\n", a->id, errno, (unsigned) st.st_mode); a->fails++; }
        close(fd);
    }
    unlink(path);
    for (int i = 0; i < 50; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
        errno = 0;
        int x = open("/etc/hostname", O_RDONLY);
        if (x >= 0)
            close(x);
    }
    free(mem);
    return (void *) (long) a->fails;
}

int main(void)
{
    pthread_t th[4];
    struct arg args[4];
    int total_fails = 0;

    for (int round = 0; round < 20; round++) {
        for (int i = 0; i < 4; i++) {
            args[i].id = round * 4 + i;
            args[i].fails = 0;
            if (pthread_create(&th[i], NULL, worker, &args[i]) != 0) {
                fprintf(stderr, "FAIL pthread_create round=%d i=%d errno=%d\n",
                        round, i, errno);
                return 1;
            }
        }
        for (int i = 0; i < 4; i++) {
            void *r = NULL;
            if (pthread_join(th[i], &r) != 0)
                return 2;
            total_fails += (int) (long) r;
        }
    }
    if (total_fails || counter != 20 * 4 * 50) {
        fprintf(stderr, "FAIL fails=%d counter=%d expected=%d\n", total_fails,
                counter, 20 * 4 * 50);
        return 3;
    }
    printf("thread ok counter=%d\n", counter);
    return 0;
}