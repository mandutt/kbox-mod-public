#include <pthread.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static void *worker(void *p)
{
    (void) p;
    char c = 'w';
    write(2, &c, 1);
    return 0;
}

int main(void)
{
    pthread_t t;
    if (pthread_create(&t, 0, worker, 0) != 0)
        return 1;
    pthread_join(t, 0);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    if (pid == 0) {
        write(1, "child ok\n", 9);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || st != 0) {
        fprintf(stderr, "FAIL waitpid st=%x\n", st);
        return 3;
    }
    write(1, "thread-fork ok\n", 15);
    return 0;
}
