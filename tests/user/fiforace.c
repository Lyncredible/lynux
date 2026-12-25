// Opening a FIFO: a writer that comes first, writes and closes as soon as
// the reader shows up must not leave the reader waiting for another; nor
// does a signal undo an open that the other side has seen, or let it see one
// that failed.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void on(int s) { (void)s; }
static void late(int s) {
    (void)s;
    write(1, "stuck\n", 6);
    _exit(1);
}

int main(void) {
    static const char *const name[] = {"opens", "signals", "interrupted writers"};
    signal(SIGALRM, late);
    alarm(150);
    for (int mode = 0; mode < 3; mode++) {
        // Restarts the reader's open; the writer's fails in the last mode.
        struct sigaction a = {.sa_handler = on, .sa_flags = mode < 2 ? SA_RESTART : 0};
        sigaction(SIGUSR1, &a, 0);
        for (int i = 0; i < 20000; i++) {
            unlink("/tmp/f");
            mkfifo("/tmp/f", 0600);
            pid_t c = fork();
            if (!c) {
                int fd;
                while ((fd = open("/tmp/f", O_WRONLY)) < 0 && errno == EINTR)
                    ;
                if (write(fd, "x", 1) != 1)
                    _exit(1);
                close(fd);
                if (mode == 1)
                    kill(getppid(), SIGUSR1);
                _exit(0);
            }
            for (volatile int k = i % 64 * 300; k; k--)
                ;
            if (mode == 2)
                kill(c, SIGUSR1);
            for (volatile int k = i / 64 % 32 * 50; k; k--)
                ;
            char b;
            int st, fd = open("/tmp/f", O_RDONLY);
            int n = fd < 0 ? -1 : read(fd, &b, 1);
            if (n != 1) {
                printf("%s: reader got %d at %d\n", name[mode], n, i);
                return 1;
            }
            close(fd);
            waitpid(c, &st, 0);
            if (st) {
                printf("%s: writer %x at %d\n", name[mode], st, i);
                return 1;
            }
        }
        printf("%s ok\n", name[mode]);
        fflush(stdout);
    }
    puts("TEST PASS fiforace");
    return 0;
}
