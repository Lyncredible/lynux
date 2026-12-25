// Opening a FIFO: a writer that comes first, writes and closes as soon as
// the reader shows up must not leave the reader waiting for another.
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void on(int s) { (void)s; }

int main(void) {
    alarm(50);
    // With signals too: an open the partner saw is not undone.
    for (int sig = 0; sig < 2; sig++) {
        for (int i = 0; i < 20000; i++) {
            unlink("/tmp/f");
            mkfifo("/tmp/f", 0600);
            signal(SIGUSR1, on);
            pid_t c = fork();
            if (!c) {
                int fd = open("/tmp/f", O_WRONLY);
                write(fd, "x", 1);
                close(fd);
                if (sig)
                    kill(getppid(), SIGUSR1);
                _exit(0);
            }
            for (volatile int k = i % 64 * 300; k; k--)
                ;
            char b;
            int fd = open("/tmp/f", O_RDONLY);
            if (fd < 0 || read(fd, &b, 1) != 1) {
                perror("reader");
                return 1;
            }
            close(fd);
            waitpid(c, 0, 0);
        }
        printf("%s ok\n", sig ? "signals" : "opens");
        fflush(stdout);
    }
    puts("TEST PASS fiforace");
    return 0;
}
