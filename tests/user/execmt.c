// execve from a multithreaded process: the other threads die on their own
// (thread-only) while the execing thread takes the new image, and the
// process lives on (Linux de_thread: the execing thread waits for the
// siblings to go, their SIGKILL must not exit_group). Regression: the
// sibling's SIGKILL used to exit the whole thread group, killing the
// execing thread mid-execve. Run as init: spawn a sleeper and a spinner,
// exec ourselves; the child verifies the image was replaced (same pid, a
// single thread left) and passes.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static void *sleeper(void *a) {
    (void)a;
    sleep(60); // killed by the exec's SIGKILL at its next signal check
    return NULL;
}

static void *spinner(void *a) {
    (void)a;
    for (;;) {
    } // running on another CPU: killed via the resched IPI
    return NULL;
}

static int threads_now(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f)
        return -1;
    char line[256];
    int n = -1;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "Threads:", 8)) {
            n = atoi(line + 8);
            break;
        }
    }
    fclose(f);
    return n;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "child")) {
        CHECK(atoi(argv[2]) == getpid()); // exec kept our pid
        CHECK(threads_now() == 1);        // the siblings are gone
        printf("execmt ok\n");
        printf("TEST PASS execmt\n");
        return 0;
    }
    pthread_t a, b;
    CHECK(pthread_create(&a, NULL, sleeper, NULL) == 0);
    CHECK(pthread_create(&b, NULL, spinner, NULL) == 0);
    usleep(200 * 1000); // let both threads get going
    char pid[16];
    snprintf(pid, sizeof pid, "%d", getpid());
    char *args[] = {(char *)"/tests/execmt", (char *)"child", pid, NULL};
    char *envp[] = {NULL};
    execve("/tests/execmt", args, envp);
    perror("execve");
    return 1;
}