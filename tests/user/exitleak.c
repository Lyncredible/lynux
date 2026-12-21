// A reaped process frees everything it held: here a network namespace per
// child, which is large enough for a leak to show in MemAvailable.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)

static long avail_kb(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    long kb = -1;
    CHECK(f);
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "MemAvailable: %ld kB", &kb) == 1) break;
    fclose(f);
    return kb;
}

static void round_(int n, int how) {
    for (int i = 0; i < n; i++) {
        pid_t k = fork();
        CHECK(k >= 0);
        if (k == 0) {
            if (unshare(CLONE_NEWNET) != 0) _exit(2);
            if (how) exit(0); // exit_group through libc
            _exit(0);
        }
        int st;
        CHECK(waitpid(k, &st, 0) == k && st == 0);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    // Warm up allocator caches, then measure.
    round_(20, 0);
    long before = avail_kb();
    round_(300, 0);
    round_(300, 1);
    long after = avail_kb();
    printf("MemAvailable %ld -> %ld kB\n", before, after);
    // 600 leaked namespaces would be tens of MiB; allow some slack.
    CHECK(before - after < 4096);
    puts("no leak ok");
    puts("TEST PASS exitleak");
    return 0;
}
