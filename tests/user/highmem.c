// RAM above 4 GiB: MemTotal reports it and a process (and a forked copy)
// can fill several GiB of anonymous memory, every page keeping its data.
// argv[1]: minimum MemTotal in MiB; argv[2]: MiB to fill.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static long meminfo(const char *key) {
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    long v = -1;
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, key, strlen(key)))
            v = atol(line + strlen(key) + 1);
    if (f) fclose(f);
    return v;
}

// Fill `n` bytes with a per-page pattern, then check it.
static void fill(char *p, size_t n, long salt) {
    for (size_t i = 0; i < n; i += 4096)
        *(long *)(p + i) = (long)i ^ salt;
    for (size_t i = 0; i < n; i += 4096)
        CHECK(*(long *)(p + i) == ((long)i ^ salt));
}

int main(int argc, char **argv) {
    long want = argc > 1 ? atol(argv[1]) : 6000, mib = argc > 2 ? atol(argv[2]) : 5120;
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    long total = meminfo("MemTotal") / 1024;
    printf("MemTotal %ld MiB\n", total);
    CHECK(total >= want);
    printf("meminfo ok\n");
    size_t n = (size_t)mib << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    fill(p, n, 0x5a5a);
    printf("fill ok\n");
    // A forked child sees the data and rewrites half of it (copy on write).
    pid_t c = fork();
    CHECK(c >= 0);
    if (c == 0) {
        for (size_t i = 0; i < n; i += 4096)
            if (*(long *)(p + i) != ((long)i ^ 0x5a5a)) _exit(2);
        fill(p, n / 2, 0x77);
        _exit(0);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    for (size_t i = 0; i < n; i += 4096)
        CHECK(*(long *)(p + i) == ((long)i ^ 0x5a5a));
    CHECK(munmap(p, n) == 0);
    printf("fork ok\n");
    printf("TEST PASS highmem\n");
    return 0;
}
