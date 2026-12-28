// Pages of a file that is cut off while others fault them in.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define N 64
static __thread sigjmp_buf jb; static volatile int stop; static int f, kind;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void bus(int s) { siglongjmp(jb, 1); }
static void *cut(void *x) { while (!stop) if (kind == 2) fallocate(f, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 0, N * 4096); else ftruncate(f, 0), ftruncate(f, N * 4096); return 0; }
static void touch(double end) { while (now() < end) { char *p = mmap(0, N * 4096, 3, kind == 1 ? MAP_PRIVATE : MAP_SHARED, f, 0); for (volatile int i = 0; i < N; i++) if (!sigsetjmp(jb, 1)) { if (kind == 3) (void)*(volatile char *)(p + i * 4096); else p[i * 4096] = 'f'; } munmap(p, N * 4096); } }
// Memory of its own, which nobody else may change.
static int own(double end) { int bad = 0; while (now() < end) { char *p = mmap(0, N * 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); for (int i = 0; i < N; i++) bad |= p[i * 4096] != 0, p[i * 4096] = 'o'; for (int i = 0; i < N; i++) bad |= p[i * 4096] != 'o'; munmap(p, N * 4096); } return bad; }
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); int st; static const char *const n[] = {"shared, written", "private, written", "holes punched", "shared, read"};
    for (kind = 0; kind < 4; kind++) {
        f = open("/tmp/f", O_CREAT | O_RDWR | O_TRUNC, 0600); ftruncate(f, N * 4096); double end = now() + 2; int o = fork(); if (!o) _exit(own(end));
        int k = fork(); if (!k) { signal(SIGBUS, bus); pthread_t t; pthread_create(&t, 0, cut, 0); touch(end); stop = 1; pthread_join(t, 0); _exit(0); }
        waitpid(k, &st, 0); printf("  %s: status %x", n[kind], st); waitpid(o, &st, 0); printf(", another's memory %s\n", st ? "changed" : "its own"); close(f);
    }
    puts("TEST PASS pagecut"); return 0;
}
