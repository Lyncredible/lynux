#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
// mlock/mlock2/mlockall VM_LOCKED (VmLck, Locked:), madvise flags (VmFlags),
// fork with MADV_DONTFORK / MADV_WIPEONFORK, RLIMIT_MEMLOCK, VMA merging.
// Output identical to Linux 7.0.
static unsigned long base;
static void smaps(const char *tag) {
    char l[512], cur[600] = ""; FILE *f = fopen("/proc/self/smaps", "r"); printf("%s:\n", tag); int in = 0;
    while (fgets(l, sizeof l, f)) {
        unsigned long s, e;
        if (l[strspn(l, "0123456789abcdef")] == '-' && sscanf(l, "%lx-%lx ", &s, &e) == 2) { in = s >= base && e <= base + (64 << 12); if (in) snprintf(cur, sizeof cur, " +%lx-+%lx %.4s", (s - base) >> 12, (e - base) >> 12, strchr(l, ' ') + 1); continue; }
        if (!in) continue;
        long kb;
        if (!strncmp(l, "Rss:", 4) && sscanf(l + 4, "%ld", &kb) == 1) sprintf(cur + strlen(cur), " rss %ld", kb);
        if (!strncmp(l, "Locked:", 7) && sscanf(l + 7, "%ld", &kb) == 1) sprintf(cur + strlen(cur), " lck %ld", kb);
        if (!strncmp(l, "VmFlags:", 8)) { l[strcspn(l, "\n")] = 0; while (strlen(l) && l[strlen(l) - 1] == ' ') l[strlen(l) - 1] = 0; printf("%s:%s\n", cur, l + 8); }
    }
    fclose(f);
}
static void maps(const char *tag) {
    char l[512]; FILE *f = fopen("/proc/self/maps", "r"); printf("%s:", tag);
    while (fgets(l, sizeof l, f)) { unsigned long s, e; sscanf(l, "%lx-%lx", &s, &e); if (s >= base && e <= base + (64 << 12)) printf(" +%lx-+%lx/%.4s", (s - base) >> 12, (e - base) >> 12, strchr(l, ' ') + 1); }
    fclose(f); printf("\n");
}
static long vmlck(void) { char l[256]; long v = -1; FILE *f = fopen("/proc/self/status", "r"); while (fgets(l, sizeof l, f)) if (!strncmp(l, "VmLck:", 6)) v = atol(l + 6); fclose(f); return v; }
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char *r = mmap(0, 64 << 12, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); base = (unsigned long)r; munmap(r, 64 << 12);
    char *a = mmap(r, 16 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    char *s = mmap(r + (20 << 12), 2 << 12, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    char *ro = mmap(r + (24 << 12), 2 << 12, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    char *nr = mmap(r + (28 << 12), 2 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
    int fd = open("/proc/self/exe", O_RDONLY);
    char *fp = mmap(r + (32 << 12), 2 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
    char *fp2 = mmap(r + (34 << 12), 2 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 2 << 12);
    char *fs = mmap(r + (38 << 12), 1 << 12, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0);
    (void)s; (void)ro; (void)nr; (void)fp; (void)fp2; (void)fs;
    smaps("base");
    printf("VmLck %ld\n", vmlck());
    printf("mlock %d\n", mlock(a + (1 << 12), 2 << 12) ? errno : 0);
    printf("mlock2 onfault %d\n", mlock2(a + (4 << 12), 1 << 12, MLOCK_ONFAULT) ? errno : 0);
    printf("VmLck %ld\n", vmlck());
    printf("madvise dontfork %d\n", madvise(a + (6 << 12), 1 << 12, MADV_DONTFORK) ? errno : 0);
    printf("madvise wipeonfork %d\n", madvise(a + (7 << 12), 1 << 12, MADV_WIPEONFORK) ? errno : 0);
    printf("madvise wipeonfork shared %d\n", madvise(s, 1 << 12, MADV_WIPEONFORK) ? errno : 0);
    printf("madvise dontdump %d\n", madvise(a + (8 << 12), 1 << 12, MADV_DONTDUMP) ? errno : 0);
    printf("madvise hugepage %d\n", madvise(a + (9 << 12), 1 << 12, MADV_HUGEPAGE) ? errno : 0);
    printf("madvise nohugepage %d\n", madvise(a + (10 << 12), 1 << 12, MADV_NOHUGEPAGE) ? errno : 0);
    printf("madvise seq %d\n", madvise(a + (11 << 12), 1 << 12, MADV_SEQUENTIAL) ? errno : 0);
    printf("madvise random %d\n", madvise(a + (12 << 12), 1 << 12, MADV_RANDOM) ? errno : 0);
    printf("madvise mergeable %d\n", madvise(a + (13 << 12), 1 << 12, MADV_MERGEABLE) ? errno : 0);
    printf("madvise dontdump on file %d\n", madvise(fp, 1 << 12, MADV_DONTDUMP) ? errno : 0);
    smaps("advised");
    a[6 << 12] = 6; a[7 << 12] = 7; a[0] = 1;
    pid_t c = fork();
    if (!c) {
        smaps("child");
        printf("child VmLck %ld\n", vmlck());
        printf("child wipe page %d first %d\n", a[7 << 12], a[0]);
        _exit(0);
    }
    waitpid(c, 0, 0);
    if (!fork()) { a[6 << 12] = 1; _exit(0); }
    int st; wait(&st); printf("child touching dontfork page: signal %d\n", WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    madvise(a + (6 << 12), 1 << 12, MADV_DOFORK); madvise(a + (7 << 12), 1 << 12, MADV_KEEPONFORK); madvise(a + (8 << 12), 1 << 12, MADV_DODUMP);
    madvise(a + (9 << 12), 1 << 12, MADV_NOHUGEPAGE); madvise(a + (11 << 12), 2 << 12, MADV_NORMAL); madvise(a + (13 << 12), 1 << 12, MADV_UNMERGEABLE);
    munlock(a, 16 << 12);
    smaps("undone");
    printf("VmLck %ld\n", vmlck());
    printf("mlockall %d\n", mlockall(MCL_CURRENT | MCL_FUTURE) ? errno : 0);
    printf("VmLck>0 %d\n", vmlck() > 0);
    char *n = mmap(r + (40 << 12), 1 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); (void)n;
    smaps("after mlockall future");
    munlockall();
    printf("VmLck %ld\n", vmlck());
    struct rlimit rl = {4096, 4096}; setrlimit(RLIMIT_MEMLOCK, &rl);
    if (!fork()) { setuid(1000); printf("user mlock 2 pages %d\n", mlock(a, 2 << 12) ? errno : 0); printf("user mlock 1 page %d\n", mlock(a, 1 << 12) ? errno : 0); struct rlimit z = {0, 0}; setrlimit(RLIMIT_MEMLOCK, &z); printf("user mlock rlimit 0 %d\n", mlock(a + 4096, 1 << 12) ? errno : 0); printf("mlockall user %d\n", mlockall(MCL_CURRENT) ? errno : 0); _exit(0); }
    wait(0);
    printf("mlock unmapped %d\n", mlock(r + (50 << 12), 4096) ? errno : 0);
    // Merging of neighbouring mappings.
    munmap(r, 64 << 12);
    char *ma = mmap(r + (8 << 12), 4 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    char *mb = mmap(r + (12 << 12), 4 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    maps("adjacent anon");
    mprotect(ma + 4096, 4096, PROT_READ); maps("split");
    mprotect(ma + 4096, 4096, PROT_READ | PROT_WRITE); maps("restored");
    mmap(r + (4 << 12), 4 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); maps("prepend");
    mmap(r + (16 << 12), 4 << 12, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); maps("different prot");
    mmap(r + (20 << 12), 4 << 12, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    mmap(r + (24 << 12), 4 << 12, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0); maps("shared anon");
    ma[0] = 1; mb[0] = 2; mremap(ma, 4 << 12, 6 << 12, 0); maps("mremap");
    madvise(ma, 4096, MADV_DONTFORK); maps("madvise dontfork");
    mlock(ma + 4096, 4096); maps("mlock");
    void *br = sbrk(0); sbrk(4096); sbrk(4096); { char l[512]; FILE *f = fopen("/proc/self/maps", "r"); int heaps = 0; while (fgets(l, sizeof l, f)) heaps += !!strstr(l, "[heap]"); fclose(f); printf("heap lines %d\n", heaps); (void)br; }
    printf("TEST PASS vmaflags\n");
    return 0;
}
