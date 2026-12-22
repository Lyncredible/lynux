// /proc/kpagecount, kpageflags and kpagecgroup: a u64 per page frame.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

// Bits whose state doesn't depend on LRU batching or reclaim.
#define STABLE ((1ull << 3) | (1ull << 10) | (1ull << 11) | (1ull << 12) | (1ull << 14) | \
                (1ull << 24) | (1ull << 32) | (1ull << 34))

static uint64_t rd(const char *p, uint64_t pfn) {
    int fd = open(p, O_RDONLY);
    uint64_t v = ~0ull;
    if (pread(fd, &v, 8, pfn * 8) != 8)
        printf("%s: errno %d\n", p, errno);
    close(fd);
    return v;
}

static uint64_t pfn_of(void *a) {
    int pm = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e = 0;
    if (pread(pm, &e, 8, (uintptr_t)a / 4096 * 8) != 8)
        printf("pagemap: errno %d\n", errno);
    close(pm);
    return e & ((1ull << 55) - 1);
}

int main(void) {
    const char *files[] = {"/proc/kpagecount", "/proc/kpageflags", "/proc/kpagecgroup"};
    for (int i = 0; i < 3; i++) {
        struct stat st;
        stat(files[i], &st);
        printf("%s: mode %o size %lld\n", files[i], st.st_mode, (long long)st.st_size);
    }
    int fd = open("/proc/kpageflags", O_RDONLY);
    char b[16];
    ssize_t n = read(fd, b, 7);
    printf("read 7: %zd errno %d\n", n, n < 0 ? errno : 0);
    n = pread(fd, b, 8, 4);
    printf("pread at 4: %zd errno %d\n", n, n < 0 ? errno : 0);
    printf("pread 16: %zd\n", pread(fd, b, 16, 0));
    printf("pread past the end: %zd\n", pread(fd, b, 8, 1ll << 40));
    off_t o = lseek(fd, 0, SEEK_END);
    printf("SEEK_END: %lld errno %d\n", (long long)o, o < 0 ? errno : 0);
    printf("SEEK_SET 64: %lld\n", (long long)lseek(fd, 64, SEEK_SET));
    close(fd);
    printf("pfn 0: flags %llx count %llu\n", (unsigned long long)rd(files[1], 0),
           (unsigned long long)rd(files[0], 0));

    char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    m[0] = 1;
    uint64_t p = pfn_of(m);
    printf("anon page: flags %llx count %llu\n", (unsigned long long)(rd(files[1], p) & STABLE),
           (unsigned long long)rd(files[0], p));
    mkdir("/tmp", 0755);
    mkdir("/tmp/cg", 0755);
    if (mount("cgroup2", "/tmp/cg", "cgroup2", 0, 0))
        printf("mount cgroup2: errno %d\n", errno);
    struct stat cg;
    stat("/tmp/cg", &cg);
    printf("  its cgroup is the root's: %d\n", rd(files[2], p) == cg.st_ino);
    // The child holds the page until told to go.
    int go[2], ready[2];
    if (pipe(go) || pipe(ready)) {
        printf("pipe: errno %d\n", errno);
        return 1;
    }
    pid_t c = fork();
    if (c < 0) {
        printf("fork: errno %d\n", errno);
        return 1;
    }
    if (!c) {
        char k;
        close(go[1]);
        close(ready[0]);
        if (write(ready[1], "r", 1) != 1 || read(go[0], &k, 1) != 1)
            _exit(1);
        _exit(m[0] == 1 ? 0 : 2);
    }
    // With the child's ends closed here, its early exit reads as EOF.
    close(go[0]);
    close(ready[1]);
    char k;
    if (read(ready[0], &k, 1) != 1)
        printf("child not ready\n");
    printf("after fork: flags %llx count %llu\n", (unsigned long long)(rd(files[1], p) & STABLE),
           (unsigned long long)rd(files[0], p));
    if (write(go[1], "g", 1) != 1)
        printf("go: errno %d\n", errno);
    int ws;
    if (waitpid(c, &ws, 0) != c || !WIFEXITED(ws))
        printf("child did not exit\n");
    else
        printf("child exit %d\n", WEXITSTATUS(ws));

    // A multi-page read: 4096 bytes, 512 frames, from frame 0.
    {
        static uint64_t big[512];
        int f = open("/proc/kpageflags", O_RDONLY);
        printf("read 4096 at 0: %zd\n", pread(f, big, sizeof big, 0));
        printf("  pfn 0 and 255 reserved: %d %d\n", !!(big[0] & (1ull << 32)), !!(big[255] & (1ull << 32)));
        static uint64_t huge[16384];
        printf("read 128 KiB at 0: %zd\n", pread(f, huge, sizeof huge, 0));
        close(f);
    }

    char *r = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    volatile char x = r[0];
    (void)x;
    p = pfn_of(r);
    printf("zero page: flags %llx count %llu cgroup %llu\n", (unsigned long long)(rd(files[1], p) & STABLE),
           (unsigned long long)rd(files[0], p), (unsigned long long)rd(files[2], p));

    setuid(65534);
    fd = open("/proc/kpageflags", O_RDONLY);
    printf("as nobody: %d errno %d\n", fd, fd < 0 ? errno : 0);
    printf("TEST PASS kpage\n");
    return 0;
}
