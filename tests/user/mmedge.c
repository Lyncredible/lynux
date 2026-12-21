// Edge cases found after the garbage-pointer sweep: MADV_COLLAPSE,
// mremap's checks on page-aligned lengths and with MREMAP_DONTUNMAP alone,
// and mount(2) copying its data page before the target and privilege checks.
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))
#define P 4096
#define HP (2UL << 20)
#ifndef MADV_COLLAPSE
#define MADV_COLLAPSE 25
#endif
#ifndef SHM_HUGETLB
#define SHM_HUGETLB 04000
#endif
#ifndef SHM_NORESERVE
#define SHM_NORESERVE 010000
#endif
#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif

static void t_collapse(void) {
    char *p = mmap(0, P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    ERR(madvise(p, P, MADV_COLLAPSE), EINVAL); // too small for a huge page
    p[0] = 1;
    ERR(madvise(p, P, MADV_COLLAPSE), EINVAL);
    char *q = mmap(0, 4 * HP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(q != MAP_FAILED);
    char *a = (char *)(((uintptr_t)q + HP - 1) & ~(HP - 1));
    ERR(madvise(a, HP, MADV_COLLAPSE), EINVAL); // nothing present yet
    memset(a, 1, HP);
    CHECK(madvise(a, HP, MADV_COLLAPSE) == 0);
    CHECK(a[HP - 1] == 1);
    char *f = mmap(0, P, PROT_READ, MAP_PRIVATE, open("/proc/self/exe", O_RDONLY), 0);
    CHECK(f != MAP_FAILED);
    ERR(madvise(f, P, MADV_COLLAPSE), EINVAL);
    char *s = mmap(0, P, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    ERR(madvise(s, P, MADV_COLLAPSE), EINVAL);
    CHECK(munmap(p, P) == 0);
    ERR(madvise(p, P, MADV_COLLAPSE), ENOMEM);
    puts("collapse ok");
}

static void t_mremap(void) {
    char *m = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    m[0] = 7;
    // MREMAP_DONTUNMAP alone still names a new address that may not
    // overlap the old range.
    // (The libc wrapper passes new_addr only with MREMAP_FIXED.)
    ERR(syscall(SYS_mremap, m, P, P, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, m), EINVAL);
    // Lengths are compared page-aligned.
    char *n = (char *)syscall(SYS_mremap, m, P, P - 1, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0);
    CHECK(n != MAP_FAILED && n != m && n[0] == 7);
    CHECK(m[0] == 0 && m[P] == 0); // the old mapping stays, its page moved away
    n[0] = 8;
    CHECK(m[0] == 0);
    char *o = mmap(0, 4 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(o != MAP_FAILED);
    // A length that wraps when page-aligned is 0.
    CHECK(mremap(o, P, (size_t)-1, MREMAP_MAYMOVE, 0) == MAP_FAILED && errno == EINVAL);
    puts("mremap ok");
}

static void t_mount_data(void) {
    // Root: an unreadable data page is EFAULT before the target lookup.
    ERR(mount("none", "/nonexistent", "tmpfs", 0, (void *)1), EFAULT);
    // A data string cut short by an unmapped page is copied as far as it
    // is readable.
    char *d = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(d != MAP_FAILED && munmap(d + P, P) == 0);
    memcpy(d + P - 4, "mode", 4);
    CHECK(mkdir("/mnt-edge", 0755) == 0 || errno == EEXIST);
    ERR(mount("none", "/mnt-edge", "tmpfs", 0, d + P - 4), EINVAL); // "mode" needs a value
    memcpy(d + P - 4, "size", 4);
    memcpy(d + P - 12, "mode=700", 8);
    d[P - 4] = 0;
    CHECK(mount("none", "/mnt-edge", "tmpfs", 0, d + P - 12) == 0);
    CHECK(umount("/mnt-edge") == 0);
    pid_t pid = fork();
    if (pid == 0) {
        CHECK(setgid(1000) == 0 && setuid(1000) == 0);
        // Unprivileged: data is still copied first, so EFAULT, not EPERM.
        ERR(mount("none", "/mnt-edge", "tmpfs", 0, (void *)1), EFAULT);
        ERR(mount("none", "/mnt-edge", "tmpfs", 0, "size=1m"), EPERM);
        _exit(0);
    }
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("mount data ok");
}

static void t_hugetlb(void) {
    // No huge pages are reserved: a huge mapping or segment is ENOMEM
    // unless unreserved, and a size the machine lacks is EINVAL.
    CHECK(mmap(0, HP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0) == MAP_FAILED && errno == ENOMEM);
    CHECK(mmap(0, HP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | (22 << 26), -1, 0) == MAP_FAILED && errno == EINVAL);
    ERR(shmget(IPC_PRIVATE, P, IPC_CREAT | SHM_HUGETLB | 0600), ENOMEM);
    ERR(shmget(IPC_PRIVATE, P, IPC_CREAT | SHM_HUGETLB | 0600 | (30 << 26)), ENOMEM);
    ERR(shmget(IPC_PRIVATE, P, IPC_CREAT | SHM_HUGETLB | 0600 | (22 << 26)), EINVAL);
    int id = shmget(IPC_PRIVATE, P, IPC_CREAT | SHM_HUGETLB | SHM_NORESERVE | 0600);
    CHECK(id >= 0 && shmctl(id, IPC_RMID, NULL) == 0);
    id = shmget(IPC_PRIVATE, P, IPC_CREAT | 0600 | (22 << 26)); // ignored without SHM_HUGETLB
    CHECK(id >= 0 && shmctl(id, IPC_RMID, NULL) == 0);
    puts("hugetlb ok");
}

static sigjmp_buf jb;
static volatile int bus_code;
static void on_fault(int s, siginfo_t *si, void *u) {
    (void)u;
    bus_code = s == SIGBUS ? si->si_code : -s;
    siglongjmp(jb, 1);
}
// The signal (SIGBUS's si_code, or minus another signal) a write to p gets.
static int touch(volatile char *p) {
    bus_code = 0;
    if (!sigsetjmp(jb, 1))
        *p = 1;
    return bus_code;
}

static int maps_has(char *p, const char *what) {
    char b[16384], k[32];
    int fd = open("/proc/self/maps", O_RDONLY);
    int n = read(fd, b, sizeof b - 1);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    snprintf(k, sizeof k, "%lx-", (unsigned long)p);
    char *l = strstr(b, k);
    if (!l)
        return 0;
    char *e = strchr(l, '\n');
    if (e)
        *e = 0;
    return strstr(l, what) != NULL;
}

static void t_sigbus(void) {
    struct sigaction sa = {.sa_sigaction = on_fault, .sa_flags = SA_SIGINFO};
    CHECK(sigaction(SIGBUS, &sa, NULL) == 0 && sigaction(SIGSEGV, &sa, NULL) == 0);
    // Unreserved huge pages: whole ones at a huge page boundary, but none
    // to give, so every touch is SIGBUS (BUS_ADRERR).
    char *h = mmap(0, P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_NORESERVE, -1, 0);
    CHECK(h != MAP_FAILED && ((uintptr_t)h & (HP - 1)) == 0);
    char end[32];
    snprintf(end, sizeof end, "-%lx ", (unsigned long)(h + HP));
    CHECK(maps_has(h, end) && maps_has(h, "/anon_hugepage (deleted)"));
    CHECK(touch(h) == BUS_ADRERR && touch(h + HP - 1) == BUS_ADRERR);
    ERR(munmap(h, P), EINVAL); // only at huge page boundaries
    CHECK(munmap(h, HP) == 0);
    char *s = mmap(0, P, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_HUGETLB | MAP_NORESERVE, -1, 0);
    CHECK(s != MAP_FAILED && ((uintptr_t)s & (HP - 1)) == 0 && touch(s) == BUS_ADRERR);
    CHECK(munmap(s, HP) == 0);
    char *g = mmap(0, P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_NORESERVE | (30 << 26), -1, 0);
    CHECK(g != MAP_FAILED && ((uintptr_t)g & ((1UL << 30) - 1)) == 0);
    CHECK(munmap(g, 1UL << 30) == 0);
    CHECK(mmap((void *)0x20001000, P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_NORESERVE | MAP_FIXED, -1, 0) == MAP_FAILED && errno == EINVAL);
    int id = shmget(IPC_PRIVATE, P, IPC_CREAT | SHM_HUGETLB | SHM_NORESERVE | 0600);
    CHECK(id >= 0);
    struct shmid_ds ds;
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_segsz == P);
    char *a = shmat(id, NULL, 0);
    CHECK(a != (void *)-1 && ((uintptr_t)a & (HP - 1)) == 0 && touch(a) == BUS_ADRERR);
    CHECK(maps_has(a, "/SYSV00000000 (deleted)"));
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_segsz == P && ds.shm_nattch == 1);
    CHECK(shmdt(a) == 0 && !maps_has(a, "SYSV")); // the whole attachment goes
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_nattch == 0);
    CHECK(shmctl(id, IPC_RMID, NULL) == 0);
    // A file page wholly past the end of the file is SIGBUS, shared or
    // private; the page holding the end is not. The kernel reading it gets
    // EFAULT.
    int fd = open("/tmp/mmedge-eof", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1);
    char *f = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(f != MAP_FAILED && touch(f) == 0 && touch(f + P - 1) == 0);
    CHECK(touch(f + P) == BUS_ADRERR);
    int pf[2];
    CHECK(pipe(pf) == 0);
    ERR(write(pf[1], f + P, 1), EFAULT);
    char *fp = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(fp != MAP_FAILED && touch(fp + P) == BUS_ADRERR);
    // Growing the file makes the page reachable.
    CHECK(ftruncate(fd, 2 * P) == 0 && touch(f + P) == 0);
    // A read-only mapping written to is SIGSEGV, past the end or not.
    char *ro = mmap(0, 4 * P, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(ro != MAP_FAILED && touch(ro + 3 * P) == -SIGSEGV);
    close(fd);
    close(pf[0]);
    close(pf[1]);
    puts("sigbus ok");
}

int main(void) {
    t_collapse();
    t_hugetlb();
    t_sigbus();
    t_mremap();
    t_mount_data();
    puts("TEST PASS mmedge");
    return 0;
}
