// Edge cases found after the garbage-pointer sweep: MADV_COLLAPSE,
// mremap's checks on page-aligned lengths and with MREMAP_DONTUNMAP alone,
// and mount(2) copying its data page before the target and privilege checks.
#define _GNU_SOURCE
#include <errno.h>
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

int main(void) {
    t_collapse();
    t_hugetlb();
    t_mremap();
    t_mount_data();
    puts("TEST PASS mmedge");
    return 0;
}
