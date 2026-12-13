// LSM attribute syscalls, cachestat, process_mrelease, ustat and sysfs.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))

static uint64_t cached(int fd, uint64_t off, uint64_t len) {
    struct { uint64_t off, len; } r = {off, len};
    uint64_t c[5] = {9, 9, 9, 9, 9};
    CHECK(syscall(451, fd, &r, c, 0) == 0);
    CHECK(c[1] == 0 && c[2] == 0 && c[3] == 0 && c[4] == 0);
    return c[0];
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // LSM: the capability module is always there and has no attributes.
    uint64_t ids[8] = {0};
    uint32_t sz = sizeof ids;
    long n = syscall(461, ids, &sz, 0);
    CHECK(n >= 1 && sz == n * 8);
    int cap = 0;
    for (int i = 0; i < n; i++)
        cap |= ids[i] == 100;
    CHECK(cap);
    uint32_t need = sz;
    sz = need - 1;
    ERR(syscall(461, ids, &sz, 0), E2BIG);
    CHECK(sz == need);
    ERR(syscall(461, ids, &sz, 1), EINVAL);
    ERR(syscall(461, ids, 0, 0), EFAULT);
    sz = sizeof ids;
    ERR(syscall(461, 0, &sz, 0), EFAULT);
    CHECK(sz == need);
    char buf[256] = {0};
    sz = sizeof buf;
    ERR(syscall(459, 0, buf, &sz, 0), EINVAL);
    ERR(syscall(459, 1, buf, &sz, 2), EINVAL);
    ERR(syscall(459, 1, buf, 0, 0), EINVAL);
    ERR(syscall(459, 100, buf, &sz, 0), EOPNOTSUPP);
    ERR(syscall(460, 1, buf, 0, 0), EINVAL);
    ERR(syscall(460, 1, buf, sizeof buf, 1), EINVAL);
    ERR(syscall(460, 100, buf, 24, 0), EINVAL);
    ERR(syscall(460, 100, buf, 5000, 0), E2BIG);
    ERR(syscall(460, 100, 8, 32, 0), EFAULT);
    memset(buf, 0x7f, sizeof buf);
    ERR(syscall(460, 1, buf, sizeof buf, 0), EINVAL);
    // Well-formed capability struct lsm_ctx: EOPNOTSUPP on a capability-only kernel.
    uint64_t lctx[5] = {100, 0, 32, 0, 0};
    ERR(syscall(460, 100, lctx, 32, 0), EOPNOTSUPP);
    lctx[2] = 40;
    lctx[3] = 8;
    ERR(syscall(460, 100, lctx, 40, 0), EOPNOTSUPP);
    ERR(syscall(460, 100, lctx, 32, 0), EINVAL);
    lctx[2] = 16;
    lctx[3] = 0;
    ERR(syscall(460, 100, lctx, 32, 0), EINVAL);
    lctx[2] = 32;
    lctx[3] = 1;
    ERR(syscall(460, 100, lctx, 32, 0), EINVAL);
    puts("lsm ok");

    // cachestat counts resident pages; tmpfs holes have none.
    mkdir("/mnt", 0755);
    CHECK(mount("t", "/mnt", "tmpfs", 0, 0) == 0);
    int fd = open("/mnt/f", O_RDWR | O_CREAT, 0600);
    char page[4096];
    memset(page, 1, sizeof page);
    for (int i = 0; i < 4; i++)
        CHECK(write(fd, page, sizeof page) == sizeof page);
    CHECK(ftruncate(fd, 10 * 4096) == 0);
    CHECK(pwrite(fd, page, 10, 8 * 4096) == 10);
    CHECK(cached(fd, 0, 0) == 5);
    CHECK(cached(fd, 4096, 8192) == 2);
    CHECK(cached(fd, 0, 1) == 1);
    CHECK(cached(fd, 4095, 2) == 2);
    CHECK(cached(fd, 5 * 4096, 0) == 1);
    CHECK(cached(fd, 1 << 30, 0) == 0);
    CHECK(cached(fd, 0, -1) == 5);
    int m = memfd_create("x", 0);
    CHECK(ftruncate(m, 3 * 4096) == 0 && pwrite(m, page, 1, 4096) == 1);
    CHECK(cached(m, 0, 0) == 1);
    int p[2];
    CHECK(pipe(p) == 0);
    CHECK(cached(p[0], 0, 0) == 0);
    struct { uint64_t off, len; } r = {0, 0};
    uint64_t c[5];
    ERR(syscall(451, fd, &r, c, 1), EINVAL);
    ERR(syscall(451, 99, &r, c, 0), EBADF);
    ERR(syscall(451, fd, 8, c, 0), EFAULT);
    ERR(syscall(451, fd, &r, 8, 0), EFAULT);
    int o = open("/", O_PATH);
    ERR(syscall(451, o, &r, c, 0), EBADF);
    puts("cachestat ok");

    // process_mrelease: only for processes on their way out.
    int pid = fork();
    if (!pid) {
        pause();
        _exit(0);
    }
    int pfd = syscall(SYS_pidfd_open, pid, 0);
    CHECK(pfd >= 0);
    ERR(syscall(448, pfd, 0), EINVAL);
    ERR(syscall(448, pfd, 1), EINVAL);
    ERR(syscall(448, 99, 0), EBADF);
    ERR(syscall(448, fd, 0), EBADF);
    CHECK(kill(pid, SIGKILL) == 0);
    siginfo_t si;
    CHECK(waitid(P_PID, pid, &si, WEXITED | WNOWAIT) == 0);
    ERR(syscall(448, pfd, 0), ESRCH);
    CHECK(waitpid(pid, 0, 0) == pid);
    ERR(syscall(448, pfd, 0), ESRCH);
    puts("mrelease ok");

    // ustat for mounted devices; sysfs matches /proc/filesystems.
    struct stat st;
    struct statvfs sv;
    CHECK(stat("/mnt", &st) == 0 && statvfs("/mnt", &sv) == 0);
    uint64_t ub[4] = {9, 9, 9, 9};
    CHECK(syscall(136, (unsigned)st.st_dev, ub) == 0);
    // Free blocks/inodes are reported unscaled in filesystem-block units.
    CHECK(ub[0] > 0 && ub[1] > 0 && ub[2] == 0 && ub[3] == 0);
    CHECK(ub[0] + 64 >= sv.f_bfree && sv.f_bfree + 64 >= ub[0]);
    CHECK(ub[1] + 64 >= sv.f_ffree && sv.f_ffree + 64 >= ub[1]);
    ERR(syscall(136, (unsigned)st.st_dev, 8), EFAULT);
    ERR(syscall(136, 0, ub), EINVAL);
    FILE *fs = fopen("/proc/filesystems", "r");
    CHECK(fs);
    char line[128], name[64];
    int count = 0;
    while (fgets(line, sizeof line, fs)) {
        char *t = strchr(line, '\t');
        CHECK(t);
        t[strcspn(t, "\n")] = 0;
        CHECK(syscall(139, 1, t + 1) == count);
        memset(name, 0, sizeof name);
        CHECK(syscall(139, 2, count, name) == 0 && strcmp(name, t + 1) == 0);
        count++;
    }
    CHECK(syscall(139, 3) == count && count > 0);
    ERR(syscall(139, 1, "bogus"), EINVAL);
    ERR(syscall(139, 2, 999, name), EINVAL);
    ERR(syscall(139, 0), EINVAL);
    ERR(syscall(139, 4), EINVAL);
    ERR(syscall(139, 1, 8), EFAULT);
    puts("TEST PASS miscsys");
    return 0;
}
