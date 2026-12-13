// memfd_create flags/modes, file seals (F_ADD_SEALS/F_GET_SEALS) and their
// enforcement, vm.memfd_noexec. Output must match Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x0010
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif

static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: -1 %s\n", what, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}

static int mfd(const char *name, unsigned flags) {
    return syscall(SYS_memfd_create, name, flags);
}

static void info(const char *what, int fd) {
    struct stat st;
    fstat(fd, &st);
    char p[32], l[128] = {0};
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    readlink(p, l, sizeof l - 1);
    printf("%s: mode %o nlink %ld size %ld seals %#x link %s\n", what, st.st_mode, (long)st.st_nlink,
           (long)st.st_size, fcntl(fd, F_GET_SEALS), l);
}

static void sysctl(const char *v) {
    int fd = open("/proc/sys/vm/memfd_noexec", O_WRONLY);
    long r = fd < 0 ? -1 : write(fd, v, strlen(v));
    char w[64];
    snprintf(w, sizeof w, "memfd_noexec := %s", v);
    show(w, r);
    if (fd >= 0) close(fd);
    char b[16] = {0};
    fd = open("/proc/sys/vm/memfd_noexec", O_RDONLY);
    read(fd, b, sizeof b - 1);
    close(fd);
    printf("memfd_noexec = %s", b);
}

int main(void) {
    char name[300];
    printf("first\n");

    // memfd_create arguments.
    show("bad flag", mfd("x", 0x40));
    show("exec|noexec", mfd("x", MFD_EXEC | MFD_NOEXEC_SEAL));
    memset(name, 'n', 250);
    name[250] = 0;
    show("name 250", mfd(name, 0));
    name[249] = 0;
    int fd = mfd(name, 0);
    show("name 249", fd >= 0 ? 0 : -1);
    close(fd);
    show("name fault", mfd((char *)8, 0));

    // Modes and initial seals.
    umask(022);
    fd = mfd("plain", 0);
    info("plain", fd);
    show("plain add", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
    close(fd);
    fd = mfd("exec", MFD_EXEC | MFD_ALLOW_SEALING);
    info("exec", fd);
    close(fd);
    fd = mfd("noexec", MFD_NOEXEC_SEAL);
    info("noexec", fd);
    show("noexec chmod +x", fchmod(fd, 0755));
    show("noexec chmod 0600", fchmod(fd, 0600));
    show("noexec add grow", fcntl(fd, F_ADD_SEALS, F_SEAL_GROW));
    info("noexec", fd);
    close(fd);

    // F_ADD_SEALS argument checks.
    fd = mfd("args", MFD_ALLOW_SEALING);
    info("args", fd);
    show("unknown seal", fcntl(fd, F_ADD_SEALS, 0x40));
    show("add 0", fcntl(fd, F_ADD_SEALS, 0));
    char p[32];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int ro = open(p, O_RDONLY);
    show("ro add", fcntl(ro, F_ADD_SEALS, F_SEAL_SHRINK));
    show("ro add unknown", fcntl(ro, F_ADD_SEALS, 0x40));
    show("ro get", fcntl(ro, F_GET_SEALS));
    close(ro);
    close(fd);

    // SHRINK and GROW.
    fd = mfd("size", MFD_ALLOW_SEALING);
    ftruncate(fd, 8192);
    show("add shrink", fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK));
    show("shrink truncate down", ftruncate(fd, 4096));
    show("shrink truncate up", ftruncate(fd, 12288));
    show("shrink punch", fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096));
    show("add grow", fcntl(fd, F_ADD_SEALS, F_SEAL_GROW));
    show("grow truncate up", ftruncate(fd, 16384));
    show("grow truncate same", ftruncate(fd, 12288));
    show("grow write inside", pwrite(fd, "abcd", 4, 100));
    show("grow write at eof", pwrite(fd, "abcd", 4, 12288));
    show("grow write across eof", pwrite(fd, "abcd", 4, 12286));
    show("grow fallocate beyond", fallocate(fd, 0, 12288, 4096));
    show("grow fallocate inside", fallocate(fd, 0, 0, 4096));
    show("grow fallocate keep beyond", fallocate(fd, FALLOC_FL_KEEP_SIZE, 12288, 4096));
    lseek(fd, 0, SEEK_END);
    show("grow append", write(fd, "x", 1));
    info("size", fd);
    close(fd);

    // WRITE: refused with a writable shared mapping, then enforced.
    fd = mfd("write", MFD_ALLOW_SEALING);
    ftruncate(fd, 4096);
    char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    show("write seal with mapping", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
    char *r = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    munmap(m, 4096);
    show("write seal with ro mapping", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
    munmap(r, 4096);
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    ro = open(p, O_RDONLY);
    r = mmap(NULL, 4096, PROT_READ, MAP_SHARED, ro, 0);
    close(ro);
    show("write seal with ro-fd mapping", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
    show("mprotect ro-fd mapping", mprotect(r, 4096, PROT_READ | PROT_WRITE));
    munmap(r, 4096);
    show("write", write(fd, "x", 1));
    show("pwrite", pwrite(fd, "x", 1, 0));
    show("truncate", ftruncate(fd, 8192));
    show("punch", fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096));
    show("fallocate", fallocate(fd, 0, 0, 16384));
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    show("mmap shared rw", m == MAP_FAILED ? -1 : 0);
    m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    show("mmap shared ro", m == MAP_FAILED ? -1 : 0);
    show("mprotect rw", mprotect(m, 4096, PROT_READ | PROT_WRITE));
    munmap(m, 4096);
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    show("mmap private rw", m == MAP_FAILED ? -1 : 0);
    if (m != MAP_FAILED) {
        m[0] = 'p';
        munmap(m, 4096);
    }
    info("write", fd);
    close(fd);

    // FUTURE_WRITE: existing writable mappings keep working.
    fd = mfd("future", MFD_ALLOW_SEALING);
    ftruncate(fd, 4096);
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    show("future seal with mapping", fcntl(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE));
    m[0] = 'f';
    char c = 0;
    pread(fd, &c, 1, 0);
    printf("future old mapping wrote: %c\n", c);
    show("future write", write(fd, "x", 1));
    char *m2 = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    show("future mmap shared rw", m2 == MAP_FAILED ? -1 : 0);
    m2 = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    show("future mprotect rw", mprotect(m2, 4096, PROT_READ | PROT_WRITE));
    show("future truncate", ftruncate(fd, 8192));
    show("future add write", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
    munmap(m, 4096);
    munmap(m2, 4096);
    show("future add write unmapped", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
    info("future", fd);
    close(fd);

    // EXEC on an executable memfd implies the write seals.
    fd = mfd("sexec", MFD_ALLOW_SEALING | MFD_EXEC);
    show("add exec", fcntl(fd, F_ADD_SEALS, F_SEAL_EXEC));
    info("sexec", fd);
    show("sexec chmod -x", fchmod(fd, 0666));
    show("sexec chmod 0757", fchmod(fd, 0757));
    close(fd);
    fd = mfd("sexec2", MFD_ALLOW_SEALING | MFD_EXEC);
    fchmod(fd, 0644);
    show("add exec non-x", fcntl(fd, F_ADD_SEALS, F_SEAL_EXEC));
    info("sexec2", fd);
    close(fd);

    // SEAL.
    fd = mfd("seal", MFD_ALLOW_SEALING);
    show("add seal", fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK));
    show("add after seal", fcntl(fd, F_ADD_SEALS, F_SEAL_GROW));
    show("add 0 after seal", fcntl(fd, F_ADD_SEALS, 0));
    info("seal", fd);
    close(fd);

    // Other files.
    mkdir("/sealtmp", 0755);
    show("mount tmpfs", mount("tmpfs", "/sealtmp", "tmpfs", 0, NULL));
    fd = open("/sealtmp/f", O_RDWR | O_CREAT, 0644);
    show("tmpfs get", fcntl(fd, F_GET_SEALS));
    show("tmpfs add", fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
    close(fd);
    int pp[2];
    pipe(pp);
    show("pipe get", fcntl(pp[0], F_GET_SEALS));
    show("pipe add", fcntl(pp[1], F_ADD_SEALS, F_SEAL_WRITE));
    fd = open("/proc/self/status", O_RDONLY);
    show("proc get", fcntl(fd, F_GET_SEALS));
    close(fd);

    // fallocate argument checks (vfs_fallocate order) and tmpfs modes.
    fd = mfd("falloc", 0);
    show("fa len 0", fallocate(fd, 0, 0, 0));
    show("fa off -1", fallocate(fd, 0, -1, 10));
    show("fa unknown mode", fallocate(fd, 0x100, 0, 10));
    show("fa punch no keep", fallocate(fd, FALLOC_FL_PUNCH_HOLE, 0, 10));
    show("fa collapse keep", fallocate(fd, FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_KEEP_SIZE, 0, 4096));
    show("fa punch|zero", fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, 0, 10));
    show("fa zero range", fallocate(fd, FALLOC_FL_ZERO_RANGE, 0, 10));
    show("fa collapse", fallocate(fd, FALLOC_FL_COLLAPSE_RANGE, 0, 4096));
    show("fa insert", fallocate(fd, FALLOC_FL_INSERT_RANGE, 0, 4096));
    show("fa unshare", fallocate(fd, FALLOC_FL_UNSHARE_RANGE, 0, 10));
    show("fa write zeroes", fallocate(fd, 0x80, 0, 10));
    show("fa efbig", fallocate(fd, 0, 0x7fffffffffff0000L, 0x10000));
    show("fa keep size", fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, 8192));
    info("falloc", fd);
    show("fa extend", fallocate(fd, 0, 4096, 8192));
    pwrite(fd, "hello", 5, 4094);
    show("fa punch", fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 4095, 2));
    char hb[6] = {0};
    pread(fd, hb, 5, 4094);
    printf("after punch: %d %d %d %d %d\n", hb[0], hb[1], hb[2], hb[3], hb[4]);
    show("fa punch page", fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 4096, 4096));
    pread(fd, hb, 5, 4094);
    printf("after page punch: %d %d %d %d %d\n", hb[0], hb[1], hb[2], hb[3], hb[4]);
    info("falloc", fd);
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    ro = open(p, O_RDONLY);
    show("fa ro fd", fallocate(ro, 0, 0, 10));
    show("fa ro fd bad mode", fallocate(ro, 0x100, 0, 10));
    close(ro);
    close(fd);
    show("fa pipe", fallocate(pp[1], 0, 0, 10));
    fd = open("/sealtmp", O_RDONLY | O_DIRECTORY);
    show("fa dir", fallocate(fd, 0, 0, 10));
    close(fd);
    mknod("/sealtmp/zero", S_IFCHR | 0666, makedev(1, 5));
    fd = open("/sealtmp/zero", O_RDWR);
    show("fa chardev", fallocate(fd, 0, 0, 10));
    close(fd);
    show("fa ebadf", fallocate(99, 0, 0, 10));

    // vm.memfd_noexec.
    sysctl("1");
    fd = mfd("ns1", 0);
    info("ns1", fd);
    show("ns1 add", fcntl(fd, F_ADD_SEALS, F_SEAL_GROW));
    close(fd);
    fd = mfd("ns1exec", MFD_EXEC);
    info("ns1exec", fd);
    close(fd);
    sysctl("2");
    show("ns2 exec", mfd("ns2exec", MFD_EXEC));
    fd = mfd("ns2", 0);
    info("ns2", fd);
    close(fd);
    sysctl("1");
    sysctl("3");
    printf("TEST PASS seals\n");
    return 0;
}
