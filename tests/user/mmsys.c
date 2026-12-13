// process_madvise(2), memfd_secret(2), remap_file_pages(2) and map_shadow_stack(2).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))
#define P 4096

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // process_madvise(2)
    int pfd = syscall(SYS_pidfd_open, getpid(), 0);
    CHECK(pfd >= 0);
    char *m = mmap(0, 3 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    m[0] = 42;
    struct iovec iov[2] = { { m, P }, { m + P, P } };

    ERR(syscall(440, pfd, iov, 1, MADV_WILLNEED, 1), EINVAL);
    ERR(syscall(440, 99, iov, 1, MADV_WILLNEED, 0), EBADF);
    ERR(syscall(440, 0, iov, 1, MADV_WILLNEED, 0), EBADF);
    ERR(syscall(440, pfd, iov, 1, 99, 0), EINVAL);
    ERR(syscall(440, pfd, iov, 1, 5, 0), EINVAL);
    ERR(syscall(440, pfd, iov, 1, 6, 0), EINVAL);
    ERR(syscall(440, pfd, iov, 1, 7, 0), EINVAL);
    ERR(syscall(440, pfd, iov, 1, 25, 0), EINVAL);
    ERR(syscall(440, pfd, iov, 1, MADV_REMOVE, 0), EINVAL);
    ERR(madvise(m, P, MADV_REMOVE), EINVAL);
    ERR(syscall(440, pfd, iov, 1025, MADV_WILLNEED, 0), EINVAL);
    ERR(syscall(440, pfd, (void *)8, 1, MADV_WILLNEED, 0), EFAULT);
    // Unprivileged MADV_HWPOISON (100) / MADV_SOFT_OFFLINE (101) return EPERM
    // after pidfd/iovec validation and before unmapped-range ENOMEM.
    int upid = fork();
    CHECK(upid >= 0);
    if (!upid) {
        if (geteuid() == 0)
            CHECK(setgid(1000) == 0 && setuid(1000) == 0);
        int spfd = syscall(SYS_pidfd_open, getpid(), 0);
        CHECK(spfd >= 0);
        struct iovec unm = { (void *)P, P };
        ERR(syscall(440, 99, iov, 1, 100, 0), EBADF);
        ERR(syscall(440, spfd, (void *)8, 1, 100, 0), EFAULT);
        ERR(syscall(440, spfd, iov, 1, 100, 0), EPERM);
        ERR(syscall(440, spfd, iov, 1, 101, 0), EPERM);
        ERR(syscall(440, spfd, &unm, 1, 100, 0), EPERM);
        _exit(0);
    }
    int ust = 0;
    CHECK(waitpid(upid, &ust, 0) == upid && WIFEXITED(ust) && WEXITSTATUS(ust) == 0);
    CHECK(syscall(440, pfd, iov, 0, MADV_WILLNEED, 0) == 0);
    CHECK(syscall(440, pfd, iov, 1, MADV_NORMAL, 0) == P);
    CHECK(syscall(440, pfd, iov, 2, MADV_WILLNEED, 0) == 2 * P);
    CHECK(syscall(440, pfd, iov, 1, MADV_COLD, 0) == P);
    CHECK(syscall(440, pfd, iov, 1, MADV_PAGEOUT, 0) == P);
    CHECK(syscall(440, pfd, iov, 1, MADV_DONTNEED, 0) == P);
    CHECK(m[0] == 0);

    // MADV_POPULATE_WRITE faults in an untouched page.
    unsigned char vec = 0;
    CHECK(mincore(m + 2 * P, P, &vec) == 0 && !(vec & 1));
    struct iovec pop = { m + 2 * P, P };
    CHECK(syscall(440, pfd, &pop, 1, MADV_POPULATE_WRITE, 0) == P);
    CHECK(mincore(m + 2 * P, P, &vec) == 0 && (vec & 1));

    // Unmapped range fails ENOMEM; partial progress returns bytes handled so far.
    struct iovec bad[2] = { { m, P }, { (void *)P, P } };
    ERR(syscall(440, pfd, &bad[1], 1, MADV_WILLNEED, 0), ENOMEM);
    CHECK(syscall(440, pfd, bad, 2, MADV_WILLNEED, 0) == P);

    // Exited target returns ESRCH.
    int cpid = fork();
    CHECK(cpid >= 0);
    if (!cpid)
        _exit(0);
    int cpfd = syscall(SYS_pidfd_open, cpid, 0);
    CHECK(cpfd >= 0);
    CHECK(waitpid(cpid, NULL, 0) == cpid);
    ERR(syscall(440, cpfd, iov, 1, MADV_WILLNEED, 0), ESRCH);
    close(cpfd);
    close(pfd);
    puts("process_madvise ok");

    // memfd_secret(2)
    ERR(syscall(447, 1), EINVAL);
    int sfd = syscall(447, O_CLOEXEC);
    CHECK(sfd >= 0);
    CHECK(fcntl(sfd, F_GETFD) == FD_CLOEXEC);
    struct stat st;
    struct statfs sf;
    CHECK(fstat(sfd, &st) == 0 && (st.st_mode & 0777) == 0600 && st.st_nlink == 1 && st.st_size == 0);
    CHECK(fstatfs(sfd, &sf) == 0 && (unsigned long)sf.f_type == 0x5345434dUL);
    char buf[8];
    ERR(read(sfd, buf, 4), EINVAL);
    ERR(write(sfd, "ab", 2), EINVAL);
    CHECK(ftruncate(sfd, 2 * P) == 0);
    ERR(ftruncate(sfd, 3 * P), EINVAL);
    ERR(read(sfd, buf, 4), EINVAL);
    ERR(write(sfd, "ab", 2), EINVAL);
    CHECK(mmap(0, P, PROT_READ | PROT_WRITE, MAP_PRIVATE, sfd, 0) == MAP_FAILED && errno == EINVAL);
    char *sm = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    CHECK(sm != MAP_FAILED);
    sm[0] = 0x5a;
    sm[P] = 0x3c;
    CHECK(sm[0] == 0x5a && sm[P] == 0x3c);
    ERR(ftruncate(sfd, P), EINVAL);
    CHECK(munmap(sm, 2 * P) == 0);
    close(sfd);
    puts("memfd_secret ok");

    // remap_file_pages(2)
    int fd = open("/tmp/rfp_test", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && ftruncate(fd, 2 * P) == 0);
    CHECK(pwrite(fd, "AAAA", 4, 0) == 4 && pwrite(fd, "BBBB", 4, P) == 4);
    char *rm = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(rm != MAP_FAILED);
    ERR(syscall(SYS_remap_file_pages, rm, P, PROT_READ, 1, 0), EINVAL);
    ERR(syscall(SYS_remap_file_pages, m, P, 0, 0, 0), EINVAL);
    ERR(syscall(SYS_remap_file_pages, (void *)P, P, 0, 0, 0), EINVAL);
    CHECK(syscall(SYS_remap_file_pages, rm, P, 0, 1, 0) == 0);
    CHECK(memcmp(rm, "BBBB", 4) == 0 && memcmp(rm + P, "BBBB", 4) == 0);
    CHECK(syscall(SYS_remap_file_pages, rm + P, P, 0, 0, 0) == 0);
    CHECK(memcmp(rm, "BBBB", 4) == 0 && memcmp(rm + P, "AAAA", 4) == 0);
    CHECK(munmap(rm, 2 * P) == 0);
    close(fd);
    puts("remap_file_pages ok");

    // map_shadow_stack(2): EOPNOTSUPP without Intel CET SHSTK.
    ERR(syscall(453, 0, P, 0), EOPNOTSUPP);
    ERR(syscall(453, 0, P, 2), EOPNOTSUPP);
    puts("shadow_stack ok");

    puts("TEST PASS mmsys");
    return 0;
}
