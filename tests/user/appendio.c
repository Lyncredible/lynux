// Where positional writes with RWF_APPEND, RWF_NOAPPEND and io_uring's land
// on files opened with and without O_APPEND, and on append-only files.
// Expected output recorded on Linux 7.0.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/io_uring.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define APPEND 0x10
#define NOAPPEND 0x20

static int ring, fd;
static unsigned *sqt, *sqa, *cqh, *cqt, sqm, cqm;
static struct io_uring_sqe *sqes;
static struct io_uring_cqe *cqes;

static void setup(void) {
    struct io_uring_params p = {0};
    ring = syscall(SYS_io_uring_setup, 4, &p);
    char *sq = mmap(0, p.sq_off.array + p.sq_entries * 4, 3, MAP_SHARED, ring, IORING_OFF_SQ_RING);
    char *cq = mmap(0, p.cq_off.cqes + p.cq_entries * sizeof *cqes, 3, MAP_SHARED, ring, IORING_OFF_CQ_RING);
    sqes = mmap(0, p.sq_entries * sizeof *sqes, 3, MAP_SHARED, ring, IORING_OFF_SQES);
    sqt = (void *)(sq + p.sq_off.tail);
    sqa = (void *)(sq + p.sq_off.array);
    sqm = p.sq_entries - 1;
    cqh = (void *)(cq + p.cq_off.head);
    cqt = (void *)(cq + p.cq_off.tail);
    cqm = p.cq_entries - 1;
    cqes = (void *)(cq + p.cq_off.cqes);
}

static long uring(int op, const void *a, unsigned n, long off, int fl) {
    unsigned i = *sqt & sqm;
    sqes[i] = (struct io_uring_sqe){.opcode = op, .fd = fd, .addr = (unsigned long)a, .len = n, .off = off, .rw_flags = fl};
    sqa[i] = i;
    __atomic_store_n(sqt, *sqt + 1, __ATOMIC_RELEASE);
    syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, 0, 0);
    int r = cqes[*cqh & cqm].res;
    __atomic_store_n(cqh, *cqh + 1, __ATOMIC_RELEASE);
    if (r < 0) {
        errno = -r;
        return -1;
    }
    return r;
}

static void try(const char *name, int oflags, int only) {
    static const long offs[] = {0, 1, -1};
    static const int fls[] = {0, APPEND, NOAPPEND, APPEND | NOAPPEND};
    static const char *const how[] = {"pwrite", "pwritev2", "uring write", "uring writev"};
    for (int h = 0; h < 4; h++)
        for (int o = 0; o < 3; o++)
            for (int f = 0; f < 4; f++) {
                if (h == 0 && (f || offs[o] < 0))
                    continue;
                unlink("f");
                int c = open("f", O_CREAT | O_RDWR, 0600);
                write(c, "abcd", 4);
                unsigned fl = only ? FS_APPEND_FL : 0;
                ioctl(c, FS_IOC_SETFLAGS, &fl);
                fd = open("f", O_WRONLY | oflags);
                if (fd < 0) {
                    printf("%s: open %s\n", name, strerrorname_np(errno));
                    return;
                }
                lseek(fd, 2, SEEK_SET);
                struct iovec v = {"XY", 2};
                long r = h == 0   ? pwrite(fd, "XY", 2, offs[o])
                         : h == 1 ? pwritev2(fd, &v, 1, offs[o], fls[f])
                         : h == 2 ? uring(IORING_OP_WRITE, "XY", 2, offs[o], fls[f])
                                  : uring(IORING_OP_WRITEV, &v, 1, offs[o], fls[f]);
                char b[16] = {0};
                pread(c, b, 15, 0);
                printf("%s: %s off %ld flags %x: ", name, how[h], offs[o], fls[f]);
                if (r < 0)
                    printf("%s", strerrorname_np(errno));
                else
                    printf("%ld", r);
                printf(" \"%s\" pos %ld\n", b, (long)lseek(fd, 0, SEEK_CUR));
                fl = 0;
                ioctl(c, FS_IOC_SETFLAGS, &fl);
                close(fd);
                close(c);
            }
}

int main(void) {
    printf("start\n");
    chdir("/tmp");
    setup();
    try("plain", 0, 0);
    try("O_APPEND", O_APPEND, 0);
    try("append-only", O_APPEND, 1);
    try("append-only without O_APPEND", 0, 1);
    puts("TEST PASS appendio");
    return 0;
}
