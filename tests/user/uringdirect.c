// io_uring's registered files: opened, accepted, made and closed in the
// table itself, installed as descriptors, sent to other rings, and used by
// SPLICE, TEE and the xattr operations.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#define U(o) ((unsigned *)(rq + (o)))
#define ALLOC IORING_FILE_INDEX_ALLOC
// Not in older headers: IORING_OP_FIXED_FD_INSTALL and PIPE, IORING_FIXED_FD_NO_CLOEXEC.
enum { OP_INSTALL = 54, OP_PIPE = 62, NO_CLOEXEC = 1 };
static struct io_uring_params p;
static struct io_uring_sqe *sqes;
static char *rq, in[100];
static int ring;
static struct io_uring_sqe *next(int op, int fd) {
    unsigned t = *U(p.sq_off.tail), i = t & *U(p.sq_off.ring_mask);
    sqes[i] = (struct io_uring_sqe){.opcode = op, .fd = fd};
    U(p.sq_off.array)[i] = i, *U(p.sq_off.tail) = t + 1;
    return &sqes[i];
}
static int go(void) {
    syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, 0, 0);
    if (*U(p.cq_off.head) == *U(p.cq_off.tail))
        return 1000;
    return ((struct io_uring_cqe *)(rq + p.cq_off.cqes))[(*U(p.cq_off.head))++ & *U(p.cq_off.ring_mask)].res;
}
static long reg(int op, void *a, int n) {
    long r = syscall(SYS_io_uring_register, ring, op, a, n);
    return r < 0 ? -errno : r;
}
static int openat_(int slot, int flags) {
    struct io_uring_sqe *s = next(IORING_OP_OPENAT, AT_FDCWD);
    s->addr = (long)"/tmp/ud", s->open_flags = flags, s->len = 0600, s->file_index = slot;
    return go();
}
static int rd(int slot) {
    struct io_uring_sqe *s = next(IORING_OP_READ, slot);
    s->addr = (long)in, s->len = 100, s->flags = IOSQE_FIXED_FILE;
    return go();
}
static int closes(int slot) {
    next(IORING_OP_CLOSE, 0)->file_index = slot;
    return go();
}
static void table(void) {
    printf("    table:");
    for (int i = 0; i < 6; i++)
        printf(" %d", rd(i));
    puts("");
}
int main(void) {
    struct io_uring_sqe *s;
    int f = open("/tmp/ud", O_CREAT | O_RDWR, 0600), none[4] = {-1, -1, -1, -1}, sv[2], pp[2], q[2], r;
    setvbuf(stdout, 0, _IOFBF, 65536), write(f, "0123456789", 10);
    ring = syscall(SYS_io_uring_setup, 8, &p);
    rq = mmap(0, p.cq_off.cqes + p.cq_entries * 16, 3, MAP_SHARED, ring, 0);
    sqes = mmap(0, p.sq_entries * 64, 3, MAP_SHARED, ring, IORING_OFF_SQES);
    puts("case: open");
    printf("  no table: %d", openat_(1, O_RDONLY)), printf(" %d", openat_(ALLOC, O_RDONLY)), printf(", close %d\n", closes(1));
    printf("  register %ld\n", reg(IORING_REGISTER_FILES, none, 4)), table();
    printf("  slot 1: %d", openat_(2, O_RDONLY)), printf(", again %d", openat_(2, O_RDONLY)), printf(", slot 4 %d", openat_(5, O_RDONLY)), printf(", O_CLOEXEC %d\n", openat_(1, O_RDONLY | O_CLOEXEC)), table();
    for (int i = 0; i < 5; i++)
        printf("  any: %d\n", openat_(ALLOC, O_RDONLY));
    table();
    printf("  close 1: %d", closes(2)), printf(", again %d", closes(2)), printf(", 9: %d", closes(10)), s = next(IORING_OP_CLOSE, f), s->file_index = 1, printf(", with a descriptor %d", go());
    s = next(IORING_OP_CLOSE, 0), s->file_index = 1, s->flags = IOSQE_FIXED_FILE, printf(", fixed %d\n", go()), table();
    printf("  any: %d", openat_(ALLOC, O_RDONLY)), printf(" %d\n", openat_(ALLOC, O_RDONLY));
    struct open_how how = {.flags = O_RDONLY};
    s = next(IORING_OP_OPENAT2, AT_FDCWD), s->addr = (long)"/tmp/ud", s->addr2 = (long)&how, s->len = sizeof how, s->file_index = 1, printf("  openat2 %d", go());
    how.flags |= O_CLOEXEC, s = next(IORING_OP_OPENAT2, AT_FDCWD), s->addr = (long)"/tmp/ud", s->addr2 = (long)&how, s->len = sizeof how, s->file_index = 1, printf(", O_CLOEXEC %d\n", go());
    puts("case: IORING_REGISTER_FILE_ALLOC_RANGE");
    struct io_uring_file_index_range g = {2, 2, 0};
    printf("  %ld", reg(IORING_REGISTER_FILE_ALLOC_RANGE, &g, 0)), g.len = 3, printf(", too long %ld", reg(IORING_REGISTER_FILE_ALLOC_RANGE, &g, 0)), g.len = 2, g.resv = 1, printf(", reserved %ld", reg(IORING_REGISTER_FILE_ALLOC_RANGE, &g, 0)), printf(", count 1 %ld, null %ld\n", reg(IORING_REGISTER_FILE_ALLOC_RANGE, &g, 1), reg(IORING_REGISTER_FILE_ALLOC_RANGE, 0, 0));
    for (int i = 1; i < 5; i++)
        closes(i);
    for (int i = 0; i < 3; i++)
        printf("  any: %d\n", openat_(ALLOC, O_RDONLY));
    table(), g = (struct io_uring_file_index_range){0, 4, 0}, reg(IORING_REGISTER_FILE_ALLOC_RANGE, &g, 0);
    puts("case: FILES_UPDATE");
    int up[3] = {f, IORING_REGISTER_FILES_SKIP, f};
    for (int k = 0; k < 3; k++) {
        int v[3] = {f, f, f};
        for (int i = 1; i < 5; i++)
            closes(i);
        k == 0 ? memcpy(v, up, sizeof v) : 0;
        s = next(IORING_OP_FILES_UPDATE, -1), s->addr = (long)v, s->len = 3, s->off = k == 1 ? ALLOC : k == 2 ? 3 : 0;
        printf("  %d", go()), printf(" -> %d %d %d\n", k == 1 ? v[0] : 0, k == 1 ? v[1] : 0, k == 1 ? v[2] : 0), lseek(f, 0, SEEK_SET), table();
    }
    puts("case: sockets and pipes");
    for (int i = 1; i < 5; i++)
        closes(i);
    s = next(IORING_OP_SOCKET, AF_INET), s->off = SOCK_STREAM, s->file_index = 1, printf("  socket %d", go());
    s = next(IORING_OP_SOCKET, AF_INET), s->off = SOCK_STREAM | SOCK_CLOEXEC, s->file_index = 2, printf(", SOCK_CLOEXEC %d", go());
    s = next(IORING_OP_SOCKET, AF_INET), s->off = SOCK_STREAM, s->file_index = ALLOC, printf(", any %d\n", go());
    struct sockaddr_in a = {AF_INET, htons(7060), {htonl(INADDR_LOOPBACK)}};
    int l = socket(AF_INET, SOCK_STREAM, 0), c[3];
    bind(l, (void *)&a, sizeof a), listen(l, 5);
    for (int i = 0; i < 3; i++)
        c[i] = socket(AF_INET, SOCK_STREAM, 0), connect(c[i], (void *)&a, sizeof a), write(c[i], "hello!!", 5 + i);
    s = next(IORING_OP_ACCEPT, l), s->file_index = 3, printf("  accept %d", go()), printf(" reads %d", rd(2));
    s = next(IORING_OP_ACCEPT, l), s->file_index = ALLOC, r = go(), printf(", any %d reads %d", r, rd(r));
    s = next(IORING_OP_ACCEPT, l), s->file_index = 1, s->accept_flags = SOCK_CLOEXEC, printf(", SOCK_CLOEXEC %d\n", go());
    int pd[2] = {-5, -5};
    s = next(OP_PIPE, 0), s->addr = (long)pd, s->file_index = ALLOC, r = go(), printf("  pipe, any %d: %d %d", r, pd[0], pd[1]);
    closes(1), closes(2), pd[0] = pd[1] = -5, s = next(OP_PIPE, 0), s->addr = (long)pd, s->file_index = 1, r = go(), printf(", at 0 %d: %d %d\n", r, pd[0], pd[1]);
    puts("case: FIXED_FD_INSTALL");
    openat_(1, O_RDONLY);
    for (int k = 0; k < 5; k++) {
        s = next(OP_INSTALL, k == 2 ? 9 : 0), s->flags = k == 3 ? 0 : IOSQE_FIXED_FILE, s->rw_flags = k == 1 ? NO_CLOEXEC : k == 4 ? 8 : 0, r = go();
        r > 2 ? printf("  a descriptor, FD_CLOEXEC %d, reads %zd\n", fcntl(r, F_GETFD), pread(r, in, 100, 0)) : printf("  %d\n", r);
        r > 2 ? close(r) : 0;
    }
    puts("case: MSG_RING");
    struct io_uring_params p2 = {0};
    int other = syscall(SYS_io_uring_setup, 4, &p2);
    char *rq2 = mmap(0, p2.cq_off.cqes + p2.cq_entries * 16, 3, MAP_SHARED, other, 0);
    for (int k = 0; k < 7; k++) {
        if (k == 1)
            syscall(SYS_io_uring_register, other, IORING_REGISTER_FILES, none, 2);
        s = next(IORING_OP_MSG_RING, other), s->addr = k == 6 ? 7 : IORING_MSG_SEND_FD, s->addr3 = k == 3 ? 9 : 0, s->file_index = k == 2 ? ALLOC : k == 4 ? 9 : 1, s->off = 77, s->msg_ring_flags = k == 5 ? IORING_MSG_RING_CQE_SKIP : 0;
        printf("  %d", go());
        unsigned *h = (unsigned *)(rq2 + p2.cq_off.head), *t = (unsigned *)(rq2 + p2.cq_off.tail);
        while (*h != *t) {
            struct io_uring_cqe *e = &((struct io_uring_cqe *)(rq2 + p2.cq_off.cqes))[(*h)++ & *(unsigned *)(rq2 + p2.cq_off.ring_mask)];
            printf(" (data %llu, %d)", e->user_data, e->res);
        }
        puts("");
    }
    s = next(IORING_OP_MSG_RING, other), s->len = 5, s->off = 78, s->msg_ring_flags = IORING_MSG_RING_FLAGS_PASS, s->file_index = 3, printf("  flags passed %d", go());
    struct io_uring_cqe *e = &((struct io_uring_cqe *)(rq2 + p2.cq_off.cqes))[(*(unsigned *)(rq2 + p2.cq_off.head))++ & *(unsigned *)(rq2 + p2.cq_off.ring_mask)];
    printf(": %llu %d %x\n", e->user_data, e->res, e->flags);
    puts("case: registered files on others");
    for (int i = 1; i < 5; i++)
        closes(i);
    pipe(pp), pipe(q), write(pp[1], "abcdefgh", 8), up[0] = pp[0], up[1] = q[1], up[2] = f, s = next(IORING_OP_FILES_UPDATE, -1), s->addr = (long)up, s->len = 3, go();
    s = next(IORING_OP_TEE, q[1]), s->splice_fd_in = 0, s->len = 3, s->splice_flags = SPLICE_F_FD_IN_FIXED, printf("  tee, input fixed %d", go());
    s = next(IORING_OP_TEE, 1), s->splice_fd_in = pp[0], s->len = 3, s->flags = IOSQE_FIXED_FILE, printf(", output fixed %d\n", go());
    s = next(IORING_OP_SPLICE, 1), s->splice_fd_in = 0, s->len = 4, s->off = -1, s->splice_off_in = -1, s->splice_flags = SPLICE_F_FD_IN_FIXED, s->flags = IOSQE_FIXED_FILE, printf("  splice, both %d", go());
    s = next(IORING_OP_SPLICE, q[1]), s->splice_fd_in = 2, s->len = 4, s->off = -1, s->splice_off_in = 5, s->splice_flags = SPLICE_F_FD_IN_FIXED, printf(", from offset 5 %d", go());
    s = next(IORING_OP_SPLICE, q[1]), s->splice_fd_in = 3, s->len = 4, s->off = -1, s->splice_off_in = -1, s->splice_flags = SPLICE_F_FD_IN_FIXED, printf(", an empty slot %d\n", go());
    memset(in, 0, 100), r = read(q[0], in, 100), printf("  got %d %s\n", r, in);
    s = next(IORING_OP_FSETXATTR, 2), s->addr = (long)"user.a", s->addr2 = (long)"xyz", s->len = 3, s->flags = IOSQE_FIXED_FILE, printf("  fsetxattr %d", go());
    s = next(IORING_OP_FGETXATTR, 2), s->addr = (long)"user.a", s->addr2 = (long)in, s->len = 9, s->flags = IOSQE_FIXED_FILE, printf(", fgetxattr %d", go()), printf(" %.3s\n", in);
    (void)sv;
    puts("TEST PASS uringdirect");
}
