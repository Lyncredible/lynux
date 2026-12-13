// Linux AIO: io_setup, io_destroy, io_submit, io_cancel, io_getevents, io_pgetevents.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/aio_abi.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

struct aio_ring {
    uint32_t id, nr, head, tail, magic, compat, incompat, hdr_len;
};

struct aio_sigset {
    const sigset_t *sigmask;
    size_t sigsetsize;
};

static void *pipe_writer(void *arg) {
    int fd = *(int *)arg;
    usleep(50000);
    CHECK(write(fd, "z", 1) == 1);
    return NULL;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // io_setup validation and ring header ABI.
    aio_context_t ctx = 1;
    ERR(syscall(SYS_io_setup, 8, &ctx), EINVAL);
    ctx = 0;
    ERR(syscall(SYS_io_setup, 0, &ctx), EINVAL);
    ERR(syscall(SYS_io_setup, -1, &ctx), EINVAL);
    ERR(syscall(SYS_io_setup, 8, (void *)8), EFAULT);
    CHECK(syscall(SYS_io_setup, 8, &ctx) == 0 && ctx != 0);

    struct aio_ring *ring = (struct aio_ring *)ctx;
    CHECK(ring->magic == 0xa10a10a1u);
    CHECK(ring->hdr_len == 32);
    CHECK(ring->nr >= 8);
    CHECK(ring->head == 0 && ring->tail == 0);
    puts("setup ok");

    // io_submit validation and PREAD/PWRITE/PREADV/PWRITEV/FSYNC/FDSYNC + RESFD.
    int fd = open("/tmp/aio_test", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    int ro = open("/tmp/aio_test", O_RDONLY);
    int wo = open("/tmp/aio_test", O_WRONLY);
    int efd = eventfd(0, EFD_NONBLOCK);
    CHECK(ro >= 0 && wo >= 0 && efd >= 0);

    struct iocb cb, cb2, *cbs[2] = {&cb, &cb2};
    struct io_event ev[8];
    memset(&cb, 0, sizeof cb);
    ERR(syscall(SYS_io_submit, 0x1234, 1, cbs), EINVAL);
    ERR(syscall(SYS_io_submit, ctx, -1L, cbs), EINVAL);
    CHECK(syscall(SYS_io_submit, ctx, 0L, (void *)8) == 0);

    cb.aio_lio_opcode = IOCB_CMD_NOOP;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EINVAL);
    cb.aio_lio_opcode = 99;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EINVAL);
    cb.aio_lio_opcode = IOCB_CMD_PREAD;
    cb.aio_fildes = 99;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EBADF);
    cb.aio_fildes = wo;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EBADF);
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_fildes = ro;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EBADF);
    cb.aio_fildes = fd;
    cb.aio_offset = -1;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EINVAL);
    cb.aio_offset = 0;
    cb.aio_reserved2 = 1;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EINVAL);
    cb.aio_reserved2 = 0;
    cb.aio_flags = IOCB_FLAG_RESFD;
    cb.aio_resfd = fd;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EINVAL);
    cb.aio_resfd = 99;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EBADF);

    // PWRITE with RESFD, then PREAD back.
    char wdata[16] = "hello aio world";
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x11223344;
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)wdata;
    cb.aio_nbytes = 15;
    cb.aio_offset = 4;
    cb.aio_flags = IOCB_FLAG_RESFD;
    cb.aio_resfd = efd;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);
    uint64_t ec = 0;
    CHECK(read(efd, &ec, 8) == 8 && ec == 1);

    struct timespec ts = {1, 0};
    CHECK(syscall(SYS_io_getevents, ctx, 1, 4, ev, &ts) == 1);
    CHECK(ev[0].data == 0x11223344 && ev[0].obj == (uint64_t)&cb && ev[0].res == 15 && ev[0].res2 == 0);

    char rdata[16] = {0};
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x22;
    cb.aio_lio_opcode = IOCB_CMD_PREAD;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)rdata;
    cb.aio_nbytes = 15;
    cb.aio_offset = 4;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);
    CHECK(syscall(SYS_io_getevents, ctx, 1, 4, ev, &ts) == 1);
    CHECK(ev[0].data == 0x22 && ev[0].res == 15 && memcmp(rdata, "hello aio world", 15) == 0);

    // Partial submit: 1st succeeds, 2nd fails -> returns 1.
    memset(&cb, 0, sizeof cb);
    memset(&cb2, 0, sizeof cb2);
    cb.aio_data = 0x33;
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)wdata;
    cb.aio_nbytes = 5;
    cb.aio_offset = 0;
    cb2.aio_lio_opcode = IOCB_CMD_PREAD;
    cb2.aio_fildes = 99;
    CHECK(syscall(SYS_io_submit, ctx, 2, cbs) == 1);
    CHECK(syscall(SYS_io_getevents, ctx, 1, 4, ev, &ts) == 1 && ev[0].data == 0x33 && ev[0].res == 5);

    // Bad user buffer completes with -EFAULT in io_event.res.
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x44;
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_fildes = fd;
    cb.aio_buf = 8;
    cb.aio_nbytes = 4;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);
    CHECK(syscall(SYS_io_getevents, ctx, 1, 4, ev, &ts) == 1 && ev[0].data == 0x44 && ev[0].res == -EFAULT);

    // PWRITEV, PREADV, FSYNC, FDSYNC.
    struct iovec wiov[2] = { {"123", 3}, {"4567", 4} };
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 10;
    cb.aio_lio_opcode = IOCB_CMD_PWRITEV;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)wiov;
    cb.aio_nbytes = 2;
    cb.aio_offset = 0;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);

    char b1[4] = {0}, b2[5] = {0};
    struct iovec riov[2] = { {b1, 3}, {b2, 4} };
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 11;
    cb.aio_lio_opcode = IOCB_CMD_PREADV;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)riov;
    cb.aio_nbytes = 2;
    cb.aio_offset = 0;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);

    memset(&cb, 0, sizeof cb);
    cb.aio_data = 12;
    cb.aio_lio_opcode = IOCB_CMD_FSYNC;
    cb.aio_fildes = fd;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);

    memset(&cb, 0, sizeof cb);
    cb.aio_data = 13;
    cb.aio_lio_opcode = IOCB_CMD_FDSYNC;
    cb.aio_fildes = fd;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);

    CHECK(syscall(SYS_io_getevents, ctx, 4, 4, ev, &ts) == 4);
    CHECK(ev[0].res == 7 && ev[1].res == 7 && ev[2].res == 0 && ev[3].res == 0);
    CHECK(strcmp(b1, "123") == 0 && strcmp(b2, "4567") == 0);
    puts("rw ok");

    // IOCB_CMD_POLL + io_cancel + blocking wakeup.
    int p[2];
    CHECK(pipe(p) == 0);
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x55;
    cb.aio_lio_opcode = IOCB_CMD_POLL;
    cb.aio_fildes = p[0];
    cb.aio_buf = POLLIN;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);
    struct timespec zero = {0, 0};
    CHECK(syscall(SYS_io_getevents, ctx, 1, 4, ev, &zero) == 0);
    ERR(syscall(SYS_io_cancel, 0x1234, &cb, &ev[0]), EINVAL);
    ERR(syscall(SYS_io_cancel, ctx, (void *)8, &ev[0]), EFAULT);
    ERR(syscall(SYS_io_cancel, ctx, &cb, &ev[0]), EINPROGRESS);
    CHECK(syscall(SYS_io_getevents, ctx, 1, 4, ev, &ts) == 1);
    CHECK(ev[0].data == 0x55 && ev[0].res == 0);
    ERR(syscall(SYS_io_cancel, ctx, &cb, &ev[0]), EINVAL);

    // Blocking io_getevents woken by another thread writing to the polled pipe.
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x66;
    cb.aio_lio_opcode = IOCB_CMD_POLL;
    cb.aio_fildes = p[0];
    cb.aio_buf = POLLIN;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, pipe_writer, &p[1]) == 0);
    CHECK(syscall(SYS_io_getevents, ctx, 1, 4, ev, &ts) == 1);
    CHECK(ev[0].data == 0x66 && (ev[0].res & POLLIN));
    CHECK(pthread_join(th, NULL) == 0);
    puts("poll ok");

    // io_getevents / io_pgetevents validation.
    ERR(syscall(SYS_io_getevents, 0x1234, 0, 1, ev, &zero), EINVAL);
    ERR(syscall(SYS_io_getevents, ctx, 2, 1, ev, &zero), EINVAL);
    ERR(syscall(SYS_io_getevents, ctx, -1, 1, ev, &zero), EINVAL);
    CHECK(syscall(SYS_io_getevents, ctx, 0, -1, ev, &zero) == 0);
    CHECK(syscall(SYS_io_getevents, ctx, 0, 0, ev, &zero) == 0);
    ERR(syscall(SYS_io_getevents, ctx, 0, 1, ev, (void *)8), EFAULT);

    // Negative nr in io_getevents is unbounded and still reaps pending events.
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x77;
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)"ok";
    cb.aio_nbytes = 2;
    cb.aio_offset = 0;
    CHECK(syscall(SYS_io_submit, ctx, 1, cbs) == 1);
    CHECK(syscall(SYS_io_getevents, ctx, 0, -1, ev, &zero) == 1);
    CHECK(ev[0].data == 0x77 && ev[0].res == 2);

    // Filling the ring rejects the next submit with EAGAIN without executing the write.
    uint32_t cap = ring->nr;
    CHECK(cap > 8 && cap <= 256);
    CHECK(pwrite(fd, "OLD", 3, 64) == 3);
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x88;
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)"X";
    cb.aio_nbytes = 1;
    cb.aio_offset = 128;
    uint32_t submitted = 0;
    while (submitted < cap) {
        long r = syscall(SYS_io_submit, ctx, 1, cbs);
        if (r == -1) {
            CHECK(errno == EAGAIN);
            break;
        }
        CHECK(r == 1);
        submitted++;
    }
    CHECK(submitted >= 8 && submitted < cap);
    memset(&cb, 0, sizeof cb);
    cb.aio_data = 0x99;
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    cb.aio_fildes = fd;
    cb.aio_buf = (uint64_t)"NEW";
    cb.aio_nbytes = 3;
    cb.aio_offset = 64;
    ERR(syscall(SYS_io_submit, ctx, 1, cbs), EAGAIN);
    char check[4] = {0};
    CHECK(pread(fd, check, 3, 64) == 3 && strcmp(check, "OLD") == 0);
    struct io_event drain[256];
    uint32_t drained = 0;
    while (drained < submitted) {
        long r = syscall(SYS_io_getevents, ctx, 1, 256, drain, &ts);
        CHECK(r > 0);
        drained += (uint32_t)r;
    }
    CHECK(drained == submitted);

    sigset_t ss;
    sigemptyset(&ss);
    struct aio_sigset usig = { NULL, 8 };
    CHECK(syscall(SYS_io_pgetevents, ctx, 0, 1, ev, &zero, &usig) == 0);
    CHECK(syscall(SYS_io_pgetevents, ctx, 0, 1, ev, &zero, NULL) == 0);
    ERR(syscall(SYS_io_pgetevents, ctx, 0, 1, ev, &zero, (void *)8), EFAULT);
    usig.sigmask = &ss;
    usig.sigsetsize = 4;
    ERR(syscall(SYS_io_pgetevents, ctx, 0, 1, ev, &zero, &usig), EINVAL);
    usig.sigsetsize = 8;
    CHECK(syscall(SYS_io_pgetevents, ctx, 0, 1, ev, &zero, &usig) == 0);

    // Fork does not inherit AIO contexts.
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        ERR(syscall(SYS_io_destroy, ctx), EINVAL);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    // io_destroy.
    ERR(syscall(SYS_io_destroy, 0x1234), EINVAL);
    CHECK(syscall(SYS_io_destroy, ctx) == 0);
    ERR(syscall(SYS_io_destroy, ctx), EINVAL);
    puts("pgetevents ok");

    puts("TEST PASS aio");
    return 0;
}
