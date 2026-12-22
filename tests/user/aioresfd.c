// A deferred IOCB_CMD_POLL completes as soon as its file is ready: the
// event appears in the ring and IOCB_FLAG_RESFD's eventfd is signalled
// without io_getevents being called.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/aio_abi.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <unistd.h>

struct ring {
    unsigned id, nr, head, tail, magic, compat, incompat, hdr;
    struct io_event ev[];
};

static int p[2];
// io_getevents waits at most this long (a missed event must not hang).
static struct timespec sec = {1, 0};
static atomic_int go, delay;

// Writes once released, after a varying spin so rounds sweep the window
// between the submission's readiness check and its registration.
static void *racer(void *a) {
    (void)a;
    while (!atomic_load(&go))
        ;
    for (volatile int j = 0, d = atomic_load(&delay); j < d; j++)
        ;
    write(p[1], "z", 1);
    return 0;
}
static void *writer(void *a) {
    (void)a;
    usleep(100000);
    write(p[1], "x", 1);
    return 0;
}

int main(void) {
    aio_context_t ctx = 0;
    if (syscall(SYS_io_setup, 8, &ctx)) {
        printf("io_setup: errno %d\n", errno);
        return 1;
    }
    struct ring *r = (struct ring *)ctx;
    pipe(p);
    int efd = eventfd(0, EFD_NONBLOCK);
    struct iocb cb = {0}, *cbs[] = {&cb};
    cb.aio_lio_opcode = IOCB_CMD_POLL;
    cb.aio_fildes = p[0];
    cb.aio_buf = POLLIN;
    cb.aio_flags = IOCB_FLAG_RESFD;
    cb.aio_resfd = efd;
    cb.aio_data = 42;
    printf("submit: %ld\n", syscall(SYS_io_submit, ctx, 1, cbs));
    uint64_t v = 0;
    int n = read(efd, &v, 8);
    printf("eventfd before: %d errno %d, ring events %u\n", n, n < 0 ? errno : 0, r->tail - r->head);
    // Another thread makes the pipe readable; this one waits only on the
    // eventfd.
    pthread_t t;
    if (pthread_create(&t, 0, writer, 0)) {
        printf("pthread_create failed\n");
        return 1;
    }
    struct pollfd pf = {.fd = efd, .events = POLLIN};
    int pr = poll(&pf, 1, 5000);
    pthread_join(t, 0);
    n = read(efd, &v, 8);
    printf("eventfd after write: poll %d, read %d value %llu\n", pr, n, (unsigned long long)v);
    printf("ring events %u, data %llu res %llx\n", r->tail - r->head,
           (unsigned long long)r->ev[r->head].data, (unsigned long long)r->ev[r->head].res);
    // Same, signalled from this thread, with nothing else running.
    char c;
    read(p[0], &c, 1);
    struct io_event e[4];
    printf("getevents: %ld\n", syscall(SYS_io_getevents, ctx, 1, 4, e, &sec));
    printf("submit again: %ld\n", syscall(SYS_io_submit, ctx, 1, cbs));
    write(p[1], "y", 1);
    pr = poll(&pf, 1, 5000);
    n = read(efd, &v, 8);
    printf("own write: poll %d, read %d value %llu, ring events %u res %llx\n", pr, n,
           (unsigned long long)v, r->tail - r->head, (unsigned long long)r->ev[r->head].res);
    syscall(SYS_io_getevents, ctx, 1, 4, e, &sec);
    // A writer racing the submission, with another context's poll already
    // waiting: the eventfd is signalled every time.
    aio_context_t other = 0;
    int q[2];
    pipe(q);
    struct iocb ocb = {0}, *ocbs[] = {&ocb};
    ocb.aio_lio_opcode = IOCB_CMD_POLL;
    ocb.aio_fildes = q[0];
    ocb.aio_buf = POLLIN;
    if (syscall(SYS_io_setup, 8, &other) || syscall(SYS_io_submit, other, 1, ocbs) != 1)
        printf("other context: errno %d\n", errno);
    int missed = 0;
    for (int i = 0; i < 1000; i++) {
        atomic_store(&delay, (i * 37) % 3000);
        read(p[0], &c, 1); // the byte the last round (or the own write) left
        while (read(efd, &v, 8) == 8)
            ;
        pthread_t w;
        atomic_store(&go, 0);
        int pc = pthread_create(&w, 0, racer, 0);
        if (pc) {
            printf("round %d: pthread_create %d\n", i, pc);
            return 1;
        }
        atomic_store(&go, 1);
        long sr = syscall(SYS_io_submit, ctx, 1, cbs);
        pthread_join(w, 0);
        if (sr != 1) {
            printf("round %d: io_submit %ld errno %d\n", i, sr, errno);
            return 1;
        }
        if (poll(&pf, 1, 500) != 1)
            missed++;
        syscall(SYS_io_getevents, ctx, 1, 4, e, &sec);
    }
    printf("racing writer: missed %d of 1000\n", missed);
    syscall(SYS_io_destroy, other);
    syscall(SYS_io_destroy, ctx);
    printf("TEST PASS aioresfd\n");
    return 0;
}
