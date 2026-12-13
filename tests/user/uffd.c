// Linux userfaultfd(2): API handshake, MISSING faults, UFFDIO_COPY/ZEROPAGE/WAKE,
// poll/read, EXACT_ADDRESS, THREAD_ID, UNREGISTER, EEXIST and SIGBUS feature.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))
#define P 4096

static int g_uffd;
static char *g_area;
static pid_t g_main_tid;

static void *handler_thread(void *arg) {
    (void)arg;
    char src[P];
    memset(src, 0, sizeof src);
    memcpy(src + 123, "HELLO-UFFD", 10);

    for (int i = 0; i < 3; i++) {
        struct pollfd pf = { .fd = g_uffd, .events = POLLIN };
        CHECK(poll(&pf, 1, 10000) == 1 && (pf.revents & POLLIN));
        // Short read (< 32 bytes) must fail EINVAL.
        char tiny[16];
        ERR(read(g_uffd, tiny, sizeof tiny), EINVAL);

        struct uffd_msg msg;
        CHECK(read(g_uffd, &msg, sizeof msg) == sizeof msg);
        CHECK(msg.event == UFFD_EVENT_PAGEFAULT);
        CHECK((pid_t)msg.arg.pagefault.feat.ptid == g_main_tid);
        uint64_t addr = msg.arg.pagefault.address;
        uint64_t page = addr & ~(uint64_t)(P - 1);

        if (page == (uint64_t)g_area) {
            // Read fault at exact offset 123.
            CHECK(addr == (uint64_t)g_area + 123);
            CHECK((msg.arg.pagefault.flags & UFFD_PAGEFAULT_FLAG_WRITE) == 0);
            struct uffdio_copy cp = { .dst = page, .src = (uint64_t)src, .len = P, .mode = 0 };
            CHECK(ioctl(g_uffd, UFFDIO_COPY, &cp) == 0 && cp.copy == P);
        } else if (page == (uint64_t)g_area + P) {
            // Write fault resolved by ZEROPAGE.
            CHECK(addr == (uint64_t)g_area + P + 7);
            CHECK((msg.arg.pagefault.flags & UFFD_PAGEFAULT_FLAG_WRITE) != 0);
            struct uffdio_zeropage zp = { .range = { page, P }, .mode = 0 };
            CHECK(ioctl(g_uffd, UFFDIO_ZEROPAGE, &zp) == 0 && zp.zeropage == P);
        } else if (page == (uint64_t)g_area + 2 * P) {
            // Resolved with DONTWAKE, then explicit UFFDIO_WAKE.
            struct uffdio_copy cp = {
                .dst = page,
                .src = (uint64_t)src,
                .len = P,
                .mode = UFFDIO_COPY_MODE_DONTWAKE,
            };
            CHECK(ioctl(g_uffd, UFFDIO_COPY, &cp) == 0 && cp.copy == P);
            struct uffdio_range wr = { page, P };
            CHECK(ioctl(g_uffd, UFFDIO_WAKE, &wr) == 0);
        } else {
            CHECK(0);
        }
    }
    return NULL;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // Flag validation and unprivileged UFFD_USER_MODE_ONLY rule.
    ERR(syscall(SYS_userfaultfd, 0x100 | UFFD_USER_MODE_ONLY), EINVAL);
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        if (geteuid() == 0)
            CHECK(setgid(1000) == 0 && setuid(1000) == 0);
        ERR(syscall(SYS_userfaultfd, 0x100), EPERM);
        ERR(syscall(SYS_userfaultfd, O_CLOEXEC), EPERM);
        ERR(syscall(SYS_userfaultfd, 0x100 | UFFD_USER_MODE_ONLY), EINVAL);
        int u = syscall(SYS_userfaultfd, O_CLOEXEC | UFFD_USER_MODE_ONLY);
        CHECK(u >= 0 && fcntl(u, F_GETFD) == FD_CLOEXEC);
        close(u);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    g_uffd = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    CHECK(g_uffd >= 0);

    // Register before UFFDIO_API fails EINVAL.
    g_area = mmap(0, 4 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(g_area != MAP_FAILED);
    struct uffdio_register reg = {
        .range = { (uint64_t)g_area, 4 * P },
        .mode = UFFDIO_REGISTER_MODE_MISSING,
    };
    ERR(ioctl(g_uffd, UFFDIO_REGISTER, &reg), EINVAL);

    // UFFDIO_API handshake.
    struct uffdio_api api = { .api = 0xbb, .features = 0 };
    ERR(ioctl(g_uffd, UFFDIO_API, &api), EINVAL);
    api.api = UFFD_API;
    api.features = UFFD_FEATURE_THREAD_ID | UFFD_FEATURE_EXACT_ADDRESS;
    CHECK(ioctl(g_uffd, UFFDIO_API, &api) == 0);
    CHECK(api.ioctls & (1ULL << _UFFDIO_REGISTER));
    // Second UFFDIO_API fails EINVAL.
    api.features = 0;
    ERR(ioctl(g_uffd, UFFDIO_API, &api), EINVAL);

    // Nonblocking read with no faults returns EAGAIN.
    struct uffd_msg m;
    ERR(read(g_uffd, &m, sizeof m), EAGAIN);

    // Register [g_area, g_area + 4*P).
    struct uffdio_register badreg = { .range = { (uint64_t)g_area + 1, P }, .mode = UFFDIO_REGISTER_MODE_MISSING };
    ERR(ioctl(g_uffd, UFFDIO_REGISTER, &badreg), EINVAL);
    CHECK(ioctl(g_uffd, UFFDIO_REGISTER, &reg) == 0);
    CHECK((reg.ioctls & ((1ULL << _UFFDIO_COPY) | (1ULL << _UFFDIO_ZEROPAGE) | (1ULL << _UFFDIO_WAKE))) ==
          ((1ULL << _UFFDIO_COPY) | (1ULL << _UFFDIO_ZEROPAGE) | (1ULL << _UFFDIO_WAKE)));

    // Same-context re-registration succeeds; cross-context overlap fails EBUSY.
    CHECK(ioctl(g_uffd, UFFDIO_REGISTER, &reg) == 0);
    int u2 = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    CHECK(u2 >= 0);
    struct uffdio_api api2 = { .api = UFFD_API, .features = 0 };
    CHECK(ioctl(u2, UFFDIO_API, &api2) == 0);
    struct uffdio_register reg2 = { .range = { (uint64_t)g_area, P }, .mode = UFFDIO_REGISTER_MODE_MISSING };
    ERR(ioctl(u2, UFFDIO_REGISTER, &reg2), EBUSY);
    close(u2);
    puts("api ok");

    // Multi-threaded fault handling: COPY, ZEROPAGE, DONTWAKE+WAKE.
    g_main_tid = (pid_t)syscall(SYS_gettid);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, handler_thread, NULL) == 0);

    CHECK(memcmp(g_area + 123, "HELLO-UFFD", 10) == 0);
    *(volatile char *)(g_area + P + 7) = 0x42;
    asm volatile("" ::: "memory");
    CHECK(*(volatile char *)(g_area + P) == 0 && *(volatile char *)(g_area + P + 7) == 0x42);
    CHECK(memcmp(g_area + 2 * P + 123, "HELLO-UFFD", 10) == 0);
    CHECK(pthread_join(th, NULL) == 0);

    // UFFDIO_COPY onto an already-mapped page fails EEXIST.
    char dummy[P] = {0};
    struct uffdio_copy dup = { .dst = (uint64_t)g_area, .src = (uint64_t)dummy, .len = P, .mode = 0 };
    ERR(ioctl(g_uffd, UFFDIO_COPY, &dup), EEXIST);

    // Unregister page 3: accessing it now faults normally without uffd.
    struct uffdio_range unreg = { (uint64_t)g_area + 3 * P, P };
    CHECK(ioctl(g_uffd, UFFDIO_UNREGISTER, &unreg) == 0);
    g_area[3 * P] = 99;
    CHECK(g_area[3 * P] == 99);
    ERR(read(g_uffd, &m, sizeof m), EAGAIN);

    // Partial COPY with an inaccessible second source page: copy == P, errno == EAGAIN.
    char *dst2 = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *src2 = mmap(0, 2 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(dst2 != MAP_FAILED && src2 != MAP_FAILED);
    src2[0] = 0x77;
    CHECK(mprotect(src2 + P, P, PROT_NONE) == 0);
    struct uffdio_register r2 = { .range = { (uint64_t)dst2, 2 * P }, .mode = UFFDIO_REGISTER_MODE_MISSING };
    CHECK(ioctl(g_uffd, UFFDIO_REGISTER, &r2) == 0);
    struct uffdio_copy pcp = { .dst = (uint64_t)dst2, .src = (uint64_t)src2, .len = 2 * P, .mode = 0 };
    ERR(ioctl(g_uffd, UFFDIO_COPY, &pcp), EAGAIN);
    CHECK(pcp.copy == P && dst2[0] == 0x77);

    // munmap automatically unregisters the range: remapping at the same address
    // faults normally and UFFDIO_COPY fails ENOENT.
    CHECK(munmap(dst2, 2 * P) == 0);
    char *remapped = mmap(dst2, 2 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(remapped == dst2);
    struct uffdio_copy after_unmap = { .dst = (uint64_t)remapped, .src = (uint64_t)dummy, .len = P, .mode = 0 };
    ERR(ioctl(g_uffd, UFFDIO_COPY, &after_unmap), ENOENT);
    remapped[0] = 0x33;
    CHECK(remapped[0] == 0x33);
    CHECK(munmap(remapped, 2 * P) == 0);
    CHECK(munmap(src2, 2 * P) == 0);
    close(g_uffd);
    puts("faults ok");

    // UFFD_FEATURE_SIGBUS delivers SIGBUS on missing fault.
    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        int u = syscall(SYS_userfaultfd, O_CLOEXEC | UFFD_USER_MODE_ONLY);
        CHECK(u >= 0);
        struct uffdio_api a = { .api = UFFD_API, .features = UFFD_FEATURE_SIGBUS };
        CHECK(ioctl(u, UFFDIO_API, &a) == 0);
        char *p = mmap(0, P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(p != MAP_FAILED);
        struct uffdio_register r = { .range = { (uint64_t)p, P }, .mode = UFFDIO_REGISTER_MODE_MISSING };
        CHECK(ioctl(u, UFFDIO_REGISTER, &r) == 0);
        volatile char x = p[0];
        (void)x;
        _exit(0);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGBUS);
    puts("sigbus ok");

    puts("TEST PASS uffd");
    return 0;
}
