// System calls on memory another thread unmaps, protects or cuts off meanwhile.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define L (64 * 4096)
static char *p; static volatile int stop; static int zero, null, file, tmp;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void *unmap(void *x) { while (!stop) munmap(p, L), mmap(p, L, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); return 0; }
static void *protect(void *x) { while (!stop) mprotect(p, L, 0), mprotect(p, L, 3); return 0; }
static void *readonly(void *x) { while (!stop) mprotect(p, L, 1), mprotect(p, L, 3); return 0; }
static void *cut(void *x) { mmap(p, L, 3, MAP_SHARED | MAP_FIXED, file, 0); while (!stop) ftruncate(file, 0), ftruncate(file, L); return 0; }
static void *(*const other[])(void *) = {unmap, protect, readonly, cut}; static const char *const on[] = {"unmapped", "made inaccessible", "made read-only", "cut off"};
static long c_read(void) { return read(zero, p, L); }
static long c_write(void) { int r = pwrite(tmp, p, L, 0); return r; }
static long c_small(void) { return syscall(SYS_clock_gettime, CLOCK_MONOTONIC, p + 4096); }
static long c_stat(void) { return syscall(SYS_newfstatat, AT_FDCWD, "/", p, 0) | syscall(SYS_newfstatat, AT_FDCWD, p, p + 8192, 0); }
static long c_vec(void) { struct iovec v[4] = {{p, 100}, {p + 5000, 9000}, {p + 60000, 100000}, {p + 200000, 7}}; return readv(zero, v, 4); }
static long c_path(void) { return open(p + 4090, O_RDONLY); }
static long c_wait(void) { struct timespec t = {0, 1000}; return syscall(SYS_futex, p, FUTEX_WAIT, 0, &t); }
static long c_wakeop(void) { return syscall(SYS_futex, p, FUTEX_WAKE_OP, 1, 1, p + 4096, FUTEX_OP(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_EQ, 0)); }
static long c_lock(void) { long r = syscall(SYS_futex, p + 8192, FUTEX_TRYLOCK_PI, 0, 0); if (!r) syscall(SYS_futex, p + 8192, FUTEX_UNLOCK_PI, 0, 0); return r; }
static long c_pipe(void) { int q[2]; pipe(q); fcntl(q[1], F_SETFL, O_NONBLOCK); long r = write(q[1], p, L); if (r > 0) r = read(q[0], p, L); close(q[0]), close(q[1]); return r; }
static long c_vm(void) { struct iovec a = {p, L / 2}, b = {p + L / 2, L / 2}; return process_vm_readv(getpid(), &a, 1, &b, 1, 0); }
static long c_random(void) { return syscall(SYS_getrandom, p, L, 0); }
static const struct { const char *n; long (*f)(void); } call[] = {{"read", c_read}, {"write", c_write}, {"clock_gettime", c_small}, {"stat", c_stat}, {"readv", c_vec}, {"open", c_path}, {"futex wait", c_wait}, {"futex wake_op", c_wakeop}, {"futex trylock", c_lock}, {"pipe", c_pipe}, {"process_vm_readv", c_vm}, {"getrandom", c_random}};
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/tmp", 0777), mkdir("/dev", 0755), mount("t", "/tmp", "tmpfs", 0, 0), mknod("/tmp/z", S_IFCHR | 0666, 0x105); zero = open("/tmp/z", O_RDONLY); int st;
    for (int o = 0; o < 4; o++) {
        printf("case: %s\n", on[o]);
        for (int i = 0; i < sizeof call / sizeof *call; i++) {
            fflush(stdout); int k = fork(); if (!k) {
                file = memfd_create("f", 0), ftruncate(file, L), tmp = memfd_create("t", 0); p = mmap(0, L, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                pthread_t t; pthread_create(&t, 0, other[o], 0); double end = now() + 0.25; long odd = 0, n = 0;
                while (now() < end) for (int j = 0; j < 8; j++, n++) if (call[i].f() < 0 && errno != EFAULT && errno != ENOENT && errno != EAGAIN && errno != ETIMEDOUT && errno != ENAMETOOLONG && errno != EDEADLK && errno != ESRCH && errno != EPERM && errno != EINVAL && errno != EISDIR) odd = errno;
                stop = 1, pthread_join(t, 0); printf("  %s: %s\n", call[i].n, odd ? strerrorname_np(odd) : n > 8 ? "goes on" : "stuck"); fflush(stdout), _exit(0);
            }
            waitpid(k, &st, 0); if (st) printf("  %s: status %x\n", call[i].n, st);
        }
    }
    puts("TEST PASS copyrace"); return 0;
}
