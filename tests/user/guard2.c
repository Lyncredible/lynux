// Guard pages in pagemap, to userfaultfd, futexes, mremap and mseal.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/userfaultfd.h>
#include <linux/futex.h>
#include <setjmp.h>
#include <signal.h>
#include <poll.h>
#include <unistd.h>
#define A ((char *)0x200000000)
#define PG 4096
struct scan { uint64_t size, flags, start, end, walk_end, vec, vec_len, max_pages, inv, mask, any, ret; };
struct reg { uint64_t start, end, cat; };
static const char *er(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static sigjmp_buf jb; static volatile int sig, code; static void on(int s, siginfo_t *i, void *u) { sig = s, code = i->si_code; siglongjmp(jb, 1); }
static void touch(const char *w, int page, int wr) { sig = code = 0; if (!sigsetjmp(jb, 1)) { volatile char *p = A + page * PG; if (wr) *p = 1; else (void)*p; } printf("  %s: signal %d code %d\n", w, sig, code); }
int main(void) {
    struct sigaction sa = {.sa_sigaction = on, .sa_flags = SA_SIGINFO}; sigaction(SIGSEGV, &sa, 0), sigaction(SIGBUS, &sa, 0);
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    mmap(A, 8 * PG, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); for (int i = 0; i < 8; i++) A[i * PG] = 1; puts("case: more");
    printf("  install %s\n", er(madvise(A + 2 * PG, 2 * PG, 102))); int f = open("/proc/self/pagemap", O_RDONLY); uint64_t e = 0; pread(f, &e, 8, ((uintptr_t)A / PG + 2) * 8); printf("  entry %llx\n", (unsigned long long)e);
    int u = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK); struct uffdio_api a = {UFFD_API}; printf("  uffd %s\n", er(ioctl(u, UFFDIO_API, &a))); struct uffdio_register g = {{(uintptr_t)A, 8 * PG}, UFFDIO_REGISTER_MODE_MISSING}; printf("  register %s\n", er(ioctl(u, UFFDIO_REGISTER, &g)));
    static char src[PG] __attribute__((aligned(4096))) = "s"; struct uffdio_copy c = {(uintptr_t)A + 2 * PG, (uintptr_t)src, PG}; int r = ioctl(u, UFFDIO_COPY, &c); printf("  copy %s %lld\n", er(r), (long long)c.copy); struct uffdio_zeropage z = {{(uintptr_t)A + 2 * PG, PG}}; r = ioctl(u, UFFDIO_ZEROPAGE, &z); printf("  zeropage %s %lld\n", er(r), (long long)z.zeropage);
    alarm(20); touch("read it", 2, 0), touch("write it", 3, 1); { char m[64]; int q = read(u, m, 32); printf("  events %s\n", er(q)); } printf("  read by the kernel %s\n", er(open(A + 2 * PG, O_RDONLY)));
    { int v = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK); struct uffdio_api b = {UFFD_API, UFFD_FEATURE_SIGBUS}; ioctl(v, UFFDIO_API, &b); char *B = A + 64 * PG; mmap(B, 4 * PG, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); struct uffdio_register h = {{(uintptr_t)B, 4 * PG}, UFFDIO_REGISTER_MODE_MISSING}; ioctl(v, UFFDIO_REGISTER, &h); madvise(B, PG, 102); touch("with SIGBUS, a guard", 64, 0), touch("not one", 65, 0); close(v); }
    printf("  futex %s\n", er(syscall(SYS_futex, A + 2 * PG, FUTEX_WAKE, 1, 0, 0, 0))); printf("  private futex %s\n", er(syscall(SYS_futex, A + 2 * PG, FUTEX_WAKE | 128, 1, 0, 0, 0))); printf("  install in it %s\n", er(madvise(A + PG, PG, 102))); close(u);
    madvise(A, 8 * PG, 103); madvise(A + 2 * PG, 2 * PG, 102); void *n = mremap(A, 8 * PG, 8 * PG, 1 | 2 | 4, A + 32 * PG); printf("  dontunmap %s\n", n == MAP_FAILED ? er(-1) : "ok"); for (int k = 0; k < 2; k++) { uint64_t v[8]; pread(f, v, 64, ((uintptr_t)A / PG + k * 32) * 8); for (int i = 0; i < 8; i++) printf(" %d", (int)(v[i] >> 58 & 1)); puts(k ? " new" : " old"); }
    A[33 * PG] = 1; printf("  split "); mprotect(A + 36 * PG, PG, 1), mprotect(A + 36 * PG, PG, 3); { uint64_t v[8]; pread(f, v, 64, ((uintptr_t)A / PG + 32) * 8); for (int i = 0; i < 8; i++) printf(" %d", (int)(v[i] >> 58 & 1)); puts(""); }
    munmap(A + 34 * PG, PG); mmap(A + 34 * PG, PG, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); A[34 * PG] = 1; printf("  mapped anew %d\n", A[34 * PG]); mprotect(A, 8 * PG, 1); printf("  sealed %s\n", er(syscall(462, A, 8 * PG, 0))); printf("  install in sealed read-only %s\n", er(madvise(A, PG, 102))); printf("  remove %s\n", er(madvise(A, PG, 103)));
    puts("TEST PASS guard2"); return 0;
}
