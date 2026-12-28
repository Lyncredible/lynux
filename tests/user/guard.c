// Guard regions: MADV_GUARD_INSTALL and MADV_GUARD_REMOVE.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define IN 102
#define OUT 103
#define A ((char *)0x200000000)
#define PG 4096
static sigjmp_buf jb; static volatile int code, sig;
static void on(int s, siginfo_t *i, void *u) { sig = s, code = i->si_code; siglongjmp(jb, 1); }
static int rd(char *p) { if (sigsetjmp(jb, 1)) return -code - (sig == SIGBUS ? 100 : 0); return (unsigned char)*(volatile char *)p; }
static int wr(char *p, int c) { if (sigsetjmp(jb, 1)) return -code - (sig == SIGBUS ? 100 : 0); *(volatile char *)p = c; return 1; }
static int run(char *p) { if (sigsetjmp(jb, 1)) return -code - (sig == SIGBUS ? 100 : 0); ((void (*)(void))p)(); return 1; }
static const char *er(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static void look(const char *w, int n) { printf("  %s:", w); for (int i = 0; i < n; i++) printf(" %d", rd(A + i * PG)); puts(""); }
static char *map(int n, int prot, int flags, int fd) { munmap(A, 64 * PG); return mmap(A, n * PG, prot, flags | MAP_FIXED, fd, 0); }
static void adv(const char *w, char *p, long n, int a) { errno = 0; int r = madvise(p, n, a); printf("  %s: %s\n", w, er(r)); }
static void core(void) { unsigned char v[8]; int r = mincore(A, 8 * PG, v); printf("  mincore %s:", er(r)); for (int i = 0; i < 8; i++) printf(" %d", v[i] & 1); puts(""); }
static void pm(void) { uint64_t e[8]; int f = open("/proc/self/pagemap", O_RDONLY); pread(f, e, 64, (uintptr_t)A / PG * 8); close(f); printf("  pagemap:"); for (int i = 0; i < 8; i++) printf(" %llx", (unsigned long long)(e[i] >> 55)); puts(""); }
static void smaps(void) { FILE *f = fopen("/proc/self/smaps", "r"); char l[256]; int in = 0; while (fgets(l, 256, f)) { unsigned long a, b; if (sscanf(l, "%lx-%lx ", &a, &b) == 2) in = a >= (unsigned long)A && a < (unsigned long)A + 64 * PG; if (in && (strstr(l, "-") == l + 9 || !strncmp(l, "Rss", 3) || !strncmp(l, "Swap:", 5) || !strncmp(l, "VmFlags", 7))) printf("  %s", l); } fclose(f); }
static void fill(int n) { for (int i = 0; i < n; i++) A[i * PG] = i + 1; }
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0); mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0);
    if (fork()) { int st; wait(&st); if (st) printf("  child %x\n", st); puts("TEST PASS guard"); return 0; }
    struct sigaction sa = {.sa_sigaction = on, .sa_flags = SA_SIGINFO}; sigaction(SIGSEGV, &sa, 0), sigaction(SIGBUS, &sa, 0);
    puts("case: private memory"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); fill(8); adv("install 2..4", A + 2 * PG, 2 * PG, IN); look("read", 8); printf("  write %d\n", wr(A + 2 * PG, 9)); core(), pm(), smaps();
    adv("again over more", A + PG, 4 * PG, IN); look("read", 8); adv("remove 1..3", A + PG, 2 * PG, OUT); look("read", 8); adv("remove all", A, 8 * PG, OUT); look("read", 8);
    puts("case: untouched memory"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); adv("install", A + PG, PG, IN); look("read", 3); pm();
    puts("case: arguments"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); adv("unaligned", A + 1, PG, IN); adv("length 0", A, 0, IN); adv("length 1", A, 1, IN); look("read", 2); adv("wraps", A, -1, IN); munmap(A + 4 * PG, PG); adv("with a hole", A + 2 * PG, 4 * PG, IN); look("read", 8); adv("remove with a hole", A, 8 * PG, OUT); look("read", 4); adv("nothing there", A + 40 * PG, PG, IN);
    puts("case: other advice"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); fill(8); adv("install", A + 2 * PG, 2 * PG, IN); adv("DONTNEED", A, 8 * PG, MADV_DONTNEED); look("read", 5); adv("FREE", A, 8 * PG, MADV_FREE); look("read", 5); adv("POPULATE_READ", A, 8 * PG, 22); adv("POPULATE_WRITE", A, 8 * PG, 23); adv("COLD", A, 8 * PG, 20); adv("PAGEOUT", A, 8 * PG, 21); look("read", 5); adv("WILLNEED", A, 8 * PG, MADV_WILLNEED); printf("  mlock %s\n", er(mlock(A, 8 * PG))); look("read", 5); adv("install in locked", A, PG, IN); look("read", 2); adv("remove in locked", A, 8 * PG, OUT); look("read", 5); munlock(A, 8 * PG);
    puts("case: protection"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); fill(8); adv("install", A + 2 * PG, 2 * PG, IN); mprotect(A, 8 * PG, 1); look("read-only", 5); adv("install in read-only", A, PG, IN); adv("remove in read-only", A, PG, OUT); look("read", 5); mprotect(A, 8 * PG, 0); adv("install in none", A, PG, IN); mprotect(A, 8 * PG, 3); look("read", 5);
    puts("case: moved"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); fill(8); adv("install", A + 2 * PG, 2 * PG, IN); { char *n = mremap(A, 8 * PG, 12 * PG, MREMAP_MAYMOVE | MREMAP_FIXED, A + 32 * PG); printf("  mremap %s:", n == MAP_FAILED ? er(-1) : "ok"); for (int i = 0; i < 9; i++) printf(" %d", rd(A + (32 + i) * PG)); puts(""); }
    puts("case: fork"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); fill(8); adv("install", A + 2 * PG, 2 * PG, IN); if (!fork()) { look("child", 5); adv("remove in the child", A, 8 * PG, OUT); look("child", 5); _exit(0); } wait(0); look("parent", 5); madvise(A, 8 * PG, MADV_WIPEONFORK); if (!fork()) { look("wiped child", 5); _exit(0); } wait(0);
    puts("case: system calls"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); fill(8); adv("install", A + 2 * PG, 2 * PG, IN); { int p[2]; pipe(p); char big[3 * PG]; memset(big, 7, sizeof big); printf("  write from it %s\n", er(write(p[1], A + 2 * PG, 10))); int f = open("/dev/zero", O_RDONLY); long r = read(f, A + PG, 2 * PG); printf("  read into it %ld\n", r); f = open("/proc/self/mem", O_RDWR); r = pread(f, big, 10, (off_t)(uintptr_t)(A + 2 * PG)); printf("  read by mem %ld %s\n", r, er(r)); r = pwrite(f, big, 10, (off_t)(uintptr_t)(A + 2 * PG)); printf("  write by mem %ld %s\n", r, er(r)); struct iovec l = {big, 10}, m = {A + 2 * PG, 10}; r = process_vm_readv(getpid(), &l, 1, &m, 1, 0); printf("  process_vm_readv %ld %s\n", r, er(r)); struct iovec v = {A, 8 * PG}; r = syscall(SYS_process_madvise, syscall(SYS_pidfd_open, getpid(), 0), &v, 1, IN, 0); printf("  process_madvise %ld %s\n", r, er(r)); look("read", 8); }
    puts("case: files"); { int f = open("/tmp/f", O_CREAT | O_RDWR, 0600); ftruncate(f, 6 * PG); for (int i = 0; i < 6; i++) { char c = i + 50; pwrite(f, &c, 1, i * PG); }
        static const int fl[] = {MAP_SHARED, MAP_PRIVATE}; for (int k = 0; k < 2; k++) { map(8, 3, fl[k], f); printf("  %s\n", k ? "private" : "shared"); look("read", 8); adv("install", A + 2 * PG, 5 * PG, IN); look("read", 8); core(), pm(); char c = 99; pwrite(f, &c, 1, 2 * PG); ftruncate(f, 3 * PG); look("truncated", 8); ftruncate(f, 6 * PG); look("grown", 8); adv("DONTNEED", A, 8 * PG, MADV_DONTNEED); look("read", 8); if (!fork()) { look("child", 8); _exit(0); } wait(0); adv("remove", A, 8 * PG, OUT); look("read", 8); }
        int g = open("/tmp/f", O_RDONLY); map(4, 1, MAP_SHARED, g); adv("install in a read-only file", A, PG, IN); look("read", 2); }
    puts("case: shared memory"); map(8, 3, MAP_SHARED | MAP_ANONYMOUS, -1); fill(8); adv("install", A + 2 * PG, 2 * PG, IN); if (!fork()) { look("child", 5); _exit(0); } wait(0); look("read", 5); adv("REMOVE", A, 8 * PG, MADV_REMOVE); look("read", 5); adv("remove", A, 8 * PG, OUT); look("read", 5);
    puts("case: running code"); map(8, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1); fill(8); adv("install", A + 2 * PG, PG, IN); printf("  in a guard %d, in data %d, past it %d\n", run(A + 2 * PG), run(A), run(A + 3 * PG)); mprotect(A, 8 * PG, 0); printf("  no access: in a guard %d, else %d\n", run(A + 2 * PG), run(A));
    puts("case: special mappings"); { FILE *f = fopen("/proc/self/maps", "r"); char l[256]; unsigned long a, b; while (fgets(l, 256, f)) if (sscanf(l, "%lx-%lx", &a, &b) == 2 && (strstr(l, "[vdso]") || strstr(l, "[vvar]"))) adv(strstr(l, "[vdso]") ? "vdso" : "vvar", (char *)a, PG, IN); fclose(f); }
    puts("case: grown stack"); map(20, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1); adv("install at its bottom", A, PG, IN); look("read", 2);
    fflush(stdout); _exit(0);
}
