// The vDSO runs in user mode: its calls work under a seccomp filter that
// denies the time syscalls (other clocks fall back to them), agree with
// the syscalls, follow the wall clock and time namespaces; getcpu matches
// the CPUNODE segment limit and TSC_AUX.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void *sym(const char *want) {
    uintptr_t base = getauxval(AT_SYSINFO_EHDR);
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(base + eh->e_phoff);
    const Elf64_Dyn *dyn = NULL;
    uintptr_t vaddr = 0;
    int load = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && !load) {
            vaddr = ph[i].p_vaddr;
            load = 1;
        }
        if (ph[i].p_type == PT_DYNAMIC)
            dyn = (const Elf64_Dyn *)(base + ph[i].p_offset);
    }
    uintptr_t bias = base - vaddr;
    const char *str = NULL;
    const Elf64_Sym *st = NULL;
    const uint32_t *hash = NULL;
    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        if (d->d_tag == DT_STRTAB)
            str = (const char *)(bias + d->d_un.d_ptr);
        else if (d->d_tag == DT_SYMTAB)
            st = (const Elf64_Sym *)(bias + d->d_un.d_ptr);
        else if (d->d_tag == DT_HASH)
            hash = (const uint32_t *)(bias + d->d_un.d_ptr);
    }
    if (!hash)
        return NULL;
    for (uint32_t i = 1; i < hash[1]; i++)
        if (strcmp(str + st[i].st_name, want) == 0)
            return (void *)(bias + st[i].st_value);
    return NULL;
}

static int (*v_cgt)(clockid_t, struct timespec *);
static int (*v_gtod)(struct timeval *, struct timezone *);
static time_t (*v_time)(time_t *);
static int (*v_getcpu)(unsigned *, unsigned *, void *);
static int (*v_getres)(clockid_t, struct timespec *);

static int64_t ns(struct timespec t) { return t.tv_sec * 1000000000LL + t.tv_nsec; }
static int64_t sys_ns(int c) {
    struct timespec t;
    syscall(SYS_clock_gettime, c, &t);
    return ns(t);
}
static int64_t v_ns(int c) {
    struct timespec t;
    v_cgt(c, &t);
    return ns(t);
}

static void deny_time_syscalls(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_gettimeofday, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_time, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getcpu, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_getres, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    };
    struct sock_fprog p = {sizeof f / sizeof f[0], f};
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p))
        printf("seccomp failed %d\n", errno);
}

static const char *r(int x) { return x == 0 ? "0" : x == -EPERM ? "-EPERM" : x == -EINVAL ? "-EINVAL" : "other"; }

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    v_cgt = sym("__vdso_clock_gettime");
    v_gtod = sym("__vdso_gettimeofday");
    v_time = sym("__vdso_time");
    v_getcpu = sym("__vdso_getcpu");
    v_getres = sym("__vdso_clock_getres");
    printf("symbols %d\n", v_cgt && v_gtod && v_time && v_getcpu && v_getres);

    // 1. vDSO and syscall clocks interleave in order.
    int clocks[] = {CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_BOOTTIME, CLOCK_TAI};
    for (unsigned c = 0; c < sizeof clocks / sizeof clocks[0]; c++) {
        int ok = 1;
        for (int i = 0; i < 2000; i++) {
            int64_t a = v_ns(clocks[c]), b = sys_ns(clocks[c]), d = v_ns(clocks[c]);
            ok &= a <= b && b <= d;
        }
        printf("clock %d ordered %d\n", clocks[c], ok);
    }
    // Coarse clocks: never ahead of the precise one.
    int64_t pc = v_ns(CLOCK_MONOTONIC_COARSE), pm = v_ns(CLOCK_MONOTONIC);
    printf("coarse not ahead %d\n", pc <= pm);
    struct timespec rs;
    for (int c = 0; c <= 11; c++) {
        int vr = v_getres(c, &rs);
        int64_t v = vr ? -1 : ns(rs);
        struct timespec ss;
        long sr = syscall(SYS_clock_getres, c, &ss);
        printf("getres %d: vdso %s %lld sys %ld %lld\n", c, r(vr), (long long)v, sr, sr ? -1LL : (long long)ns(ss));
    }

    // 2. getcpu: the CPUNODE limit and TSC_AUX, on each CPU.
    int ncpu = sysconf(_SC_NPROCESSORS_ONLN), agree = 0;
    for (int cpu = 0; cpu < ncpu && cpu < 64; cpu++) {
        cpu_set_t s;
        CPU_ZERO(&s);
        CPU_SET(cpu, &s);
        if (sched_setaffinity(0, sizeof s, &s))
            continue;
        unsigned c = 99, n = 99, lim = 0, aux = 0;
        v_getcpu(&c, &n, NULL);
        unsigned sel = 0x7b;
        __asm__ volatile("lsl %1, %0" : "=r"(lim) : "r"(sel));
        __asm__ volatile("rdtscp" : "=c"(aux) : : "rax", "rdx");
        unsigned sc = 99;
        syscall(SYS_getcpu, &sc, NULL, NULL);
        agree += c == (unsigned)cpu && sc == c && n == 0 && lim == (unsigned)cpu && aux == (unsigned)cpu;
    }
    printf("getcpu, lsl 0x7b, rdtscp agree on every cpu %d\n", agree == ncpu);
    cpu_set_t all;
    CPU_ZERO(&all);
    CPU_SET(0, &all);
    CPU_SET(1, &all);
    sched_setaffinity(0, sizeof all, &all);

    // 3. Under a filter denying the time syscalls.
    pid_t p = fork();
    if (p == 0) {
        deny_time_syscalls();
        struct timespec t;
        int cs[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11};
        for (unsigned i = 0; i < sizeof cs / sizeof cs[0]; i++)
            printf("seccomp clock_gettime %d: %s\n", cs[i], r(v_cgt(cs[i], &t)));
        struct timeval tv;
        struct timezone tz = {77, 77};
        printf("seccomp gettimeofday: %s\n", r(v_gtod(&tv, NULL)));
        int tr = v_gtod(&tv, &tz);
        printf("seccomp gettimeofday tz: %s minuteswest %d dst %d\n", r(tr), tz.tz_minuteswest, tz.tz_dsttime);
        printf("seccomp time: %d\n", v_time(NULL) > 1000000000);
        unsigned c, n;
        printf("seccomp getcpu: %s\n", r(v_getcpu(&c, &n, NULL)));
        printf("seccomp getres 1: %s getres 2: %s\n", r(v_getres(1, &t)), r(v_getres(2, &t)));
        printf("seccomp libc clock_gettime: %d\n", clock_gettime(CLOCK_MONOTONIC, &t));
        _exit(0);
    }
    waitpid(p, NULL, 0);

    // 4. The wall clock steps; the timezone shows.
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    struct timespec later = {now.tv_sec + 100000, now.tv_nsec};
    printf("settime: %d\n", clock_settime(CLOCK_REALTIME, &later));
    int64_t d = v_ns(CLOCK_REALTIME) - ns(now);
    printf("vdso after step: +100000s %d\n", d >= 100000000000000LL && d < 100001000000000LL);
    struct timeval tvn;
    gettimeofday(&tvn, NULL);
    struct timezone z = {-60, 0};
    printf("settimeofday tz: %d\n", settimeofday(NULL, &z));
    struct timezone zz = {0, 9};
    v_gtod(&tvn, &zz);
    printf("vdso tz: %d %d\n", zz.tz_minuteswest, zz.tz_dsttime);
    clock_gettime(CLOCK_REALTIME, &now);
    struct timespec back = {now.tv_sec - 100000, now.tv_nsec};
    clock_settime(CLOCK_REALTIME, &back);
    struct timezone z0 = {0, 0};
    settimeofday(NULL, &z0);

    // 5. A time namespace's offsets.
    int64_t m0 = v_ns(CLOCK_MONOTONIC), b0 = v_ns(CLOCK_BOOTTIME);
    if (unshare(CLONE_NEWTIME)) {
        printf("unshare time: %d\n", errno);
    } else {
        int fd = open("/proc/self/timens_offsets", O_WRONLY);
        const char *o = "monotonic 1000 0\nboottime 2000 0\n";
        printf("offsets: %d\n", (int)write(fd, o, strlen(o)) == (int)strlen(o));
        close(fd);
        printf("own ns unchanged %d\n", v_ns(CLOCK_MONOTONIC) - m0 < 1000000000LL);
        p = fork();
        if (p == 0) {
            int64_t m = v_ns(CLOCK_MONOTONIC), b = v_ns(CLOCK_BOOTTIME), sm = sys_ns(CLOCK_MONOTONIC);
            printf("child mono +1000s %d boot +2000s %d syscall agrees %d\n",
                   m - m0 >= 1000000000000LL && m - m0 < 1001000000000LL,
                   b - b0 >= 2000000000000LL && b - b0 < 2001000000000LL, sm >= m && sm - m < 100000000);
            p = fork();
            if (p == 0) {
                int64_t g = v_ns(CLOCK_MONOTONIC);
                printf("grandchild mono +1000s %d\n", g - m0 >= 1000000000000LL && g - m0 < 1001000000000LL);
                _exit(0);
            }
            waitpid(p, NULL, 0);
            _exit(0);
        }
        waitpid(p, NULL, 0);
    }
    printf("TEST PASS vdsouser\n");
    return 0;
}
