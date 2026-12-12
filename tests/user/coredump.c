// Core dumps: RLIMIT_CORE, dumpability, core_pattern/core_uses_pid, and
// the ELF core's notes (threads' registers, siginfo, auxv, files) and
// memory.
#define _GNU_SOURCE
#include <cpuid.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                         \
    do {                                                                                 \
        if (!(c)) {                                                                      \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);        \
            fails++;                                                                     \
        }                                                                                \
    } while (0)

static void put(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    CHECK(fd >= 0 && write(fd, s, strlen(s)) == (ssize_t)strlen(s));
    close(fd);
}

static void *idle(void *a) {
    (void)a;
    for (;;) pause();
    return 0;
}

static volatile uint64_t *marker, *shanon, *shfile;
static char comm[32], exe[256];

static unsigned xsize; // XSAVE area size when AVX is enabled, else 0

__attribute__((noinline)) static void crash(void) {
    // ymm7 all ones: the core's NT_X86_XSTATE shows it.
    if (xsize) __asm__ volatile("vpcmpeqd %%ymm7, %%ymm7, %%ymm7" ::: "xmm7");
    volatile int *volatile p = (int *)0x10;
    *p = 1;
}

// Fork a child that runs `how` and dies; its wait status.
static int die(int how) {
    pid_t c = fork();
    if (c == 0) {
        if (how == 1) prctl(PR_SET_DUMPABLE, 0);
        if (how == 2) abort();
        pthread_t th;
        pthread_create(&th, 0, idle, 0);
        usleep(10000);
        crash();
        _exit(99);
    }
    int st;
    CHECK(waitpid(c, &st, 0) == c);
    return st;
}

static char *slurp(const char *path, size_t *len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    struct stat s;
    fstat(fd, &s);
    char *b = malloc(s.st_size);
    size_t n = 0;
    while (n < (size_t)s.st_size) {
        ssize_t k = read(fd, b + n, s.st_size - n);
        if (k <= 0) break;
        n += k;
    }
    close(fd);
    *len = n;
    return b;
}

static int exists(const char *p) {
    struct stat s;
    return stat(p, &s) == 0;
}

// Check the core file of `pid` (killed by SIGSEGV at 0x10, two threads).
static void check_core(const char *path, pid_t pid) {
    size_t len;
    char *b = slurp(path, &len);
    CHECK(b != 0);
    if (!b) return;
    struct stat s;
    CHECK(stat(path, &s) == 0 && (s.st_mode & 0777) == 0600 && s.st_uid == getuid());
    Elf64_Ehdr *e = (void *)b;
    CHECK(memcmp(e->e_ident, ELFMAG, 4) == 0 && e->e_type == ET_CORE && e->e_machine == EM_X86_64);
    Elf64_Phdr *ph = (void *)(b + e->e_phoff);
    int xstate = 0, layouts = 0;
    int prstatus = 0, fp = 0, psinfo = 0, sinfo = 0, auxv = 0, files = 0, found = 0;
    for (int i = 0; i < e->e_phnum; i++) {
        CHECK(ph[i].p_offset + ph[i].p_filesz <= len);
        if (ph[i].p_type == PT_NOTE) {
            char *n = b + ph[i].p_offset, *end = n + ph[i].p_filesz;
            while (n < end) {
                Elf64_Nhdr *h = (void *)n;
                char *d = n + sizeof *h + ((h->n_namesz + 3) & ~3);
                CHECK(strcmp(n + sizeof *h, "CORE") == 0 || strcmp(n + sizeof *h, "LINUX") == 0);
                if (h->n_type == NT_PRSTATUS) {
                    struct elf_prstatus_t {
                        int signo, code, err;
                        short cursig;
                        unsigned long pend, hold;
                        int pid, ppid, pgrp, sid;
                        long t[8];
                        unsigned long regs[27];
                        int fpvalid;
                    } *p = (void *)d;
                    CHECK(h->n_descsz == 336 && p->cursig == SIGSEGV);
                    if (prstatus++ == 0) {
                        CHECK(p->pid == pid && p->ppid == getpid());
                        CHECK(p->regs[16] == (unsigned long)crash || p->regs[16] - (unsigned long)crash < 64);
                    } else {
                        CHECK(p->pid != pid && p->pid > 0);
                    }
                }
                if (h->n_type == NT_PRPSINFO) {
                    psinfo++;
                    CHECK(h->n_descsz == 136 && strcmp(d + 40, comm) == 0);
                    CHECK(strncmp(d + 56, exe, strlen(exe)) == 0);
                    CHECK(*(int *)(d + 24) == pid);
                }
                if (h->n_type == NT_SIGINFO) {
                    siginfo_t *si = (void *)d;
                    sinfo++;
                    CHECK(si->si_signo == SIGSEGV && si->si_code == SEGV_MAPERR &&
                          si->si_addr == (void *)0x10);
                }
                if (h->n_type == NT_AUXV) {
                    auxv++;
                    unsigned long *a = (void *)d;
                    int pg = 0;
                    for (unsigned j = 0; j < h->n_descsz / 16; j++)
                        pg |= a[2 * j] == AT_PAGESZ && a[2 * j + 1] == 4096;
                    CHECK(pg);
                }
                if (h->n_type == NT_FILE) {
                    files++;
                    unsigned long *f = (void *)d;
                    CHECK(f[0] >= 1 && f[1] == 4096);
                    // The executable is among the names.
                    CHECK(memmem(d, h->n_descsz, exe, strlen(exe)) != 0);
                }
                // NT_X86_XSAVE_LAYOUT, including on older libc headers.
                if (h->n_type == 0x205) {
                    layouts++;
                    CHECK(h->n_namesz == 6 && !memcmp(n + sizeof *h, "LINUX", 6));
                    uint32_t lo, hi;
                    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
                    uint64_t mask = lo | ((uint64_t)hi << 32);
                    unsigned a7,b7,c7,d7;
                    __cpuid_count(7, 0, a7, b7, c7, d7);
                    if (b7 & (1u << 14)) CHECK((mask & 0x18) == 0x18);
                    unsigned off = 0;
                    for (unsigned bit = 2; bit < 64; bit++) {
                        if (!(mask & (1ULL << bit))) continue;
                        unsigned size, offset, c, unused;
                        __cpuid_count(0xd, bit, size, offset, c, unused);
                        uint32_t record[4] = {bit, size, offset, 0};
                        CHECK(off + sizeof record <= h->n_descsz &&
                              !memcmp(d + off, record, sizeof record));
                        off += sizeof record;
                    }
                    CHECK(off == h->n_descsz);
                    printf("xsave layout %u bytes, area %u, mask %#llx\n",
                           off, xsize, (unsigned long long)mask);
                }
                if (h->n_type == NT_X86_XSTATE) {
                    // Per thread, named LINUX, XCR0 at byte 464; the
                    // faulting thread's ymm7 upper half (AVX area at 576).
                    CHECK(strcmp(n + sizeof *h, "LINUX") == 0 && h->n_descsz == xsize);
                    uint64_t xcr0;
                    memcpy(&xcr0, d + 464, 8);
                    CHECK((xcr0 & 7) == 7);
                    if (xstate++ == 0)
                        for (int k = 0; k < 16; k++) CHECK((uint8_t)d[576 + 7 * 16 + k] == 0xff);
                }
                if (h->n_type == NT_FPREGSET) {
                    fp++;
                    CHECK(h->n_descsz == 512);
                }
                n = d + ((h->n_descsz + 3) & ~3);
            }
        }
        if (ph[i].p_type != PT_LOAD) continue;
        // Private and shared anonymous memory is dumped; a shared file
        // mapping is not.
        uint64_t a = (uintptr_t)marker, sa = (uintptr_t)shanon, sf = (uintptr_t)shfile;
        if (a >= ph[i].p_vaddr && a + 8 <= ph[i].p_vaddr + ph[i].p_filesz) {
            found |= 1;
            CHECK(*(uint64_t *)(b + ph[i].p_offset + (a - ph[i].p_vaddr)) == 0x1122334455667788);
        }
        if (sa >= ph[i].p_vaddr && sa + 8 <= ph[i].p_vaddr + ph[i].p_filesz) {
            found |= 2;
            CHECK(*(uint64_t *)(b + ph[i].p_offset + (sa - ph[i].p_vaddr)) == 0x99aabbccddeeff00);
        }
        if (sf >= ph[i].p_vaddr && sf < ph[i].p_vaddr + ph[i].p_memsz) {
            found |= 4;
            CHECK(ph[i].p_filesz == 0);
        }
    }
    CHECK(prstatus == 2 && fp == 2 && psinfo == 1 && sinfo == 1 && auxv == 1 && files == 1);
    CHECK(xstate == (xsize ? 2 : 0));
    if (xsize) CHECK(layouts == 1);
    CHECK(found == 7);
    free(b);
}

// Whether the core at `path` holds the stack marker at `addr`: 1 if its
// value is there, 0 if the address is dumped otherwise, -1 if not dumped.
static int core_word(const char *path, uint64_t addr) {
    size_t len;
    char *b = slurp(path, &len);
    if (!b || len < sizeof(Elf64_Ehdr)) return -1;
    Elf64_Ehdr *e = (void *)b;
    Elf64_Phdr *ph = (void *)(b + e->e_phoff);
    int r = -1;
    for (int i = 0; i < e->e_phnum && (char *)&ph[i + 1] <= b + len; i++)
        if (ph[i].p_type == PT_LOAD && addr >= ph[i].p_vaddr &&
            addr + 8 <= ph[i].p_vaddr + ph[i].p_filesz &&
            ph[i].p_offset + (addr - ph[i].p_vaddr) + 8 <= len)
            r = *(uint64_t *)(b + ph[i].p_offset + (addr - ph[i].p_vaddr)) == 0xfeedfacecafebeef;
    free(b);
    return r;
}

int main(int argc, char **argv) {
    (void)argc;
    volatile uint64_t stackmark = 0xfeedfacecafebeef;
    unsigned ca, cb, cc, cd;
    __cpuid(1, ca, cb, cc, cd);
    if ((cc & (1 << 28)) && (cc & (1 << 27))) {
        __cpuid_count(0xd, 0, ca, cb, cc, cd);
        xsize = cb;
    }
    setvbuf(stdout, 0, _IONBF, 0);
    snprintf(exe, sizeof exe, "%s", argv[0]);
    int cf = open("/proc/self/comm", O_RDONLY);
    CHECK(cf >= 0 && read(cf, comm, sizeof comm - 1) > 0);
    close(cf);
    comm[strcspn(comm, "\n")] = 0;
    alarm(60);
    CHECK(chdir("/tmp") == 0);
    marker = malloc(8);
    *marker = 0x1122334455667788;
    shanon = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shanon != MAP_FAILED);
    *shanon = 0x99aabbccddeeff00;
    int sfd = open("/tmp/shared.bin", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(sfd >= 0 && ftruncate(sfd, 4096) == 0);
    shfile = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    CHECK(shfile != MAP_FAILED);
    *shfile = 0x77;
    close(sfd);
    char name[64];

    // RLIMIT_CORE 0 (the default): no core.
    struct rlimit rl = {0, RLIM_INFINITY};
    CHECK(setrlimit(RLIMIT_CORE, &rl) == 0);
    put("/proc/sys/kernel/core_pattern", "core");
    int st = die(0);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV && !WCOREDUMP(st));
    CHECK(!exists("core"));

    // Unlimited: a core named by core_pattern.
    rl.rlim_cur = RLIM_INFINITY;
    CHECK(setrlimit(RLIMIT_CORE, &rl) == 0);
    put("/proc/sys/kernel/core_pattern", "core.%p.%e.%s");
    pid_t c = fork();
    if (c == 0) {
        pthread_t th;
        pthread_create(&th, 0, idle, 0);
        usleep(10000);
        crash();
        _exit(99);
    }
    CHECK(waitpid(c, &st, 0) == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV && WCOREDUMP(st));
    snprintf(name, sizeof name, "core.%d.%s.11", c, comm);
    check_core(name, c);
    unlink(name);
    puts("core ok");

    // core_uses_pid appends ".PID" when the pattern has no %p; an old file
    // of that name is replaced.
    put("/proc/sys/kernel/core_pattern", "core");
    put("/proc/sys/kernel/core_uses_pid", "1");
    c = fork();
    if (c == 0) abort();
    snprintf(name, sizeof name, "core.%d", c);
    CHECK(waitpid(c, &st, 0) == c && WTERMSIG(st) == SIGABRT && WCOREDUMP(st));
    CHECK(exists(name) && !exists("core"));
    unlink(name);
    put("/proc/sys/kernel/core_uses_pid", "0");
    int fd = open("core", O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0 && write(fd, "old", 3) == 3);
    close(fd);
    st = die(2);
    CHECK(WTERMSIG(st) == SIGABRT && WCOREDUMP(st));
    struct stat s;
    CHECK(stat("core", &s) == 0 && s.st_size > 4096 && (s.st_mode & 0777) == 0600);
    unlink("core");

    // Not dumpable: no core.
    st = die(1);
    CHECK(WTERMSIG(st) == SIGSEGV && !WCOREDUMP(st) && !exists("core"));

    // Too small a limit: a partial file, still reported as dumped (Linux).
    rl.rlim_cur = 8192;
    CHECK(setrlimit(RLIMIT_CORE, &rl) == 0);
    st = die(0);
    CHECK(WTERMSIG(st) == SIGSEGV && WCOREDUMP(st));
    CHECK(stat("core", &s) == 0 && s.st_size <= 8192);
    unlink("core");
    // RLIMIT_CORE charges bytes written, not offsets (Linux): with a large
    // untouched mapping below the stack, a 32 MiB limit still has room for
    // the stack; 8 KiB does not.
    void *big = mmap(0, 1UL << 30, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    CHECK(big != MAP_FAILED && (uintptr_t)big < (uintptr_t)&stackmark);
    rl.rlim_cur = 32 << 20;
    CHECK(setrlimit(RLIMIT_CORE, &rl) == 0);
    st = die(0);
    CHECK(WTERMSIG(st) == SIGSEGV && WCOREDUMP(st));
    CHECK(stat("core", &s) == 0 && s.st_blocks * 512 <= (16 << 20));
    CHECK(core_word("core", (uintptr_t)&stackmark) == 1);
    unlink("core");
    rl.rlim_cur = 8192;
    CHECK(setrlimit(RLIMIT_CORE, &rl) == 0);
    st = die(0);
    CHECK(WTERMSIG(st) == SIGSEGV && WCOREDUMP(st));
    CHECK(stat("core", &s) == 0 && s.st_blocks * 512 <= 16384);
    CHECK(core_word("core", (uintptr_t)&stackmark) != 1);
    unlink("core");
    munmap(big, 1UL << 30);
    puts("limits ok");

    if (fails == 0) puts("TEST PASS coredump");
    return fails != 0;
}
