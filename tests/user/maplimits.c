// Limits on mappings: their number, the lowest address, and advice on locked or another's memory.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define A 0x200000000ul
typedef unsigned long ul;
static const char *res(long r) { return r == -1 ? strerrorname_np(errno) : "ok"; }
static void put(const char *p, const char *v) { int f = open(p, O_WRONLY); if (f < 0 || write(f, v, strlen(v)) < 0) printf("  %s: %m\n", p); close(f); }
static int count(void) { char b[65536]; int n = 0, r, f = open("/proc/self/maps", 0); while ((r = read(f, b, sizeof b)) > 0) for (int i = 0; i < r; i++) n += b[i] == '\n'; close(f); return n - 1; /* [vsyscall] */ }
static void drop(void) { setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000); }
static void low(const char *who) {
    printf("  %s:", who); static const ul at[] = {0, 4096, 61440, 65536}; for (int i = 0; i < 4; i++) { void *p = mmap((void *)at[i], 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); printf(" %lx %s", at[i], res((long)p)); if (p != MAP_FAILED) munmap(p, 4096); }
    void *p = mmap((void *)4096, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); printf(", asked for 1000 %s", p == MAP_FAILED ? res(-1) : p == (void *)4096 ? "there" : "elsewhere"); if (p != MAP_FAILED) munmap(p, 4096);
    p = mmap((void *)4096, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0); printf(", the low 2 GB %s", p == MAP_FAILED ? res(-1) : p == (void *)4096 ? "there" : "elsewhere");
    mmap((void *)A, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); printf(", mremap to 1000 %s", res(syscall(SYS_mremap, A, 4096, 4096, 3, 4096))); int id = shmget(IPC_PRIVATE, 4096, 0600 | IPC_CREAT); printf(", shmat at 1000 %s\n", res((long)shmat(id, (void *)4096, 0))); shmctl(id, IPC_RMID, 0);
}
// A program without segments, whose interpreter grows the heap: 1 if it starts at 0, 2 if it grew, 4 if it can be written.
#include <elf.h>
#include <sys/personality.h>
asm(".text\ncode: xor %edi,%edi\n mov $12,%eax\n syscall\n mov %rax,%rbx\n xor %ebp,%ebp\n test %rbx,%rbx\n jnz 1f\n or $1,%ebp\n1: lea 0x3000(%rbx),%rdi\n mov $12,%eax\n syscall\n cmp %rax,%rdi\n jne 2f\n or $2,%ebp\n movb $1,0x1000(%rbx)\n or $4,%ebp\n2: mov %ebp,%edi\n mov $60,%eax\n syscall\ncode_end:\n");
extern char code[], code_end[];
static void elf(const char *path, int interp) {
    static char f[8192]; memset(f, 0, sizeof f); Elf64_Ehdr *e = (void *)f; Elf64_Phdr *h = (void *)(f + 64); memcpy(e->e_ident, "\177ELF\2\1\1", 7); e->e_type = ET_EXEC, e->e_machine = 62, e->e_version = 1, e->e_phoff = 64, e->e_ehsize = 64, e->e_phentsize = 56, e->e_phnum = 1, e->e_entry = 0x700000000;
    if (interp) *h = (Elf64_Phdr){.p_type = PT_INTERP, .p_offset = 4096, .p_filesz = 5, .p_flags = 4}, strcpy(f + 4096, "/t/i"); else *h = (Elf64_Phdr){.p_type = PT_LOAD, .p_offset = 4096, .p_vaddr = 0x700000000, .p_filesz = 4096, .p_memsz = 4096, .p_flags = 5, .p_align = 4096}, memcpy(f + 4096, code, code_end - code);
    int d = open(path, O_CREAT | O_WRONLY, 0755); write(d, f, sizeof f), close(d);
}
static void heap(const char *who) { int st, k; fflush(stdout); if (!(k = fork())) { if (*who == 'a') drop(); personality(ADDR_NO_RANDOMIZE); execl("/t/p", "p", NULL), _exit(99); } waitpid(k, &st, 0); printf("  %s: status %x\n", who, st); }
static const struct { int a; const char *n; } adv[] = {{0, "NORMAL"}, {1, "RANDOM"}, {3, "WILLNEED"}, {4, "DONTNEED"}, {8, "FREE"}, {10, "DONTFORK"}, {12, "MERGEABLE"}, {14, "HUGEPAGE"}, {16, "DONTDUMP"}, {18, "WIPEONFORK"}, {20, "COLD"}, {21, "PAGEOUT"}, {22, "POPULATE_READ"}, {23, "POPULATE_WRITE"}, {24, "DONTNEED_LOCKED"}, {25, "COLLAPSE"}, {102, "GUARD_INSTALL"}, {103, "GUARD_REMOVE"}, {99, "99"}};
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0); int st, k;
    puts("case: the lowest address"); fflush(stdout); if (!(k = fork())) low("root"), fflush(stdout), _exit(0); waitpid(k, &st, 0); if (!(k = fork())) drop(), low("a user"), fflush(stdout), _exit(0); waitpid(k, &st, 0);
    puts("case: the heap of a program without segments"); mkdir("/t", 0755), mount("t", "/t", "tmpfs", 0, 0), elf("/t/p", 1), elf("/t/i", 0); heap("root"), heap("a user");
    puts("case: at most 200 mappings"); put("/proc/sys/vm/max_map_count", "200"); fflush(stdout);
    if (!(k = fork())) {
        mmap((void *)A, 1 << 20, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); int n = 0; char *p; while ((p = mmap((void *)(0x300000000ul + n * 8192ul), 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)) != MAP_FAILED && n < 1000) n++; printf("  mmap %s, %d there\n", res((long)p), count());
#define T(what, x) do { long r = (long)(x); printf("  %s: %s", what, res(r)); printf(", %d there\n", count()); } while (0)
        T("one more, next to another", mmap((void *)0x300001000ul, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)); T("over another", mmap((void *)0x300004000ul, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)); T("mprotect the middle", mprotect((void *)(A + 65536), 4096, 1)); T("mprotect a whole one", mprotect((void *)0x300004000ul, 4096, 1)); T("munmap the middle", munmap((void *)(A + 65536), 4096)); T("munmap an end", munmap((void *)A, 4096)); T("munmap a whole one", munmap((void *)0x300004000ul, 4096)); T("munmap the middle", munmap((void *)(A + 65536), 4096)); T("munmap whole ones", munmap((void *)0x300008000ul, 32768)); T("mprotect the middle", mprotect((void *)(A + 131072), 4096, 1)); T("madvise the middle", madvise((void *)(A + 262144), 4096, 1)); T("mlock the middle", mlock((void *)(A + 327680), 4096)); T("mremap the middle", mremap((void *)(A + 393216), 4096, 8192, 1)); T("brk", sbrk(1 << 22)); T("mmap", mmap(0, 4096, 1, MAP_SHARED | MAP_ANONYMOUS, -1, 0)); int id = shmget(IPC_PRIVATE, 4096, 0600 | IPC_CREAT); T("shmat", shmat(id, 0, 0)); shmctl(id, IPC_RMID, 0); fflush(stdout), _exit(0);
    }
    waitpid(k, &st, 0); if (st) printf("  status %x\n", st); put("/proc/sys/vm/max_map_count", "65530");
    puts("case: advice on locked memory"); fflush(stdout); for (int i = 0; i < sizeof adv / sizeof *adv; i++) { if (!(k = fork())) { char *p = mmap((void *)A, 8192, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); *p = 5; mlock(p, 8192); printf("  %s: %s", adv[i].n, res(madvise(p, 8192, adv[i].a))); fflush(stdout); printf(", then %d\n", *p); fflush(stdout), _exit(0); } waitpid(k, &st, 0); if (st) printf(", then status %x\n", st), fflush(stdout); }
    puts("case: advice on another's memory"); int up[2], dn[2]; pipe(up), pipe(dn); fflush(stdout); char *p = mmap((void *)A, 8192, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); *p = 7; int t = fork(); if (!t) { close(dn[1]); char c; drop(); prctl(4, 1); write(up[1], "", 1); while (read(dn[0], &c, 1) == 1) c = *p, *p = 7, write(up[1], &c, 1); _exit(0); } char c; read(up[0], &c, 1);
    for (int w = 0; w < 3; w++) { printf(" %s\n", w == 0 ? "by root" : w == 1 ? "by its user" : "by its user, on itself"); fflush(stdout); for (int i = 0; i < sizeof adv / sizeof *adv; i++) { if (!(k = fork())) { if (w) drop(); int fd = syscall(SYS_pidfd_open, w == 2 ? getpid() : t, 0); struct iovec v = {p, 8192}; long r = syscall(SYS_process_madvise, fd, &v, 1, adv[i].a, 0); printf("  %s: %s\n", adv[i].n, res(r)); fflush(stdout), _exit(0); } waitpid(k, &st, 0); if (st) printf("  status %x\n", st), fflush(stdout); write(dn[1], "", 1), read(up[0], &c, 1); if (c != 7) printf("   it reads %d\n", c); } }
    close(dn[1]); puts("TEST PASS maplimits"); return 0;
}
