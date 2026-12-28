// What Linux keeps with the memory and not the process: processes that share
// memory share it, a fork copies it, an exec keeps some of it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <elf.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#define PR_GET_MDWE 66
#endif
#define E(r) ({ errno = 0; long r_ = (r); errno ? -errno : (int)r_; })
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char sk[65536] __attribute__((aligned(16))); static int what; static volatile int step;
static void until(int n) { for (int i = 0; step < n && i < 20000; i++) usleep(500); }
static const char *get(int pid, const char *f) { static char r[4][100]; static int n; char *b = r[n++ % 4], p[60]; sprintf(p, "/proc/%d/%s", pid, f); int d = open(p, O_RDONLY), l = read(d, b, 99); close(d); b[l > 0 ? l : 0] = 0; b[strcspn(b, "\n")] = 0; return b; }
static int put(const char *f, const char *s) { int d = open(f, O_WRONLY), r = E(write(d, s, strlen(s))); close(d); return r; }
static const char *wx(void) { void *p = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); int r = E(mprotect(p, 4096, 5)); munmap(p, 4096); return oks(r); }
static void state(int pid) {
    printf(" mdwe %d", prctl(PR_GET_MDWE, 0, 0, 0, 0)), printf(" write-to-exec %s", wx()), printf(" thp-off %d", prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0)), printf(" merge %d", E(prctl(PR_GET_MEMORY_MERGE, 0, 0, 0, 0)));
    printf(" filter %s", get(pid, "coredump_filter")), printf(" oom %s", get(pid, "oom_score_adj")), printf(" oom_adj %s", get(pid, "oom_adj")); char n[17]; prctl(PR_GET_NAME, n); printf(" slack %d", prctl(PR_GET_TIMERSLACK)); printf(" dumpable %d\n", prctl(PR_GET_DUMPABLE)); fflush(stdout);
}
static void set(void) {
    int r = 0; switch (what) {
    case 0: r = E(prctl(PR_SET_MDWE, 1, 0, 0, 0)); break;
    case 1: r = E(prctl(PR_SET_MDWE, 3, 0, 0, 0)); break;
    case 2: r = E(prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0)); break;
    case 3: r = E(prctl(PR_SET_MEMORY_MERGE, 1, 0, 0, 0)); break;
    case 4: r = put("/proc/self/coredump_filter", "0x7f"); break;
    case 5: r = put("/proc/self/oom_score_adj", "300"); break;
    case 6: r = E(prctl(PR_SET_TIMERSLACK, 12345)); break;
    }
    if (r < 0) printf("  set: %s\n", oks(r)), fflush(stdout);
}
static int kid(void *x) { set(); step = 2; if (x) until(3); _exit(0); }
static int late(void *x) { until(1), printf("  the other after:"), state(getpid()), _exit(0); }
static int execs(void *x) { set(), execl("/proc/self/exe", "x", "show", NULL), _exit(1); }
static int oom(int pid, const char *v) { char p[60]; sprintf(p, "/proc/%d/oom_score_adj", pid); return put(p, v); }
static volatile int kpid;
static int adj(void *x) { long how = (long)x; if (how & 1) oom(getpid(), "300"); kpid = getpid(), step = 1; if (how & 2) _exit(0); until(2); _exit(0); }
static int borrower(void *x) { clone(adj, sk + 30000, CLONE_VM | CLONE_VFORK | SIGCHLD, x); if ((long)x & 2) step = 1, until(2); _exit(0); }
// A program of one page that may be written and executed, and exits with 7.
static void tiny(const char *f, int fl, int bss) {
    struct { Elf64_Ehdr h; Elf64_Phdr p, q; unsigned char code[16]; } x = {0};
    memcpy(x.h.e_ident, ELFMAG, 4), x.h.e_ident[4] = 2, x.h.e_ident[5] = 1, x.h.e_ident[6] = 1, x.h.e_type = ET_EXEC, x.h.e_machine = EM_X86_64, x.h.e_version = 1;
    x.h.e_entry = 0x10000000 + (long)((char *)x.code - (char *)&x), x.h.e_phoff = sizeof x.h, x.h.e_ehsize = sizeof x.h, x.h.e_phentsize = sizeof x.p, x.h.e_phnum = bss ? 2 : 1;
    x.p = (Elf64_Phdr){PT_LOAD, fl, 0, 0x10000000, 0x10000000, sizeof x, sizeof x, 4096}; x.q = (Elf64_Phdr){PT_LOAD, 7, 0, 0x10010000, 0x10010000, 0, 4096, 4096}; if (bss > 1) x.q = x.p, x.q.p_flags = 7, x.q.p_vaddr = 0x10010000, x.q.p_filesz = 16, x.q.p_memsz = 9000;
    memcpy(x.code, "\xbf\x07\0\0\0\xb8\x3c\0\0\0\x0f\x05", 12);
    int o = open(f, O_CREAT | O_WRONLY, 0755); write(o, &x, sizeof x), close(o);
}
int main(int c, char **v) {
    if (c > 1) { printf("  after an exec:"), state(getpid()), _exit(0); }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    static const char *const n[] = {"no new executable memory", "the same, not inherited", "no huge pages", "merging", "core dump filter", "oom_score_adj", "timer slack"}; int st;
    puts("case: at first"), printf("  main:"), state(getpid());
    for (what = 0; what < 7; what++) {
        printf("case: %s\n", n[what]), fflush(stdout);
        for (int j = 0; j < 5; j++) {
            int u = fork(); if (!u) {
                step = 0; int k; static const char *const h[] = {"a clone sets it", "a vfork child sets it", "a fork sets it", "the parent sets it", "a vfork child sets it and execs"};
                if (j == 0) k = clone(kid, sk + 65000, CLONE_VM | SIGCHLD, 0), until(2);
                if (j == 1) k = clone(kid, sk + 65000, CLONE_VM | CLONE_VFORK | SIGCHLD, 0);
                if (j == 2) { k = fork(); if (!k) kid(0); }
                if (j == 3) k = clone(late, sk + 65000, CLONE_VM | SIGCHLD, 0), set(), step = 1;
                if (j == 4) k = clone(execs, sk + 65000, CLONE_VM | CLONE_VFORK | SIGCHLD, 0);
                waitpid(k, &st, 0), printf("  %s:", h[j]), state(getpid()), _exit(0);
            }
            waitpid(u, &st, 0);
        }
    }
    puts("case: oom_score_adj reaches"), fflush(stdout);
    static const char *const h[] = {"a vfork child, written to its parent", "a vfork child with its own", "a vfork child that ended, written to it", "a clone, written to it", "a clone that ended, written to it", "a clone that ended, written to its parent"};
    for (int j = 0; j < 6; j++) {
        int u = fork(); if (!u) {
            step = 0; long how = j == 1 ? 1 : j == 2 || j > 3 ? 2 : 0;
            int k = clone(j < 3 ? borrower : adj, sk + 65000, CLONE_VM | SIGCHLD, (void *)how); until(1), usleep(50000);
            int up = j < 3 ? k : getpid(); oom(j == 2 || j == 3 || j == 4 ? kpid : up, "500");
            printf("  %s: child %s, parent %s", h[j], get(kpid, "oom_score_adj"), get(up, "oom_score_adj")); if (j < 3) printf(", grandparent %s", get(getpid(), "oom_score_adj"));
            step = 2, waitpid(k, &st, 0), puts(""), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("case: no new executable memory, by other ways"), fflush(stdout); mkdir("/tmp", 0777), tiny("/tmp/rwx", 7, 0), tiny("/tmp/rx", 5, 0), tiny("/tmp/wx", 3, 0), tiny("/tmp/bss", 5, 1), tiny("/tmp/data", 5, 2);
    for (int j = 0; j < 3; j++) {
        int u = fork(); if (!u) {
            int id = shmget(IPC_PRIVATE, 8192, 0777 | IPC_CREAT); if (j) prctl(PR_SET_MDWE, j == 1 ? 1 : 3, 0, 0, 0); static const char *const w[] = {"off", "on", "on, not inherited"}; printf("  %s:", w[j]);
            static const struct { const char *n; int f; } a[] = {{"rw", 0}, {"rwx", SHM_EXEC}, {"rx", SHM_EXEC | SHM_RDONLY}};
            for (int i = 0; i < 3; i++) { void *p = shmat(id, 0, a[i].f); printf(" shmat %s %s", a[i].n, p == (void *)-1 ? strerrorname_np(errno) : "ok"); if (p != (void *)-1) printf(" then exec %s", oks(E(mprotect(p, 4096, 5)))); }
            void *at = mmap(0, 8192, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); printf(" at a mapping %s", shmat(id, at, SHM_EXEC) == (void *)-1 ? strerrorname_np(errno) : "ok"); printf(" replacing it %s", shmat(id, at, SHM_EXEC | SHM_REMAP) == (void *)-1 ? strerrorname_np(errno) : "ok"); printf(" unaligned %s", shmat(id, at + 5, SHM_EXEC) == (void *)-1 ? strerrorname_np(errno) : "ok"); printf(" too high %s", shmat(id, (void *)0x7ffffffff000, SHM_EXEC) == (void *)-1 ? strerrorname_np(errno) : "ok"); munmap(at, 4096); printf(" then there %s", oks(E(msync(at, 4096, MS_ASYNC))));
            shmctl(id, IPC_RMID, 0); static const char *const f[] = {"/tmp/rwx", "/tmp/rx", "/tmp/wx", "/tmp/bss", "/tmp/data"}; fflush(stdout);
            for (int i = 0; i < 5; i++) { int k = fork(); if (!k) execl(f[i], "x", NULL), printf(" (%m)"), fflush(stdout), _exit(1); waitpid(k, &st, 0), printf(" program %s %s %d", f[i] + 5, WIFEXITED(st) ? "exits" : "killed", WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st)), fflush(stdout); }
            void *p = mmap(0, 4096, 7, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); printf(", mmap rwx %s", p == (void *)-1 ? strerrorname_np(errno) : "ok"); p = mmap(0, 4096, 5, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); printf(" rx %s", p == (void *)-1 ? strerrorname_np(errno) : "ok"); printf(" rx to rx %s", oks(E(mprotect(p, 4096, 5)))); printf(" rx to rwx %s\n", oks(E(mprotect(p, 4096, 7)))); fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("TEST PASS mmshare"), fflush(stdout);
}
