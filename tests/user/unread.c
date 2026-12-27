// A program that may be run but not read stays unread: by who traces the
// process, also when only its ELF interpreter can't be read; and the ids of
// an exec that may not gain any.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#define E(r) ({ errno = 0; long r_ = (r); errno ? -errno : r_ < 0 ? -1 : 0; })
static const char *oks(int r) { return r >= 0 ? "ok" : strerrorname_np(-r); }
static char b[70000]; static long word = 7;
static void user(int u) { setgroups(0, 0), setresgid(u, u, u), setresuid(u, u, u), prctl(PR_SET_DUMPABLE, 1); }
static void ids(const char *w) { uid_t r, e, s; gid_t g, h, i; getresuid(&r, &e, &s), getresgid(&g, &h, &i); printf("  %s: uid %d %d %d gid %d %d %d, dumpable %d, secure %ld\n", w, r, e, s, g, h, i, prctl(PR_GET_DUMPABLE), getauxval(AT_SECURE)), fflush(stdout); }
// The smallest program: exits with 7, or asks for the interpreter `in`.
static void tiny(const char *f, const char *in, int owner, int mode) {
    struct { Elf64_Ehdr h; Elf64_Phdr p[2]; char in[40]; unsigned char code[16]; } x = {0}; long base = in ? 0x10000000 : 0x20000000;
    memcpy(x.h.e_ident, ELFMAG, 4), x.h.e_ident[4] = 2, x.h.e_ident[5] = 1, x.h.e_ident[6] = 1, x.h.e_type = in ? ET_EXEC : ET_DYN, x.h.e_machine = EM_X86_64, x.h.e_version = 1;
    if (!in) base = 0; x.h.e_entry = base + (long)((char *)x.code - (char *)&x), x.h.e_phoff = sizeof x.h, x.h.e_ehsize = sizeof x.h, x.h.e_phentsize = sizeof(Elf64_Phdr), x.h.e_phnum = in ? 2 : 1;
    x.p[0] = (Elf64_Phdr){PT_LOAD, 5, 0, base, base, sizeof x, sizeof x, 4096}; if (in) strcpy(x.in, in), x.p[1] = (Elf64_Phdr){PT_INTERP, 4, (char *)x.in - (char *)&x, 0, 0, strlen(in) + 1, strlen(in) + 1, 1};
    memcpy(x.code, "\xbf\x07\0\0\0\xb8\x3c\0\0\0\x0f\x05", 12); int o = open(f, O_CREAT | O_WRONLY, 0755); write(o, &x, sizeof x), close(o), chown(f, owner, owner), chmod(f, mode);
}
int main(int c, char **v) {
    if (c > 1) { ids(v[1]); _exit(0); }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0), chmod("/tmp", 0777);
    if (fork()) { while (wait(0) > 0); return 0; }
    char self[200] = {0}; readlink("/proc/self/exe", self, 199); int n, st;
    static const char *const f[] = {"/tmp/plain", "/tmp/suid2000", "/tmp/suid1000", "/tmp/sgid2000"};
    for (int s = 0; s < 4; s++) { int in = open(self, O_RDONLY), out = open(f[s], O_CREAT | O_WRONLY, 0755); while ((n = read(in, b, 65536)) > 0) write(out, b, n); close(in), close(out); }
    chown(f[1], 2000, 0), chmod(f[1], 04755), chown(f[2], 1000, 0), chmod(f[2], 04755), chown(f[3], 0, 2000), chmod(f[3], 02755);
    tiny("/tmp/ld", 0, 0, 0755), tiny("/tmp/ld-x", 0, 0, 0711), tiny("/tmp/dyn", "/tmp/ld", 0, 0755), tiny("/tmp/dyn-x", "/tmp/ld-x", 0, 0755), tiny("/tmp/dyn-u", "/tmp/ld", 0, 0711);
    static const struct { const char *n, *f; int uid; } t[] = {{"readable", "/tmp/dyn", 1000}, {"unreadable-program", "/tmp/dyn-u", 1000}, {"unreadable-interpreter", "/tmp/dyn-x", 1000}, {"unreadable-program,-by-root", "/tmp/dyn-u", 0}};
    puts("case: traced"), fflush(stdout);
    for (int i = 0; i < 4; i++) {
        int u = fork(); if (!u) {
            if (t[i].uid) user(t[i].uid);
            int k = fork(); if (!k) { ptrace(PTRACE_TRACEME, 0, 0, 0), raise(SIGSTOP), execl(t[i].f, "x", NULL), _exit(1); }
            waitpid(k, &st, 0); ptrace(PTRACE_SETOPTIONS, k, 0, PTRACE_O_TRACEEXEC); long *w = &word;
            printf("  %s: before peek %s poke %s", t[i].n, oks(E(ptrace(PTRACE_PEEKDATA, k, w, 0))), oks(E(ptrace(PTRACE_POKEDATA, k, w, 9L))));
            char p[60]; sprintf(p, "/proc/%d/mem", k); int m = open(p, O_RDWR); ptrace(PTRACE_CONT, k, 0, 0), waitpid(k, &st, 0);
            struct user_regs_struct r = {0}; struct iovec l = {b, 8}, q; int m2, e = st >> 16;
            printf(", event %d, regs %s", e, oks(E(ptrace(PTRACE_GETREGS, k, 0, &r)))); q = (struct iovec){(void *)r.rsp, 8};
            printf(", peek stack %s", oks(E(ptrace(PTRACE_PEEKDATA, k, r.rsp, 0)))), printf(" code %s", oks(E(ptrace(PTRACE_PEEKTEXT, k, r.rip, 0)))), printf(" program %s", oks(E(ptrace(PTRACE_PEEKDATA, k, 0x10000000L, 0))));
            printf(", poke %s", oks(E(ptrace(PTRACE_POKEDATA, k, r.rsp - 64, 1L)))), printf(", bad address %s", oks(E(ptrace(PTRACE_PEEKDATA, k, 0x1000L, 0)))), printf(", readv %s", oks(E(process_vm_readv(k, &l, 1, &q, 1, 0))));
            m2 = open(p, O_RDWR); printf(", mem %s, held one %zd", m2 < 0 ? "EACCES" : pread(m2, b, 8, r.rsp) == 8 ? "ok" : "none", pread(m, b, 8, r.rsp));
            r.rip = r.rip; printf(", setregs %s, siginfo %s", oks(E(ptrace(PTRACE_SETREGS, k, 0, &r))), oks(E(ptrace(PTRACE_GETSIGINFO, k, 0, b)))); 
            ptrace(PTRACE_CONT, k, 0, 0), waitpid(k, &st, 0), printf(", exit %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st)), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("case: ids of an exec"), fflush(stdout);
    static const char *const how[] = {"free", "no-new-privs", "traced", "shared-fs"}, *const from[] = {"1000-1000", "1000-2000", "2000-1000,-saved-3000", "1000-1000,-also-in-2000", "0-0"}, *const what[] = {"plain", "suid2000", "suid1000", "sgid2000"};
    for (int h = 0; h < 4; h++) for (int a = 0; a < 5; a++) for (int w = 0; w < 4; w++) {
        int k = fork(); if (!k) {
            if (!a) user(1000); else if (a == 4) ; else if (a == 3) { gid_t g = 2000; setgroups(1, &g), setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000), prctl(PR_SET_DUMPABLE, 1); } else setgroups(0, 0), setresgid(1000, a == 1 ? 2000 : 1000, 1000), a == 1 ? setresuid(1000, 2000, 1000) : setresuid(2000, 1000, 3000);
            char s[80]; sprintf(s, "%s,-%s,-%s", how[h], from[a], what[w]); if (h == 1) prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); int o = -1;
            if (h == 3) { static char sk[8192]; o = clone((int (*)(void *))pause, sk + 8000, CLONE_FS, 0); }
            if (h == 2) { int z = fork(); if (z) { int t2; while (waitpid(z, &t2, 0) == z && WIFSTOPPED(t2)) ptrace(PTRACE_CONT, z, 0, 0); _exit(0); } prctl(PR_SET_DUMPABLE, 1); ptrace(PTRACE_TRACEME, 0, 0, 0); }
            execl(f[w], "x", s, NULL), printf("  exec %m\n"), _exit(1);
        }
        waitpid(k, &st, 0);
    }
    puts("TEST PASS unread"), fflush(stdout); kill(-1, SIGKILL);
}
