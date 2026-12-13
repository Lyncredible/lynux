#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
// File capabilities (security.capability) at exec, ambient capabilities,
// securebits, capability-xattr rules and removal on write/chown.
// Identical to Linux 7.0 (printf arguments evaluate right to left).
#define NET_RAW 13
#define SYS_TIME 25
static void status(const char *tag) {
    char l[256]; FILE *f = fopen("/proc/self/status", "r"); printf("%s:", tag);
    while (fgets(l, sizeof l, f)) if (!strncmp(l, "Cap", 3)) { char *v = strchr(l, '\t') + 1; v[strcspn(v, "\n")] = 0; while (*v == '0' && v[1]) v++; printf(" %.3s=%s", l + 3, v); }
    fclose(f); printf(" uid=%d euid=%d sb=%x\n", getuid(), geteuid(), prctl(PR_GET_SECUREBITS));
}
static int capset3(unsigned long long e, unsigned long long p, unsigned long long i) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {{e, p, i}, {e >> 32, p >> 32, i >> 32}};
    return syscall(SYS_capset, &h, d) ? errno : 0;
}
static char self[64];
static int run(const char *what) {  // exec self "show <what>"; returns exit or -errno
    pid_t c = fork();
    if (!c) { execl(self, self, "show", what, (char *)0); _exit(100 + errno); }
    int st; waitpid(c, &st, 0); return WEXITSTATUS(st) >= 100 ? -(WEXITSTATUS(st) - 100) : WEXITSTATUS(st);
}
static void fcap(const char *path, unsigned magic, unsigned prm, unsigned inh, int size) {
    unsigned v[6] = {magic, prm, inh, 0, 0, 0};
    printf("setxattr %s size %d: %d\n", path, size, setxattr(path, "security.capability", v, size, 0) ? errno : 0);
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2) { status(argv[2]); printf("  ambient raise nr: %d\n", prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, NET_RAW, 0, 0)); return 0; }
    strcpy(self, "/tmp/fc");
    { int in = open("/proc/self/exe", O_RDONLY), out = open(self, O_WRONLY | O_CREAT | O_TRUNC, 0755); char b[65536]; int n; while ((n = read(in, b, sizeof b)) > 0) write(out, b, n); close(in); close(out); }
    status("init");
    // Securebits.
    if (!fork()) {
        printf("get sb %d\n", prctl(PR_GET_SECUREBITS));
        printf("set keep_caps %d get %d keepcaps %d\n", prctl(PR_SET_SECUREBITS, 0x10) ? errno : 0, prctl(PR_GET_SECUREBITS), prctl(PR_GET_KEEPCAPS));
        printf("set unknown bit %d\n", prctl(PR_SET_SECUREBITS, 1 << 12) ? errno : 0);
        printf("set all %d get %x\n", prctl(PR_SET_SECUREBITS, 0x555) ? errno : 0, prctl(PR_GET_SECUREBITS));
        printf("lock keep_caps %d\n", prctl(PR_SET_SECUREBITS, 0x30) ? errno : 0);
        printf("clear locked %d\n", prctl(PR_SET_SECUREBITS, 0x20) ? errno : 0);
        printf("unlock %d\n", prctl(PR_SET_SECUREBITS, 0x10) ? errno : 0);
        printf("set_keepcaps 0 locked %d\n", prctl(PR_SET_KEEPCAPS, 0) ? errno : 0);
        printf("set_keepcaps 2 %d\n", prctl(PR_SET_KEEPCAPS, 2) ? errno : 0);
        printf("exec clears keep_caps: %d\n", run("sb-exec"));
        _exit(0);
    }
    wait(0);
    // Ambient.
    if (!fork()) {
        printf("raise no inh %d\n", prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0) ? errno : 0);
        printf("capset inh %d\n", capset3(~0ULL >> 23, ~0ULL >> 23, 1ULL << NET_RAW | 1ULL << SYS_TIME));
        printf("raise %d %d\n", prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0) ? errno : 0, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, SYS_TIME, 0, 0) ? errno : 0);
        printf("is_set %d bad cap %d bad arg %d\n", prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, NET_RAW, 0, 0), prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 99, 0, 0) ? errno : 0, prctl(PR_CAP_AMBIENT, 9, NET_RAW, 0, 0) ? errno : 0);
        status("amb");
        printf("capset drop inh time %d\n", capset3(~0ULL >> 23, ~0ULL >> 23, 1ULL << NET_RAW));
        status("amb2");
        printf("root exec: %d\n", run("root-amb"));
        prctl(PR_SET_KEEPCAPS, 1);
        printf("setresuid %d\n", setresuid(1000, 1000, 1000) ? errno : 0);
        status("after setuid keepcaps");
        printf("raise again %d\n", prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0) ? errno : 0);
        printf("capset eff %d\n", capset3(1ULL << NET_RAW, 1ULL << NET_RAW, 1ULL << NET_RAW));
        printf("raise again %d\n", prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0) ? errno : 0);
        printf("user exec: %d\n", run("user-amb"));
        printf("clear_all %d bad %d\n", prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ? errno : 0, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1, 0, 0) ? errno : 0);
        printf("user exec2: %d\n", run("user-noamb"));
        _exit(0);
    }
    wait(0);
    if (!fork()) {
        capset3(~0ULL >> 23, ~0ULL >> 23, 1ULL << NET_RAW); prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0);
        printf("noraise sb %d raise %d\n", prctl(PR_SET_SECUREBITS, 1 << 6) ? errno : 0, prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0) ? errno : 0);
        printf("setuid fixup off: %d\n", prctl(PR_SET_SECUREBITS, 1 << 6 | 1 << 2) ? errno : 0);
        setresuid(1000, 1000, 1000); status("nofixup setuid");
        _exit(0);
    }
    wait(0);
    if (!fork()) { prctl(PR_SET_SECUREBITS, 1); printf("noroot exec: %d\n", run("noroot")); _exit(0); }
    wait(0);
    // File capabilities.
    fcap(self, 0x02000001, 1 << NET_RAW, 0, 20);
    char v[32]; int n = (int)getxattr(self, "security.capability", v, sizeof v); printf("getxattr %d magic %x\n", n, n > 0 ? *(unsigned *)v : 0);
    fcap(self, 0x02000001, 1 << NET_RAW, 0, 12);
    fcap(self, 0x01000001, 1 << NET_RAW, 0, 12);
    fcap(self, 0x03000001, 1 << NET_RAW, 0, 24);
    n = (int)getxattr(self, "security.capability", v, sizeof v); printf("getxattr v3 %d magic %x\n", n, n > 0 ? *(unsigned *)v : 0);
    fcap(self, 0x05000001, 1 << NET_RAW, 0, 20);
    printf("other security xattr %d\n", setxattr(self, "security.foo", "x", 1, 0) ? errno : 0);
    fcap(self, 0x02000001, 1 << NET_RAW, 0, 20);
    if (!fork()) { setresuid(1000, 1000, 1000); printf("user exec fcap: %d\n", run("user-fcap")); unsigned vv[5] = {0x02000001, 1, 0, 0, 0}; printf("user setxattr %d\n", setxattr(self, "security.capability", vv, 20, 0) ? errno : 0); _exit(0); }
    wait(0);
    printf("root exec fcap: %d\n", run("root-fcap"));
    fcap(self, 0x02000000, 1 << NET_RAW, 0, 20);
    if (!fork()) { setresuid(1000, 1000, 1000); printf("user exec fcap noeff: %d\n", run("user-fcap-noeff")); _exit(0); }
    wait(0);
    fcap(self, 0x02000001, 1 << NET_RAW | 1 << SYS_TIME, 0, 20);
    if (!fork()) { prctl(PR_CAPBSET_DROP, SYS_TIME); setresuid(1000, 1000, 1000); printf("user exec fcap missing: %d\n", run("x")); _exit(0); }
    wait(0);
    fcap(self, 0x02000000, 1 << NET_RAW | 1 << SYS_TIME, 0, 20);
    if (!fork()) { prctl(PR_CAPBSET_DROP, SYS_TIME); setresuid(1000, 1000, 1000); printf("user exec fcap missing noeff: %d\n", run("user-missing-noeff")); _exit(0); }
    wait(0);
    fcap(self, 0x02000000, 0, 1 << NET_RAW, 20);
    if (!fork()) { capset3(~0ULL >> 23, ~0ULL >> 23, 1ULL << NET_RAW); prctl(PR_SET_KEEPCAPS, 1); setresuid(1000, 1000, 1000); capset3(0, 1ULL << NET_RAW, 1ULL << NET_RAW); prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0); printf("user exec finh: %d\n", run("user-finh-ambclr")); _exit(0); }
    wait(0);
    fcap(self, 0x02000001, 1 << NET_RAW, 0, 20);
    if (!fork()) { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); setresuid(1000, 1000, 1000); printf("nnp exec fcap: %d\n", run("nnp-fcap")); _exit(0); }
    wait(0);
    { int fd = open(self, O_WRONLY | O_APPEND); write(fd, "", 0); printf("write0 keeps %d\n", (int)getxattr(self, "security.capability", v, sizeof v)); write(fd, "x", 1); close(fd); printf("write clears %d %d\n", (int)getxattr(self, "security.capability", v, sizeof v), errno); }
    fcap(self, 0x02000001, 1 << NET_RAW, 0, 20);
    printf("chown same %d xattr %d\n", chown(self, 0, 0), (int)getxattr(self, "security.capability", v, sizeof v));
    printf("chown other %d xattr %d\n", chown(self, 1, 1), (int)getxattr(self, "security.capability", v, sizeof v));
    fcap(self, 0x02000001, 1 << NET_RAW, 0, 20);
    printf("chmod %d xattr %d\n", chmod(self, 0700), (int)getxattr(self, "security.capability", v, sizeof v));
    printf("remove %d again %d\n", removexattr(self, "security.capability") ? errno : 0, removexattr(self, "security.capability") ? errno : 0);
    { int fd = open("/tmp/su", O_WRONLY | O_CREAT | O_TRUNC, 0777); close(fd); chmod("/tmp/su", 06777);
      if (!fork()) { setresuid(1000, 1000, 1000); int f2 = open("/tmp/su", O_WRONLY); write(f2, "x", 1); close(f2); _exit(0); } wait(0);
      struct stat sb; stat("/tmp/su", &sb); printf("user write mode %o\n", sb.st_mode & 07777);
      chmod("/tmp/su", 06777); int f3 = open("/tmp/su", O_WRONLY); write(f3, "x", 1); close(f3); stat("/tmp/su", &sb); printf("root write mode %o\n", sb.st_mode & 07777);
      chmod("/tmp/su", 06767); if (!fork()) { setresuid(1000, 1000, 1000); truncate("/tmp/su", 0); _exit(0); } wait(0); stat("/tmp/su", &sb); printf("user truncate nogx mode %o\n", sb.st_mode & 07777); }
    printf("TEST PASS fcaps\n");
    return 0;
}
