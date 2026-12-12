// File permissions (DAC): mode bits vs fs ids and groups, sticky and setgid
// directories, chmod/chown/utimes rules, access(2) real vs effective ids.
// Runs as root (on a Linux host: inside `unshare --map-auto -r`); fixtures
// live under /tmp/pm.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sched.h>
#include <sys/ptrace.h>
#include <sys/mount.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/capability.h>
#include <sys/auxv.h>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)
#define DENIED(c, e) CHECK((c) == -1 && errno == (e))

static void mk(const char *p, int mode, uid_t u, gid_t g) {
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, "data", 4) == 4);
    close(fd);
    CHECK(chown(p, u, g) == 0 && chmod(p, mode) == 0);
}
static void mkd(const char *p, int mode, uid_t u, gid_t g) {
    CHECK(mkdir(p, 0700) == 0 && chown(p, u, g) == 0 && chmod(p, mode) == 0);
}
static struct stat st(const char *p) {
    struct stat s;
    memset(&s, 0, sizeof s);
    CHECK(lstat(p, &s) == 0);
    return s;
}

// A copy of dynamic /bin/true whose PT_INTERP points at a same-length path
// under `dir`, holding a copy of the real loader with mode `mode`.
static int interp_copy(const char *dir, const char *prog, int mode) {
    static char buf[4 << 20], ld[4 << 20];
    int fd = open("/bin/true", O_RDONLY);
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    const char *orig = "/lib64/ld-linux-x86-64.so.2";
    char *at = memmem(buf, n, orig, strlen(orig));
    if (!at) return -1;
    char np[64];
    snprintf(np, sizeof np, "%s/", dir);
    while (strlen(np) < strlen(orig)) strcat(np, "l");
    if (strlen(np) != strlen(orig)) return -1;
    memcpy(at, np, strlen(np));
    fd = open(prog, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (fd < 0 || write(fd, buf, n) != n) return -1;
    close(fd);
    fd = open(orig, O_RDONLY);
    ssize_t m = read(fd, ld, sizeof ld);
    close(fd);
    fd = open(np, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0 || write(fd, ld, m) != m) return -1;
    close(fd);
    return chmod(np, mode);
}
static int run(const char *prog) {
    pid_t k = fork();
    if (k == 0) {
        execl(prog, prog, (char *)NULL);
        _exit(errno == EACCES ? 100 : 101);
    }
    int ws;
    waitpid(k, &ws, 0);
    return WIFEXITED(ws) ? WEXITSTATUS(ws) : -1;
}
static void script(const char *p, const char *interp) {
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    dprintf(fd, "#!%s\nexit 0\n", interp);
    close(fd);
}
// Interpreters (shebang chains, PT_INTERP) need execute permission too.
static void interp_checks(const char *dir) {
    char prog[128], s1[128], s2[128], sh[128], ldd[128];
    snprintf(ldd, sizeof ldd, "%s/i", dir);
    CHECK(mkdir(ldd, 0755) == 0);
    snprintf(prog, sizeof prog, "%s/true", dir);
    CHECK(interp_copy(ldd, prog, 0644) == 0);
    CHECK(run(prog) == 100); // loader not executable
    CHECK(interp_copy(ldd, prog, 0755) == 0);
    CHECK(run(prog) == 0);
    snprintf(sh, sizeof sh, "%s/sh", dir);
    int in = open("/bin/sh", O_RDONLY), out = open(sh, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    static char b[1 << 20];
    ssize_t n;
    while ((n = read(in, b, sizeof b)) > 0) CHECK(write(out, b, n) == n);
    close(in);
    close(out);
    snprintf(s1, sizeof s1, "%s/s1", dir);
    snprintf(s2, sizeof s2, "%s/s2", dir);
    script(s1, sh);
    CHECK(run(s1) == 100); // shebang interpreter not executable
    CHECK(chmod(sh, 0755) == 0 && run(s1) == 0);
    CHECK(chmod(sh, 0644) == 0);
    script(s2, s1);
    CHECK(run(s2) == 100); // chained: s2 -> s1 -> non-executable sh
}

// fs.protected_hardlinks and fs.protected_symlinks (both on).
static void link_checks(void) {
    // Hard links to someone else's file only if it's a safe source:
    // regular, not setuid, and readable and writable by the caller.
    DENIED(link("/tmp/pm/pub", "/tmp/pm/home/hl"), EPERM);
    DENIED(link("/tmp/pm/suid", "/tmp/pm/home/hs"), EPERM);
    CHECK(link("/tmp/pm/wpub", "/tmp/pm/home/hw") == 0);
    CHECK(link("/tmp/pm/home/f", "/tmp/pm/home/f2") == 0); // own file
    DENIED(link("/tmp/pm/pub", "/tmp/pm/home/f2"), EEXIST);
    // In a sticky world-writable directory, someone else's symlink is
    // followed only if the directory's owner owns it.
    char b[64];
    DENIED(open("/tmp/pm/sticky/l2000", O_RDONLY), EACCES);
    DENIED(stat("/tmp/pm/sticky/l2000/x", &(struct stat){0}), ENOTDIR); // only trailing links
    CHECK(readlink("/tmp/pm/sticky/l2000", b, sizeof b) > 0);
    int fd = open("/tmp/pm/sticky/lroot", O_RDONLY);
    CHECK(fd >= 0);
    close(fd);
    CHECK(symlink("/tmp/pm/pub", "/tmp/pm/sticky/l1000") == 0);
    CHECK((fd = open("/tmp/pm/sticky/l1000", O_RDONLY)) >= 0);
    close(fd);
    unlink("/tmp/pm/sticky/l1000");
    CHECK((fd = open("/tmp/pm/sgid/l2000", O_RDONLY)) >= 0); // not sticky
    close(fd);
}

static void user_checks(void) {
    gid_t gl[4];
    CHECK(getgroups(4, gl) == 1 && gl[0] == 2000);
    // Reading and writing by owner/group/other bits.
    DENIED(open("/tmp/pm/secret", O_RDONLY), EACCES);
    DENIED(access("/tmp/pm/secret", R_OK), EACCES);
    int fd = open("/tmp/pm/pub", O_RDONLY);
    CHECK(fd >= 0);
    close(fd);
    DENIED(open("/tmp/pm/pub", O_WRONLY), EACCES);
    DENIED(open("/tmp/pm/pub", O_RDONLY | O_TRUNC), EACCES);
    CHECK(access("/tmp/pm/pub", R_OK) == 0);
    DENIED(access("/tmp/pm/pub", W_OK), EACCES);
    fd = open("/tmp/pm/grp", O_RDONLY); // via supplementary group 2000
    CHECK(fd >= 0);
    close(fd);
    DENIED(truncate("/tmp/pm/pub", 0), EACCES);
    // Search permission on each directory.
    struct stat s;
    DENIED(stat("/tmp/pm/priv/f", &s), EACCES);
    CHECK(opendir("/tmp/pm/priv") == NULL && errno == EACCES);
    DENIED(chdir("/tmp/pm/priv"), EACCES);
    // No writing into a root directory.
    DENIED(open("/tmp/pm/new", O_CREAT | O_WRONLY, 0644), EACCES);
    DENIED(mkdir("/tmp/pm/newd", 0755), EACCES);
    DENIED(unlink("/tmp/pm/pub"), EACCES);
    DENIED(rename("/tmp/pm/pub", "/tmp/pm/home/pub"), EACCES);
    DENIED(symlink("x", "/tmp/pm/ln"), EACCES);
    DENIED(link("/tmp/pm/pub", "/tmp/pm/hl"), EPERM); // protected_hardlinks first
    // New files belong to the caller.
    CHECK((fd = open("/tmp/pm/home/f", O_CREAT | O_WRONLY, 0640)) >= 0);
    close(fd);
    s = st("/tmp/pm/home/f");
    CHECK(s.st_uid == 1000 && s.st_gid == 1000);
    CHECK(mkdir("/tmp/pm/home/d", 0755) == 0 && st("/tmp/pm/home/d").st_uid == 1000);
    CHECK(symlink("f", "/tmp/pm/home/l") == 0 && st("/tmp/pm/home/l").st_uid == 1000);
    // A file created read-only can still be written through that open.
    CHECK((fd = open("/tmp/pm/home/ro", O_CREAT | O_RDWR, 0400)) >= 0 && write(fd, "x", 1) == 1);
    close(fd);
    DENIED(open("/tmp/pm/home/ro", O_WRONLY), EACCES);
    // chmod / chown / utimes.
    CHECK(chmod("/tmp/pm/home/f", 0600) == 0);
    DENIED(chmod("/tmp/pm/pub", 0666), EPERM);
    DENIED(chown("/tmp/pm/home/f", 0, -1), EPERM);
    CHECK(chown("/tmp/pm/home/f", -1, 2000) == 0 && st("/tmp/pm/home/f").st_gid == 2000);
    DENIED(chown("/tmp/pm/home/f", -1, 5), EPERM);
    CHECK(chown("/tmp/pm/home/f", 1000, -1) == 0); // own uid: no-op allowed
    DENIED(chown("/tmp/pm/pub", 0, 0), EPERM);
    CHECK(chmod("/tmp/pm/home/f", 02755) == 0 && (st("/tmp/pm/home/f").st_mode & 07777) == 02755);
    CHECK(chown("/tmp/pm/home/f", -1, 1000) == 0); // in group 1000 (fsgid)
    CHECK((st("/tmp/pm/home/f").st_mode & 07777) == 0755); // chown cleared setgid (g+x)
    CHECK(chmod("/tmp/pm/home/f", 02644) == 0 && (st("/tmp/pm/home/f").st_mode & 07777) == 02644);
    CHECK(chown("/tmp/pm/home/f", -1, 2000) == 0 && (st("/tmp/pm/home/f").st_mode & 07777) == 02644);
    struct timespec ts[2] = {{1, 0}, {2, 0}};
    DENIED(utimensat(AT_FDCWD, "/tmp/pm/pub", NULL, 0), EACCES);
    DENIED(utimensat(AT_FDCWD, "/tmp/pm/pub", ts, 0), EPERM);
    CHECK(utimensat(AT_FDCWD, "/tmp/pm/wpub", NULL, 0) == 0); // writable, not owned
    DENIED(utimensat(AT_FDCWD, "/tmp/pm/wpub", ts, 0), EPERM);
    CHECK(utimensat(AT_FDCWD, "/tmp/pm/home/f", ts, 0) == 0 && st("/tmp/pm/home/f").st_mtime == 2);
    // Sticky directory: only own entries may be removed or renamed.
    CHECK((fd = open("/tmp/pm/sticky/mine", O_CREAT | O_WRONLY, 0644)) >= 0);
    close(fd);
    DENIED(unlink("/tmp/pm/sticky/rootf"), EPERM);
    DENIED(rename("/tmp/pm/sticky/rootf", "/tmp/pm/sticky/x"), EPERM);
    DENIED(rename("/tmp/pm/sticky/mine", "/tmp/pm/sticky/rootf"), EPERM);
    CHECK(rename("/tmp/pm/sticky/mine", "/tmp/pm/sticky/m2") == 0);
    CHECK(unlink("/tmp/pm/sticky/m2") == 0);
    // Setgid directory: group (and setgid on subdirectories) inherited.
    CHECK((fd = open("/tmp/pm/sgid/f", O_CREAT | O_WRONLY, 0644)) >= 0);
    close(fd);
    CHECK(st("/tmp/pm/sgid/f").st_gid == 3000);
    CHECK(mkdir("/tmp/pm/sgid/d", 0755) == 0);
    s = st("/tmp/pm/sgid/d");
    CHECK(s.st_gid == 3000 && (s.st_mode & S_ISGID));
    // Execute permission.
    DENIED(access("/tmp/pm/rootonly", X_OK), EACCES);
    pid_t k = fork();
    if (k == 0) {
        execl("/tmp/pm/rootonly", "rootonly", (char *)NULL);
        _exit(errno == EACCES ? 0 : 1);
    }
    int ws;
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    // O_TMPFILE needs write+search on its directory.
    DENIED(open("/tmp/pm", O_TMPFILE | O_RDWR, 0600), EACCES);
    CHECK((fd = open("/tmp/pm/home", O_TMPFILE | O_RDWR, 0600)) >= 0);
    close(fd);
    interp_checks("/tmp/pm/home");
    link_checks();
    // Privileged operations.
    DENIED(chroot("/tmp/pm/home"), EPERM);
    DENIED(mknod("/tmp/pm/home/null", S_IFCHR | 0666, makedev(1, 3)), EPERM);
    CHECK(mknod("/tmp/pm/home/fifo", S_IFIFO | 0600, 0) == 0);
    DENIED(setgroups(0, NULL), EPERM);
}



// ---- capabilities ----
struct caphdr { unsigned version; int pid; };
struct capdata { unsigned eff, prm, inh; };
#define CAP_V3 0x20080522
static unsigned long long cap_eff, cap_prm, cap_inh;
static int capget_self(void) {
    struct caphdr h = {CAP_V3, 0};
    struct capdata d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    cap_eff = d[0].eff | (unsigned long long)d[1].eff << 32;
    cap_prm = d[0].prm | (unsigned long long)d[1].prm << 32;
    cap_inh = d[0].inh | (unsigned long long)d[1].inh << 32;
    return 0;
}
static int capset_self(unsigned long long e, unsigned long long p, unsigned long long i) {
    struct caphdr h = {CAP_V3, 0};
    struct capdata d[2] = {{e, p, i}, {e >> 32, p >> 32, i >> 32}};
    return syscall(SYS_capset, &h, d);
}
#define FULL ((1ULL << 41) - 1)
#define BIT(c) (1ULL << (c))

// Behaviour any process sees, privileged or not.
static void cap_common(void) {
    struct caphdr h = {0, 0};
    CHECK(syscall(SYS_capget, &h, NULL) == 0 && h.version == CAP_V3); // version probe
    h.version = 1;
    struct capdata d[2];
    DENIED(syscall(SYS_capget, &h, d), EINVAL);
    CHECK(h.version == CAP_V3);
    FILE *f = fopen("/proc/sys/kernel/cap_last_cap", "r");
    int last = -1;
    CHECK(f && fscanf(f, "%d", &last) == 1 && last >= 40);
    if (f) fclose(f);
    CHECK(prctl(PR_CAPBSET_READ, CAP_CHOWN) == 1);
    DENIED(prctl(PR_CAPBSET_READ, last + 1), EINVAL);
    CHECK(prctl(PR_GET_KEEPCAPS) == 0);
    CHECK(prctl(PR_SET_KEEPCAPS, 1) == 0 && prctl(PR_GET_KEEPCAPS) == 1);
    CHECK(prctl(PR_SET_KEEPCAPS, 0) == 0 && prctl(PR_GET_KEEPCAPS) == 0);
    DENIED(prctl(PR_SET_KEEPCAPS, 2), EINVAL);
    CHECK(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_CHOWN, 0, 0) == 0);
    CHECK(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == 0);
    CHECK(capget_self() == 0);
    // Permitted can't grow; effective must stay within permitted.
    if (cap_prm != FULL) DENIED(capset_self(cap_eff, FULL, cap_inh), EPERM);
    DENIED(capset_self(cap_eff | BIT(CAP_CHOWN), cap_prm & ~BIT(CAP_CHOWN), cap_inh), EPERM);
}

// Root: transitions on uid changes, KEEPCAPS, capability-based DAC, exec.
static void cap_root(void) {
    CHECK(capget_self() == 0 && cap_eff == FULL && cap_prm == FULL);
    int ws;
    pid_t k = fork();
    if (k == 0) {
        // Leaving uid 0 entirely drops everything.
        if (setresuid(1000, 1000, 1000) || capget_self()) _exit(2);
        if (cap_eff || cap_prm) _exit(3);
        _exit(0);
    }
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    k = fork();
    if (k == 0) {
        // KEEPCAPS keeps permitted; effective comes back with capset.
        if (prctl(PR_SET_KEEPCAPS, 1) || setresuid(1000, 1000, 1000) || capget_self()) _exit(2);
        if (cap_eff || cap_prm != FULL) _exit(3);
        if (chown("/tmp/pm/home/f", 0, -1) != -1 || errno != EPERM) _exit(4);
        if (capset_self(BIT(CAP_CHOWN), cap_prm, 0)) _exit(5);
        if (chown("/tmp/pm/home/f", 0, -1) || chown("/tmp/pm/home/f", 1000, -1)) _exit(6);
        if (open("/tmp/pm/secret", O_RDONLY) != -1 || errno != EACCES) _exit(7); // no DAC caps
        // exec resets caps for a non-root process.
        execl("/proc/self/exe", "perm", "--caps", "0", (char *)NULL);
        _exit(8);
    }
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    if (WEXITSTATUS(ws)) printf("keepcaps child %d\n", WEXITSTATUS(ws));
    k = fork();
    if (k == 0) {
        // seteuid away from 0 clears effective; back to 0 restores it.
        if (seteuid(1000) || capget_self() || cap_eff || cap_prm != FULL) _exit(2);
        if (open("/tmp/pm/secret", O_RDONLY) != -1 || errno != EACCES) _exit(3);
        if (seteuid(0) || capget_self() || cap_eff != FULL) _exit(4);
        // setfsuid away from 0 drops just the filesystem capabilities.
        setfsuid(1000);
        if (capget_self() || (cap_eff & BIT(CAP_DAC_OVERRIDE)) || !(cap_eff & BIT(CAP_KILL))) _exit(5);
        if (open("/tmp/pm/secret", O_RDONLY) != -1 || errno != EACCES) _exit(6);
        setfsuid(0);
        int fd = open("/tmp/pm/secret", O_RDONLY);
        if (fd < 0) _exit(7);
        close(fd);
        // Root without DAC_OVERRIDE/READ_SEARCH is bound by mode bits.
        if (capset_self(FULL & ~(BIT(CAP_DAC_OVERRIDE) | BIT(CAP_DAC_READ_SEARCH)), FULL, 0)) _exit(8);
        if (open("/tmp/pm/u600", O_RDONLY) != -1 || errno != EACCES) _exit(9); // 1000's 0600
        if (open("/tmp/pm/secret", O_RDONLY) < 0) _exit(10); // root's own file
        // Without CAP_SETUID, uid 0 can't become arbitrary users.
        if (capset_self(FULL & ~BIT(CAP_SETUID), FULL & ~BIT(CAP_SETUID), 0)) _exit(11);
        if (setresuid(1000, 1000, 1000) != -1 || errno != EPERM) _exit(12);
        // Bounding set: dropped caps read as 0; dropping needs SETPCAP.
        if (prctl(PR_CAPBSET_DROP, CAP_SYS_CHROOT) || prctl(PR_CAPBSET_READ, CAP_SYS_CHROOT) != 0) _exit(13);
        // Exec as root: permitted = bounding set, so CHROOT stays out.
        execl("/proc/self/exe", "perm", "--caps", "root", (char *)NULL);
        _exit(14);
    }
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    if (WEXITSTATUS(ws)) printf("seteuid child %d\n", WEXITSTATUS(ws));
    for (int nnp = 0; nnp < 2; nnp++) {
        k = fork();
        if (k == 0) {
            // Root exec restores dropped permitted caps, unless NO_NEW_PRIVS.
            if (capset_self(FULL & ~BIT(CAP_CHOWN), FULL & ~BIT(CAP_CHOWN), 0)) _exit(2);
            if (nnp && (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)) _exit(3);
            execl("/proc/self/exe", "perm", "--caps", nnp ? "nnp" : "full", (char *)NULL);
            _exit(4);
        }
        CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
        if (WEXITSTATUS(ws)) printf("nnp=%d child %d\n", nnp, WEXITSTATUS(ws));
    }
    // Cross-process access also needs the target's permitted caps to be a
    // subset of the caller's.
    int go[2], ready[2];
    CHECK(pipe(go) == 0 && pipe(ready) == 0);
    pid_t tgt = fork();
    if (tgt == 0) {
        // Same ids as the prober, but keeps a full permitted set.
        char c;
        if (prctl(PR_SET_KEEPCAPS, 1) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(2);
        prctl(PR_SET_DUMPABLE, 1);
        write(ready[1], "r", 1);
        read(go[0], &c, 1); // first probe done: drop the caps
        if (capset_self(0, 0, 0)) _exit(3);
        write(ready[1], "r", 1);
        read(go[0], &c, 1);
        _exit(0);
    }
    char c;
    CHECK(read(ready[0], &c, 1) == 1);
    k = fork();
    if (k == 0) {
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(2);
        int pf = syscall(SYS_pidfd_open, tgt, 0);
        if (pf < 0) _exit(3);
        if (syscall(SYS_pidfd_getfd, pf, 0, 0) != -1 || errno != EPERM) _exit(4);
        struct iovec l = {&c, 1}, r = {&c, 1};
        if (process_vm_readv(tgt, &l, 1, &r, 1, 0) != -1 || errno != EPERM) _exit(5);
        write(go[1], "g", 1);
        read(ready[0], &c, 1);
        int fd = syscall(SYS_pidfd_getfd, pf, 0, 0); // now allowed
        if (fd < 0) _exit(6);
        _exit(0);
    }
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    if (WEXITSTATUS(ws)) {
        printf("subset child %d\n", WEXITSTATUS(ws));
        kill(tgt, SIGKILL);
        waitpid(tgt, &ws, 0);
    } else {
        write(go[1], "g", 1);
        CHECK(waitpid(tgt, &ws, 0) == tgt && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    }
    k = fork();
    if (k == 0) {
        // Inheritable additions stay within the bounding set, with or
        // without CAP_SETPCAP.
        if (prctl(PR_CAPBSET_DROP, CAP_CHOWN)) _exit(2);
        if (capset_self(FULL, FULL, BIT(CAP_CHOWN)) != -1 || errno != EPERM) _exit(3);
        unsigned long long e = FULL & ~BIT(CAP_SETPCAP);
        if (capset_self(e, FULL, 0)) _exit(4);
        if (capset_self(e, FULL, BIT(CAP_CHOWN)) != -1 || errno != EPERM) _exit(5);
        if (capset_self(e, FULL, BIT(CAP_KILL))) _exit(6);
        _exit(0);
    }
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    if (WEXITSTATUS(ws)) printf("inh child %d\n", WEXITSTATUS(ws));
    k = fork();
    if (k == 0) {
        // exec copies the effective ids into the saved and fs ids.
        if (setresgid(0, 2000, 0) || setresuid(0, 1000, 0)) _exit(2);
        execl("/proc/self/exe", "perm", "--caps", "ids", (char *)NULL);
        _exit(3);
    }
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    if (WEXITSTATUS(ws)) printf("exec ids child %d\n", WEXITSTATUS(ws));
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    int seen = 0;
    while (f && fgets(line, sizeof line, f))
        if (!strcmp(line, "CapEff:\t000001ffffffffff\n") || !strcmp(line, "CapBnd:\t000001ffffffffff\n")) seen++;
    if (f) fclose(f);
    CHECK(seen == 2);
}

// Re-exec'd: report the capability state after exec.
static int after_exec(const char *want) {
    if (capget_self()) return 20;
    if (!strcmp(want, "0")) return cap_eff || cap_prm || prctl(PR_GET_KEEPCAPS) ? 21 : 0;
    if (!strcmp(want, "ids")) {
        uid_t r, e, sv;
        gid_t gr, ge, gs;
        if (getresuid(&r, &e, &sv) || getresgid(&gr, &ge, &gs)) return 25;
        if (r != 0 || e != 1000 || sv != 1000 || gr != 0 || ge != 2000 || gs != 2000) return 26;
        if (setfsuid(-1) != 1000 || setfsgid(-1) != 2000) return 27;
        return 0;
    }
    if (!strcmp(want, "full")) return cap_eff == FULL && cap_prm == FULL ? 0 : 23;
    if (!strcmp(want, "nnp")) {
        unsigned long long w = FULL & ~BIT(CAP_CHOWN);
        return cap_eff == w && cap_prm == w ? 0 : 24;
    }
    unsigned long long b = FULL & ~BIT(CAP_SYS_CHROOT);
    return cap_eff == b && cap_prm == b ? 0 : 22;
}

// Re-exec'd after a set-id exec: report the ids and AT_SECURE.
static int su_after_exec(const char *want) {
    uid_t r, e, sv;
    gid_t gr, ge, gs;
    if (getresuid(&r, &e, &sv) || getresgid(&gr, &ge, &gs)) return 20;
    if (getauxval(AT_EUID) != e || getauxval(AT_EGID) != ge) return 26;
    // All these copies are execute-only for uid 1000.
    if (prctl(PR_GET_DUMPABLE) != 0) return 27;
    int secure = getauxval(AT_SECURE) == 1;
    if (!strcmp(want, "uid")) {
        // setuid only: euid/suid/fsuid come from the file, the real id and
        // the gids stay.
        return r == 1000 && e == 0 && sv == 0 && gr == 1000 && ge == 1000 && gs == 1000
                       && setfsuid(-1) == 0 && setfsgid(-1) == 1000 && secure
               ? 0
               : 21;
    }
    if (!strcmp(want, "gid")) {
        // setgid only (with group execute): egid/saved/fs come from the file.
        return r == 1000 && e == 1000 && sv == 1000 && gr == 1000 && ge == 0 && gs == 0
                       && setfsuid(-1) == 1000 && setfsgid(-1) == 0 && secure
               ? 0
               : 22;
    }
    if (!strcmp(want, "both")) {
        return r == 1000 && e == 0 && sv == 0 && gr == 1000 && ge == 0 && gs == 0
                       && setfsuid(-1) == 0 && setfsgid(-1) == 0 && secure
               ? 0
               : 23;
    }
    // Tracing and sharing suppress elevation after the AT_SECURE decision.
    int downgraded = !strcmp(want, "traced") || !strcmp(want, "shared");
    if (r != 1000 || e != 1000 || sv != 1000 || gr != 1000 || ge != 1000 || gs != 1000 ||
        secure != downgraded)
        return 24;
    return 0;
}

// The old image must never observe the new program's credentials.
static atomic_int observing;
static void *observe_ids(void *arg) {
    atomic_store(&observing, 1);
    for (;;) {
        if (geteuid() != 1000 || getegid() != 1000) _exit(40);
    }
    return NULL;
}

static void drop_ids(void) {
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(2);
}

static atomic_int start_drop;

static void *drop_during_exec(void *unused) {
    while (!atomic_load(&start_drop)) sched_yield();
    // Use the raw syscall to avoid libc's cross-thread signal rendezvous.
    if (syscall(SYS_setresuid, 1000, 1000, 1000)) _exit(50);
    return NULL;
}

static void check_plain_exec(void) {
    pthread_t sibling;
    if (pthread_create(&sibling, NULL, drop_during_exec, NULL)) _exit(51);
    atomic_store(&start_drop, 1);
    for (;;) {
        execl("/tmp/pm/plain", "perm", "--plain-race", (char *)NULL);
        if (errno != EAGAIN) _exit(52);
    }
}

static void check_traced_exec(void) {
    // The tracer and tracee both lack CAP_SYS_PTRACE.
    drop_ids();
    pid_t child = fork();
    if (child < 0) _exit(30);
    if (!child) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL)) _exit(31);
        execl("/tmp/pm/both", "perm", "--su", "traced", (char *)NULL);
        _exit(32);
    }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFSTOPPED(status) ||
        WSTOPSIG(status) != SIGTRAP) _exit(33);
    if (ptrace(PTRACE_CONT, child, NULL, NULL)) _exit(34);
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) _exit(35);
    _exit(WEXITSTATUS(status));
}

static void check_bind_exec(const char *want) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        drop_ids();
        execl("/tmp/pm-bind/both", "perm", "--su", want, (char *)NULL);
        _exit(44);
    }
    int ws;
    CHECK(waitpid(child, &ws, 0) == child && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
}

// setuid/setgid on exec: the final image's bits decide (a script's own bits
// are ignored -- Linux re-execs the interpreter), NO_NEW_PRIVS suppresses the
// elevation, and the raised ids show up in getresuid/getresgid and AT_SECURE.
static void setid_checks(void) {
    // Root-owned copies of ourselves at various modes (the initrd makes
    // everything uid 0; root's chmod keeps the set-id bits).
    char exe[128];
    ssize_t l = readlink("/proc/self/exe", exe, sizeof exe - 1);
    CHECK(l > 0 && (size_t)l < sizeof exe - 1);
    exe[l] = 0;
    static const char *names[] = {"/tmp/pm/su", "/tmp/pm/sg", "/tmp/pm/both", "/tmp/pm/plain"};
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
        int in = open(exe, O_RDONLY);
        CHECK(in >= 0);
        int out = open(names[i], O_CREAT | O_WRONLY | O_TRUNC, 0711);
        CHECK(out >= 0);
        char buf[1 << 16];
        ssize_t n;
        while ((n = read(in, buf, sizeof buf)) > 0) CHECK(write(out, buf, (size_t)n) == n);
        CHECK(n == 0);
        close(in);
        close(out);
    }
    CHECK(chmod("/tmp/pm/su", 04711) == 0);
    CHECK(chmod("/tmp/pm/sg", 02711) == 0);
    CHECK(chmod("/tmp/pm/both", 06711) == 0);
    // The same inode reached through a different mount follows that
    // mount's flags. Exercise both old and new mount interfaces.
    CHECK(mkdir("/tmp/pm-bind", 0755) == 0);
    CHECK(mount("/tmp/pm", "/tmp/pm-bind", NULL, MS_BIND, NULL) == 0);
    CHECK(mount(NULL, "/tmp/pm-bind", NULL, MS_BIND | MS_REMOUNT | MS_NOSUID, NULL) == 0);
    check_bind_exec("nosuid");
    unsigned long long attrs[4] = {0, MS_NOSUID, 0, 0};
    CHECK(syscall(SYS_mount_setattr, AT_FDCWD, "/tmp/pm-bind", 0, attrs, sizeof attrs) == 0);
    check_bind_exec("both");
    attrs[0] = MS_NOSUID;
    attrs[1] = 0;
    CHECK(syscall(SYS_mount_setattr, AT_FDCWD, "/tmp/pm-bind", 0, attrs, sizeof attrs) == 0);
    check_bind_exec("nosuid");
    CHECK(umount("/tmp/pm-bind") == 0);
    // A script carrying the setuid bit: ignored, like Linux. The interpreter
    // reads it unprivileged, so it stays world-readable.
    int fd = open("/tmp/pm/script", O_CREAT | O_WRONLY | O_TRUNC, 0711);
    CHECK(fd >= 0);
    static const char script[] = "#!/bin/sh\nexec /tmp/pm/plain --su script\n";
    CHECK(write(fd, script, sizeof script - 1) == (ssize_t)(sizeof script - 1));
    close(fd);
    CHECK(chmod("/tmp/pm/script", 04755) == 0);

    struct {
        const char *prog;
        const char *want;
        int nnp;
    } cases[] = {
        {"/tmp/pm/su", "uid", 0},
        {"/tmp/pm/sg", "gid", 0},
        {"/tmp/pm/both", "both", 0},
        {"/tmp/pm/plain", "plain", 0},
        {"/tmp/pm/su", "nnp", 1},
        {"/tmp/pm/script", "script", 0},
    };
    int ws;
    pid_t traced = fork();
    CHECK(traced >= 0);
    if (!traced) check_traced_exec();
    CHECK(waitpid(traced, &ws, 0) == traced && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    pid_t threaded = fork();
    CHECK(threaded >= 0);
    if (!threaded) {
        drop_ids();
        pthread_t sibling;
        if (pthread_create(&sibling, NULL, observe_ids, NULL)) _exit(41);
        while (!atomic_load(&observing)) sched_yield();
        execl("/tmp/pm/both", "perm", "--su", "both", (char *)NULL);
        _exit(42);
    }
    CHECK(waitpid(threaded, &ws, 0) == threaded && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    for (int attempt = 0; attempt < 8; attempt++) {
        pid_t plain = fork();
        CHECK(plain >= 0);
        if (!plain) check_plain_exec();
        CHECK(waitpid(plain, &ws, 0) == plain && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    }
    pid_t shared = syscall(SYS_clone, CLONE_FS | SIGCHLD, NULL, NULL, NULL, 0);
    CHECK(shared >= 0);
    if (!shared) {
        drop_ids();
        execl("/tmp/pm/both", "perm", "--su", "shared", (char *)NULL);
        _exit(43);
    }
    CHECK(waitpid(shared, &ws, 0) == shared && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        pid_t k = fork();
        CHECK(k >= 0);
        if (k == 0) {
            if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(2);
            if (cases[i].nnp && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) _exit(3);
            execl(cases[i].prog, "perm", "--su", cases[i].want, (char *)NULL);
            _exit(4);
        }
        CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws));
        if (WEXITSTATUS(ws)) printf("setid %s child %d\n", cases[i].want, WEXITSTATUS(ws));
        CHECK(WEXITSTATUS(ws) == 0);
    }
}

// Unprivileged run on a Linux host: the same rules against root-owned
// system files (the root fixtures need privilege).
static void host_checks(void) {
    uid_t me = getuid();
    struct stat s;
    DENIED(open("/etc/shadow", O_RDONLY), EACCES);
    DENIED(access("/etc/passwd", W_OK), EACCES);
    CHECK(access("/etc/passwd", R_OK) == 0);
    DENIED(open("/etc/passwd", O_RDONLY | O_TRUNC), EACCES);
    DENIED(truncate("/etc/passwd", 0), EACCES);
    DENIED(stat("/root/.bashrc", &s), EACCES);
    CHECK(opendir("/root") == NULL && errno == EACCES);
    DENIED(chdir("/root"), EACCES);
    DENIED(open("/lynux-perm-test", O_CREAT | O_WRONLY, 0644), EACCES);
    DENIED(mkdir("/lynux-perm-test", 0755), EACCES);
    DENIED(unlink("/etc/passwd"), EACCES);
    DENIED(symlink("x", "/lynux-perm-test"), EACCES);
    DENIED(chmod("/etc/passwd", 0666), EPERM);
    struct timespec ts[2] = {{1, 0}, {2, 0}};
    DENIED(utimensat(AT_FDCWD, "/etc/passwd", NULL, 0), EACCES);
    DENIED(utimensat(AT_FDCWD, "/etc/passwd", ts, 0), EPERM);
    mkd("/tmp/pm", 0755, me, getgid());
    int fd = open("/tmp/pm/f", O_CREAT | O_WRONLY, 0640);
    CHECK(fd >= 0);
    close(fd);
    s = st("/tmp/pm/f");
    CHECK(s.st_uid == me && s.st_gid == getgid());
    CHECK((fd = open("/tmp/pm/ro", O_CREAT | O_RDWR, 0400)) >= 0 && write(fd, "x", 1) == 1);
    close(fd);
    DENIED(open("/tmp/pm/ro", O_WRONLY), EACCES);
    DENIED(chown("/tmp/pm/f", 0, -1), EPERM);
    CHECK(chown("/tmp/pm/f", me, -1) == 0);
    CHECK(chmod("/tmp/pm/f", 02755) == 0 && (st("/tmp/pm/f").st_mode & 07777) == 02755);
    CHECK(chown("/tmp/pm/f", -1, getgid()) == 0 && (st("/tmp/pm/f").st_mode & 07777) == 0755);
    CHECK(utimensat(AT_FDCWD, "/tmp/pm/f", ts, 0) == 0 && st("/tmp/pm/f").st_mtime == 2);
    mk("/tmp/pm/x", 0600, me, getgid());
    DENIED(access("/tmp/pm/x", X_OK), EACCES);
    pid_t k = fork();
    if (k == 0) {
        execl("/tmp/pm/x", "x", (char *)NULL);
        _exit(errno == EACCES ? 0 : 1);
    }
    int ws;
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);
    // Sticky /tmp: someone else's entry can't be removed.
    DIR *d = opendir("/tmp");
    struct dirent *e;
    while (d && (e = readdir(d))) {
        char p[512];
        snprintf(p, sizeof p, "/tmp/%s", e->d_name);
        if (e->d_name[0] == '.' || lstat(p, &s) || s.st_uid == me) continue;
        DENIED(unlink(p), EPERM); // sticky check precedes EISDIR
        DENIED(rename(p, "/tmp/pm/stolen"), EPERM);
        break;
    }
    if (d) closedir(d);
    int tf = open("/etc", O_TMPFILE | O_RDWR, 0600);
    CHECK(tf == -1 && (errno == EACCES || errno == EOPNOTSUPP));
    interp_checks("/tmp/pm");
    DENIED(chroot("/tmp/pm"), EPERM);
    DENIED(mknod("/tmp/pm/null", S_IFCHR | 0666, makedev(1, 3)), EPERM);
    CHECK(mknod("/tmp/pm/fifo", S_IFIFO | 0600, 0) == 0);
    DENIED(setgroups(0, NULL), EPERM);
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--caps")) return after_exec(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "--plain-race")) {
        // Either exec wins, or the drop wins. Never mix the old effective
        // ID with a new real ID or report stale IDs to the dynamic loader.
        uid_t r, e, saved;
        if (getresuid(&r, &e, &saved)) return 53;
        return r == e && r == saved && getauxval(AT_UID) == r &&
               getauxval(AT_EUID) == e && !getauxval(AT_SECURE) ? 0 : 54;
    }
    if (argc == 3 && !strcmp(argv[1], "--su")) return su_after_exec(argv[2]);
    cap_common();
    if (geteuid() != 0) {
        host_checks();
        if (fails == 0) printf("TEST PASS perm (unprivileged subset)\n");
        return fails != 0;
    }
    umask(022);
    mkd("/tmp/pm", 0755, 0, 0);
    mk("/tmp/pm/secret", 0600, 0, 0);
    mk("/tmp/pm/pub", 0644, 0, 0);
    mk("/tmp/pm/wpub", 0666, 0, 0);
    mk("/tmp/pm/grp", 0640, 0, 2000);
    mkd("/tmp/pm/priv", 0700, 0, 0);
    mk("/tmp/pm/priv/f", 0644, 0, 0);
    mkd("/tmp/pm/sticky", 01777, 0, 0);
    mk("/tmp/pm/sticky/rootf", 0644, 0, 0);
    mkd("/tmp/pm/home", 0755, 1000, 1000);
    mkd("/tmp/pm/sgid", 02777, 0, 3000);
    mk("/tmp/pm/noexec", 0644, 0, 0);
    mk("/tmp/pm/rootonly", 0700, 0, 0);
    mk("/tmp/pm/u600", 0600, 1000, 1000);
    mk("/tmp/pm/suid", 04666, 0, 0);
    CHECK(symlink("/tmp/pm/pub", "/tmp/pm/sticky/l2000") == 0 &&
          lchown("/tmp/pm/sticky/l2000", 2000, 2000) == 0);
    CHECK(symlink("/tmp/pm/pub", "/tmp/pm/sticky/lroot") == 0);
    CHECK(symlink("/tmp/pm/pub", "/tmp/pm/sgid/l2000") == 0 &&
          lchown("/tmp/pm/sgid/l2000", 2000, 2000) == 0);
    // No capability overrides symlink protection; CAP_FOWNER does hard links.
    DENIED(open("/tmp/pm/sticky/l2000", O_RDONLY), EACCES);
    CHECK(link("/tmp/pm/secret", "/tmp/pm/hsecret") == 0 && unlink("/tmp/pm/hsecret") == 0);

    // Root: DAC is overridden, except execute needs some x bit.
    int fd = open("/tmp/pm/secret", O_RDWR);
    CHECK(fd >= 0);
    close(fd);
    CHECK(access("/tmp/pm/priv/f", R_OK | W_OK) == 0);
    DENIED(access("/tmp/pm/noexec", X_OK), EACCES);
    CHECK(access("/tmp/pm/rootonly", X_OK) == 0);
    pid_t k = fork();
    if (k == 0) {
        execl("/tmp/pm/noexec", "noexec", (char *)NULL);
        _exit(errno == EACCES ? 0 : 1);
    }
    int ws;
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws) && WEXITSTATUS(ws) == 0);

    k = fork();
    if (k == 0) {
        // access(2) uses real ids; AT_EACCESS the effective ones.
        if (setresuid(1000, 0, 0)) _exit(2);
        if (access("/tmp/pm/secret", R_OK) != -1 || errno != EACCES) _exit(3);
        if (faccessat(AT_FDCWD, "/tmp/pm/secret", R_OK, AT_EACCESS) != 0) _exit(4);
        // The walk uses the same identity: real uid 1000 can't search priv.
        if (access("/tmp/pm/priv/f", F_OK) != -1 || errno != EACCES) _exit(40);
        if (faccessat(AT_FDCWD, "/tmp/pm/priv/f", F_OK, AT_EACCESS) != 0) _exit(41);
        gid_t g = 2000;
        if (setgroups(1, &g) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(5);
        user_checks();
        _exit(fails ? 6 : 0);
    }
    CHECK(waitpid(k, &ws, 0) == k && WIFEXITED(ws));
    if (WEXITSTATUS(ws)) printf("child exit %d\n", WEXITSTATUS(ws));
    CHECK(WEXITSTATUS(ws) == 0);
    cap_root();
    setid_checks();
    if (fails == 0) printf("TEST PASS perm\n");
    return fails != 0;
}
