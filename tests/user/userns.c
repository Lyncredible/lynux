// User namespaces: unshare/clone/setns with CLONE_NEWUSER, uid/gid maps and
// setgroups through /proc, id translation, capabilities scoped to the
// namespace (and to files whose owners it maps), mounts and hostnames in
// owned namespaces, locked mounts, nesting. As root (Lynux) it also builds
// fixtures and checks privileged maps, then reruns the rest as uid 1000; on
// a Linux host it runs unprivileged, or skips if user namespaces are
// restricted there.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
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

static uid_t U;
static gid_t G;
// A writable scratch directory, a file the caller can't read, a mount
// inherited from the initial namespace, and (Lynux) a read-only one.
static const char *scratch = "/tmp", *secret = "/etc/shadow", *inherited = "/proc", *ro_mnt;
static int lynux;

static int wr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    int r = write(fd, s, strlen(s));
    int e = errno;
    close(fd);
    errno = e;
    return r < 0 ? -1 : 0;
}

static int wrf(const char *fmt, pid_t pid, const char *s) {
    char p[64];
    snprintf(p, sizeof p, fmt, pid);
    return wr(p, s);
}

static int rd(const char *path, char *buf, int n) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int r = read(fd, buf, n - 1);
    close(fd);
    buf[r < 0 ? 0 : r] = 0;
    return r;
}

// Map ns root to the caller's (outer) uid/gid: the unprivileged way.
static int map_self(pid_t pid, uid_t u, gid_t g) {
    char m[64];
    snprintf(m, sizeof m, "0 %u 1\n", u);
    if (wrf("/proc/%d/uid_map", pid, m)) return -1;
    if (wrf("/proc/%d/setgroups", pid, "deny")) return -1;
    snprintf(m, sizeof m, "0 %u 1\n", g);
    return wrf("/proc/%d/gid_map", pid, m);
}

static unsigned long long user_ino(pid_t pid) {
    char p[64], l[64];
    snprintf(p, sizeof p, "/proc/%d/ns/user", pid);
    ssize_t n = readlink(p, l, sizeof l - 1);
    if (n < 0) return 0;
    l[n] = 0;
    return strncmp(l, "user:[", 6) ? 0 : strtoull(l + 6, NULL, 10);
}

static unsigned long long status_hex(const char *key) {
    char b[4096];
    rd("/proc/self/status", b, sizeof b);
    char *p = strstr(b, key);
    return p ? strtoull(p + strlen(key), NULL, 16) : 0;
}

// Run `f` in a child; returns its failure count (or 100 + signal).
static int child(void (*f)(void)) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        f();
        fflush(stdout);
        _exit(fails > 99 ? 99 : fails);
    }
    int st;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}
#define IN_CHILD(f) CHECK(child(f) == 0)

static void t_basic(void) {
    unsigned long long ino0 = user_ino(getpid());
    CHECK(unshare(CLONE_NEWUSER) == 0);
    CHECK(user_ino(getpid()) != ino0 && user_ino(getpid()) != 0);
    // Unmapped until the maps are written.
    CHECK(getuid() == 65534 && getgid() == 65534 && geteuid() == 65534);
    char b[256];
    CHECK(rd("/proc/self/uid_map", b, sizeof b) == 0);
    CHECK(rd("/proc/self/setgroups", b, sizeof b) > 0 && strcmp(b, "allow\n") == 0);
    // Every capability in the new namespace.
    CHECK(status_hex("CapEff:\t") != 0 && status_hex("CapEff:\t") == status_hex("CapBnd:\t"));
    char m[64];
    snprintf(m, sizeof m, "0 %u 1", G);
    DENIED(wr("/proc/self/gid_map", m), EPERM); // setgroups still allowed
    snprintf(m, sizeof m, "0 %u 1", U);
    CHECK(wr("/proc/self/uid_map", m) == 0);
    DENIED(wr("/proc/self/uid_map", m), EPERM); // once only
    CHECK(wr("/proc/self/setgroups", "deny\n") == 0);
    DENIED(wr("/proc/self/setgroups", "allow"), EPERM);
    DENIED(wr("/proc/self/setgroups", "maybe"), EINVAL);
    snprintf(m, sizeof m, "0 %u 1", G);
    CHECK(wr("/proc/self/gid_map", m) == 0);
    DENIED(wr("/proc/self/setgroups", "deny"), EPERM); // gid map written
    CHECK(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0);
    uid_t r, e, s;
    CHECK(getresuid(&r, &e, &s) == 0 && r == 0 && e == 0 && s == 0);
    // Lower ids are shown in the parent namespace to a reader inside.
    char want[64];
    snprintf(want, sizeof want, "%10u %10u %10u\n", 0, U, 1);
    CHECK(rd("/proc/self/uid_map", b, sizeof b) > 0 && strcmp(b, want) == 0);
    CHECK(rd("/proc/self/setgroups", b, sizeof b) > 0 && strcmp(b, "deny\n") == 0);
    CHECK(rd("/proc/self/status", b, sizeof b) > 0 && strstr(b, "Uid:\t0\t0\t0\t0\n"));
    // Files: our own read as root, the real root's as the overflow id.
    char f[128];
    snprintf(f, sizeof f, "%s/userns-%d", scratch, getpid());
    int fd = open(f, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0);
    close(fd);
    struct stat st;
    CHECK(stat(f, &st) == 0 && st.st_uid == 0 && st.st_gid == 0);
    CHECK(chown(f, 0, 0) == 0);
    DENIED(chown(f, 1, -1), EINVAL); // unmapped
    unlink(f);
    CHECK(stat("/", &st) == 0 && st.st_uid == 65534 && st.st_gid == 65534);
    // Capabilities don't reach files with unmapped owners.
    DENIED(open(secret, O_RDONLY), EACCES);
    DENIED(chown("/", 0, 0), EPERM);
    // set*id within the map; setgroups is denied.
    CHECK(setuid(0) == 0);
    DENIED(setuid(1), EINVAL);
    DENIED(setresuid(-1, 7, -1), EINVAL);
    CHECK(setresuid(-1, -1, -1) == 0);
    DENIED(setgroups(0, NULL), EPERM);
    CHECK(setfsuid(5) == 0 && setfsuid(-1) == 0);
    // Nothing global: hostname, mounts and other users' processes.
    DENIED(sethostname("x", 1), EPERM);
    DENIED(mount("none", scratch, "tmpfs", 0, NULL), EPERM);
    DENIED(kill(1, 0), EPERM);
}

static void t_owned(void) {
    // New UTS and mount namespaces owned by the new user namespace.
    CHECK(unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS) == 0);
    CHECK(map_self(getpid(), U, G) == 0);
    CHECK(sethostname("inner", 5) == 0);
    struct utsname u;
    CHECK(uname(&u) == 0 && strcmp(u.nodename, "inner") == 0);
    CHECK(mount("none", scratch, "tmpfs", 0, NULL) == 0);
    struct stat st;
    CHECK(stat(scratch, &st) == 0 && st.st_uid == 0 && st.st_gid == 0); // the mounter's
    char f[128];
    snprintf(f, sizeof f, "%s/x", scratch);
    int fd = open(f, O_CREAT | O_WRONLY, 0644);
    CHECK(fd >= 0);
    close(fd);
    CHECK(umount(scratch) == 0);
    // proc belongs to the PID namespace's owner; mounts copied from a more
    // privileged namespace are locked.
    DENIED(mount("proc", scratch, "proc", 0, NULL), EPERM);
    DENIED(umount2(inherited, MNT_DETACH), EINVAL);
    if (ro_mnt) DENIED(mount(NULL, ro_mnt, NULL, MS_REMOUNT | MS_BIND, NULL), EPERM);
    if (lynux) DENIED(mount("/dev/vda", scratch, "ext2", 0, NULL), EPERM);
}

static void t_nested(void) {
    CHECK(unshare(CLONE_NEWUSER) == 0);
    CHECK(map_self(getpid(), U, G) == 0);
    // Inside, the parent's root (our kernel uid) maps again as root.
    CHECK(unshare(CLONE_NEWUSER) == 0);
    CHECK(map_self(getpid(), 0, 0) == 0);
    CHECK(getuid() == 0);
    char b[128], want[64];
    snprintf(want, sizeof want, "%10u %10u %10u\n", 0, 0, 1);
    CHECK(rd("/proc/self/uid_map", b, sizeof b) > 0 && strcmp(b, want) == 0);
    // 33 levels at most.
    int level = 2;
    while (level < 33 && unshare(CLONE_NEWUSER) == 0 && map_self(getpid(), 0, 0) == 0) level++;
    CHECK(level == 33);
    DENIED(unshare(CLONE_NEWUSER), ENOSPC);
}

static void bad_map(const char *m, int err) {
    // Each attempt in a fresh namespace.
    pid_t p = fork();
    if (p == 0) {
        if (unshare(CLONE_NEWUSER)) _exit(90);
        _exit(wr("/proc/self/uid_map", m) == -1 ? errno : 0);
    }
    int st;
    waitpid(p, &st, 0);
    if (WEXITSTATUS(st) != err) printf("map \"%s\": %d, want %d\n", m, WEXITSTATUS(st), err);
    CHECK(WEXITSTATUS(st) == err);
}

static void t_maps(void) {
    char m[64];
    bad_map("0 1 0", EINVAL);
    bad_map("abc", EINVAL);
    bad_map("0 1", EINVAL);
    bad_map("0 1 1 1", EINVAL);
    bad_map("4294967295 0 1", EINVAL);
    snprintf(m, sizeof m, "0 %u 1\n0 %u 1", U, U + 1);
    bad_map(m, EINVAL); // ids overlap
    snprintf(m, sizeof m, "0 %u 1\n1 %u 1", U, U);
    bad_map(m, EINVAL); // lower ids overlap
    snprintf(m, sizeof m, "0 %u 1", U + 1);
    bad_map(m, EPERM); // someone else's uid
    snprintf(m, sizeof m, "0 %u 2", U);
    bad_map(m, EPERM); // more than our own uid
    // A write must start at offset 0; pwrite isn't supported.
    pid_t p = fork();
    if (p == 0) {
        if (unshare(CLONE_NEWUSER)) _exit(90);
        int fd = open("/proc/self/uid_map", O_WRONLY);
        snprintf(m, sizeof m, "0 %u 1", U);
        if (pwrite(fd, m, strlen(m), 0) != -1 || errno != ESPIPE) _exit(1);
        if (lseek(fd, 1, SEEK_SET) != 1) _exit(2);
        if (write(fd, m, strlen(m)) != -1 || errno != EINVAL) _exit(3);
        _exit(0);
    }
    int st;
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void t_clone(void) {
    int go[2];
    CHECK(pipe(go) == 0);
    pid_t c = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        char x;
        close(go[1]);
        if (read(go[0], &x, 1) != 1) _exit(1);
        // Mapped by the parent; full capabilities here.
        if (getuid() != 0 || status_hex("CapEff:\t") == 0) _exit(2);
        _exit(read(go[0], &x, 1) == 0 ? 0 : 3);
    }
    CHECK(c > 0);
    char m[64];
    snprintf(m, sizeof m, "0 %u 1", U + 1);
    DENIED(wrf("/proc/%d/uid_map", c, m), EPERM);
    CHECK(map_self(c, U, G) == 0); // from the parent namespace
    CHECK(write(go[1], "g", 1) == 1);
    // The owner may join the child's namespace (and is its root there), but
    // not go back to an ancestor.
    pid_t j = fork();
    if (j == 0) {
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/ns/user", c);
        int fd = open(p, O_RDONLY);
        int self = open("/proc/self/ns/user", O_RDONLY);
        if (fd < 0 || self < 0) _exit(1);
        if (setns(self, CLONE_NEWUSER) != -1 || errno != EINVAL) _exit(2); // already a member
        if (setns(fd, CLONE_NEWUSER)) _exit(3);
        if (getuid() != 0 || status_hex("CapEff:\t") == 0) _exit(4);
        if (setns(self, CLONE_NEWUSER) != -1 || errno != EPERM) _exit(5);
        _exit(0);
    }
    int st;
    waitpid(j, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(go[1]);
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(go[0]);
    // CLONE_NEWUSER can't share the fs context.
    DENIED(syscall(SYS_clone, CLONE_NEWUSER | CLONE_FS | SIGCHLD, 0, 0, 0, 0), EINVAL);
}

static void unprivileged(void) {
    IN_CHILD(t_basic);
    IN_CHILD(t_owned);
    IN_CHILD(t_nested);
    t_maps();
    t_clone();
}

static void in_mapped(void) {
    CHECK(getuid() == 65534); // kernel uid 0 isn't mapped
    gid_t g = 7, out[4];
    CHECK(setgroups(1, &g) == 0 && getgroups(4, out) == 1 && out[0] == 7);
    CHECK(setresgid(5, 5, 5) == 0 && setresuid(5, 5, 5) == 0);
    CHECK(getuid() == 5 && getgid() == 5);
}

static void t_privileged_map(void) {
    // CAP_SETUID in the parent namespace (held by the writer, not by the
    // process that just unshared) allows any mapped range, and gid maps
    // without denying setgroups.
    int go[2];
    CHECK(pipe(go) == 0);
    fflush(stdout);
    pid_t c = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        char x;
        close(go[1]);
        if (read(go[0], &x, 1) != 1) _exit(90);
        in_mapped();
        fflush(stdout);
        _exit(fails);
    }
    // The child can't write such a map for itself.
    CHECK(wrf("/proc/%d/uid_map", c, "0 100000 65536\n") == 0);
    CHECK(wrf("/proc/%d/gid_map", c, "0 100000 65536\n") == 0);
    CHECK(write(go[1], "g", 1) == 1);
    int st;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(go[0]);
    close(go[1]);
    pid_t p = fork();
    if (p == 0) {
        if (unshare(CLONE_NEWUSER)) _exit(90);
        _exit(wr("/proc/self/uid_map", "0 100000 65536") == -1 ? errno : 0);
    }
    waitpid(p, &st, 0);
    CHECK(WEXITSTATUS(st) == EPERM);
}

// Write `m` as the uid map of a new child namespace (from this one).
static int child_map(const char *m) {
    int go[2];
    if (pipe(go)) return -1;
    fflush(stdout);
    pid_t c = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        char x;
        close(go[1]);
        _exit(read(go[0], &x, 1) < 0);
    }
    int r = wrf("/proc/%d/uid_map", c, m) ? errno : 0;
    close(go[0]);
    close(go[1]);
    waitpid(c, NULL, 0);
    return r;
}

static void in_two_extents(void) {
    // Root of this namespace (kernel uid 100000) with CAP_SETUID here may
    // map child ranges that lie inside one of its extents.
    CHECK(setresgid(0, 0, 0) == 0 && setresuid(0, 0, 0) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0); // children's /proc files are ours
    CHECK(child_map("0 0 10") == 0);
    CHECK(child_map("0 9 1") == 0);    // last id of an extent
    CHECK(child_map("0 25 5") == 0);   // end of the second
    CHECK(child_map("0 0 11") == EPERM);  // past the end
    CHECK(child_map("0 9 2") == EPERM);   // last id plus one
    CHECK(child_map("0 5 20") == EPERM);  // spans the gap
    CHECK(child_map("0 0 4294967295") == EPERM); // oversized
    CHECK(child_map("0 12 1") == EPERM);  // in the gap
}

static void t_ranges(void) {
    int go[2];
    CHECK(pipe(go) == 0);
    fflush(stdout);
    pid_t c = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        char x;
        close(go[1]);
        if (read(go[0], &x, 1) != 1) _exit(90);
        in_two_extents();
        fflush(stdout);
        _exit(fails);
    }
    CHECK(wrf("/proc/%d/uid_map", c, "0 100000 10\n20 200000 10\n") == 0);
    CHECK(wrf("/proc/%d/gid_map", c, "0 100000 10\n") == 0);
    CHECK(write(go[1], "g", 1) == 1);
    int st;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(go[0]);
    close(go[1]);
}

static void t_chrooted(void) {
    CHECK(chroot("/tmp") == 0);
    DENIED(unshare(CLONE_NEWUSER), EPERM);
}

static void as_user(void) {
    CHECK(setgroups(0, NULL) == 0 && setresgid(1000, 1000, 1000) == 0 &&
          setresuid(1000, 1000, 1000) == 0);
    U = 1000, G = 1000;
    // Changing ids made us non-dumpable: our /proc files belong to root.
    struct stat st;
    CHECK(stat("/proc/self/uid_map", &st) == 0 && st.st_uid == 0);
    DENIED(open("/proc/self/uid_map", O_WRONLY), EACCES);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    CHECK(stat("/proc/self/uid_map", &st) == 0 && st.st_uid == 1000);
    unprivileged();
}

static void root_tests(void) {
    // The initial namespace's maps.
    char b[128], want[64];
    snprintf(want, sizeof want, "%10u %10u %10u\n", 0, 0, 4294967295u);
    CHECK(rd("/proc/self/uid_map", b, sizeof b) > 0 && strcmp(b, want) == 0);
    DENIED(wr("/proc/self/uid_map", "0 0 1"), EPERM);
    IN_CHILD(t_privileged_map);
    IN_CHILD(t_ranges);
    IN_CHILD(t_chrooted);
    // Fixtures for the unprivileged run.
    mkdir("/tmp/un", 0755);
    CHECK(chown("/tmp/un", 1000, 1000) == 0);
    int fd = open("/tmp/un-secret", O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0);
    close(fd);
    mkdir("/tmp/lk", 0755);
    mkdir("/tmp/lkro", 0755);
    CHECK(mount("none", "/tmp/lk", "tmpfs", 0, NULL) == 0);
    CHECK(mount("none", "/tmp/lkro", "tmpfs", MS_RDONLY, NULL) == 0);
    scratch = "/tmp/un", secret = "/tmp/un-secret", inherited = "/tmp/lk", ro_mnt = "/tmp/lkro";
    IN_CHILD(as_user);
}

int main(void) {
    lynux = geteuid() == 0; // root runs happen in Lynux only
    U = getuid(), G = getgid();
    if (geteuid() != 0) {
        // Some hosts (AppArmor) don't let unprivileged users map ids.
        pid_t p = fork();
        if (p == 0) {
            char m[32];
            snprintf(m, sizeof m, "0 %u 1", U);
            _exit(unshare(CLONE_NEWUSER) == 0 && wr("/proc/self/uid_map", m) == 0 ? 0 : 1);
        }
        int st;
        waitpid(p, &st, 0);
        if (WEXITSTATUS(st)) {
            printf("TEST PASS userns (skipped: user namespaces restricted)\n");
            return 0;
        }
        unprivileged();
    } else {
        root_tests();
    }
    if (fails == 0) printf("TEST PASS userns%s\n", geteuid() ? " (unprivileged)" : "");
    return fails != 0;
}
