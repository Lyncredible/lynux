// What a dead child's private mount namespace held is free before it is
// reaped; and a filesystem isn't live from a context alone.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static int ctx(void) {
    int f = syscall(SYS_fsopen, "cgroup2", 0);
    syscall(SYS_fsconfig, f, 6, 0, 0, 0);
    return f;
}
static void attach(const char *at) {
    int f = ctx(), m = syscall(SYS_fsmount, f, 0, 0);
    syscall(SYS_move_mount, m, "", AT_FDCWD, at, 4);
    close(m);
    close(f);
}
static int makero(const char *at) {
    int p = syscall(SYS_fspick, AT_FDCWD, at, 0);
    syscall(SYS_fsconfig, p, 0, "ro", 0, 0);
    int r = syscall(SYS_fsconfig, p, 7, 0, 0, 0);
    close(p);
    return r;
}
static const char *state(const char *at) {
    struct statvfs v;
    statvfs(at, &v);
    return v.f_flag & ST_RDONLY ? "ro" : "rw";
}

int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    mkdir("/t", 0755);
    pid_t p = fork();
    if (p == 0) {
        printf("unshare %s", err(unshare(CLONE_NEWNS)));
        attach("/t");
        printf(", ro %s", err(makero("/t")));
        printf(", there %s\n", state("/t"));
        _exit(0);
    }
    siginfo_t si;
    waitid(P_PID, p, &si, WEXITED | WNOWAIT);
    attach("/t");
    printf("while a zombie: %s\n", state("/t"));
    char l[64], b[64];
    snprintf(l, sizeof l, "/proc/%d/ns/mnt", p);
    printf("its namespace: %s", err(readlink(l, b, sizeof b)));
    snprintf(l, sizeof l, "/proc/%d/mountinfo", p);
    int fd = open(l, O_RDONLY);
    printf(", mountinfo %s", err(fd));
    if (fd >= 0)
        printf(", read %s", err(read(fd, b, sizeof b)));
    snprintf(l, sizeof l, "/proc/%d/ns/net", p);
    printf(", net %s", err(readlink(l, b, sizeof b)));
    snprintf(l, sizeof l, "/proc/%d/ns/pid", p);
    printf(", pid %s", err(readlink(l, b, sizeof b)));
    snprintf(l, sizeof l, "/proc/%d/ns/user", p);
    printf(", user %s\n", err(readlink(l, b, sizeof b)));
    snprintf(l, sizeof l, "/proc/%d/net/dev", p);
    printf("its net/dev: %s", err(open(l, O_RDONLY)));
    snprintf(l, sizeof l, "/proc/%d/mounts", p);
    printf(", mounts %s", err(open(l, O_RDONLY)));
    snprintf(l, sizeof l, "/proc/%d/timens_offsets", p);
    fd = open(l, O_RDONLY);
    printf(", timens_offsets %s %d\n", err(fd), (int)read(fd, b, sizeof b));
    umount2("/t", MNT_DETACH);
    waitpid(p, 0, 0);
    // A mount namespace held by a descriptor lives on.
    int fds[2];
    pipe(fds);
    if ((p = fork()) == 0) {
        unshare(CLONE_NEWNS);
        attach("/t");
        makero("/t");
        write(fds[1], "x", 1);
        pause();
    }
    read(fds[0], b, 1);
    snprintf(l, sizeof l, "/proc/%d/ns/mnt", p);
    fd = open(l, O_RDONLY);
    // An open mountinfo stays with the namespace too.
    snprintf(l, sizeof l, "/proc/%d/mountinfo", p);
    int mi = open(l, O_RDONLY);
    kill(p, SIGKILL);
    waitpid(p, 0, 0);
    static char big[8192];
    int n = read(mi, big, sizeof big - 1);
    printf("open mountinfo after death: %s, has /t: %d\n", err(n), strstr(big, " /t ") != 0);
    close(mi);
    attach("/t");
    printf("held by a descriptor: %s", state("/t"));
    umount2("/t", MNT_DETACH);
    close(fd);
    attach("/t");
    printf(", closed: %s\n", state("/t"));
    // Another of its namespaces doesn't hold it.
    umount2("/t", MNT_DETACH);
    if ((p = fork()) == 0) {
        unshare(CLONE_NEWNS | CLONE_NEWNET);
        attach("/t");
        makero("/t");
        write(fds[1], "x", 1);
        pause();
    }
    read(fds[0], b, 1);
    snprintf(l, sizeof l, "/proc/%d/ns/net", p);
    fd = open(l, O_RDONLY);
    int pf = syscall(SYS_pidfd_open, p, 0);
    kill(p, SIGKILL);
    siginfo_t dead;
    waitid(P_PID, p, &dead, WEXITED | WNOWAIT);
    attach("/t");
    printf("only its net held: %s %s", err(fd), state("/t"));
    printf(", setns by pidfd %s", err(setns(pf, CLONE_NEWNS)));
    waitpid(p, 0, 0);
    printf(", net file %s\n", err(setns(fd, CLONE_NEWNET)));
    // Contexts count as users once created.
    makero("/t");
    int c = ctx();
    umount2("/t", MNT_DETACH);
    int m = syscall(SYS_fsmount, c, 0, 0);
    syscall(SYS_move_mount, m, "", AT_FDCWD, "/t", 4);
    close(m);
    printf("a context kept it: %s", state("/t"));
    close(c);
    umount2("/t", MNT_DETACH);
    attach("/t");
    printf(", then %s\n", state("/t"));
    // fspick needs a mount's root.
    mkdir("/a", 0755);
    mkdir("/a/sub", 0755);
    mkdir("/b", 0755);
    printf("bind %s", err(mount("/a/sub", "/b", 0, MS_BIND, 0)));
    printf(", fspick its source %s", err(syscall(SYS_fspick, AT_FDCWD, "/a/sub", 0)));
    printf(", itself %s\n", err(syscall(SYS_fspick, AT_FDCWD, "/b", 0)));
    puts("TEST PASS nsexit");
}
