#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
// Advisory locks: flock (conversion, inheritance, last-close release,
// waiters), POSIX byte ranges (split, merge, F_GETLK, close of any fd),
// OFD locks, EDEADLK, EINTR; /proc/locks and fdinfo lock lines.
// Identical to Linux 7.0.
static char buf[16384];
static void onalrm(int s) { (void)s; }
static ino_t ino_a, ino_b;
static void showlocks(const char *tag) {
    int fd = open("/proc/locks", O_RDONLY); int n = read(fd, buf, sizeof buf - 1); close(fd); buf[n > 0 ? n : 0] = 0;
    printf("-- %s\n", tag);
    for (char *l = strtok(buf, "\n"); l; l = strtok(0, "\n")) {
        char arrow[4] = "", cls[16], adv[16], ty[8], rest[64]; int pid; unsigned maj, min; unsigned long ino;
        char *c = strchr(l, ':') + 2;
        if (!strncmp(c, "-> ", 3)) { strcpy(arrow, "-> "); c += 3; }
        if (sscanf(c, "%15s %15s %7s %d %x:%x:%lu %63[^\n]", cls, adv, ty, &pid, &maj, &min, &ino, rest) != 8) continue;
        const char *f = ino == ino_a ? "A" : ino == ino_b ? "B" : 0;
        if (!f) continue;
        printf("  %s%s %s %s %s %s %s\n", arrow, cls, adv, ty, pid == getpid() ? "self" : pid == -1 ? "-1" : "other", f, rest);
    }
}
static void getlk(const char *tag, int fd, int cmd, short type, long start, long len) {
    struct flock fl = {type, SEEK_SET, start, len, 0};
    int r = fcntl(fd, cmd, &fl);
    printf("%s: r %d errno %d type %d whence %d start %ld len %ld pidkind %s\n", tag, r, r ? errno : 0, fl.l_type, fl.l_whence, (long)fl.l_start, (long)fl.l_len,
           fl.l_pid == getppid() ? "parent" : fl.l_pid == getpid() ? "self" : fl.l_pid == -1 ? "-1" : fl.l_pid == 0 ? "0" : "other");
}
static int setlk(int fd, int cmd, short type, short whence, long start, long len) {
    struct flock fl = {type, whence, start, len, 0};
    int r = fcntl(fd, cmd, &fl);
    return r ? -errno : 0;
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("first\n");
    int a = open("/tmp/la", O_CREAT | O_RDWR | O_TRUNC, 0644); write(a, buf, 1000);
    int b = open("/tmp/lb", O_CREAT | O_RDWR | O_TRUNC, 0644);
    struct stat st; fstat(a, &st); ino_a = st.st_ino; fstat(b, &st); ino_b = st.st_ino;
    // flock basics
    printf("flock bad op %d\n", flock(a, 3) ? errno : 0);
    printf("flock bad op2 %d\n", flock(a, 0) ? errno : 0);
    printf("flock mand %d\n", flock(a, LOCK_MAND | LOCK_READ) ? errno : 0);
    int op = open("/tmp/la", O_PATH); printf("flock opath %d\n", flock(op, LOCK_SH) ? errno : 0);
    printf("flock sh %d\n", flock(a, LOCK_SH));
    int a2 = open("/tmp/la", O_RDONLY);
    printf("flock sh other ofd %d\n", flock(a2, LOCK_SH | LOCK_NB) ? errno : 0);
    printf("flock ex other ofd %d\n", flock(a2, LOCK_EX | LOCK_NB) ? errno : 0);
    showlocks("two shared");
    printf("flock convert ex blocked %d\n", flock(a, LOCK_EX | LOCK_NB) ? errno : 0);
    showlocks("after failed convert");
    printf("unlock a2 %d\n", flock(a2, LOCK_UN));
    printf("flock convert ex %d\n", flock(a, LOCK_EX | LOCK_NB) ? errno : 0);
    int a3 = dup(a);
    printf("dup ofd ex again %d\n", flock(a3, LOCK_EX | LOCK_NB) ? errno : 0);
    pid_t c;
    if (!(c = fork())) { printf("child same ofd %d\n", flock(a, LOCK_EX | LOCK_NB) ? errno : 0); int x = open("/tmp/la", O_RDONLY); printf("child new ofd %d\n", flock(x, LOCK_SH | LOCK_NB) ? errno : 0); _exit(0); } waitpid(c, 0, 0);
    close(a3); printf("after close dup %d\n", flock(a2, LOCK_SH | LOCK_NB) ? errno : 0);
    showlocks("flock ex held");
    // blocking flock wakes on close
    if (!(c = fork())) { close(a); int x = open("/tmp/la", O_RDONLY); int r = flock(x, LOCK_SH); printf("child blocked flock got %d\n", r); _exit(0); }
    usleep(200000); showlocks("with waiter");
    int a4 = dup(a); close(a); usleep(100000); printf("still held after close one dup\n"); close(a4); waitpid(c, 0, 0);
    a = open("/tmp/la", O_RDWR);
    // flock and posix independent
    flock(a2, LOCK_EX);
    printf("posix with flock held %d\n", setlk(a, F_SETLK, F_WRLCK, SEEK_SET, 0, 0));
    setlk(a, F_SETLK, F_UNLCK, SEEK_SET, 0, 0); flock(a2, LOCK_UN);
    // POSIX ranges
    printf("bad type %d\n", setlk(a, F_SETLK, 7, SEEK_SET, 0, 0));
    printf("bad whence %d\n", setlk(a, F_SETLK, F_RDLCK, 5, 0, 0));
    printf("neg start %d\n", setlk(a, F_SETLK, F_RDLCK, SEEK_SET, -1, 10));
    printf("neg len past 0 %d\n", setlk(a, F_SETLK, F_RDLCK, SEEK_SET, 5, -10));
    printf("wr on rdonly %d\n", setlk(a2, F_SETLK, F_WRLCK, SEEK_SET, 0, 1));
    int wo = open("/tmp/la", O_WRONLY); printf("rd on wronly %d\n", setlk(wo, F_SETLK, F_RDLCK, SEEK_SET, 0, 1));
    printf("unlck on wronly %d\n", setlk(wo, F_SETLK, F_UNLCK, SEEK_SET, 0, 1));
    printf("overflow %d\n", setlk(a, F_SETLK, F_RDLCK, SEEK_SET, 0x7fffffffffffffffL, 2));
    printf("rd 0-99 %d\n", setlk(a, F_SETLK, F_RDLCK, SEEK_SET, 0, 100));
    printf("wr 50-59 %d\n", setlk(a, F_SETLK, F_WRLCK, SEEK_SET, 50, 10));
    printf("rd 200 neg len %d\n", setlk(a, F_SETLK, F_RDLCK, SEEK_SET, 210, -10));
    lseek(a, 300, SEEK_SET); printf("wr cur %d\n", setlk(a, F_SETLK, F_WRLCK, SEEK_CUR, 10, 5));
    printf("wr end %d\n", setlk(a, F_SETLK, F_WRLCK, SEEK_END, -10, 0));
    printf("wr adj merge %d\n", setlk(a, F_SETLK, F_WRLCK, SEEK_SET, 315, 5));
    showlocks("ranges");
    if (!(c = fork())) {
        int x = open("/tmp/la", O_RDWR);
        getlk("child getlk wr 0", x, F_GETLK, F_WRLCK, 0, 1);
        getlk("child getlk rd 0", x, F_GETLK, F_RDLCK, 0, 1);
        getlk("child getlk rd 55", x, F_GETLK, F_RDLCK, 55, 1);
        getlk("child getlk wr 100-199", x, F_GETLK, F_WRLCK, 100, 100);
        getlk("child getlk wr all", x, F_GETLK, F_WRLCK, 0, 0);
        getlk("child getlk unlck", x, F_GETLK, F_UNLCK, 0, 0);
        getlk("child ofd getlk", x, F_OFD_GETLK, F_WRLCK, 312, 1);
        printf("child setlk conflict %d\n", setlk(x, F_SETLK, F_WRLCK, SEEK_SET, 0, 1));
        printf("child setlk free %d\n", setlk(x, F_SETLK, F_WRLCK, SEEK_SET, 120, 10));
        showlocks("child holds 120");
        _exit(0);
    }
    waitpid(c, 0, 0);
    showlocks("child gone");
    printf("unlock middle %d\n", setlk(a, F_SETLK, F_UNLCK, SEEK_SET, 20, 10));
    showlocks("punched");
    int ad = open("/tmp/la", O_RDONLY); close(ad);
    showlocks("after close other fd");
    // OFD
    int o1 = open("/tmp/lb", O_RDWR), o2 = open("/tmp/lb", O_RDWR);
    struct flock fl = {F_WRLCK, SEEK_SET, 0, 10, 5};
    printf("ofd pid nonzero %d\n", fcntl(o1, F_OFD_SETLK, &fl) ? errno : 0);
    printf("ofd wr %d\n", setlk(o1, F_OFD_SETLK, F_WRLCK, SEEK_SET, 0, 10));
    printf("ofd same ofd again %d\n", setlk(o1, F_OFD_SETLK, F_RDLCK, SEEK_SET, 5, 10));
    printf("ofd other ofd %d\n", setlk(o2, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 1));
    printf("posix vs ofd same proc %d\n", setlk(o2, F_SETLK, F_RDLCK, SEEK_SET, 0, 1));
    printf("posix free range %d\n", setlk(o2, F_SETLK, F_RDLCK, SEEK_SET, 100, 1));
    getlk("ofd getlk", o2, F_OFD_GETLK, F_WRLCK, 0, 0);
    getlk("posix getlk vs ofd", o2, F_GETLK, F_WRLCK, 0, 1);
    showlocks("ofd");
    char p[64]; sprintf(p, "/proc/self/fdinfo/%d", o1); int fi = open(p, O_RDONLY); int n = read(fi, buf, sizeof buf - 1); buf[n] = 0; close(fi);
    for (char *l = strtok(buf, "\n"); l; l = strtok(0, "\n")) if (!strncmp(l, "lock:", 5)) { char *q = strstr(l, "OFD"); printf("fdinfo o1 lock: %.25s\n", q ? q : l); }
    sprintf(p, "/proc/self/fdinfo/%d", a); fi = open(p, O_RDONLY); n = read(fi, buf, sizeof buf - 1); buf[n] = 0; close(fi);
    int cnt = 0; for (char *l = strtok(buf, "\n"); l; l = strtok(0, "\n")) if (!strncmp(l, "lock:", 5)) cnt++;
    printf("fdinfo a lock lines %d\n", cnt);
    close(o1);
    printf("ofd after close %d\n", setlk(o2, F_OFD_SETLK, F_WRLCK, SEEK_SET, 0, 10));
    // deadlock
    int d1 = open("/tmp/la", O_RDWR);
    setlk(d1, F_SETLK, F_UNLCK, SEEK_SET, 0, 0);
    setlk(d1, F_SETLK, F_WRLCK, SEEK_SET, 0, 1);
    int pp[2]; pipe(pp);
    if (!(c = fork())) {
        int x = open("/tmp/la", O_RDWR); setlk(x, F_SETLK, F_WRLCK, SEEK_SET, 1, 1); write(pp[1], "x", 1);
        int r = setlk(x, F_SETLKW, F_WRLCK, SEEK_SET, 0, 1); printf("child waited r %d\n", r); _exit(0);
    }
    read(pp[0], buf, 1); usleep(200000);
    showlocks("before deadlock");
    printf("deadlock %d\n", setlk(d1, F_SETLKW, F_WRLCK, SEEK_SET, 1, 1));
    setlk(d1, F_SETLK, F_UNLCK, SEEK_SET, 0, 1); waitpid(c, 0, 0);
    // interrupted wait
    setlk(d1, F_SETLK, F_WRLCK, SEEK_SET, 0, 1);
    if (!(c = fork())) { struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = onalrm; sigaction(SIGALRM, &sa, 0); int x = open("/tmp/la", O_RDWR); alarm(1); int r = setlk(x, F_SETLKW, F_WRLCK, SEEK_SET, 0, 1); printf("child intr %d\n", r); _exit(0); }
    waitpid(c, 0, 0);
    printf("TEST PASS locks\n");
    return 0;
}
