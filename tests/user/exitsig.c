// The signal a child ends with (clone's exit signal), who may wait for it, and
// the details SIGCHLD carries.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static sigset_t all;
static int kids[8];
static const char *who(int p) {
    static char b[4][20];
    static int n;
    char *s = b[n++ % 4];
    for (int i = 0; i < 8; i++) if (p && p == kids[i]) return sprintf(s, "kid %d", i), s;
    return p == 0 ? "0" : p == getpid() ? "self" : p < 0 ? (sprintf(s, "%d", p), s) : "?";
}
static void sigs(const char *w) {
    siginfo_t s;
    struct timespec t = {0, 60000000};
    printf("  %s:", w);
    for (int k = 0; sigtimedwait(&all, &s, &t) > 0; k++) printf(" [%d code %d from %s uid %d status %d]", s.si_signo, s.si_code, who(s.si_pid), s.si_uid, s.si_status);
    puts("");
}
static int kid(int i, int flags, void (*f)(void)) {
    int p = syscall(SYS_clone, flags, 0, 0, 0, 0);
    if (!p) f(), _exit(3);
    return kids[i] = p, p;
}
static void quit(void) {}
static void hold(void) { pause(); }
static void hold2(void) { sigset_t m; sigemptyset(&m), sigprocmask(SIG_SETMASK, &m, 0), pause(); }
static void waits(int o) {
    int st = 0, r = E(waitpid(-1, &st, o | WNOHANG));
    printf(" %s", who(r));
    if (r > 0) printf("/%x", st);
}
static void orphan(void) {
    if (!syscall(SYS_clone, SIGUSR2, 0, 0, 0, 0)) usleep(25000), _exit(5);
}
static int fd[2];
static void sibling(void) { int p = syscall(SYS_clone, CLONE_PARENT | SIGWINCH, 0, 0, 0, 0); if (!p) _exit(6); write(fd[1], &p, 4), usleep(25000); }
static void stat8(const char *w, int p) {
    char b[1000], *q;
    sprintf(b, "/proc/%d/stat", p);
    FILE *f = fopen(b, "r");
    b[fread(b, 1, 999, f)] = 0, fclose(f), q = strrchr(b, ')') + 2;
    for (int i = 3; i < 38; i++) q = strchr(q, ' ') + 1;
    printf("  %s has %d\n", w, atoi(q));
}
static void execs(void) { usleep(20000), execl("/proc/self/exe", "x", "exit", NULL); }
static void sleeps(void) { usleep(150000); }
// The new image of a parent.
static int after(char **v) {
    kids[0] = atoi(v[2]), sigfillset(&all), setvbuf(stdout, 0, _IONBF, 0);
    usleep(250000), sigs("signals"), printf("  waits:"), waits(0), waits(__WCLONE), puts("");
    kid(1, SIGUSR1, quit), sigs("a child since"), waitpid(-1, 0, __WALL);
    return 0;
}
static void by_init(void) {
    static const int s[] = {SIGKILL, SIGSTOP, SIGTERM, SIGUSR1};
    if (getpid() != 1) return;
    sigset_t m;
    sigemptyset(&m), sigprocmask(SIG_SETMASK, &m, 0);
    for (int i = 0; i < 4; i++) { int st, p = kid(0, s[i], quit); printf("  init, with %d: waits %d\n", s[i], waitpid(-1, &st, __WALL) == p); }
}
static void by_other(void) {
    sigset_t m;
    sigemptyset(&m), sigprocmask(SIG_SETMASK, &m, 0), kid(0, SIGKILL, quit), usleep(50000), puts("  alive");
}
int main(int c, char **v) {
    if (c > 2) return after(v);
    if (c > 1) return 4;
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { int st; while (wait(&st) > 0); return 0; }
    sigfillset(&all), sigprocmask(SIG_BLOCK, &all, 0);
    static const int sig[] = {SIGCHLD, 0, SIGUSR1, SIGKILL + 25, 64, SIGURG};
    for (int i = 0; i < 6; i++) {
        printf("case: exit signal %d\n", sig[i]), kid(0, sig[i], quit), sigs("ended");
        printf("  waits: plain"), waits(0), printf(", __WCLONE"), waits(__WCLONE), printf(", __WALL"), waits(__WALL), puts("");
        kid(0, sig[i], quit), usleep(20000);
        siginfo_t s = {0};
        printf("  waitid %d", E(waitid(P_ALL, 0, &s, WEXITED | WNOHANG))), printf(" %s", who(s.si_pid)), printf(", by number"), waits(0);
        int st, r = E(waitpid(kids[0], &st, WNOHANG));
        printf(" %s", who(r)), r = E(waitpid(kids[0], &st, __WALL | WNOHANG)), printf(" %s\n", who(r)), sigs("signals");
    }
    puts("case: numbers");
    for (int i = 65; i < 256; i += 63) { int p = E(kid(0, i, quit)); printf("  %d: %d\n", i, p > 0 ? 1 : p); while (waitpid(-1, 0, __WALL) > 0); sigs("signals"); }
    struct { unsigned long long f, pidfd, ctid, ptid, sig, stack, ssize, tls, st, sts, cg; } a = {0};
    static const unsigned long long s3[] = {0, SIGUSR1, 64, 65, 200, 256, 1ull << 32};
    for (int i = 0; i < 7; i++) {
        a.sig = s3[i];
        int p = E(syscall(SYS_clone3, &a, 88));
        if (!p) _exit(6);
        kids[1] = p > 0 ? p : -9, printf("  clone3 %llx: %d\n", s3[i], p > 0 ? 1 : p), sigs("signals"), waitpid(-1, 0, __WALL | (p > 0 ? 0 : WNOHANG));
    }
    a.sig = SIGCHLD, a.f = CLONE_PARENT, printf("  CLONE_PARENT with one: %d\n", E(syscall(SYS_clone3, &a, 88)));
    puts("case: stops");
    kid(0, SIGUSR1, hold2), usleep(20000), kill(kids[0], SIGSTOP), sigs("stopped"), printf("  waits:"), waits(WUNTRACED), waits(WUNTRACED | __WCLONE), puts("");
    kill(kids[0], SIGCONT), sigs("continued"), printf("  waits:"), waits(WCONTINUED), waits(WCONTINUED | __WCLONE), puts("");
    kill(kids[0], SIGKILL), sigs("killed"), printf("  waits:"), waits(0), waits(__WCLONE), puts("");
    puts("case: several at once");
    kid(0, SIGCHLD, quit), usleep(20000), kid(1, SIGCHLD, hold2), usleep(20000), kill(kids[1], SIGTERM), usleep(20000), kid(2, SIGRTMIN, quit), usleep(20000), kid(3, SIGRTMIN, quit), usleep(20000);
    sigs("signals"), printf("  waits:"), waits(0), waits(0), waits(0), waits(__WCLONE), waits(__WCLONE), waits(__WCLONE), puts("");
    puts("case: waited for before the signal is read");
    kid(0, SIGCHLD, quit), waitpid(kids[0], 0, 0), sigs("signals");
    puts("case: exec");
    kid(0, SIGUSR1, execs), usleep(100000), sigs("signals"), printf("  waits:"), waits(0), waits(__WCLONE), puts("");
    puts("case: the parent execs");
    for (int i = 0; i < 2; i++) {
        int p = fork(), st;
        if (!p) { char b[20]; sprintf(b, "%d", kid(0, i ? SIGCHLD : SIGUSR1, sleeps)), execl("/proc/self/exe", "x", "after", b, NULL); }
        waitpid(p, &st, 0), printf("  it ended with %x\n", st), sigs("signals");
    }
    puts("case: signals that kill or stop");
    int q = kid(0, CLONE_NEWPID | SIGCHLD, by_init), st;
    printf("  init ended with %x\n", (waitpid(q, &st, 0), st));
    q = kid(0, SIGCHLD, by_other), printf("  another ended with %x\n", (waitpid(q, &st, 0), st)), sigs("signals");
    puts("case: signalfd");
    int sfd = signalfd(-1, &all, SFD_NONBLOCK);
    int fs[] = {SIGCHLD, SIGUSR1, SIGRTMIN};
    for (int i = 0; i < 3; i++) {
        struct signalfd_siginfo f;
        struct pollfd pf = {sfd, POLLIN};
        kid(0, fs[i], quit), poll(&pf, 1, 10000), memset(&f, 0, sizeof f), read(sfd, &f, sizeof f), waitpid(-1, 0, __WALL);
        printf("  %d code %d pid %s uid %d status %d int %d fd %d band %s\n", f.ssi_signo, f.ssi_code, who(f.ssi_pid), f.ssi_uid, f.ssi_status, f.ssi_int, f.ssi_fd, who(f.ssi_band));
    }
    close(sfd);
    puts("case: ignored");
    signal(SIGCHLD, SIG_IGN), kid(0, SIGCHLD, quit), kid(1, SIGUSR1, quit), usleep(20000), sigs("signals"), printf("  waits:"), waits(0), waits(__WALL), waits(__WALL), puts("");
    signal(SIGCHLD, SIG_DFL), signal(SIGUSR1, SIG_IGN), kid(1, SIGUSR1, quit), usleep(20000), sigs("signals"), printf("  waits:"), waits(__WALL), puts(""), signal(SIGUSR1, SIG_DFL);
    puts("case: a new parent");
    prctl(PR_SET_CHILD_SUBREAPER, 1), kid(0, SIGCHLD, orphan), sigs("signals"), printf("  waits:"), waits(0), waits(0), waits(__WCLONE), puts("");
    puts("case: SA_NOCLDWAIT, SA_NOCLDSTOP");
    struct sigaction sa = {.sa_flags = SA_NOCLDWAIT}, dfl = {0};
    sigaction(SIGCHLD, &sa, 0), kid(0, SIGCHLD, quit), kid(1, SIGUSR1, quit), usleep(20000), sigs("no zombie"), printf("  waits:"), waits(__WALL), waits(__WALL), puts("");
    sa.sa_flags = SA_NOCLDSTOP, sigaction(SIGCHLD, &sa, 0), kid(0, SIGCHLD, hold2), usleep(20000), kill(kids[0], SIGSTOP), sigs("stopped"), kill(kids[0], SIGCONT), sigs("continued"), kill(kids[0], SIGKILL), sigs("killed"), waitpid(-1, 0, 0);
    sa.sa_flags = 0, sa.sa_handler = SIG_IGN, sigaction(SIGCHLD, &sa, 0), kid(0, SIGCHLD, hold2), usleep(20000), kill(kids[0], SIGSTOP), sigs("ignored, stopped"), printf("  waits:"), waits(WUNTRACED), puts(""), kill(kids[0], SIGKILL), usleep(20000), sigaction(SIGCHLD, &dfl, 0), sigs("killed");
    puts("case: CLONE_PARENT");
    pipe(fd), kid(0, SIGRTMIN, sibling), read(fd[0], &kids[1], 4), stat8("first", kids[0]), stat8("second", kids[1]), sigs("signals"), printf("  waits:"), waits(0), waits(__WCLONE), waits(__WCLONE), puts("");
    kid(0, 200, hold2), stat8("200", kids[0]), kill(kids[0], SIGKILL), waitpid(kids[0], 0, __WALL), stat8("self", getpid());
    puts("case: traced");
    kid(0, SIGUSR1, hold2), usleep(20000), ptrace(PTRACE_SEIZE, kids[0], 0, 0), kill(kids[0], SIGWINCH), sigs("a signal"), printf("  waits:"), waits(0), puts("");
    ptrace(PTRACE_CONT, kids[0], 0, 0), ptrace(PTRACE_INTERRUPT, kids[0], 0, 0), sigs("interrupted"), printf("  waits:"), waits(0), puts("");
    ptrace(PTRACE_CONT, kids[0], 0, 0), kill(kids[0], SIGSTOP), sigs("SIGSTOP"), waitpid(kids[0], 0, 0), ptrace(PTRACE_CONT, kids[0], 0, SIGSTOP), sigs("its stop"), printf("  waits:"), waits(0), puts("");
    ptrace(PTRACE_LISTEN, kids[0], 0, 0), kill(kids[0], SIGCONT), usleep(20000), sigs("SIGCONT"), printf("  waits:"), waits(WCONTINUED), waits(WCONTINUED), puts("");
    kill(kids[0], SIGKILL), sigs("killed"), printf("  waits:"), waits(0), waits(__WCLONE), puts("");
    puts("TEST PASS exitsig");
}
