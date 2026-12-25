// Terminal ioctls on both ends of a pty: old termio, termios locks,
// exclusive mode, line discipline number, packet mode, output flow
// control, window size, speeds, unknown commands. Expected output
// recorded on Linux 7.0.
#define _GNU_SOURCE
#include <asm/termbits.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int ioctl(int, unsigned long, ...);
int grantpt(int);
int unlockpt(int);
char *ptsname(int);

struct winsz { unsigned short r, c, x, y; };
struct termio_ { unsigned short i, o, c, l; unsigned char line, cc[8]; };

#define TCGETS 0x5401
#define TCSETS 0x5402
#define TCGETS2 0x802C542A
#define TCSETS2 0x402C542B
#define TCGETA 0x5405
#define TCSETA 0x5406
#define TCSETAW 0x5407
#define TCSETAF 0x5408
#define TCSBRK 0x5409
#define TCXONC 0x540A
#define TCFLSH 0x540B
#define TIOCEXCL 0x540C
#define TIOCNXCL 0x540D
#define TIOCGPGRP 0x540F
#define TIOCSPGRP 0x5410
#define TIOCOUTQ 0x5411
#define TIOCGWINSZ 0x5413
#define TIOCSWINSZ 0x5414
#define TIOCMGET 0x5415
#define TIOCGSOFTCAR 0x5419
#define TIOCSSOFTCAR 0x541A
#define FIONREAD 0x541B
#define TIOCCONS 0x541D
#define TIOCGSERIAL 0x541E
#define TIOCPKT 0x5420
#define TIOCNOTTY 0x5422
#define TIOCSETD 0x5423
#define TIOCGETD 0x5424
#define TCSBRKP 0x5425
#define TIOCGSID 0x5429
#define TIOCGRS485 0x542E
#define TIOCGPTN 0x80045430
#define TIOCGDEV 0x80045432
#define TCGETX 0x5432
#define TIOCSIG 0x40045436
#define TIOCVHANGUP 0x5437
#define TIOCGPKT 0x80045438
#define TIOCGPTLCK 0x80045439
#define TIOCGEXCL 0x80045440
#define TIOCGLCKTRMIOS 0x5456
#define TIOCSLCKTRMIOS 0x5457
#define TIOCMIWAIT 0x545C
#define TIOCGICOUNT 0x545D

static int m, s, m2, s2;
static void newpty(int *, int *);

// A writer blocked on stopped output, and what lets it go on.
static void blocked(const char *what, unsigned iflag, int stop, const char *key, int how) {
    int a, b;
    newpty(&a, &b);
    fcntl(b, F_SETFL, 0);
    struct termios t;
    ioctl(b, TCGETS, &t);
    t.c_iflag |= iflag;
    ioctl(b, TCSETS, &t);
    if (stop)
        ioctl(b, TCXONC, 0);
    else
        write(a, "\x13", 1);
    pid_t c = fork();
    if (c == 0) {
        signal(SIGALRM, SIG_DFL);
        alarm(3);
        close(a);
        _exit(write(b, "x", 1) == 1 ? 0 : 1);
    }
    usleep(100000);
    int st, early = waitpid(c, &st, WNOHANG) == c;
    if (key)
        write(a, key, 1);
    else if (how == 1)
        ioctl(b, TCXONC, 1);
    else if (how == 2) {
        t.c_iflag &= ~IXON;
        ioctl(b, TCSETS, &t);
    } else if (how == 3)
        close(a);
    else if (how == 4)
        kill(c, SIGTERM);
    if (!early)
        waitpid(c, &st, 0);
    printf("blocked, %s: early %d exit %d signal %d\n", what, early, WEXITSTATUS(st),
           WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    close(a);
    close(b);
}

static void flow_tests(void) {
    signal(SIGHUP, SIG_IGN);
    blocked("^Q", 0, 0, "\x11", 0);
    blocked("^C", 0, 0, "\x03", 0);
    blocked("other key", 0, 0, "a", 0);
    blocked("IXANY key", IXANY, 0, "a", 0);
    blocked("IXANY IGNCR enter", IXANY | IGNCR, 0, "\r", 0);
    blocked("TCOON", 0, 1, NULL, 1);
    blocked("TCOOFF then ^Q", 0, 1, "\x11", 0);
    blocked("IXON off", 0, 0, NULL, 2);
    blocked("master close", 0, 0, NULL, 3);
    blocked("SIGTERM", 0, 0, NULL, 4);
    // The last close of a virtual terminal forgets that it was stopped.
    for (int i = 0; i < 2; i++) {
        int fd = open("/dev/tty3", O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (fd < 0) {
            printf("vt: %s\n", strerrorname_np(errno));
            break;
        }
        printf("vt write %d", (int)write(fd, "x", 1));
        printf(" stop %d", ioctl(fd, TCXONC, 0));
        printf(" write %d", (int)write(fd, "x", 1));
        struct termios k = {0}, g;
        memset(&k, 0xff, sizeof k);
        printf(" lock %d", ioctl(fd, TIOCSLCKTRMIOS, &k));
        close(fd);
        fd = open("/dev/tty3", O_RDWR | O_NOCTTY | O_NONBLOCK);
        ioctl(fd, TIOCGLCKTRMIOS, &g);
        printf(" reopened: write %d lock %x\n", (int)write(fd, "x", 1), g.c_iflag);
        close(fd);
    }
}
static char name[64];

static void res(const char *who, const char *what, long r) {
    if (r < 0)
        printf("%s %s: %s\n", who, what, strerrorname_np(errno));
    else
        printf("%s %s: %ld\n", who, what, r);
}
static void geti(const char *who, int fd, const char *what, unsigned long cmd) {
    int v = -77;
    int r = ioctl(fd, cmd, &v);
    if (r < 0)
        printf("%s %s: %s\n", who, what, strerrorname_np(errno));
    else
        printf("%s %s: %d value %d\n", who, what, r, v);
}
static void rd(const char *what, int fd) {
    unsigned char b[64];
    int n = read(fd, b, sizeof b);
    printf("%s:", what);
    if (n < 0)
        printf(" %s", strerrorname_np(errno));
    for (int i = 0; i < n; i++)
        printf(" %02x", b[i]);
    puts("");
}
static void pl(const char *what, int fd) {
    struct pollfd p = {fd, POLLIN | POLLPRI | POLLOUT, 0};
    poll(&p, 1, 50);
    printf("%s: poll %x\n", what, p.revents);
}
static void tio(const char *what, int fd) {
    struct termios t;
    memset(&t, 0, sizeof t);
    ioctl(fd, TCGETS, &t);
    printf("%s: %x %x %x %x line %d intr %d min %d\n", what, t.c_iflag, t.c_oflag,
           t.c_cflag, t.c_lflag, t.c_line, t.c_cc[VINTR], t.c_cc[VMIN]);
}
static void newpty(int *pm, int *ps) {
    *pm = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK);
    grantpt(*pm);
    unlockpt(*pm);
    strcpy(name, ptsname(*pm));
    *ps = open(name, O_RDWR | O_NOCTTY | O_NONBLOCK);
}

static void basics(const char *w, int fd) {
    struct termio_ a;
    memset(&a, 0xee, sizeof a);
    res(w, "TCGETA", ioctl(fd, TCGETA, &a));
    printf("%s termio: %x %x %x %x line %d cc", w, a.i, a.o, a.c, a.l, a.line);
    for (int i = 0; i < 8; i++)
        printf(" %d", a.cc[i]);
    puts("");
    res(w, "TCGETA fault", ioctl(fd, TCGETA, 8));
    res(w, "TCSETA fault", ioctl(fd, TCSETA, 8));
    res(w, "TCGETS fault", ioctl(fd, TCGETS, 8));
    geti(w, fd, "TIOCGETD", TIOCGETD);
    geti(w, fd, "TIOCGEXCL", TIOCGEXCL);
    geti(w, fd, "TIOCGPKT", TIOCGPKT);
    geti(w, fd, "TIOCGPTLCK", TIOCGPTLCK);
    geti(w, fd, "TIOCOUTQ", TIOCOUTQ);
    geti(w, fd, "FIONREAD", FIONREAD);
    geti(w, fd, "TIOCMGET", TIOCMGET);
    geti(w, fd, "TIOCGSOFTCAR", TIOCGSOFTCAR);
    geti(w, fd, "TIOCGPGRP", TIOCGPGRP);
    geti(w, fd, "TIOCGSID", TIOCGSID);
    int d = 0, r = ioctl(fd, TIOCGDEV, &d);
    printf("%s TIOCGDEV: %d major %d\n", w, r, d >> 8 & 0xfff);
    char big[256];
    res(w, "TIOCGSERIAL", ioctl(fd, TIOCGSERIAL, big));
    res(w, "TIOCSSERIAL", ioctl(fd, TIOCGSERIAL + 1, memset(big, 0, 256)));
    res(w, "TIOCGRS485", ioctl(fd, TIOCGRS485, big));
    res(w, "TIOCGICOUNT", ioctl(fd, TIOCGICOUNT, big));
    res(w, "TIOCMIWAIT", ioctl(fd, TIOCMIWAIT, 0));
    res(w, "TCGETX", ioctl(fd, TCGETX, big));
    res(w, "TIOCSBRK", ioctl(fd, 0x5427, 0));
    res(w, "TIOCCBRK", ioctl(fd, 0x5428, 0));
    res(w, "TCSBRK 1", ioctl(fd, TCSBRK, 1));
    res(w, "TCSBRKP", ioctl(fd, TCSBRKP, 0));
    res(w, "TCFLSH 3", ioctl(fd, TCFLSH, 3));
    res(w, "TCXONC 4", ioctl(fd, TCXONC, 4));
    res(w, "KDGKBTYPE", ioctl(fd, 0x4B33, big));
    res(w, "unknown 0x54ff", ioctl(fd, 0x54ff, big));
    res(w, "unknown 0x1234", ioctl(fd, 0x1234, big));
    int v = 77;
    res(w, "TIOCSETD 77", ioctl(fd, TIOCSETD, &v));
    v = -1;
    res(w, "TIOCSETD -1", ioctl(fd, TIOCSETD, &v));
    v = 0;
    res(w, "TIOCSETD 0", ioctl(fd, TIOCSETD, &v));
    res(w, "TIOCSETD fault", ioctl(fd, TIOCSETD, 8));
    v = 0;
    res(w, "TIOCSPGRP 0", ioctl(fd, TIOCSPGRP, &v));
    v = -5;
    res(w, "TIOCSPGRP -5", ioctl(fd, TIOCSPGRP, &v));
    res(w, "TIOCNOTTY", ioctl(fd, TIOCNOTTY, 0));
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGHUP, SIG_IGN);
    setsid(); // a process group of our own, as pid 1 too
    newpty(&m, &s);
    basics("master", m);
    basics("slave", s);

    // termio changes only the low 16 bits and 8 characters.
    struct termio_ a;
    ioctl(s, TCGETA, &a);
    a.l &= ~ECHO;
    a.cc[VINTR] = 9;
    res("slave", "TCSETA", ioctl(s, TCSETA, &a));
    tio("after TCSETA", s);
    a.l |= ECHO;
    a.cc[VINTR] = 3;
    res("slave", "TCSETAW", ioctl(s, TCSETAW, &a));
    res("master", "TCSETAF", ioctl(m, TCSETAF, &a));
    tio("after TCSETAF", s);

    // Speeds follow the cflag; BOTHER takes the numbers.
    struct termios2 t2;
    ioctl(s, TCGETS2, &t2);
    printf("speeds %u %u\n", t2.c_ispeed, t2.c_ospeed);
    struct termios t;
    ioctl(s, TCGETS, &t);
    t.c_cflag = (t.c_cflag & ~CBAUD) | B9600;
    res("slave", "TCSETS 9600", ioctl(s, TCSETS, &t));
    ioctl(s, TCGETS2, &t2);
    printf("speeds %u %u cflag %x\n", t2.c_ispeed, t2.c_ospeed, t2.c_cflag);
    t2.c_cflag = (t2.c_cflag & ~CBAUD) | BOTHER;
    t2.c_ispeed = t2.c_ospeed = 12345;
    res("slave", "TCSETS2 BOTHER", ioctl(s, TCSETS2, &t2));
    ioctl(s, TCGETS2, &t2);
    printf("speeds %u %u cflag %x\n", t2.c_ispeed, t2.c_ospeed, t2.c_cflag);
    t.c_cflag = B38400 | CS5 | PARENB;
    res("slave", "TCSETS CS5", ioctl(s, TCSETS, &t));
    tio("after CS5", s);
    t.c_cflag = B38400 | CS8 | CREAD;
    t.c_line = 5;
    ioctl(s, TCSETS, &t);
    tio("after line 5", s);
    t.c_line = 0;
    ioctl(s, TCSETS, &t);

    // Locked termios bits keep their value.
    struct termios l;
    memset(&l, 0xee, sizeof l);
    res("slave", "TIOCGLCKTRMIOS", ioctl(s, TIOCGLCKTRMIOS, &l));
    printf("locks %x %x %x %x\n", l.c_iflag, l.c_oflag, l.c_cflag, l.c_lflag);
    memset(&l, 0, sizeof l);
    l.c_lflag = ECHO;
    l.c_cc[VINTR] = 1;
    res("slave", "TIOCSLCKTRMIOS", ioctl(s, TIOCSLCKTRMIOS, &l));
    t.c_lflag &= ~(ECHO | ECHOE);
    t.c_cc[VINTR] = 7;
    res("slave", "TCSETS locked", ioctl(s, TCSETS, &t));
    tio("locked", s);
    memset(&l, 0, sizeof l);
    pid_t c = fork();
    if (c == 0) {
        if (setuid(1000))
            _exit(1);
        res("user", "TIOCSLCKTRMIOS", ioctl(s, TIOCSLCKTRMIOS, &l));
        res("user", "TIOCGLCKTRMIOS", ioctl(s, TIOCGLCKTRMIOS, &l));
        _exit(0);
    }
    waitpid(c, NULL, 0);
    memset(&l, 0, sizeof l);
    ioctl(m, TIOCSLCKTRMIOS, &l);
    ioctl(s, TCSETS, &t);
    tio("unlocked", s);
    t.c_lflag |= ECHO | ECHOE;
    t.c_cc[VINTR] = 3;
    ioctl(s, TCSETS, &t);

    // Exclusive mode: only CAP_SYS_ADMIN opens it again.
    res("slave", "TIOCEXCL", ioctl(s, TIOCEXCL, 0));
    geti("slave", s, "TIOCGEXCL", TIOCGEXCL);
    geti("master", m, "TIOCGEXCL", TIOCGEXCL);
    chmod(name, 0666);
    int fd = open(name, O_RDWR | O_NOCTTY);
    res("root", "open exclusive", fd < 0 ? -1 : 0);
    close(fd);
    c = fork();
    if (c == 0) {
        if (setuid(1000))
            _exit(1);
        res("user", "open exclusive", open(name, O_RDWR | O_NOCTTY) < 0 ? -1 : 0);
        res("user", "TIOCNXCL", ioctl(s, TIOCNXCL, 0));
        res("user", "open", open(name, O_RDWR | O_NOCTTY) < 0 ? -1 : 0);
        _exit(0);
    }
    waitpid(c, NULL, 0);

    // Window size keeps the pixels, and either end sets it.
    struct winsz w = {24, 80, 640, 480};
    res("master", "TIOCSWINSZ", ioctl(m, TIOCSWINSZ, &w));
    memset(&w, 0, sizeof w);
    ioctl(s, TIOCGWINSZ, &w);
    printf("winsize %d %d %d %d\n", w.r, w.c, w.x, w.y);

    // Output flow control from the slave: TCOOFF stops its writes.
    res("slave", "TCXONC off", ioctl(s, TCXONC, 0));
    res("slave", "write stopped", write(s, "x", 1));
    pl("slave stopped", s);
    rd("master stopped", m);
    res("slave", "TCXONC on", ioctl(s, TCXONC, 1));
    res("slave", "write started", write(s, "y", 1));
    usleep(50000);
    geti("master", m, "FIONREAD", FIONREAD);
    geti("slave", s, "TIOCOUTQ", TIOCOUTQ);
    rd("master started", m);
    res("slave", "TCXONC 2", ioctl(s, TCXONC, 2));
    rd("master ixoff", m);
    res("slave", "TCXONC 3", ioctl(s, TCXONC, 3));
    rd("master ixon", m);
    // ^S and ^Q from the master do the same.
    write(m, "\x13", 1);
    usleep(50000);
    res("slave", "write after ^S", write(s, "x", 1));
    write(m, "\x11", 1);
    usleep(50000);
    res("slave", "write after ^Q", write(s, "z", 1));
    rd("master after ^Q", m);

    // ^Q does not undo TCOOFF; echoes wait until output restarts.
    ioctl(s, TCXONC, 0);
    write(m, "\x11q\n", 3);
    usleep(50000);
    rd("master echo stopped", m);
    rd("slave line", s);
    ioctl(s, TCXONC, 1);
    usleep(50000);
    rd("master echo started", m);
    write(m, "\x13", 1);
    usleep(50000);
    write(m, "\x03", 1);
    usleep(50000);
    rd("master ^C restarts", m);
    res("slave", "write after ^C", write(s, "c", 1));
    usleep(50000);
    rd("master after ^C", m);

    // Flushing.
    write(m, "abc\n", 4);
    usleep(50000);
    rd("echo", m);
    geti("slave", s, "FIONREAD", FIONREAD);
    res("slave", "TCFLSH in", ioctl(s, TCFLSH, 0));
    rd("slave flushed", s);
    write(s, "out", 3);
    res("slave", "TCFLSH out", ioctl(s, TCFLSH, 1));
    rd("master flushed", m);
    write(m, "part", 4);
    usleep(50000);
    rd("echo", m);
    geti("slave", s, "FIONREAD partial", FIONREAD);
    ioctl(s, TCFLSH, 2);

    // Packet mode: a zero byte before data, else one status byte.
    int on = 1, off = 0;
    res("master", "TIOCPKT", ioctl(m, TIOCPKT, &on));
    res("master", "TIOCPKT fault", ioctl(m, TIOCPKT, 8));
    res("slave", "TIOCPKT", ioctl(s, TIOCPKT, &on));
    geti("master", m, "TIOCGPKT", TIOCGPKT);
    geti("slave", s, "TIOCGPKT", TIOCGPKT);
    rd("pkt empty", m);
    write(s, "hi", 2);
    pl("pkt data", m);
    rd("pkt data", m);
    ioctl(s, TCFLSH, 0);
    pl("pkt flush in", m);
    rd("pkt flush in", m);
    write(s, "gone", 4);
    ioctl(s, TCFLSH, 1);
    pl("pkt flush out", m);
    rd("pkt flush out", m);
    ioctl(s, TCFLSH, 2);
    rd("pkt flush both", m);
    ioctl(s, TCXONC, 0);
    rd("pkt stop", m);
    ioctl(s, TCXONC, 1);
    rd("pkt start", m);
    ioctl(s, TCXONC, 0);
    ioctl(s, TCXONC, 1);
    rd("pkt stop start", m);
    t.c_iflag &= ~IXON;
    ioctl(s, TCSETS, &t);
    rd("pkt nostop", m);
    ioctl(s, TCSETS, &t);
    rd("pkt nostop again", m);
    t.c_iflag |= IXON;
    ioctl(s, TCSETS, &t);
    rd("pkt dostop", m);
    t.c_lflag |= EXTPROC;
    ioctl(s, TCSETS, &t);
    rd("pkt extproc", m);
    t.c_lflag &= ~ECHO;
    ioctl(s, TCSETS, &t);
    rd("pkt extproc change", m);
    t.c_lflag &= ~EXTPROC;
    t.c_lflag |= ECHO;
    ioctl(s, TCSETS, &t);
    rd("pkt extproc off", m);
    ioctl(s, TCFLSH, 0);
    write(s, "ab", 2);
    char one;
    int n = read(m, &one, 1);
    printf("pkt 1-byte status: %d %02x\n", n, one);
    n = read(m, &one, 1);
    printf("pkt 1-byte data: %d %02x\n", n, one);
    rd("pkt rest", m);
    ioctl(s, TCFLSH, 0);
    res("master", "TIOCPKT off", ioctl(m, TIOCPKT, &off));
    pl("pkt off", m);
    rd("pkt off", m);
    ioctl(m, TIOCPKT, &on);
    rd("pkt on again", m);
    ioctl(m, TIOCPKT, &off);

    // TIOCSIG, and the session's queries through the master.
    int bad = 200;
    res("master", "TIOCSIG 0", ioctl(m, TIOCSIG, 0));
    res("master", "TIOCSIG 28", ioctl(m, TIOCSIG, 28));
    res("master", "TIOCSIG 200", ioctl(m, TIOCSIG, bad));
    res("slave", "TIOCSIG 28", ioctl(s, TIOCSIG, 28));
    c = fork();
    if (c == 0) {
        setsid();
        res("leader", "TIOCSCTTY", ioctl(s, 0x540E, 0));
        int v = 0;
        int r = ioctl(m, TIOCGPGRP, &v);
        printf("master pgrp: %d %s\n", r, v == getpid() ? "leader" : "other");
        r = ioctl(m, TIOCGSID, &v);
        printf("master sid: %d %s\n", r, v == getpid() ? "leader" : "other");
        v = getpid();
        res("master", "TIOCSPGRP", ioctl(m, TIOCSPGRP, &v));
        res("master", "TIOCSCTTY", ioctl(m, 0x540E, 0));
        v = 99999;
        res("slave", "TIOCSPGRP none", ioctl(s, TIOCSPGRP, &v));
        v = getppid();
        res("slave", "TIOCSPGRP other session", ioctl(s, TIOCSPGRP, &v));
        sigset_t st;
        sigemptyset(&st);
        sigaddset(&st, SIGUSR1);
        sigprocmask(SIG_BLOCK, &st, NULL);
        sigaddset(&st, SIGINT);
        sigprocmask(SIG_BLOCK, &st, NULL);
        res("master", "TIOCSIG int", ioctl(m, TIOCSIG, SIGINT));
        sigpending(&st);
        printf("int pending %d\n", sigismember(&st, SIGINT));
        res("master", "TIOCSIG usr1", ioctl(m, TIOCSIG, SIGUSR1));
        sigpending(&st);
        printf("usr1 pending %d\n", sigismember(&st, SIGUSR1));
        res("leader", "TIOCNOTTY", ioctl(s, TIOCNOTTY, 0));
        res("leader", "TIOCNOTTY again", ioctl(s, TIOCNOTTY, 0));
        _exit(0);
    }
    waitpid(c, NULL, 0);
    newpty(&m2, &s2);
    res("slave", "TIOCVHANGUP", ioctl(s2, TIOCVHANGUP, 0));
    flow_tests();
    puts("TEST PASS ttyioctl");
    return 0;
}
