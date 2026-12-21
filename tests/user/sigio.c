// Signal-driven I/O (F_SETOWN/F_SETSIG/O_ASYNC) and the fcntl queries
// (F_DUPFD_QUERY, F_CREATED_QUERY, write-life hints). Output must match Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mount.h>
#include <sys/signalfd.h>
#include <termios.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef F_DUPFD_QUERY
#define F_DUPFD_QUERY 1027
#endif
#ifndef F_CREATED_QUERY
#define F_CREATED_QUERY 1028
#endif
#ifndef F_GET_RW_HINT
#define F_GET_RW_HINT 1035
#define F_SET_RW_HINT 1036
#endif
#define F_GET_FILE_RW_HINT 1037

static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: -1 %s\n", what, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}

static int RT;

// Collect the pending signals of `sig` (waiting up to `ms` for the first).
static void drain(const char *what, int sig, int ms) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, sig);
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    int n = 0;
    siginfo_t si;
    printf("%s:", what);
    while (sigtimedwait(&s, &si, &ts) == sig) {
        n++;
        if (sig == SIGIO && si.si_code == SI_KERNEL)
            printf(" [SIGIO kernel]");
        else
            printf(" [%s code %d band %#lx fd %s]", sig == SIGIO ? "SIGIO" : "RT", si.si_code, si.si_band,
                   si.si_fd > 2 ? "set" : "0");
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
    }
    printf(" (%d)\n", n);
}

static void owner_ex(const char *what, int fd) {
    struct f_owner_ex o = {.type = -1, .pid = -1};
    long r = fcntl(fd, F_GETOWN_EX, &o);
    if (r < 0) {
        show(what, r);
        return;
    }
    printf("%s: type %d pid %s\n", what, o.type,
           o.pid == 0 ? "0" : o.pid == getpid() ? "self" : o.pid == getpgrp() ? "pgrp" : "other");
}

static void own(const char *what, int fd) {
    long r = fcntl(fd, F_GETOWN);
    printf("%s: %s\n", what,
           r == 0 ? "0" : r == getpid() ? "self" : r == -getpgrp() ? "-pgrp" : "other");
}

static void async_on(int fd) {
    fcntl(fd, F_SETOWN, getpid());
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_ASYNC);
}

int main(void) {
    printf("first\n");
    RT = SIGRTMIN + 1;
    sigset_t all;
    sigemptyset(&all);
    sigaddset(&all, SIGIO);
    sigaddset(&all, RT);
    sigprocmask(SIG_BLOCK, &all, NULL);
    setpgid(0, 0);

    int p[2];
    pipe(p);
    // Owner and signal settings.
    own("getown default", p[0]);
    show("getsig default", fcntl(p[0], F_GETSIG));
    owner_ex("getown_ex default", p[0]);
    show("setown self", fcntl(p[0], F_SETOWN, getpid()));
    own("getown", p[0]);
    owner_ex("getown_ex", p[0]);
    show("setown -pgrp", fcntl(p[0], F_SETOWN, -getpgrp()));
    own("getown pgrp", p[0]);
    owner_ex("getown_ex pgrp", p[0]);
    show("setown missing", fcntl(p[0], F_SETOWN, 999999));
    show("setown int_min", fcntl(p[0], F_SETOWN, INT_MIN));
    own("getown after errors", p[0]);
    struct f_owner_ex ex = {.type = 3, .pid = getpid()};
    show("setown_ex bad type", fcntl(p[0], F_SETOWN_EX, &ex));
    ex.type = F_OWNER_TID;
    ex.pid = 999999;
    show("setown_ex missing", fcntl(p[0], F_SETOWN_EX, &ex));
    ex.pid = gettid();
    show("setown_ex tid", fcntl(p[0], F_SETOWN_EX, &ex));
    own("getown tid", p[0]);
    owner_ex("getown_ex tid", p[0]);
    show("setown_ex fault", fcntl(p[0], F_SETOWN_EX, (void *)8));
    show("getown_ex fault", fcntl(p[0], F_GETOWN_EX, (void *)8));
    show("setown 0", fcntl(p[0], F_SETOWN, 0));
    own("getown cleared", p[0]);
    owner_ex("getown_ex cleared", p[0]);
    show("setsig 65", fcntl(p[0], F_SETSIG, 65));
    show("setsig -1", fcntl(p[0], F_SETSIG, -1));
    show("setsig 64", fcntl(p[0], F_SETSIG, 64));
    show("getsig", fcntl(p[0], F_GETSIG));
    fcntl(p[0], F_SETSIG, 0);
    int d = dup(p[0]);
    fcntl(p[0], F_SETOWN, getpid());
    own("dup shares owner", d);
    close(d);

    // Pipe readers: plain SIGIO, then a queued RT signal with siginfo.
    async_on(p[0]);
    printf("getfl async: %d\n", !!(fcntl(p[0], F_GETFL) & O_ASYNC));
    drain("no event yet", SIGIO, 0);
    write(p[1], "a", 1);
    drain("pipe write", SIGIO, 1000);
    fcntl(p[0], F_SETSIG, RT);
    write(p[1], "b", 1);
    drain("pipe write rt", RT, 1000);
    write(p[1], "c", 1);
    write(p[1], "d", 1);
    drain("two more writes", RT, 1000);
    char buf[65536];
    read(p[0], buf, sizeof buf);
    drain("read (reader)", RT, 100);
    // Writers: notified when space frees up.
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    async_on(p[1]);
    fcntl(p[1], F_SETSIG, RT);
    while (write(p[1], buf, sizeof buf) > 0) {
    }
    drain("pipe full", RT, 100);
    read(p[0], buf, 4096);
    drain("read frees space", RT, 1000);
    read(p[0], buf, sizeof buf);
    drain("read rest", RT, 1000);
    fcntl(p[0], F_SETFL, O_NONBLOCK | O_ASYNC);
    show("read empty", read(p[0], buf, 1));
    drain("read eagain", RT, 100);
    show("write 0", write(p[1], buf, 0));
    drain("zero write", RT, 100);
    show("read 0", read(p[0], buf, 0));
    drain("zero read", RT, 100);
    close(p[1]);
    drain("writer closed", RT, 1000);
    close(p[0]);

    // Clearing O_ASYNC stops signals.
    pipe(p);
    async_on(p[0]);
    fcntl(p[0], F_SETFL, 0);
    write(p[1], "x", 1);
    drain("async cleared", SIGIO, 100);
    close(p[0]);
    close(p[1]);

    // Process-group owner.
    pipe(p);
    fcntl(p[0], F_SETOWN, -getpgrp());
    fcntl(p[0], F_SETFL, O_ASYNC);
    fcntl(p[0], F_SETSIG, RT);
    write(p[1], "x", 1);
    drain("pgrp owner", RT, 1000);
    close(p[0]);
    close(p[1]);

    // Socket pair.
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    async_on(sv[0]);
    fcntl(sv[0], F_SETSIG, RT);
    async_on(sv[1]);
    fcntl(sv[1], F_SETSIG, RT);
    send(sv[1], "hi", 2, 0);
    drain("socket send", RT, 1000);
    recv(sv[0], buf, 2, 0);
    drain("socket recv", RT, 100);
    shutdown(sv[1], SHUT_WR);
    drain("socket shutdown", RT, 1000);
    close(sv[0]);
    drain("socket peer closed", RT, 1000);
    close(sv[1]);

    // Datagram socket pair: each datagram.
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
    async_on(sv[0]);
    fcntl(sv[0], F_SETSIG, RT);
    send(sv[1], "1", 1, 0);
    send(sv[1], "2", 1, 0);
    drain("dgram sends", RT, 1000);
    close(sv[0]);
    close(sv[1]);

    // inotify.
    mkdir("/sigiodir", 0755);
    int in = inotify_init1(0);
    inotify_add_watch(in, "/sigiodir", IN_CREATE);
    async_on(in);
    fcntl(in, F_SETSIG, RT);
    close(open("/sigiodir/f", O_CREAT | O_WRONLY, 0644));
    drain("inotify create", RT, 1000);
    close(in);

    // A pty: the master hears of slave output, the slave of master input
    // (canonical: once per line).
    mkdir("/dev", 0755);
    mkdir("/dev/pts", 0755);
    mount("devpts", "/dev/pts", "devpts", 0, "ptmxmode=0666");
    int m = open("/dev/pts/ptmx", O_RDWR | O_NOCTTY);
    show("ptmx open", m < 0 ? -1 : 0);
    grantpt(m);
    unlockpt(m);
    int sl = open(ptsname(m), O_RDWR | O_NOCTTY);
    async_on(m);
    fcntl(m, F_SETSIG, RT);
    async_on(sl);
    fcntl(sl, F_SETSIG, RT);
    write(sl, "out", 3);
    drain("pty slave write", RT, 1000);
    write(m, "ab", 2);
    drain("pty partial line", RT, 1000);
    write(m, "c\n", 2);
    drain("pty line", RT, 1000);
    struct termios tio;
    tcgetattr(sl, &tio);
    cfmakeraw(&tio);
    tcsetattr(sl, TCSANOW, &tio);
    drain("pty raw switch", RT, 100);
    write(m, "xyz", 3);
    drain("pty raw input", RT, 1000);
    close(sl);
    drain("pty slave closed", RT, 100);
    close(m);

    // signalfd sees ssi_fd and ssi_band.
    pipe(p);
    async_on(p[0]);
    fcntl(p[0], F_SETSIG, RT);
    sigset_t rs;
    sigemptyset(&rs);
    sigaddset(&rs, RT);
    int sfd = signalfd(-1, &rs, 0);
    write(p[1], "s", 1);
    struct signalfd_siginfo ssi;
    memset(&ssi, 0, sizeof ssi);
    show("signalfd read", read(sfd, &ssi, sizeof ssi));
    printf("ssi code %d band %#x fd %s pid %u uid %u int %d\n", ssi.ssi_code, ssi.ssi_band,
           (int)ssi.ssi_fd == p[0] ? "match" : "other", ssi.ssi_pid, ssi.ssi_uid, ssi.ssi_int);
    close(sfd);
    close(p[0]);
    close(p[1]);

    // Inet sockets on loopback: UDP datagrams, TCP connections and data.
    int ctl = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "lo");
    ioctl(ctl, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(ctl, SIOCSIFFLAGS, &ifr);
    close(ctl);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    bind(u, (struct sockaddr *)&a, sizeof a);
    getsockname(u, (struct sockaddr *)&a, &al);
    async_on(u);
    fcntl(u, F_SETSIG, RT);
    sendto(u, "d", 1, 0, (struct sockaddr *)&a, sizeof a);
    drain("udp datagram", RT, 1000);
    close(u);
    a.sin_port = 0;
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    bind(ls, (struct sockaddr *)&a, sizeof a);
    al = sizeof a;
    getsockname(ls, (struct sockaddr *)&a, &al);
    listen(ls, 4);
    async_on(ls);
    fcntl(ls, F_SETSIG, RT);
    int cs = socket(AF_INET, SOCK_STREAM, 0);
    connect(cs, (struct sockaddr *)&a, sizeof a);
    drain("tcp connection", RT, 1000);
    int as = accept(ls, NULL, NULL);
    async_on(as);
    fcntl(as, F_SETSIG, RT);
    send(cs, "tcp", 3, 0);
    drain("tcp data", RT, 1000);
    close(cs);
    drain("tcp peer closed", RT, 1000);
    close(as);
    close(ls);

    // A regular file accepts O_ASYNC but never signals.
    int f = open("/sigiodir/f", O_RDWR);
    show("regular setfl async", fcntl(f, F_SETFL, O_ASYNC));
    printf("regular getfl async: %d\n", !!(fcntl(f, F_GETFL) & O_ASYNC));
    async_on(f);
    write(f, "x", 1);
    drain("regular write", SIGIO, 100);
    close(f);

    // An owner that is gone reads back as 0.
    pipe(p);
    pid_t c = fork();
    if (c == 0)
        _exit(0);
    // Wait until it is a zombie: its pid is still found.
    siginfo_t zi;
    waitid(P_PID, c, &zi, WEXITED | WNOWAIT);
    show("setown child", fcntl(p[0], F_SETOWN, c) == 0 ? 0 : -1);
    waitpid(c, NULL, 0);
    own("getown reaped child", p[0]);
    close(p[0]);
    close(p[1]);

    // F_DUPFD_QUERY, F_CREATED_QUERY.
    f = open("/sigiodir/g", O_CREAT | O_RDWR, 0644);
    show("created new", fcntl(f, F_CREATED_QUERY));
    d = dup(f);
    show("dupfd_query dup", fcntl(f, F_DUPFD_QUERY, d));
    int g = open("/sigiodir/g", O_CREAT | O_RDWR, 0644);
    show("created existing", fcntl(g, F_CREATED_QUERY));
    show("dupfd_query other", fcntl(f, F_DUPFD_QUERY, g));
    show("dupfd_query bad", fcntl(f, F_DUPFD_QUERY, 999));
    show("dupfd_query self", fcntl(f, F_DUPFD_QUERY, f));

    // F_SETFL: which flags stick where.
    show("setfl direct file", fcntl(f, F_SETFL, O_DIRECT));
    printf("file flags: %#x\n", fcntl(f, F_GETFL) & (O_DIRECT | O_NOATIME | O_APPEND | O_NONBLOCK | O_ASYNC));
    show("setfl noatime file", fcntl(f, F_SETFL, O_NOATIME | O_APPEND | O_NONBLOCK));
    printf("file flags: %#x\n", fcntl(f, F_GETFL) & (O_DIRECT | O_NOATIME | O_APPEND | O_NONBLOCK | O_ASYNC));
    fcntl(f, F_SETFL, 0);
    pipe(p);
    show("setfl direct pipe", fcntl(p[1], F_SETFL, O_DIRECT));
    printf("pipe flags: %#x\n", fcntl(p[1], F_GETFL) & (O_DIRECT | O_NOATIME));
    show("setfl noatime pipe", fcntl(p[1], F_SETFL, O_NOATIME));
    printf("pipe flags: %#x\n", fcntl(p[1], F_GETFL) & (O_DIRECT | O_NOATIME));
    close(p[0]);
    close(p[1]);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    show("setfl direct socket", fcntl(sv[0], F_SETFL, O_DIRECT));
    printf("socket flags: %#x\n", fcntl(sv[0], F_GETFL) & (O_DIRECT | O_NOATIME | O_ASYNC));
    close(sv[0]);
    close(sv[1]);

    // Write-life hints (per inode).
    uint64_t h = 99;
    show("get hint", fcntl(f, F_GET_RW_HINT, &h));
    printf("hint: %llu\n", (unsigned long long)h);
    h = 3;
    show("set hint 3", fcntl(f, F_SET_RW_HINT, &h));
    h = 0;
    fcntl(g, F_GET_RW_HINT, &h);
    printf("hint via other open: %llu\n", (unsigned long long)h);
    h = 6;
    show("set hint 6", fcntl(f, F_SET_RW_HINT, &h));
    show("set hint fault", fcntl(f, F_SET_RW_HINT, (void *)8));
    show("get hint fault", fcntl(f, F_GET_RW_HINT, (void *)8));
    show("get file hint", fcntl(f, F_GET_FILE_RW_HINT, &h));
    pipe(p);
    h = 2;
    show("set hint pipe", fcntl(p[0], F_SET_RW_HINT, &h));
    setresuid(1000, 1000, 1000);
    h = 1;
    show("set hint not owner", fcntl(f, F_SET_RW_HINT, &h));
    h = 0;
    show("get hint not owner", fcntl(f, F_GET_RW_HINT, &h));
    show("setfl noatime not owner", fcntl(f, F_SETFL, O_NOATIME));
    show("setfl append not owner", fcntl(f, F_SETFL, O_APPEND));
    printf("TEST PASS sigio\n");
    return 0;
}
