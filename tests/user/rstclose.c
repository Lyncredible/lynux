// close() on TCP: FIN normally; RST with SO_LINGER {1, 0} or unread data.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int pipes;
static void onpipe(int sig) { (void)sig; pipes++; }

static int pair(int port, int *srv) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int one = 1, l = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, sizeof a);
    *srv = accept(l, NULL, NULL);
    close(l);
    return c;
}

// What a read on `fd` gets once the peer's close arrives.
static const char *outcome(int fd) {
    static char b[64];
    struct pollfd pf = {fd, POLLIN, 0};
    if (poll(&pf, 1, 2000) != 1)
        return "nothing";
    char c;
    long n = read(fd, &c, 1);
    if (n < 0)
        snprintf(b, sizeof b, "%s", strerrorname_np(errno));
    else
        snprintf(b, sizeof b, "read %ld", n);
    return b;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct ifreq ifr = {0};
        strcpy(ifr.ifr_name, "lo");
        ioctl(s, SIOCGIFFLAGS, &ifr);
        ifr.ifr_flags |= IFF_UP;
        ioctl(s, SIOCSIFFLAGS, &ifr);
        close(s);
    }
    int s, c;

    c = pair(7200, &s);
    close(c);
    printf("plain close: peer %s\n", outcome(s));
    close(s);

    c = pair(7201, &s);
    struct linger lg = {1, 0};
    setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(c);
    printf("linger 0: peer %s\n", outcome(s));
    printf("linger 0: again %s\n", outcome(s));
    close(s);
    // A refused connect, then read.
    {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7299)};
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int r = socket(AF_INET, SOCK_STREAM, 0);
        int cr = connect(r, (void *)&a, sizeof a);
        const char *ce = cr < 0 ? strerrorname_np(errno) : "ok";
        printf("refused: connect %s, then %s\n", ce, outcome(r));
        close(r);
    }

    c = pair(7202, &s);
    write(c, "abc", 3);
    usleep(200000);
    close(s); // with 3 bytes unread
    printf("unread data: peer %s\n", outcome(c));
    close(c);

    c = pair(7203, &s);
    write(c, "abc", 3);
    usleep(200000);
    char b[3];
    read(s, b, 3);
    close(s); // all read
    printf("all read: peer %s\n", outcome(c));
    close(c);

    // After a reset: poll, SO_ERROR once, write without SIGPIPE.
    signal(SIGPIPE, onpipe);
    c = pair(7204, &s);
    setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(c);
    usleep(200000);
    {
        struct pollfd pf = {s, POLLIN | POLLOUT, 0};
        poll(&pf, 1, 1000);
        printf("reset poll: err %d hup %d\n", !!(pf.revents & POLLERR), !!(pf.revents & POLLHUP));
        int e = -1;
        socklen_t el = sizeof e;
        getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &el);
        printf("reset SO_ERROR: %s\n", e ? strerrorname_np(e) : "0");
        el = sizeof e;
        getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &el);
        printf("reset SO_ERROR again: %s\n", e ? strerrorname_np(e) : "0");
        pf.revents = 0;
        poll(&pf, 1, 1000);
        printf("reset poll after: err %d hup %d\n", !!(pf.revents & POLLERR), !!(pf.revents & POLLHUP));
        long w = write(s, "x", 1);
        printf("write after: %s sigpipe %d\n", w < 0 ? strerrorname_np(errno) : "ok", pipes);
    }
    close(s);
    c = pair(7205, &s);
    setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(c);
    usleep(200000);
    {
        long w = write(s, "x", 1);
        printf("write first: %s sigpipe %d\n", w < 0 ? strerrorname_np(errno) : "ok", pipes);
        w = write(s, "x", 1);
        printf("write second: %s sigpipe %d\n", w < 0 ? strerrorname_np(errno) : "ok", pipes);
    }
    close(s);

    // A nonblocking connect refused, then read without poll.
    {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7298)};
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int r = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        int cr = connect(r, (void *)&a, sizeof a);
        const char *ce = cr < 0 ? strerrorname_np(errno) : "ok";
        usleep(200000);
        char ch;
        long n = read(r, &ch, 1);
        const char *r1 = n < 0 ? strerrorname_np(errno) : "0";
        n = read(r, &ch, 1);
        printf("nonblock refused: connect %s, read %s, again %s\n", ce, r1, n < 0 ? strerrorname_np(errno) : "0");
        close(r);
    }

    // TIME-WAIT ends (smoltcp: 10 s) before the EOF is read: still EOF.
    c = pair(7206, &s);
    shutdown(c, SHUT_WR);
    {
        char ch;
        read(s, &ch, 1); // EOF
    }
    close(s);
    sleep(12);
    printf("after time-wait: %s\n", outcome(c));
    close(c);

    printf("TEST PASS rstclose\n");
    return 0;
}
