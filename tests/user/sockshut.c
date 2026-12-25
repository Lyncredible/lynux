// UDP shutdown, sendfile to a closed end, unix sockets closed with data unread.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static volatile int pipes;
static void on_pipe(int s) { pipes++; }
static struct sockaddr_in at(int port) {
    struct sockaddr_in a = {AF_INET, htons(port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}
static int ev(int s) {
    struct pollfd p = {s, POLLIN | POLLOUT | POLLRDHUP};
    poll(&p, 1, 0);
    return p.revents;
}

int main(void) {
    setbuf(stdout, NULL);
    signal(SIGPIPE, on_pipe);
    struct ifreq i = {.ifr_name = "lo"};
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(c, SIOCGIFFLAGS, &i);
    i.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &i);
    struct sockaddr_in a = at(6000), b = at(6001);
    char z[8];
    bind(c, (void *)&b, sizeof b);
    for (int con = 0; con < 2; con++)
        for (int how = 0; how < 3; how++) {
            int s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
            bind(s, (void *)&a, sizeof a);
            if (con)
                connect(s, (void *)&b, sizeof b);
            sendto(c, "ab", 2, 0, (void *)&a, sizeof a);
            usleep(20000);
            printf("%s, shut %d: %s", con ? "connected" : "not connected", how, err(shutdown(s, how)));
            printf(", poll %x", ev(s));
            printf(", sendto %s", err(sendto(s, "x", 1, 0, (void *)&b, sizeof b)));
            if (con)
                printf(", send %s", err(send(s, "x", 1, 0)));
            printf(", recv %s", err(recv(s, z, 8, 0)));
            printf(", again %s, poll %x", err(recv(s, z, 8, 0)), ev(s));
            sendto(c, "cd", 2, 0, (void *)&a, sizeof a);
            usleep(20000);
            printf(", later %s", err(recv(s, z, 8, 0)));
            printf(", connect %s", err(connect(s, (void *)&b, sizeof b)));
            printf(", send %s", err(send(s, "x", 1, 0)));
            printf(", poll %x, signals %d\n", ev(s), pipes);
            close(s);
        }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    a = at(6002);
    bind(s, (void *)&a, sizeof a);
    connect(s, (void *)&b, sizeof b);
    pid_t p = fork();
    if (p == 0) {
        usleep(200000);
        shutdown(s, SHUT_RD);
        _exit(0);
    }
    alarm(20);
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    int r = recvfrom(s, z, 8, 0, (void *)&from, &fl);
    alarm(0);
    printf("waiting: %s %d, address %d\n", err(r), r, fl);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("fresh: %s", err(shutdown(s, SHUT_RDWR)));
    printf(", poll %x, sendto %s, bad how %s\n", ev(s), err(sendto(s, "x", 1, 0, (void *)&b, sizeof b)), err(shutdown(s, 3)));

    int f = open("/f", O_CREAT | O_RDWR, 0644);
    static char big[1 << 20];
    write(f, big, sizeof big);
    for (int k = 0; k < 4; k++) {
        int v[2];
        if (k < 3)
            socketpair(AF_UNIX, k == 0 ? SOCK_STREAM : k == 1 ? SOCK_DGRAM : SOCK_SEQPACKET, 0, v);
        else {
            int t[2];
            pipe(t);
            v[0] = t[1];
            v[1] = t[0];
        }
        close(v[1]);
        off_t o = 0;
        pipes = 0;
        r = sendfile(v[0], f, &o, 100);
        printf("sendfile %d: %s, signals %d, offset %ld\n", k, err(r), pipes, (long)o);
    }
    // The reader goes away in the middle.
    for (int k = 0; k < 2; k++) {
        int v[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, v);
        if ((p = fork()) == 0) {
            close(v[0]);
            usleep(200000);
            _exit(0);
        }
        close(v[1]);
        off_t o = 0;
        pipes = 0;
        if (k)
            lseek(f, 0, SEEK_SET);
        long n = k ? sendfile(v[0], f, 0, sizeof big) : sendfile(v[0], f, &o, sizeof big);
        printf("reader dies: %s some %d, signals %d, offset moved %d\n", err(n),
               n > 0 && n < sizeof big, pipes, n == (k ? lseek(f, 0, SEEK_CUR) : o));
        waitpid(p, 0, 0);
    }
    // The receiver closes while a send waits for room.
    static const int ty[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
    for (int k = 0; k < 3; k++) {
        int v[2];
        socketpair(AF_UNIX, ty[k], 0, v);
        if ((p = fork()) == 0) {
            close(v[0]);
            usleep(300000);
            _exit(0);
        }
        close(v[1]);
        alarm(20);
        pipes = 0;
        long n;
        while ((n = send(v[0], big, 1000, 0)) > 0)
            ;
        alarm(0);
        printf("receiver dies %d: %s, signals %d\n", k, err(n), pipes);
        waitpid(p, 0, 0);
    }
    // Closed with data unread: ECONNRESET, once.
    for (int k = 0; k < 3; k++)
        for (int first = 0; first < 5; first++) {
            int v[2];
            socketpair(AF_UNIX, ty[k] | SOCK_NONBLOCK, 0, v);
            send(v[0], "unread", 6, 0);
            send(v[1], "ab", 2, 0);
            close(v[1]);
            pipes = 0;
            printf("reset %d.%d: poll %x", k, first, ev(v[0]));
            int e = -1;
            socklen_t l = sizeof e;
            if (first == 0)
                printf(", recv %s", err(recv(v[0], z, 8, 0)));
            if (first == 1)
                printf(", send %s", err(send(v[0], "x", 1, 0)));
            if (first == 2) {
                getsockopt(v[0], SOL_SOCKET, SO_ERROR, &e, &l);
                printf(", error %d", e);
            }
            if (first == 3)
                printf(", peek %s", err(recv(v[0], z, 8, MSG_PEEK)));
            if (first == 4)
                printf(", empty send %s", err(send(v[0], "", 0, 0)));
            for (int j = 0; j < 3; j++)
                printf(", recv %s", err(r = recv(v[0], z, 8, 0)));
            printf(" %d, send %s", r, err(send(v[0], "x", 1, 0)));
            getsockopt(v[0], SOL_SOCKET, SO_ERROR, &e, &l);
            printf(", error %d, poll %x, signals %d\n", e, ev(v[0]), pipes);
            close(v[0]);
        }
    // A listener closed with a connection it never accepted.
    for (int k = 0; k < 2; k++) {
        struct sockaddr_un u = {AF_UNIX, "\0sockshu"};
        int l = socket(AF_UNIX, SOCK_STREAM, 0);
        bind(l, (void *)&u, 12);
        listen(l, 5);
        int c1 = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
        connect(c1, (void *)&u, 12);
        if (k)
            send(c1, "x", 1, 0);
        close(l);
        printf("listener gone: poll %x, recv %s", ev(c1), err(recv(c1, z, 8, 0)));
        printf(", recv %s, send %s\n", err(recv(c1, z, 8, 0)), err(send(c1, "x", 1, 0)));
    }
    // A listener closed while a connection waits for room in its backlog.
    struct sockaddr_un u = {AF_UNIX, "\0sockshu"};
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(l, (void *)&u, 12);
    listen(l, 0);
    int c1 = socket(AF_UNIX, SOCK_STREAM, 0);
    printf("listener full: %s", err(connect(c1, (void *)&u, 12)));
    fflush(stdout);
    p = fork();
    if (!p) {
        close(l);
        alarm(5);
        int c2 = socket(AF_UNIX, SOCK_STREAM, 0);
        printf(", closed while connecting %s\n", err(connect(c2, (void *)&u, 12)));
        fflush(stdout);
        _exit(0);
    }
    usleep(300000);
    close(l);
    waitpid(p, 0, 0);
    puts("TEST PASS sockshut");
}
