// The source address length recvfrom and recvmsg report: 0 for unnamed unix
// senders and TCP, which give no address.
#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void rx(const char *what, int fd) {
    char b[8];
    struct sockaddr_storage a;
    memset(&a, 0x55, sizeof a);
    socklen_t l = sizeof a;
    long n = recvfrom(fd, b, 1, 0, (void *)&a, &l);
    printf("%s recvfrom: %ld len %u family %x\n", what, n, l, a.ss_family);
    memset(&a, 0x55, sizeof a);
    struct iovec iv = {b, 1};
    struct msghdr m = {.msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &iv, .msg_iovlen = 1};
    n = recvmsg(fd, &m, 0);
    printf("%s recvmsg: %ld len %u family %x\n", what, n, m.msg_namelen, a.ss_family);
    // Nothing stored without a buffer; the length is left alone.
    m.msg_name = 0;
    m.msg_namelen = 77;
    n = recvmsg(fd, &m, 0);
    printf("%s recvmsg no name: %ld len %u\n", what, n, m.msg_namelen);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    printf("start\n");
    int sv[2];
    int types[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
    const char *names[] = {"stream", "dgram", "seqpacket"};
    for (int i = 0; i < 3; i++) {
        socketpair(AF_UNIX, types[i], 0, sv);
        for (int k = 0; k < 3; k++)
            write(sv[1], "x", 1);
        rx(names[i], sv[0]);
        close(sv[0]);
        close(sv[1]);
    }
    struct sockaddr_un u = {.sun_family = AF_UNIX, .sun_path = "\0rxname"};
    int d = socket(AF_UNIX, SOCK_DGRAM, 0), c = socket(AF_UNIX, SOCK_DGRAM, 0);
    bind(d, (void *)&u, 2 + 7);
    struct sockaddr_un v = {.sun_family = AF_UNIX, .sun_path = "\0sender"};
    bind(c, (void *)&v, 2 + 7);
    for (int k = 0; k < 3; k++)
        sendto(c, "x", 1, 0, (void *)&u, 2 + 7);
    rx("named dgram", d);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(4569)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int l = socket(AF_INET, SOCK_STREAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    connect(t, (void *)&a, sizeof a);
    int s = accept(l, 0, 0);
    write(t, "xxxx", 4);
    usleep(20000);
    rx("tcp", s);
    int g = socket(AF_INET, SOCK_DGRAM, 0), h = socket(AF_INET, SOCK_DGRAM, 0);
    bind(g, (void *)&a, sizeof a);
    for (int k = 0; k < 3; k++)
        sendto(h, "x", 1, 0, (void *)&a, sizeof a);
    rx("udp", g);
    printf("TEST PASS rxname\n");
    return 0;
}
