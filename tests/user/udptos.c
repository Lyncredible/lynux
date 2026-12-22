// IP_TOS and IPV6_TCLASS on sent UDP datagrams, as socket options and as
// per-message control messages: what a receiver with IP_RECVTOS or
// IPV6_RECVTCLASS sees, over loopback.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

// The TOS or traffic class the next datagram on `s` arrived with; -1
// without one, -100 - errno when none arrived.
static int got(int s) {
    char data[16], cbuf[256];
    struct iovec iv = {data, sizeof data};
    struct msghdr m = {.msg_iov = &iv, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
    if (recvmsg(s, &m, 0) < 0)
        return -100 - errno;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS)
            return *(unsigned char *)CMSG_DATA(c);
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS)
            return *(int *)CMSG_DATA(c);
    }
    return -1;
}

// Send one datagram from `s` to `to`, with a TOS/TCLASS control message
// (an int, or a byte when `byte`) when `cm` is not NOCM.
#define NOCM 0x7fffffff
static int sendone(int s, void *to, socklen_t tl, int level, int type, int cm, int byte) {
    char cbuf[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iv = {"x", 1};
    struct msghdr m = {.msg_name = to, .msg_namelen = tl, .msg_iov = &iv, .msg_iovlen = 1};
    if (cm != NOCM) {
        m.msg_control = cbuf;
        m.msg_controllen = byte ? CMSG_SPACE(1) : sizeof cbuf;
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = level;
        c->cmsg_type = type;
        c->cmsg_len = byte ? CMSG_LEN(1) : CMSG_LEN(sizeof(int));
        if (byte)
            *(unsigned char *)CMSG_DATA(c) = cm;
        else
            *(int *)CMSG_DATA(c) = cm;
    }
    return sendmsg(s, &m, 0) < 0 ? -errno : 0;
}

// Send, then report what arrived (in that order: argument evaluation
// order is unspecified).
static void try(const char *label, int sent, int rx) {
    if (sent < 0) {
        printf("%s: send %d\n", label, sent);
        return;
    }
    printf("%s: send %d got %#x\n", label, sent, got(rx));
}

static void set(int s, int level, int name, int v) {
    if (setsockopt(s, level, name, &v, sizeof v))
        printf("setsockopt %d/%d %d: errno %d\n", level, name, v, errno);
}

int main(void) {
    int one = 1;
    setvbuf(stdout, 0, _IONBF, 0);
    // lo up (the reference VM boots with it down).
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(c, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &ifr);
    close(c);
    struct timeval tv = {2, 0};
    int rx4 = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(rx4, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(rx4, (void *)&a4, sizeof a4);
    socklen_t l = sizeof a4;
    getsockname(rx4, (void *)&a4, &l);
    setsockopt(rx4, IPPROTO_IP, IP_RECVTOS, &one, sizeof one);
    int rx6 = socket(AF_INET6, SOCK_DGRAM, 0);
    setsockopt(rx6, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
    bind(rx6, (void *)&a6, sizeof a6);
    l = sizeof a6;
    getsockname(rx6, (void *)&a6, &l);
    setsockopt(rx6, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof one);

    int s4 = socket(AF_INET, SOCK_DGRAM, 0);
    try("v4 default", sendone(s4, &a4, sizeof a4, 0, 0, NOCM, 0), rx4);
    set(s4, IPPROTO_IP, IP_TOS, 0x28);
    try("v4 IP_TOS 0x28", sendone(s4, &a4, sizeof a4, 0, 0, NOCM, 0), rx4);
    set(s4, IPPROTO_IP, IP_TOS, 0xb9); // DSCP 46, ECN 01
    try("v4 IP_TOS 0xb9", sendone(s4, &a4, sizeof a4, 0, 0, NOCM, 0), rx4);
    try("v4 cmsg IP_TOS 0x10 int", sendone(s4, &a4, sizeof a4, IPPROTO_IP, IP_TOS, 0x10, 0), rx4);
    try("v4 cmsg IP_TOS 0x48 byte", sendone(s4, &a4, sizeof a4, IPPROTO_IP, IP_TOS, 0x48, 1), rx4);
    try("v4 after cmsg", sendone(s4, &a4, sizeof a4, 0, 0, NOCM, 0), rx4);
    try("v4 cmsg IP_TOS 256", sendone(s4, &a4, sizeof a4, IPPROTO_IP, IP_TOS, 256, 0), rx4);
    try("v4 cmsg IP_TOS -1", sendone(s4, &a4, sizeof a4, IPPROTO_IP, IP_TOS, -1, 0), rx4);
    set(s4, IPPROTO_IP, IP_TOS, 0);
    try("v4 IP_TOS 0", sendone(s4, &a4, sizeof a4, 0, 0, NOCM, 0), rx4);
    set(s4, IPPROTO_IP, IP_TOS, 0x60);
    connect(s4, (void *)&a4, sizeof a4);
    try("v4 connected write", (int)write(s4, "y", 1) == 1 ? 0 : -errno, rx4);

    int s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    try("v6 default", sendone(s6, &a6, sizeof a6, 0, 0, NOCM, 0), rx6);
    set(s6, IPPROTO_IPV6, IPV6_TCLASS, 0x48);
    try("v6 IPV6_TCLASS 0x48", sendone(s6, &a6, sizeof a6, 0, 0, NOCM, 0), rx6);
    try("v6 cmsg IPV6_TCLASS 0x2e", sendone(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_TCLASS, 0x2e, 0), rx6);
    try("v6 cmsg IPV6_TCLASS -1", sendone(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_TCLASS, -1, 0), rx6);
    try("v6 cmsg IPV6_TCLASS 256", sendone(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_TCLASS, 256, 0), rx6);
    set(s6, IPPROTO_IPV6, IPV6_TCLASS, -1);
    try("v6 IPV6_TCLASS -1", sendone(s6, &a6, sizeof a6, 0, 0, NOCM, 0), rx6);
    int v = 7;
    socklen_t vl = sizeof v;
    getsockopt(s6, IPPROTO_IPV6, IPV6_TCLASS, &v, &vl);
    printf("v6 IPV6_TCLASS after -1: %d\n", v);
    for (int bad = -2; bad <= 256; bad += 258)
        printf("v6 IPV6_TCLASS %d: %d errno %d\n", bad,
               setsockopt(s6, IPPROTO_IPV6, IPV6_TCLASS, &bad, sizeof bad), errno);
    // Datagrams queued back to back keep their own classes.
    int burst[] = {0, 0x48, 0, 0x2e, 0xb8, 0};
    for (int i = 0; i < 6; i++)
        sendone(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_TCLASS, burst[i], 0);
    printf("v6 burst:");
    for (int i = 0; i < 6; i++)
        printf(" %#x", got(rx6));
    printf("\n");
    int s4b = socket(AF_INET, SOCK_DGRAM, 0);
    for (int i = 0; i < 6; i++)
        sendone(s4b, &a4, sizeof a4, IPPROTO_IP, IP_TOS, burst[i], 0);
    printf("v4 burst:");
    for (int i = 0; i < 6; i++)
        printf(" %#x", got(rx4));
    printf("\n");
    // A dual-stack socket sending to IPv4 uses IP_TOS, not IPV6_TCLASS.
    struct sockaddr_in6 m4 = {.sin6_family = AF_INET6, .sin6_port = a4.sin_port};
    m4.sin6_addr.s6_addr[10] = m4.sin6_addr.s6_addr[11] = 0xff;
    memcpy(&m4.sin6_addr.s6_addr[12], &a4.sin_addr, 4);
    set(s6, IPPROTO_IPV6, IPV6_TCLASS, 0x48);
    try("mapped TCLASS only", sendone(s6, &m4, sizeof m4, 0, 0, NOCM, 0), rx4);
    set(s6, IPPROTO_IP, IP_TOS, 0x88);
    try("mapped IP_TOS 0x88", sendone(s6, &m4, sizeof m4, 0, 0, NOCM, 0), rx4);
    printf("TEST PASS udptos\n");
    return 0;
}
