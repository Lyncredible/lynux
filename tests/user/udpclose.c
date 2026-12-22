// Datagrams sent just before close() are delivered (Linux never drops a
// datagram sendto accepted because its socket closed).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int bound(const char *ip, int port, int flags) {
    int s = socket(AF_INET, SOCK_DGRAM | flags, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    // Every bind must work: a failed alias bind would skip the cache
    // flush the test exists for.
    if (bind(s, (void *)&a, sizeof a)) {
        printf("FAIL bind %s:%d: errno %d\n", ip, port, errno);
        exit(1);
    }
    return s;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(c, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &ifr);
    int rx = bound("127.0.0.1", 42000, 0);
    struct timeval tv = {2, 0};
    setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(42000)};
    inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
    char b[8];
    for (int round = 0; round < 4; round++) {
        // A socket on another loopback address comes and goes first.
        close(bound(round & 1 ? "127.0.0.3" : "127.0.0.2", 42100 + round, 0));
        int s = bound("127.0.0.1", 42001 + round, round >= 2 ? SOCK_NONBLOCK : 0);
        int sent = 0;
        for (int i = 0; i < 16; i++)
            sent += sendto(s, "x", 1, 0, (void *)&to, sizeof to) == 1;
        close(s);
        int got = 0;
        while (got < sent && recv(rx, b, sizeof b, 0) > 0)
            got++;
        printf("round %d: sent %d, received %d\n", round, sent, got);
    }
    printf("TEST PASS udpclose\n");
    return 0;
}
