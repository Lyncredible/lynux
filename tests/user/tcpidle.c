// An idle TCP connection stays up: Linux has no idle timeout (keepalive is
// off by default), so data flows after more than two minutes of silence.
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    struct ifreq ifr = { .ifr_name = "lo" };
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(ioctl(u, SIOCGIFFLAGS, &ifr) == 0);
    ifr.ifr_flags |= IFF_UP;
    CHECK(ioctl(u, SIOCSIFFLAGS, &ifr) == 0);
    close(u);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    CHECK(bind(l, (void *)&a, sizeof a) == 0 && listen(l, 1) == 0);
    CHECK(getsockname(l, (void *)&a, &al) == 0);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    int s = accept(l, 0, 0);
    CHECK(s >= 0);
    char b[8];
    CHECK(write(c, "a", 1) == 1 && read(s, b, 8) == 1);
    puts("connected");
    sleep(135);
    CHECK(write(c, "ping", 4) == 4);
    CHECK(read(s, b, 8) == 4 && !memcmp(b, "ping", 4));
    CHECK(write(s, "pong", 4) == 4);
    CHECK(read(c, b, 8) == 4 && !memcmp(b, "pong", 4));
    puts("idle ok");
    puts("TEST PASS tcpidle");
    return 0;
}
