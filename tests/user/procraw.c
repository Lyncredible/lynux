// /proc/net/raw and raw6: one line per raw IP socket, as on Linux.
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &r);
    close(s);
}
static unsigned long ino(int fd) {
    struct stat st;
    fstat(fd, &st);
    return st.st_ino;
}
static int fds[8];
static const char *names[8];
static int nfd;
static void add(const char *n, int fd) {
    names[nfd] = n;
    fds[nfd++] = fd;
}
// Each line rebuilt with Linux's format (address and inode masked).
static void dump(const char *file, const char *when) {
    printf("-- %s %s\n", file, when);
    FILE *f = fopen(file, "r");
    char line[512];
    if (!fgets(line, sizeof line, f))
        return;
    printf("%s", line);
    int v6 = strstr(file, "6") != NULL;
    while (fgets(line, sizeof line, f)) {
        int sl, st, tr, ref;
        char la[40], ra[40], ptr[40];
        unsigned lp, rp, tx, rx, rt, uid, drops;
        unsigned long when2, in;
        int tmo;
        if (sscanf(line, "%d: %39[0-9A-F]:%X %39[0-9A-F]:%X %X %X:%X %X:%lX %X %u %d %lu %d %39s %u", &sl, la, &lp, ra,
                   &rp, &st, &tx, &rx, &tr, &when2, &rt, &uid, &tmo, &in, &ref, ptr, &drops) != 17) {
            printf("bad line: %s", line);
            continue;
        }
        char want[512];
        snprintf(want, sizeof want, "%*d: %s:%04X %s:%04X %02X %08X:%08X %02X:%08lX %08X %5u %8d %lu %d %s %u\n",
                 v6 ? 5 : 4, sl, la, lp, ra, rp, st, tx, rx, tr, when2, rt, uid, tmo, in, ref, ptr, drops);
        printf("layout %s", strcmp(want, line) ? line : "ok\n");
        const char *nm = "?";
        for (int i = 0; i < nfd; i++)
            if (fds[i] >= 0 && ino(fds[i]) == in)
                nm = names[i];
        printf("%s sl<256 %d local %s:%04X rem %s:%04X st %02X tx %d rx>0 %d uid %u ref %d ptrlen %zu drops %u\n", nm, sl >= 0 && sl < 256,
               la, lp, ra, rp, st, tx > 0, rx > 0, uid, ref, strlen(ptr), drops);
    }
    fclose(f);
}
int main(void) {
    printf("first\n");
    lo_up();
    add("icmp", socket(AF_INET, SOCK_RAW, IPPROTO_ICMP));
    int u = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001)};
    bind(u, (void *)&a, sizeof a);
    struct sockaddr_in c = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001)};
    connect(u, (void *)&c, sizeof c);
    add("udp-conn", u);
    add("raw255", socket(AF_INET, SOCK_RAW, IPPROTO_RAW));
    add("icmp6", socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6));
    int t6 = socket(AF_INET6, SOCK_RAW, 253);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    bind(t6, (void *)&a6, sizeof a6);
    add("p253-6", t6);
    dump("/proc/net/raw", "start");
    dump("/proc/net/raw6", "start");

    // A UDP datagram to 127.0.0.1: the udp-conn socket queues it.
    int d = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(0x7f000001)};
    sendto(d, "hi", 2, 0, (void *)&to, sizeof to);
    // A ping: the icmp socket queues the request and the reply.
    unsigned char ping[8] = {8, 0, 0xf7, 0xff, 0, 0, 0, 0};
    sendto(fds[0], ping, sizeof ping, 0, (void *)&to, sizeof to);
    usleep(100000);
    dump("/proc/net/raw", "after traffic");

    close(fds[2]);
    fds[2] = -1;
    dump("/proc/net/raw", "closed raw255");
    struct stat st;
    stat("/proc/net/raw", &st);
    printf("mode %o\n", st.st_mode & 07777);
    printf("TEST PASS procraw\n");
    return 0;
}
