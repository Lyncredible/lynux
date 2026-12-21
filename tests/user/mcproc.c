// /proc/net/igmp, igmp6 and dev_mcast for lo, with IPv4 groups joined by
// two sockets (one also joining all-hosts), then after leaving them.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void dump(const char *what) {
    const char *files[] = {"igmp", "igmp6", "dev_mcast"};
    for (int i = 0; i < 3; i++) {
        char p[64], l[256];
        snprintf(p, sizeof p, "/proc/net/%s", files[i]);
        FILE *f = fopen(p, "r");
        int lo = 0;
        while (fgets(l, sizeof l, f)) {
            // igmp: a device line starts a block; group lines start with tabs.
            if (i == 0 && l[0] != '\t')
                lo = !strncmp(l, "Idx", 3) || !strncmp(l, "1\t", 2);
            int keep = i == 0 ? lo : !strncmp(l, "1 ", 2);
            if (keep) {
                for (char *c = l; *c; c++)
                    if (*c == '\t')
                        *c = '|';
                printf("%s %s %s", what, files[i], l);
            }
        }
        fclose(f);
    }
}

int main(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0), s2 = socket(AF_INET, SOCK_DGRAM, 0);
    dump("before");
    struct ip_mreqn m = {.imr_ifindex = 1};
    inet_pton(AF_INET, "239.1.2.3", &m.imr_multiaddr);
    setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    setsockopt(s2, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    inet_pton(AF_INET, "239.9.9.9", &m.imr_multiaddr);
    setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    // An explicit join of all-hosts adds a user to the interface's own.
    inet_pton(AF_INET, "224.0.0.1", &m.imr_multiaddr);
    setsockopt(s2, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    dump("joined");
    close(s);
    dump("one-closed");
    close(s2);
    dump("all-closed");
    printf("TEST PASS mcproc\n");
    return 0;
}
