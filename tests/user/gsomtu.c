#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static char big[70000], in[70000];
static int e(long r) { return r < 0 ? -errno : (int)r; }
static int set(int s, int l, int o, int v) { return e(setsockopt(s, l, o, &v, 4)); }
static void rd(int r) {
    int k = 0, n, one = 1;
    while (poll(&(struct pollfd){r, POLLIN}, 1, 30) > 0 && k < 200) { n = recv(r, in, 70000, 0); if (k++ < 4) printf(" [%d]", n); }
    printf(" %d\n", k);
}
int main() {
    unshare(CLONE_NEWNET), setvbuf(stdout, 0, _IONBF, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(c, SIOCSIFFLAGS, &q), q.ifr_mtu = 1500, printf("case: mtu %d\n", e(ioctl(c, SIOCSIFMTU, &q))), usleep(50000);
    for (int f = 0; f < 2; f++) for (int df = 0; df < 3; df++) {
        int dom = f ? AF_INET6 : AF_INET, r = socket(dom, SOCK_DGRAM, 0), s = socket(dom, SOCK_DGRAM, 0), h = f ? 48 : 28;
        struct sockaddr_storage a = {dom};
        socklen_t l = f ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
        if (f) ((struct sockaddr_in6 *)&a)->sin6_addr = in6addr_loopback;
        else ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(0x7f000001);
        bind(r, (void *)&a, l), getsockname(r, (void *)&a, &l), set(r, 1, SO_RCVBUFFORCE, 4 << 20);
        printf("case: IPv%d, discover %d\n", f ? 6 : 4, df), set(s, f ? 41 : 0, f ? 23 : 10, df);
        int g[] = {1500 - h, 1501 - h, 3000};
        for (int i = 0; i < 3; i++) {
            set(s, 17, 103, g[i]);
            printf("  %d over:", g[i]), printf(" %d", e(sendto(s, big, g[i] * 2 + 5, 0, (void *)&a, l))), rd(r);
            printf("  %d alone:", g[i]), printf(" %d", e(sendto(s, big, g[i], 0, (void *)&a, l))), rd(r);
            printf("  %d too many:", g[i]), printf(" %d", e(sendto(s, big, 65000, 0, (void *)&a, l))), rd(r);
        }
        set(s, 17, 103, 10), printf("  nowhere, too many: %d\n", (((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(0x0a090909), f ? 0 : e(sendto(s, big, 9000, 0, (void *)&a, l))));
        if (!f) {
            ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(0x7fffffff), set(s, 1, SO_BROADCAST, 1), set(s, 17, 103, 100);
            printf("  broadcast: %d\n", e(sendto(s, big, 250, 0, (void *)&a, l)));
        }
        int n = -1;
        set(r, 17, 104, 1), set(s, 17, 103, 100);
        if (f) ((struct sockaddr_in6 *)&a)->sin6_addr = in6addr_loopback;
        else ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(0x7f000001);
        sendto(s, big, 250, 0, (void *)&a, l), usleep(20000), ioctl(r, FIONREAD, &n), printf("  together: %d ready", n);
        printf(", peek %d", e(recv(r, in, 1000, MSG_PEEK))), printf(", peek %d", e(recv(r, in, 120, MSG_PEEK | MSG_TRUNC))), printf(", then %d", e(recv(r, in, 1000, 0))), printf(", then %d\n", e(recv(r, in, 1000, MSG_DONTWAIT)));
        close(r), close(s);
    }
    puts("TEST PASS gsomtu");
}
