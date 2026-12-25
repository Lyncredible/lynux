// The ioctls route uses.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/route.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int s;
static struct ifreq q;
static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static void sa(void *p, const char *a) {
    struct sockaddr_in x = {AF_INET};
    x.sin_addr.s_addr = inet_addr(a);
    memcpy(p, &x, sizeof x);
}
static const char *set(const char *n, int cmd, const char *a) {
    memset(&q, 0, sizeof q);
    strcpy(q.ifr_name, n);
    sa(&q.ifr_addr, a);
    return err(ioctl(s, cmd, &q));
}
static const char *flags(const char *n, int on, int off) {
    memset(&q, 0, sizeof q);
    strcpy(q.ifr_name, n);
    if (ioctl(s, SIOCGIFFLAGS, &q))
        return err(-1);
    q.ifr_flags = (q.ifr_flags | on) & ~off;
    return err(ioctl(s, SIOCSIFFLAGS, &q));
}
static void routes(void) {
    char l[256], i[20];
    unsigned d, g, f, rc, u, m, k;
    FILE *r = fopen("/proc/net/route", "r");
    fgets(l, sizeof l, r);
    while (fgets(l, sizeof l, r)) {
        sscanf(l, "%19s %x %x %x %u %u %u %x", i, &d, &g, &f, &rc, &u, &k, &m);
        printf("  route %s %08x via %08x flags %x metric %u mask %08x\n", i, ntohl(d), ntohl(g), f, k, ntohl(m));
    }
    fclose(r);
}
static const char *rt(int cmd, const char *dst, const char *mask, const char *gw, int fl, const char *dev, int metric) {
    struct rtentry r;
    memset(&r, 0, sizeof r);
    sa(&r.rt_dst, dst);
    if (mask)
        sa(&r.rt_genmask, mask);
    if (gw)
        sa(&r.rt_gateway, gw);
    r.rt_flags = fl;
    r.rt_dev = (char *)dev;
    r.rt_metric = metric;
    return err(ioctl(s, cmd, &r));
}
#define SHOW(...) printf(__VA_ARGS__), puts(""), routes()
int main(void) {
    setbuf(stdout, NULL);
    printf("unshare %s\n", err(unshare(CLONE_NEWNET)));
    s = socket(AF_INET, SOCK_DGRAM, 0);
    SHOW("new");
    printf("address %s", set("lo", SIOCSIFADDR, "10.1.2.3"));
    SHOW(", up %s", flags("lo", IFF_UP, 0));
    SHOW("net route %s", rt(SIOCADDRT, "10.50.0.0", "255.255.0.0", 0, RTF_UP, "lo", 0));
    printf("again %s, metric %s\n", rt(SIOCADDRT, "10.50.0.0", "255.255.0.0", 0, RTF_UP, "lo", 0),
           rt(SIOCADDRT, "10.50.0.0", "255.255.0.0", 0, RTF_UP, "lo", 5));
    printf("host %s, bad mask %s, host bits %s\n", rt(SIOCADDRT, "10.60.1.1", 0, 0, RTF_UP | RTF_HOST, "lo", 0),
           rt(SIOCADDRT, "10.61.0.0", "255.0.255.0", 0, RTF_UP, "lo", 0),
           rt(SIOCADDRT, "10.62.1.1", "255.255.0.0", 0, RTF_UP, "lo", 0));
    printf("gateway %s", rt(SIOCADDRT, "0.0.0.0", "0.0.0.0", "10.1.2.9", RTF_UP | RTF_GATEWAY, 0, 0));
    printf(", far gateway %s", rt(SIOCADDRT, "10.70.0.0", "255.255.0.0", "9.9.9.9", RTF_UP | RTF_GATEWAY, "lo", 0));
    printf(", no device %s", rt(SIOCADDRT, "10.71.0.0", "255.255.0.0", 0, RTF_UP, "nope", 0));
    SHOW(", no way %s", rt(SIOCADDRT, "10.72.0.0", "255.255.0.0", 0, RTF_UP, 0, 0));
    printf("delete %s", rt(SIOCDELRT, "10.50.0.0", "255.255.0.0", 0, 0, 0, 0));
    printf(", metric %s", rt(SIOCDELRT, "10.50.0.0", "255.255.0.0", 0, 0, 0, 5));
    printf(", host %s", rt(SIOCDELRT, "10.60.1.1", 0, 0, RTF_HOST, 0, 0));
    SHOW(", again %s", rt(SIOCDELRT, "10.60.1.1", 0, 0, RTF_HOST, 0, 0));
    SHOW("down %s", flags("lo", 0, IFF_UP));
    if (!fork()) {
        setuid(1000);
        printf("user: %s", set("lo", SIOCSIFADDR, "10.0.0.1"));
        printf(", %s", set("lo", SIOCSIFNETMASK, "255.0.0.0"));
        printf(", %s\n", rt(SIOCADDRT, "10.50.0.0", "255.255.0.0", 0, RTF_UP, "lo", 0));
        _exit(0);
    }
    usleep(200000);
    puts("TEST PASS rtioctl");
}
