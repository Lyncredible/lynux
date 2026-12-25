// The ioctls ifconfig uses to set addresses and masks.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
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
static void get(const char *n) {
    static const int c[] = {SIOCGIFADDR, SIOCGIFNETMASK, SIOCGIFBRDADDR, SIOCGIFDSTADDR};
    static const char *const w[] = {"addr", "mask", "brd", "dst"};
    printf("  %s:", n);
    for (int i = 0; i < 4; i++) {
        memset(&q, 0, sizeof q);
        strcpy(q.ifr_name, n);
        int r = ioctl(s, c[i], &q);
        printf(" %s %s", w[i], r ? err(r) : inet_ntoa(((struct sockaddr_in *)&q.ifr_addr)->sin_addr));
    }
    memset(&q, 0, sizeof q);
    strcpy(q.ifr_name, n);
    ioctl(s, SIOCGIFFLAGS, &q);
    printf(" flags %x\n", (unsigned short)q.ifr_flags);
}
static void conf(void) {
    struct ifreq r[40], x;
    struct ifconf c = {.ifc_len = sizeof r};
    c.ifc_req = r;
    printf("  conf %s:", err(ioctl(s, SIOCGIFCONF, &c)));
    for (int i = 0; i < c.ifc_len / (int)sizeof *r; i++) {
        printf(" %s %s", r[i].ifr_name, inet_ntoa(((struct sockaddr_in *)&r[i].ifr_addr)->sin_addr));
        x = r[i];
        ioctl(s, SIOCGIFNETMASK, &x);
        printf("/%d", __builtin_popcount(((struct sockaddr_in *)&x.ifr_addr)->sin_addr.s_addr));
    }
    puts("");
}
#define SHOW(...) printf(__VA_ARGS__), puts(""), get("lo"), conf()
int main(void) {
    setbuf(stdout, NULL);
    printf("unshare %s\n", err(unshare(CLONE_NEWNET)));
    s = socket(AF_INET, SOCK_DGRAM, 0);
    SHOW("new");
    SHOW("address while down %s", set("lo", SIOCSIFADDR, "10.1.2.3"));
    SHOW("up %s", flags("lo", IFF_UP, 0));
    SHOW("mask %s", set("lo", SIOCSIFNETMASK, "255.255.255.0"));
    SHOW("class b %s", set("lo", SIOCSIFADDR, "172.16.5.6"));
    SHOW("class c %s", set("lo", SIOCSIFADDR, "192.168.7.8"));
    SHOW("bad mask %s", set("lo", SIOCSIFNETMASK, "255.0.255.0"));
    SHOW("broadcast %s", set("lo", SIOCSIFBRDADDR, "192.168.7.77"));
    SHOW("destination %s", set("lo", SIOCSIFDSTADDR, "192.168.7.9"));
    SHOW("multicast address %s", set("lo", SIOCSIFADDR, "224.0.0.5"));
    SHOW("class e %s", set("lo", SIOCSIFADDR, "240.0.0.5"));
    SHOW("alias %s", set("lo:1", SIOCSIFADDR, "10.9.9.9"));
    get("lo:1");
    SHOW("alias mask %s", set("lo:1", SIOCSIFNETMASK, "255.255.0.0"));
    get("lo:1");
    printf("alias down %s\n", flags("lo:1", 0, IFF_UP));
    get("lo:1");
    printf("no alias %s, no device %s\n", set("lo:7", SIOCSIFNETMASK, "255.0.0.0"), set("nope", SIOCSIFADDR, "10.0.0.1"));
    printf("mask without address: zero %s", set("lo", SIOCSIFADDR, "0.0.0.0"));
    printf(", mask %s\n", set("lo", SIOCSIFNETMASK, "255.0.0.0"));
    SHOW("zero");
    SHOW("address again %s", set("lo", SIOCSIFADDR, "10.1.2.3"));
    SHOW("down %s", flags("lo", 0, IFF_UP));
    if (!fork()) {
        setuid(1000);
        printf("user: %s", set("lo", SIOCSIFADDR, "10.0.0.1"));
        printf(", %s", set("lo", SIOCSIFNETMASK, "255.0.0.0"));
        puts("");
        _exit(0);
    }
    usleep(200000);
    puts("TEST PASS ifaddr");
}
