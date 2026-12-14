// SIOCSIFMTU / SIOCGIFMTU limits on lo, as Linux (the reference VM has
// no NIC to compare).
#define _GNU_SOURCE
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int s;
static void try(const char *dev, int mtu) {
    struct ifreq r = {0};
    strcpy(r.ifr_name, dev);
    r.ifr_mtu = mtu;
    int x = ioctl(s, SIOCSIFMTU, &r);
    const char *e = x < 0 ? strerrorname_np(errno) : "";
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, dev);
    ioctl(s, SIOCGIFMTU, &r);
    printf("%s set %d: %d %s now %d\n", dev, mtu, x, e, r.ifr_mtu);
}
int main(void) {
    printf("first\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    int v[] = {0, 67, 68, 1000, 65535, 65536, 65537, -1};
    for (int i = 0; i < 8; i++)
        try("lo", v[i]);
    try("lo", 65536);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "nosuch0");
    r.ifr_mtu = 1000;
    int x = ioctl(s, SIOCSIFMTU, &r);
    printf("nosuch: %d %s\n", x, x < 0 ? strerrorname_np(errno) : "");
    // As an unprivileged user.
    if (setuid(65534) == 0) {
        strcpy(r.ifr_name, "lo");
        r.ifr_mtu = 1000;
        x = ioctl(s, SIOCSIFMTU, &r);
        printf("unprivileged: %d %s\n", x, x < 0 ? strerrorname_np(errno) : "");
    }
    printf("TEST PASS ifmtu\n");
    return 0;
}
