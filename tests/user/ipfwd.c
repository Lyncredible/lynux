// net.ipv4.ip_forward and conf/*/forwarding move together (Linux's
// inet_forward_change / devinet_sysctl_forward), and IPv6's all/forwarding
// reaches every interface (addrconf_fixup_forwarding).
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int get(const char *p) {
    char b[16] = {0};
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        return -1;
    read(fd, b, sizeof b - 1);
    close(fd);
    return b[0] - '0';
}

static void put(const char *p, const char *v) {
    int fd = open(p, O_WRONLY);
    write(fd, v, strlen(v));
    close(fd);
}

static void show(const char *label) {
    printf("%s: ip_forward %d v4 all %d default %d lo %d eth0 %d | v6 all %d default %d lo %d eth0 %d\n",
           label, get("/proc/sys/net/ipv4/ip_forward"), get("/proc/sys/net/ipv4/conf/all/forwarding"),
           get("/proc/sys/net/ipv4/conf/default/forwarding"), get("/proc/sys/net/ipv4/conf/lo/forwarding"),
           get("/proc/sys/net/ipv4/conf/eth0/forwarding"), get("/proc/sys/net/ipv6/conf/all/forwarding"),
           get("/proc/sys/net/ipv6/conf/default/forwarding"), get("/proc/sys/net/ipv6/conf/lo/forwarding"),
           get("/proc/sys/net/ipv6/conf/eth0/forwarding"));
}

int main(void) {
    show("start");
    put("/proc/sys/net/ipv4/ip_forward", "1\n");
    show("ip_forward=1");
    put("/proc/sys/net/ipv4/conf/eth0/forwarding", "0\n");
    show("v4 eth0=0");
    put("/proc/sys/net/ipv4/conf/all/forwarding", "0\n");
    show("v4 all=0");
    put("/proc/sys/net/ipv4/conf/default/forwarding", "1\n");
    show("v4 default=1");
    put("/proc/sys/net/ipv4/conf/lo/forwarding", "1\n");
    show("v4 lo=1");
    put("/proc/sys/net/ipv4/conf/all/forwarding", "1\n");
    show("v4 all=1");
    put("/proc/sys/net/ipv4/ip_forward", "0\n");
    show("ip_forward=0");
    put("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");
    show("v6 all=1");
    put("/proc/sys/net/ipv6/conf/eth0/forwarding", "0\n");
    show("v6 eth0=0");
    put("/proc/sys/net/ipv6/conf/default/forwarding", "0\n");
    show("v6 default=0");
    put("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
    show("v6 all=0");
    put("/proc/sys/net/ipv6/conf/default/forwarding", "1\n");
    show("v6 default=1");
    put("/proc/sys/net/ipv6/conf/default/forwarding", "0\n");
    // Writing the current value again: does it reset interface overrides?
    put("/proc/sys/net/ipv4/ip_forward", "1\n");
    put("/proc/sys/net/ipv4/conf/eth0/forwarding", "0\n");
    put("/proc/sys/net/ipv4/conf/default/forwarding", "0\n");
    show("v4 on, eth0 and default off");
    put("/proc/sys/net/ipv4/ip_forward", "1\n");
    show("ip_forward=1 again");
    put("/proc/sys/net/ipv4/conf/all/forwarding", "1\n");
    show("v4 all=1 again");
    put("/proc/sys/net/ipv4/ip_forward", "0\n");
    put("/proc/sys/net/ipv4/conf/lo/forwarding", "1\n");
    show("v4 off, lo on");
    put("/proc/sys/net/ipv4/ip_forward", "0\n");
    show("ip_forward=0 again");
    put("/proc/sys/net/ipv4/conf/all/forwarding", "0\n");
    show("v4 all=0 again");
    put("/proc/sys/net/ipv4/conf/lo/forwarding", "0\n");
    put("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");
    put("/proc/sys/net/ipv6/conf/eth0/forwarding", "0\n");
    put("/proc/sys/net/ipv6/conf/default/forwarding", "0\n");
    show("v6 on, eth0 and default off");
    put("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");
    show("v6 all=1 again");
    put("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
    put("/proc/sys/net/ipv6/conf/lo/forwarding", "1\n");
    show("v6 off, lo on");
    put("/proc/sys/net/ipv6/conf/all/forwarding", "0\n");
    show("v6 all=0 again");
    put("/proc/sys/net/ipv6/conf/lo/forwarding", "0\n");
    printf("TEST PASS ipfwd\n");
    return 0;
}
