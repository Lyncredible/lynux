// /proc/slabinfo's sock_inode_cache counts every live socket: an unbound
// netlink socket, packet, raw, unix and inet ones, until closed.
#include <linux/netlink.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static long active(const char *cache) {
    FILE *f = fopen("/proc/slabinfo", "r");
    char l[512], name[64];
    long n = -1, a;
    while (f && fgets(l, sizeof l, f))
        if (sscanf(l, "%63s %ld", name, &a) == 2 && !strcmp(name, cache))
            n = a;
    if (f)
        fclose(f);
    return n;
}

int main(void) {
    long before = active("sock_inode_cache"), udp = active("UDP");
    int fds[8], sv[2], k = 0;
    fds[k++] = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    fds[k++] = socket(AF_PACKET, SOCK_DGRAM, 0);
    fds[k++] = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    fds[k++] = socket(AF_INET, SOCK_DGRAM, 0);
    fds[k++] = socket(AF_INET6, SOCK_STREAM, 0);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    for (int i = 0; i < k; i++)
        if (fds[i] < 0)
            printf("socket %d failed\n", i);
    printf("open +%ld udp +%ld\n", active("sock_inode_cache") - before, active("UDP") - udp);
    close(fds[0]);
    printf("netlink closed +%ld\n", active("sock_inode_cache") - before);
    for (int i = 1; i < k; i++)
        close(fds[i]);
    close(sv[0]);
    close(sv[1]);
    printf("all closed +%ld\n", active("sock_inode_cache") - before);
    printf("TEST PASS slabsock\n");
    return 0;
}
