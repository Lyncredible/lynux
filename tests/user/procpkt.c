// /proc/net/packet: one line per packet socket, as on Linux.
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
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
// Print the table with each socket's inode replaced by its name.
static void dump(const char *when, int *fds, const char **names, int n) {
    printf("-- %s\n", when);
    FILE *f = fopen("/proc/net/packet", "r");
    char line[256];
    if (!fgets(line, sizeof line, f))
        return;
    printf("%s", line);
    while (fgets(line, sizeof line, f)) {
        char sk[32];
        int ref, type, ifc, run;
        unsigned proto, rmem, user;
        unsigned long in;
        if (sscanf(line, "%31s %d %d %x %d %d %u %u %lu", sk, &ref, &type, &proto, &ifc, &run, &rmem, &user, &in) != 9) {
            printf("bad line: %s", line);
            continue;
        }
        const char *nm = "?";
        for (int i = 0; i < n; i++)
            if (fds[i] >= 0 && ino(fds[i]) == in)
                nm = names[i];
        // The layout: Linux's format, rebuilt from the parsed fields.
        char want[256];
        snprintf(want, sizeof want, "%s %-6d %-4d %04x   %-5d %1d %-6u %-6u %-6lu\n", sk, ref, type, proto, ifc, run, rmem,
                 user, in);
        printf("layout %s\n", strcmp(want, line) ? line : "ok");
        printf("%s sklen %zu ref %d type %d proto %04x if %d run %d rmem>0 %d user %u\n", nm, strlen(sk), ref, type,
               proto, ifc, run, rmem > 0, user);
    }
    fclose(f);
    // The raw line format of the first data line, with the variable fields masked.
}
int main(void) {
    printf("first\n");
    lo_up();
    int fds[4];
    const char *names[4] = {"raw-all", "dgram-0", "raw-ip-lo", "dgram-arp"};
    fds[0] = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    fds[1] = socket(AF_PACKET, SOCK_DGRAM, 0);
    fds[2] = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    struct sockaddr_ll sll = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IP), .sll_ifindex = 1};
    if (bind(fds[2], (void *)&sll, sizeof sll))
        perror("bind");
    fds[3] = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ARP));
    dump("four sockets", fds, names, 4);

    // Queue a packet on raw-all: rmem goes up.
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    sendto(u, "x", 1, 0, (void *)&a, sizeof a);
    usleep(100000);
    dump("after a packet", fds, names, 4);

    // Unbind (protocol 0): not running.
    sll.sll_protocol = 0;
    bind(fds[2], (void *)&sll, sizeof sll);
    close(fds[3]);
    fds[3] = -1;
    dump("unbound, closed", fds, names, 4);

    // As another user.
    if (fork() == 0) {
        if (setuid(1000)) exit(1);
        int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        printf("user socket %s\n", s >= 0 ? "ok" : "EPERM");
        FILE *f = fopen("/proc/net/packet", "r");
        char line[256];
        int n = 0;
        while (fgets(line, sizeof line, f))
            n++;
        printf("user sees %d lines\n", n);
        exit(0);
    }
    wait(NULL);
    struct stat st;
    stat("/proc/net/packet", &st);
    printf("mode %o\n", st.st_mode & 07777);
    printf("TEST PASS procpkt\n");
    return 0;
}
