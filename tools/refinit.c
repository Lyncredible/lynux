// Init for tools/linux-ref.sh: mount proc, /tmp, /dev and /dev/pts, bring
// lo up (as a distro's init does, and as Lynux starts), load the modules
// in /modules (LYNUX_REF_MODULES), run /test, power off.
#include <dirent.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    mkdir("/proc", 0555);
    mkdir("/tmp", 01777);
    mkdir("/dev", 0755);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mkdir("/dev/pts", 0755);
    mount("devpts", "/dev/pts", "devpts", 0, "ptmxmode=0666");
    mount("proc", "/proc", "proc", 0, NULL);
    mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "lo");
    if (s >= 0 && ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP;
        ioctl(s, SIOCSIFFLAGS, &ifr);
    }
    if (s >= 0)
        close(s);
    // Compressed modules, which the kernel decompresses
    // (MODULE_INIT_COMPRESSED_FILE).
    DIR *md = opendir("/modules");
    struct dirent *e;
    while (md && (e = readdir(md))) {
        char p[300];
        if (e->d_name[0] == '.')
            continue;
        snprintf(p, sizeof p, "/modules/%s", e->d_name);
        int f = open(p, O_RDONLY);
        if (f < 0 || syscall(SYS_finit_module, f, "", 4) != 0)
            printf("module %s not loaded\n", e->d_name);
        if (f >= 0)
            close(f);
    }
    if (md)
        closedir(md);
    // The bootloader can leave an unterminated line on the serial port.
    // Keep the first test observation on its own line.
    putchar('\n');
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        execl("/test", "/test", (char *)0);
        _exit(127);
    }
    int st;
    waitpid(p, &st, 0);
    printf("REF EXIT %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    return 0;
}
