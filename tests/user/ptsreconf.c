// devpts options changed by reconfiguration (fspick + fsconfig): mode
// and gid apply to ptys created afterwards.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int my_fspick(int d, const char *p, int f) { return syscall(433, d, p, f); }
static int my_fsconfig(int fd, int cmd, const char *k, const char *v, int aux) { return syscall(431, fd, cmd, k, v, aux); }

// Mode and gid of a new pty's slave in /tmp/pts.
static void slave(const char *label) {
    int m = open("/tmp/pts/ptmx", O_RDWR | O_NOCTTY);
    int n = -1;
    if (m < 0 || ioctl(m, TIOCGPTN, &n)) {
        printf("%s: ptmx errno %d\n", label, errno);
        return;
    }
    char p[64];
    snprintf(p, sizeof p, "/tmp/pts/%d", n);
    struct stat st;
    if (stat(p, &st)) {
        printf("%s: stat %s errno %d\n", label, p, errno);
        close(m);
        return;
    }
    printf("%s: mode %o gid %d\n", label, st.st_mode & 07777, st.st_gid);
    close(m);
}

int main(void) {
    mkdir("/tmp", 01777);
    mkdir("/tmp/pts", 0755);
    if (mount("devpts", "/tmp/pts", "devpts", 0, "newinstance,ptmxmode=0666")) {
        printf("mount: errno %d\n", errno);
        return 1;
    }
    slave("default");
    int pk = my_fspick(AT_FDCWD, "/tmp/pts", 0);
    int a = my_fsconfig(pk, 1, "mode", "0640", 0);
    int b = my_fsconfig(pk, 1, "gid", "5", 0);
    int r = my_fsconfig(pk, 7, 0, 0, 0);
    printf("reconfigure mode=0640,gid=5: %d %d %d errno %d\n", a, b, r, r ? errno : 0);
    close(pk);
    slave("after");
    // mount(MS_REMOUNT) with new options does the same.
    r = mount("devpts", "/tmp/pts", "devpts", MS_REMOUNT, "mode=0600");
    printf("remount mode=0600: %d errno %d\n", r, r ? errno : 0);
    slave("after remount");
    printf("TEST PASS ptsreconf\n");
    return 0;
}
