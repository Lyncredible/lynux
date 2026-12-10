// VT ioctls for tests/scripts/vt.sh: vt active | activate N | wait N |
// openqry | kbtype | state | size (of /dev/tty1).
#include <fcntl.h>
#include <linux/kd.h>
#include <linux/vt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int fd = open("/dev/tty0", O_RDWR | O_NOCTTY);
    if (fd < 0 || argc < 2) return perror("open /dev/tty0"), 2;
    const char *c = argv[1];
    struct vt_stat st;
    if (!strcmp(c, "active") || !strcmp(c, "state")) {
        if (ioctl(fd, VT_GETSTATE, &st)) return perror("VT_GETSTATE"), 1;
        if (c[0] == 'a') printf("%d\n", st.v_active);
        else printf("%#x\n", st.v_state);
    } else if (!strcmp(c, "activate") && argc > 2) {
        if (ioctl(fd, VT_ACTIVATE, atoi(argv[2]))) return perror("VT_ACTIVATE"), 1;
        if (ioctl(fd, VT_WAITACTIVE, atoi(argv[2]))) return perror("VT_WAITACTIVE"), 1;
    } else if (!strcmp(c, "wait") && argc > 2) {
        if (ioctl(fd, VT_WAITACTIVE, atoi(argv[2]))) return perror("VT_WAITACTIVE"), 1;
    } else if (!strcmp(c, "openqry")) {
        int n;
        if (ioctl(fd, VT_OPENQRY, &n)) return perror("VT_OPENQRY"), 1;
        printf("%d\n", n);
    } else if (!strcmp(c, "kbtype")) {
        char t;
        if (ioctl(fd, KDGKBTYPE, &t)) return perror("KDGKBTYPE"), 1;
        printf("%d\n", t);
    } else if (!strcmp(c, "size")) {
        struct winsize w;
        int t = open("/dev/tty1", O_RDWR | O_NOCTTY);
        if (t < 0 || ioctl(t, TIOCGWINSZ, &w)) return perror("TIOCGWINSZ"), 1;
        printf("%d %d\n", w.ws_row, w.ws_col);
    } else {
        return 2;
    }
    return 0;
}
