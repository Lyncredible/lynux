// /proc/sys/abi, debug and dev (Linux 7.0's entries on Lynux's devices:
// no cdrom), their modes, values and write ranges.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void walk(const char *d) {
    DIR *x = opendir(d);
    if (!x) {
        printf("%s: missing\n", d);
        return;
    }
    struct dirent *e;
    while ((e = readdir(x))) {
        if (e->d_name[0] == '.' || !strcmp(e->d_name, "cdrom"))
            continue;
        char p[512];
        snprintf(p, sizeof p, "%s/%s", d, e->d_name);
        struct stat st;
        lstat(p, &st);
        if (S_ISDIR(st.st_mode)) {
            printf("%s/ %o\n", p, st.st_mode & 0777);
            walk(p);
            continue;
        }
        char b[64] = {0};
        int fd = open(p, O_RDONLY);
        int n = fd >= 0 ? read(fd, b, sizeof b - 1) : -1;
        if (fd >= 0)
            close(fd);
        b[strcspn(b, "\n")] = 0;
        printf("%s %o [%s]\n", p, st.st_mode & 0777, n >= 0 ? b : "ERR");
    }
    closedir(x);
}

static void tryw(const char *p, const char *v) {
    char old[64] = {0}, now[64] = {0};
    int fd = open(p, O_RDWR);
    read(fd, old, sizeof old - 1);
    ssize_t r = pwrite(fd, v, strlen(v), 0);
    int e = errno;
    pread(fd, now, sizeof now - 1, 0);
    now[strcspn(now, "\n")] = 0;
    char vv[16];
    snprintf(vv, sizeof vv, "%s", v);
    vv[strcspn(vv, "\n")] = 0;
    printf("%s <- %s: %zd errno %d, now %s\n", strrchr(p, '/') + 1, vv, r, r < 0 ? e : 0, now);
    pwrite(fd, old, strlen(old), 0);
    close(fd);
}

int main(void) {
    printf("/proc/sys:");
    DIR *x = opendir("/proc/sys");
    struct dirent *e;
    while ((e = readdir(x)))
        if (e->d_name[0] != '.')
            printf(" %s", e->d_name);
    printf("\n");
    closedir(x);
    walk("/proc/sys/abi");
    walk("/proc/sys/debug");
    walk("/proc/sys/dev");
    const char *p[] = {"/proc/sys/abi/vsyscall32", "/proc/sys/debug/exception-trace",
                       "/proc/sys/debug/kprobes-optimization", "/proc/sys/dev/hpet/max-user-freq",
                       "/proc/sys/dev/raid/speed_limit_min", "/proc/sys/dev/raid/sync_io_depth",
                       "/proc/sys/dev/scsi/logging_level", "/proc/sys/dev/tty/ldisc_autoload",
                       "/proc/sys/dev/tty/legacy_tiocsti"};
    for (int i = 0; i < 9; i++) {
        tryw(p[i], "2\n");
        tryw(p[i], "-1\n");
        tryw(p[i], "0\n");
    }
    printf("TEST PASS sysdirs\n");
    return 0;
}
