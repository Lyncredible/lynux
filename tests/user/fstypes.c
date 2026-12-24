// /proc/filesystems in Linux 7.0's registration order (of the types
// Lynux has: others are filtered out), with nodev; mounting the internal
// sockfs and pipefs (EINVAL), an unknown type (ENODEV) and devtmpfs: the
// kernel's device directory, the same as /dev (a node made through it is
// seen there). Mount options are left out (Linux's carry the RAM size).
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <fcntl.h>
static const char *keep[] = {"sysfs", "tmpfs", "proc", "cgroup2", "devtmpfs", "sockfs", "pipefs", "ramfs", "devpts", "ext3", "ext2", "ext4", "mqueue", 0};
int main(void) {
    char line[128]; FILE *f = fopen("/proc/filesystems", "r");
    while (fgets(line, sizeof line, f)) { char *t = strrchr(line, '\t') + 1; t[strcspn(t, "\n")] = 0; for (int i = 0; keep[i]; i++) if (!strcmp(keep[i], t)) printf("fs: %s", line), printf("\n"); }
    fclose(f);
    mkdir("/tmp/m", 0755);
    const char *ty[] = {"sockfs", "pipefs", "nosuchfs", "devtmpfs", 0};
    for (int i = 0; ty[i]; i++) { errno = 0; int r = mount("none", "/tmp/m", ty[i], 0, 0); printf("mount %s: %d %s\n", ty[i], r, r ? strerrorname_np(errno) : ""); }
    struct stat st; int r = stat("/tmp/m/null", &st); printf("null: %d %u:%u %o\n", r, r ? 0 : major(st.st_rdev), r ? 0 : minor(st.st_rdev), r ? 0 : st.st_mode);
    r = stat("/tmp/m/zero", &st); printf("zero: %d %u:%u\n", r, r ? 0 : major(st.st_rdev), r ? 0 : minor(st.st_rdev));
    struct stat a, b; stat("/tmp/m", &a); stat("/dev", &b); printf("same dev as /dev: %d\n", a.st_dev == b.st_dev);
    int fd = open("/tmp/m/lynux-probe", O_CREAT | O_WRONLY, 0600); printf("create: %d\n", fd >= 0); close(fd);
    printf("seen in /dev: %d\n", access("/dev/lynux-probe", F_OK) == 0); unlink("/tmp/m/lynux-probe");
    FILE *m = fopen("/proc/self/mounts", "r"); while (fgets(line, sizeof line, m)) if (strstr(line, "/tmp/m")) { char a1[64], a2[64], a3[64]; sscanf(line, "%63s %63s %63s", a1, a2, a3); printf("mounts: %s %s %s\n", a1, a2, a3); } fclose(m);
    printf("umount: %d\n", umount("/tmp/m"));
    printf("TEST PASS fstypes\n");
}
