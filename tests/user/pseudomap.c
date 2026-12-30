// Mappings of procfs and sysfs files, with and without MS_NOEXEC.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

static const char *map(int fd, int prot, int flags) {
    void *p = mmap(NULL, 4096, prot, flags, fd, 0);
    if (p == MAP_FAILED) return strerrorname_np(errno);
    munmap(p, 4096);
    return "ok";
}

static void probe(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("open %s: %s\n", path, strerrorname_np(errno));
        return;
    }
    struct statfs st;
    if (fstatfs(fd, &st)) _exit(1);
    printf("%s noexec=%d read=%s exec=%s shared=%s write=%s\n", path,
           !!(st.f_flags & MS_NOEXEC), map(fd, PROT_READ, MAP_PRIVATE),
           map(fd, PROT_EXEC, MAP_PRIVATE), map(fd, PROT_READ, MAP_SHARED),
           map(fd, PROT_WRITE, MAP_PRIVATE));
    close(fd);
}

int main(void) {
    mkdir("/tmp/p", 0755);
    mkdir("/tmp/s", 0755);
    if (mount("proc", "/tmp/p", "proc", 0, NULL) ||
        mount("sysfs", "/tmp/s", "sysfs", 0, NULL)) return 1;
    probe("/tmp/p/version");
    probe("/tmp/p/self/status");
    probe("/tmp/p/self/maps");
    probe("/tmp/p/self/mounts");
    probe("/tmp/p/net/dev");
    probe("/tmp/p/sys/kernel/hostname");
    probe("/tmp/p/sys/kernel/ostype");
    probe("/tmp/p/sys/kernel/printk");
    probe("/tmp/p/sys/fs/pipe-max-size");
    probe("/tmp/p/self/exe");
    probe("/tmp/s/devices/system/cpu/online");
    // Even an executable mode cannot make a sysfs attribute executable.
    const char *attr = "/tmp/s/devices/system/cpu/online";
    if (chmod(attr, 0555)) return 1;
    int fd = open(attr, O_PATH);
    if (fd < 0) return 1;
    int a = access(attr, X_OK);
    int ea = a ? errno : 0;
    int b = faccessat(fd, "", X_OK, AT_EMPTY_PATH);
    int eb = b ? errno : 0;
    char *argv[] = { (char *)attr, NULL };
    execv(attr, argv);
    printf("sysfs executable mode: access=%d fd=%d exec=%d\n", ea, eb, errno);
    close(fd);
    if (mount(NULL, "/tmp/p", NULL, MS_REMOUNT | MS_BIND | MS_NOEXEC, NULL) ||
        mount(NULL, "/tmp/s", NULL, MS_REMOUNT | MS_BIND | MS_NOEXEC, NULL)) return 1;
    probe("/tmp/p/version");
    probe("/tmp/p/self/exe");
    probe("/tmp/s/devices/system/cpu/online");
    puts("TEST PASS pseudomap");
    return 0;
}
