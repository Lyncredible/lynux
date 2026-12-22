// fs.protected_regular and protected_fifos: O_CREAT opens of existing
// files in sticky directories (may_create_in_sticky).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/stat.h>
#include <unistd.h>

static void set(const char *name, int v) {
    char p[64], b[8];
    snprintf(p, sizeof p, "/proc/sys/fs/%s", name);
    int fd = open(p, O_WRONLY);
    int n = snprintf(b, sizeof b, "%d", v);
    if (fd < 0 || write(fd, b, n) != n)
        printf("set %s: errno %d\n", name, errno);
    close(fd);
}

static void try(const char *label, const char *path, int flags) {
    int fd = open(path, flags | O_NONBLOCK, 0644);
    printf("%s: %s\n", label, fd >= 0 ? "ok" : strerror(errno));
    if (fd >= 0)
        close(fd);
}

int main(void) {
    mkdir("/tmp", 01777);
    mkdir("/tmp/st", 0755);
    chown("/tmp/st", 2000, 2000);
    chmod("/tmp/st", 01777);
    close(open("/tmp/st/a", O_CREAT | O_WRONLY, 0666));
    chown("/tmp/st/a", 1000, 1000);
    chmod("/tmp/st/a", 0666);
    close(open("/tmp/st/b", O_CREAT | O_WRONLY, 0666));
    chown("/tmp/st/b", 2000, 2000);
    chmod("/tmp/st/b", 0666);
    mkfifo("/tmp/st/p", 0666);
    chown("/tmp/st/p", 1000, 1000);
    chmod("/tmp/st/p", 0666);
    mkdir("/tmp/plain", 0777);
    chmod("/tmp/plain", 0777);
    close(open("/tmp/plain/a", O_CREAT | O_WRONLY, 0666));
    chown("/tmp/plain/a", 1000, 1000);

    set("protected_regular", 0);
    set("protected_fifos", 0);
    try("regular 0, other's file", "/tmp/st/a", O_CREAT | O_WRONLY);
    try("fifo 0, other's fifo", "/tmp/st/p", O_CREAT | O_RDWR);
    set("protected_regular", 1);
    set("protected_fifos", 1);
    try("regular 1, other's file", "/tmp/st/a", O_CREAT | O_WRONLY);
    try("regular 1, other's file, read only", "/tmp/st/a", O_CREAT | O_RDONLY);
    try("regular 1, without O_CREAT", "/tmp/st/a", O_WRONLY);
    try("regular 1, O_CREAT|O_EXCL", "/tmp/st/a", O_CREAT | O_EXCL | O_WRONLY);
    try("regular 1, dir owner's file", "/tmp/st/b", O_CREAT | O_WRONLY);
    try("regular 1, new file", "/tmp/st/new", O_CREAT | O_WRONLY);
    try("fifo 1, other's fifo", "/tmp/st/p", O_CREAT | O_RDWR);
    try("regular 1, not sticky", "/tmp/plain/a", O_CREAT | O_WRONLY);
    if (setfsuid(1000) < 0)
        printf("setfsuid: errno %d\n", errno);
    try("regular 1, own file (fsuid)", "/tmp/st/a", O_CREAT | O_WRONLY);
    setfsuid(0);
    chmod("/tmp/st", 01775);
    try("regular 1, group-writable sticky", "/tmp/st/a", O_CREAT | O_WRONLY);
    set("protected_regular", 2);
    set("protected_fifos", 2);
    try("regular 2, group-writable sticky", "/tmp/st/a", O_CREAT | O_WRONLY);
    try("fifo 2, group-writable sticky", "/tmp/st/p", O_CREAT | O_RDWR);
    chmod("/tmp/st", 01755);
    try("regular 2, not writable by others", "/tmp/st/a", O_CREAT | O_WRONLY);
    set("protected_regular", 0);
    set("protected_fifos", 0);
    printf("TEST PASS stickycreate\n");
    return 0;
}
