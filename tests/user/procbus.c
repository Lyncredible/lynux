// /proc/bus: the layout, /proc/bus/pci/devices' format checked against
// each function's configuration space file, and those files' reads,
// writes, seeks and permissions. The devices differ by machine (pc or
// q35), so their properties are compared, not their values.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void list(const char *p) {
    DIR *d = opendir(p);
    struct dirent *e;
    struct stat st;
    stat(p, &st);
    printf("%s %o nlink %lu:", p, st.st_mode & 07777, (unsigned long)st.st_nlink);
    while (d && (e = readdir(d)))
        if (e->d_name[0] != '.')
            printf(" %s%s", e->d_name, e->d_type == DT_DIR ? "/" : "");
    printf("\n");
    if (d)
        closedir(d);
}

int main(void) {
    mount("proc", "/proc", "proc", 0, NULL);
    list("/proc/bus");
    list("/proc/bus/input");
    list("/proc/bus/pci");
    struct stat st;
    stat("/proc/bus/input/devices", &st);
    printf("input/devices %o\n", st.st_mode & 07777);
    stat("/proc/bus/input/handlers", &st);
    printf("input/handlers %o\n", st.st_mode & 07777);
    stat("/proc/bus/pci/devices", &st);
    printf("pci/devices %o\n", st.st_mode & 07777);

    static char b[16384];
    int fd = open("/proc/bus/pci/devices", O_RDONLY), n = 0, r;
    while ((r = read(fd, b + n, sizeof b - 1 - n)) > 0)
        n += r;
    close(fd);
    b[n] = 0;
    int lines = 0, good = 0, ids = 0, aligned = 1, files = 0;
    for (char *l = strtok(b, "\n"); l; l = strtok(NULL, "\n")) {
        lines++;
        // bus+devfn, ids, irq, 7 starts, 7 sizes, driver (maybe empty).
        int tabs = 0;
        for (char *p = l; *p; p++)
            tabs += *p == '\t';
        unsigned bdf, id, irq;
        int ok = tabs == 17 && sscanf(l, "%4x\t%8x\t%x", &bdf, &id, &irq) == 3 && l[4] == '\t';
        good += ok;
        char path[64];
        snprintf(path, sizeof path, "/proc/bus/pci/%02x/%02x.%x", bdf >> 8, (bdf >> 3) & 0x1f, bdf & 7);
        int c = open(path, O_RDONLY);
        unsigned cid = 0;
        if (c >= 0 && pread(c, &cid, 4, 0) == 4 && cid == ((id & 0xffff) << 16 | id >> 16))
            ids++;
        if (c >= 0) {
            files++;
            close(c);
        }
    }
    printf("devices lines %d: well-formed %d, config ids match %d\n", lines > 0, good == lines, ids == lines);

    // Resources: re-read and check each size is a power of two dividing
    // its start.
    fd = open("/proc/bus/pci/devices", O_RDONLY);
    n = read(fd, b, sizeof b - 1);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    for (char *l = b; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        char *f = l;
        unsigned long long v[17];
        for (int i = 0; i < 17; i++) {
            v[i] = strtoull(f, &f, 16);
            while (*f == '\t' || *f == ' ')
                f++;
        }
        for (int i = 0; i < 7; i++) {
            unsigned long long st = v[3 + i], sz = v[10 + i];
            unsigned long long base = st & ((st & 1) && i < 6 ? ~3ULL : ~0xfULL);
            if (i == 6)
                base = st & ~0x7ffULL;
            if (sz && ((sz & (sz - 1)) || (base & (sz - 1))))
                aligned = 0;
        }
    }
    printf("resources sized and aligned %d\n", aligned);

    int bus = -1;
    DIR *d = opendir("/proc/bus/pci");
    struct dirent *e;
    while ((e = readdir(d)))
        if (strlen(e->d_name) == 2 && e->d_name[0] != '.')
            bus = strtol(e->d_name, NULL, 16);
    closedir(d);
    int entries = 0;
    char dir[32];
    snprintf(dir, sizeof dir, "/proc/bus/pci/%02x", bus);
    stat(dir, &st);
    printf("bus dir %o nlink %lu\n", st.st_mode & 07777, (unsigned long)st.st_nlink);
    d = opendir(dir);
    while ((e = readdir(d)))
        entries += e->d_name[0] != '.' && e->d_type == DT_REG;
    closedir(d);
    printf("one file per function %d\n", entries == files && files == lines);

    char p[64];
    snprintf(p, sizeof p, "%s/00.0", dir);
    stat(p, &st);
    printf("config %o size %ld\n", st.st_mode & 07777, (long)st.st_size);
    fd = open(p, O_RDWR);
    unsigned char c[300];
    printf("root read %zd\n", pread(fd, c, 300, 0));
    printf("root read @250 %zd\n", pread(fd, c, 100, 250));
    printf("root read @256 %zd\n", pread(fd, c, 100, 256));
    printf("pread odd %zd\n", pread(fd, c, 3, 1));
    printf("lseek end %ld\n", (long)lseek(fd, 0, SEEK_END));
    errno = 0;
    long l = lseek(fd, 300, SEEK_SET);
    printf("lseek 300 %ld errno %d\n", l, errno);
    printf("lseek 256 %ld\n", (long)lseek(fd, 256, SEEK_SET));
    // Write back the interrupt line unchanged.
    unsigned char line;
    pread(fd, &line, 1, 0x3c);
    printf("write same %zd\n", pwrite(fd, &line, 1, 0x3c));
    printf("write @256 %zd\n", pwrite(fd, &line, 1, 256));
    unsigned char again;
    pread(fd, &again, 1, 0x3c);
    printf("line kept %d\n", again == line);
    if (fork() == 0) {
        setresgid(2000, 2000, 2000);
        setresuid(2000, 2000, 2000);
        // The root-opened file keeps the opener's view and access.
        printf("user read root fd %zd\n", pread(fd, c, 300, 0));
        printf("user write root fd %zd\n", pwrite(fd, &line, 1, 0x3c));
        int u = open(p, O_RDONLY);
        printf("user read %zd\n", pread(u, c, 300, 0));
        printf("user read @60 %zd\n", pread(u, c, 100, 60));
        printf("user read @64 %zd\n", pread(u, c, 100, 64));
        errno = 0;
        int w = open(p, O_WRONLY);
        printf("user open w %d errno %d\n", w, errno);
        return 0;
    }
    wait(NULL);
    printf("TEST PASS procbus\n");
    return 0;
}
