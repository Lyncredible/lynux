// /proc/irq: the per-IRQ directories and files (order, modes, links,
// contents) and writes to the affinity files. Run with 2 CPUs.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void list(const char *path) {
    DIR *d = opendir(path);
    printf("%s:", path);
    struct dirent *e;
    while (d && (e = readdir(d)))
        if (e->d_name[0] != '.')
            printf(" %s", e->d_name);
    struct stat st;
    stat(path, &st);
    printf(" (nlink %lu)\n", (unsigned long)st.st_nlink);
    if (d)
        closedir(d);
}

static void show(const char *path) {
    char b[256] = {0};
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0 || stat(path, &st)) {
        printf("%s: errno %d\n", path, errno);
        return;
    }
    int n = read(fd, b, sizeof b - 1);
    close(fd);
    b[n > 0 ? n : 0] = 0;
    // spurious's numbers vary with interrupt traffic.
    if (!strncmp(b, "count ", 6)) {
        char *w = b;
        for (char *r = b; *r; r++)
            if (*r < '0' || *r > '9' || (w > b && w[-1] != 'N'))
                *w++ = *r >= '0' && *r <= '9' ? 'N' : *r;
        *w = 0;
    }
    for (char *p = b; *p; p++)
        if (*p == '\n')
            *p = '|';
    printf("%s %o: %s\n", path, st.st_mode & 07777, b);
}

static void put(const char *path, const char *v) {
    int fd = open(path, O_WRONLY);
    int r = fd < 0 ? -1 : write(fd, v, strlen(v));
    printf("write %s '%.*s': %d errno %d\n", path, (int)strcspn(v, "\n"), v, r, r < 0 ? errno : 0);
    if (fd >= 0)
        close(fd);
}

int main(void) {
    mount("proc", "/proc", "proc", 0, NULL);
    // irq is a directory in /proc's listing, and counted in its links.
    DIR *d = opendir("/proc");
    struct dirent *e;
    int type = -1, dirs = 0;
    while ((e = readdir(d))) {
        if (e->d_type == DT_DIR && strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
            dirs++;
        if (!strcmp(e->d_name, "irq"))
            type = e->d_type;
    }
    closedir(d);
    struct stat st;
    stat("/proc", &st);
    printf("proc irq d_type dir %d; nlink is 2 + dirs %d\n", type == DT_DIR, st.st_nlink == 2 + dirs);
    list("/proc/irq");
    show("/proc/irq/default_smp_affinity");
    const char *files[] = {"node", "spurious", "smp_affinity", "affinity_hint", "smp_affinity_list"};
    int irqs[] = {0, 1, 3, 4};
    for (int i = 0; i < 4; i++) {
        char p[64];
        snprintf(p, sizeof p, "/proc/irq/%d", irqs[i]);
        list(p);
        for (int f = 0; f < 5; f++) {
            snprintf(p, sizeof p, "/proc/irq/%d/%s", irqs[i], files[f]);
            show(p);
        }
    }
    list("/proc/irq/4/ttyS0");
    show("/proc/irq/16");
    put("/proc/irq/3/smp_affinity", "1");
    show("/proc/irq/3/smp_affinity");
    show("/proc/irq/3/smp_affinity_list");
    put("/proc/irq/3/smp_affinity", "0");
    put("/proc/irq/3/smp_affinity", "4");
    put("/proc/irq/3/smp_affinity", "zz");
    put("/proc/irq/3/smp_affinity_list", "1");
    show("/proc/irq/3/smp_affinity");
    put("/proc/irq/3/smp_affinity_list", "0-1\n");
    show("/proc/irq/3/smp_affinity_list");
    put("/proc/irq/3/smp_affinity_list", "5");
    put("/proc/irq/0/smp_affinity", "1");
    put("/proc/irq/default_smp_affinity", "2");
    show("/proc/irq/default_smp_affinity");
    put("/proc/irq/default_smp_affinity", "0");
    show("/proc/irq/default_smp_affinity");
    put("/proc/irq/default_smp_affinity", "3");
    printf("TEST PASS procirq\n");
    return 0;
}
