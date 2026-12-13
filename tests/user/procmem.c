// /proc/PID/pagemap, clear_refs, map_files.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define PG 4096UL

static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: -1 %s\n", what, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}

static int pm = -1;

static uint64_t entry(void *a) {
    uint64_t e = 0;
    if (pread(pm, &e, 8, (uintptr_t)a / PG * 8) != 8)
        return ~0ULL;
    return e;
}

// present, swapped, file/shared-anon, exclusive, soft-dirty; PFN given?
static void flags(const char *what, void *a) {
    uint64_t e = entry(a);
    printf("%s: present %d swap %d file %d excl %d sd %d pfn %d\n", what, (int)(e >> 63 & 1),
           (int)(e >> 62 & 1), (int)(e >> 61 & 1), (int)(e >> 56 & 1), (int)(e >> 55 & 1),
           (e & ((1ULL << 55) - 1)) != 0);
}

static void clear_refs(const char *v) {
    int fd = open("/proc/self/clear_refs", O_WRONLY);
    char w[32];
    snprintf(w, sizeof w, "clear_refs %s", v);
    show(w, write(fd, v, strlen(v)));
    close(fd);
}

// Whether smaps lists "sd" in the VmFlags of the mapping at `p`.
static int smaps_sd(void *p) {
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[512];
    int in = 0, r = -1;
    unsigned long want = (unsigned long)p;
    while (fgets(line, sizeof line, f)) {
        unsigned long s, e;
        if (sscanf(line, "%lx-%lx ", &s, &e) == 2 && strchr(line, ' ') - line > 8)
            in = s <= want && want < e;
        else if (in && !strncmp(line, "VmFlags:", 8))
            r = strstr(line, " sd") != NULL;
    }
    fclose(f);
    return r;
}

static long status_kb(const char *key) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long v = -1;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, key, strlen(key)))
            v = atol(line + strlen(key) + 1);
    fclose(f);
    return v;
}

int main(void) {
    printf("first\n");
    pm = open("/proc/self/pagemap", O_RDONLY);
    show("open pagemap", pm >= 0);
    uint64_t buf[4];
    show("read 4 bytes", read(pm, buf, 4));
    show("pread odd offset", pread(pm, buf, 8, 4));
    show("pread 0 bytes", pread(pm, buf, 0, 0));
    show("pread past top", pread(pm, buf, 16, (0x7ffffffff000UL / PG) * 8));
    show("pread far", pread(pm, buf, 8, (1UL << 47) / PG * 8));
    show("write pagemap", write(pm, buf, 8));
    struct stat st;
    stat("/proc/self/pagemap", &st);
    printf("pagemap mode %o\n", st.st_mode & 07777);
    stat("/proc/self/clear_refs", &st);
    printf("clear_refs mode %o\n", st.st_mode & 07777);
    stat("/proc/self/map_files", &st);
    printf("map_files mode %o\n", st.st_mode & 07777);

    // Anonymous private memory.
    char *a = mmap(NULL, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    flags("anon untouched", a);
    volatile char c = a[0];
    (void)c;
    flags("anon read", a);
    a[PG] = 1;
    flags("anon written", a + PG);
    char *g = mmap(NULL, PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    flags("prot none", g);
    munmap(g, PG);
    flags("unmapped", g);

    // Shared anonymous memory and files.
    char *s = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    s[0] = 1;
    flags("shared anon", s);
    mkdir("/t", 0777);
    int fd = open("/t/x", O_RDWR | O_CREAT, 0644);
    char page[PG];
    memset(page, 'x', PG);
    write(fd, page, PG);
    write(fd, page, PG);
    char *f = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    c = f[0];
    flags("file private read", f);
    f[PG] = 1;
    flags("file private written", f + PG);
    char *fs = mmap(NULL, PG, PROT_READ, MAP_SHARED, fd, 0);
    c = fs[0];
    flags("file shared read", fs);
    flags("file private read again", f);

    // Fork: copied-on-write pages are shared until written.
    pid_t pid = fork();
    if (pid == 0) {
        sleep(1);
        _exit(0);
    }
    usleep(200000);
    flags("anon written after fork", a + PG);
    a[PG] = 2;
    flags("anon rewritten after fork", a + PG);
    waitpid(pid, NULL, 0);

    // Soft-dirty: clear_refs 4 cleans every page and mapping.
    clear_refs("4");
    flags("after clear anon written", a + PG);
    flags("after clear untouched", a + 2 * PG);
    a[PG] = 3;
    flags("rewritten after clear", a + PG);
    c = a[2 * PG];
    flags("read after clear", a + 2 * PG);
    a[3 * PG] = 1;
    flags("first write after clear", a + 3 * PG);
    char *n = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    flags("new mapping", n);
    printf("smaps sd: cleared %d new %d\n", smaps_sd(a), smaps_sd(n));
    char *grown = sbrk(0);
    sbrk(PG);
    flags("brk grown", grown);
    clear_refs("4");
    char *dst = mmap(NULL, 6 * PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *m2 = mremap(a, 4 * PG, 6 * PG, MREMAP_MAYMOVE | MREMAP_FIXED, dst);
    show("mremap moved", m2 == dst);
    flags("mremap kept page", m2 + PG);
    flags("mremap new part", m2 + 5 * PG);
    printf("smaps sd: mremapped %d\n", smaps_sd(m2));
    a = m2;
    clear_refs("1");
    clear_refs("2");
    clear_refs("3");
    clear_refs("0");
    clear_refs("6");
    clear_refs("x");
    clear_refs("4\n");
    clear_refs("5");
    show("hwm reset", status_kb("VmHWM:") <= status_kb("VmRSS:") + 8);

    // Another process's pagemap: PFNs need CAP_SYS_ADMIN.
    pid = fork();
    if (pid == 0) {
        setuid(65534);
        show("user open own pagemap undumpable", open("/proc/self/pagemap", O_RDONLY));
        prctl(PR_SET_DUMPABLE, 1);
        int p2 = open("/proc/self/pagemap", O_RDONLY);
        show("user open own pagemap", p2 >= 0);
        pm = p2;
        char *z = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        z[0] = 1;
        flags("user anon written", z);
        char name[64];
        snprintf(name, sizeof name, "/proc/%d/pagemap", getppid());
        show("user open parent pagemap", open(name, O_RDONLY));
        int cr = open("/proc/self/clear_refs", O_WRONLY);
        show("user clear_refs", cr < 0 ? -1 : write(cr, "4", 1));
        _exit(0);
    }
    waitpid(pid, NULL, 0);

    // map_files: one link per file mapping, named by its range.
    char want[64];
    snprintf(want, sizeof want, "%lx-%lx", (unsigned long)fs, (unsigned long)fs + PG);
    DIR *d = opendir("/proc/self/map_files");
    struct dirent *de;
    int nfile = 0, found = 0;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.')
            continue;
        nfile++;
        if (!strcmp(de->d_name, want))
            found = de->d_type;
    }
    closedir(d);
    printf("map_files has shared file entry: type %d\n", found);
    char sa[64];
    snprintf(sa, sizeof sa, "%lx-%lx", (unsigned long)s, (unsigned long)s + PG);
    char path[128], link[256];
    snprintf(path, sizeof path, "/proc/self/map_files/%s", sa);
    ssize_t k = readlink(path, link, sizeof link - 1);
    link[k > 0 ? k : 0] = 0;
    printf("shared anon link: %ld %s\n", (long)(k > 0), k > 0 ? (strncmp(link, "/dev/zero", 9) ? link : "/dev/zero...") : strerrorname_np(errno));
    snprintf(path, sizeof path, "/proc/self/map_files/%s", want);
    k = readlink(path, link, sizeof link - 1);
    link[k > 0 ? k : 0] = 0;
    printf("readlink: %s\n", link);
    lstat(path, &st);
    printf("link mode %o\n", st.st_mode);
    stat(path, &st);
    printf("target size %ld\n", (long)st.st_size);
    int via = open(path, O_RDONLY);
    char b2[4] = {0};
    read(via, b2, 3);
    printf("read via link: %s\n", b2);
    close(via);
    snprintf(path, sizeof path, "/proc/self/map_files/%lx-%lx", (unsigned long)a, (unsigned long)a + 4 * PG);
    show("anon entry", readlink(path, link, sizeof link));
    snprintf(path, sizeof path, "/proc/self/map_files/%lx-%lx", (unsigned long)fs, (unsigned long)fs + 2 * PG);
    show("wrong range", readlink(path, link, sizeof link));
    show("bad name", readlink("/proc/self/map_files/xyz", link, sizeof link));
    unlink("/t/x");
    snprintf(path, sizeof path, "/proc/self/map_files/%s", want);
    k = readlink(path, link, sizeof link - 1);
    link[k > 0 ? k : 0] = 0;
    printf("readlink deleted: %s\n", link);
    snprintf(path, sizeof path, "/proc/%d/map_files/%s", getpid(), want);
    pid = fork();
    if (pid == 0) {
        setuid(65534);
        prctl(PR_SET_DUMPABLE, 1);
        show("user readlink", readlink("/proc/self/exe", link, sizeof link) > 0);
        char p2[128];
        snprintf(p2, sizeof p2, "/proc/self/map_files");
        DIR *d2 = opendir(p2);
        show("user opendir own", d2 ? 0 : -1);
        int cnt = 0;
        while (d2 && (de = readdir(d2)))
            cnt++;
        show("user own entries > 2", cnt > 2);
        char own[128];
        snprintf(own, sizeof own, "/proc/self/map_files/%s", want);
        show("user readlink own", readlink(own, link, sizeof link));
        show("user open own via link", open(own, O_RDONLY));
        if (d2)
            closedir(d2);
        show("user readlink parent", readlink(path, link, sizeof link));
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    printf("TEST PASS procmem\n");
    return 0;
}
