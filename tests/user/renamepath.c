// Paths follow renames, as Linux: /proc/self/fd links, map names, cwd
// (getcwd, /proc/self/cwd), exe, and " (deleted)" after unlink.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>

static void link_of(const char *what, const char *p) {
    char b[256];
    ssize_t n = readlink(p, b, sizeof b - 1);
    b[n < 0 ? 0 : n] = 0;
    printf("%s: %s\n", what, n < 0 ? strerrorname_np(errno) : b);
}
static void fdlink(const char *what, int fd) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    link_of(what, p);
}
static void mapname(const char *what, void *addr) {
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    unsigned long a = (unsigned long)addr;
    while (fgets(line, sizeof line, f)) {
        unsigned long s, e;
        if (sscanf(line, "%lx-%lx", &s, &e) == 2 && s <= a && a < e) {
            char *n = line + 73;
            if (strlen(line) < 73)
                n = (char *)"";
            n[strcspn(n, "\n")] = 0;
            printf("%s: %s\n", what, n);
        }
    }
    fclose(f);
}
static void cwd(const char *what) {
    char b[256];
    printf("%s: getcwd %s\n", what, getcwd(b, sizeof b) ? b : strerrorname_np(errno));
    link_of("  /proc/self/cwd", "/proc/self/cwd");
}

int main(int argc, char **argv) {
    if (argc > 1) {
        rename("/tmp/rp/prog", "/tmp/rp/prog2");
        link_of("exe after rename", "/proc/self/exe");
        unlink("/tmp/rp/prog2");
        link_of("exe after unlink", "/proc/self/exe");
        return 0;
    }
    printf("first\n");
    mkdir("/tmp/rp", 0755);
    mkdir("/tmp/rp/d1", 0755);
    int fd = open("/tmp/rp/d1/a", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (ftruncate(fd, 4096))
        return 1;
    void *m = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
    fdlink("fd", fd);
    mapname("map", m);

    rename("/tmp/rp/d1/a", "/tmp/rp/d1/b");
    fdlink("fd after rename", fd);
    mapname("map after rename", m);

    rename("/tmp/rp/d1", "/tmp/rp/d2");
    fdlink("fd after dir rename", fd);
    mapname("map after dir rename", m);

    // A second name: the link shows the one opened by... (hard links).
    link("/tmp/rp/d2/b", "/tmp/rp/c");
    unlink("/tmp/rp/d2/b");
    fdlink("fd after unlink of its name (other link remains)", fd);
    mapname("map after unlink", m);
    unlink("/tmp/rp/c");
    fdlink("fd after last unlink", fd);
    mapname("map after last unlink", m);

    // cwd.
    mkdir("/tmp/rp/w1", 0755);
    mkdir("/tmp/rp/w1/in", 0755);
    if (chdir("/tmp/rp/w1/in"))
        return 1;
    cwd("cwd");
    rename("/tmp/rp/w1", "/tmp/rp/w2");
    cwd("cwd after parent rename");
    rmdir("/tmp/rp/w2/in");
    cwd("cwd after rmdir");
    if (chdir("/"))
        return 1;

    // A directory fd.
    mkdir("/tmp/rp/e1", 0755);
    int dfd = open("/tmp/rp/e1", O_RDONLY | O_DIRECTORY);
    rename("/tmp/rp/e1", "/tmp/rp/e2");
    fdlink("dir fd after rename", dfd);
    int at = openat(dfd, "x", O_CREAT | O_WRONLY, 0644);
    fdlink("openat in renamed dir", at);

    // fchdir to a renamed directory.
    mkdir("/tmp/rp/f1", 0755);
    int ffd = open("/tmp/rp/f1", O_RDONLY | O_DIRECTORY);
    rename("/tmp/rp/f1", "/tmp/rp/f2");
    fchdir(ffd);
    cwd("fchdir after rename");
    chdir("/");

    // A filesystem mounted over the path: removing and renaming its
    // entries of the same name leaves the covered ones alone.
    if (fork() == 0) {
        unshare(CLONE_NEWNS);
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        mkdir("/tmp/rp/m", 0755);
        mkdir("/tmp/rp/m/d", 0755);
        chdir("/tmp/rp/m/d");
        int under = open("/tmp/rp/m/d", O_RDONLY | O_DIRECTORY);
        mount("t", "/tmp/rp/m", "tmpfs", 0, NULL);
        mkdir("/tmp/rp/m/d", 0755);
        rmdir("/tmp/rp/m/d");
        cwd("covered cwd after rmdir above");
        mkdir("/tmp/rp/m/d", 0755);
        rename("/tmp/rp/m/d", "/tmp/rp/m/e");
        fdlink("covered fd after rename above", under);
        _exit(0);
    }
    wait(NULL);

    // After unshare(CLONE_NEWNS), the caller's own renames still move its
    // names, as do renames from the old namespace.
    if (fork() == 0) {
        int a = open("/tmp/rp/n1", O_CREAT | O_RDWR, 0644);
        unshare(CLONE_NEWNS);
        rename("/tmp/rp/n1", "/tmp/rp/n2");
        fdlink("fd after rename in new mntns", a);
        int p[2];
        pipe(p);
        if (fork() == 0) {
            setns(open("/proc/1/ns/mnt", O_RDONLY), CLONE_NEWNS);
            rename("/tmp/rp/n2", "/tmp/rp/n3");
            _exit(0);
        }
        wait(NULL);
        fdlink("fd after rename in old mntns", a);
        unlink("/tmp/rp/n3");
        fdlink("fd after unlink", a);
        _exit(0);
    }
    wait(NULL);

    // The executable.
    if (fork() == 0) {
        int in = open("/proc/self/exe", O_RDONLY);
        int out = open("/tmp/rp/prog", O_WRONLY | O_CREAT | O_TRUNC, 0755);
        char buf[65536];
        ssize_t n;
        while ((n = read(in, buf, sizeof buf)) > 0)
            if (write(out, buf, n) != n)
                _exit(1);
        close(out);
        if (fork() == 0) {
            char *argv[] = {"prog", "child", NULL};
            execv("/tmp/rp/prog", argv);
            _exit(2);
        }
        _exit(0);
    }
    sleep(1);
    printf("TEST PASS renamepath\n");
    return 0;
}
